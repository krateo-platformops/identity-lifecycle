package userlifecycle

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynfake "k8s.io/client-go/dynamic/fake"
	"sigs.k8s.io/controller-runtime/pkg/client"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	accountinvitationv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accountinvitation/v1alpha1"
	provisioningv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/provisioning/v1alpha1"
	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	at "github.com/krateo-platformops/identity-lifecycle/internal/auditing/auditingtest"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/hold"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/option"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/overdue"
)

// The deletion of the account a set time after access ended (userLifecycle.accountDeletion.afterAccessEnded).

var declaredGVR = schema.GroupVersionResource{Group: "example.com", Version: "v1", Resource: "declaredusers"}

const (
	accountID    = "0b2c6c1e-7777-4888-8999-aaaabbbbcccc"
	otherAccount = "0b2c6c1e-7777-4888-8999-aaaabbbbcccd"
	delPeriod    = 48 * time.Hour
	realmOfTests = "realm1"
)

// deleteGateway is a gateway that can delete an account, by id, and remembers what it was asked.
type deleteGateway struct {
	*scriptGateway
	deleted []string
	err     error
	status  int

	accountGone    bool     // the account is not there (404 by id)
	accountEnabled bool     // the account is enabled
	accountReadErr error    // reading the account by id fails
	links          []string // the outside identity providers the account is linked to
	linksErr       error
	reused         bool // an account with the username exists again (another id)
	enabledReads   int
	reading        func() // runs before AccountEnabled answers
	done           bool   // DeleteUser succeeded: no account has the username any more
	during         func() // runs before DeleteUser answers
}

func (g *deleteGateway) AccountEnabled(context.Context, string) (bool, bool, error) {
	g.enabledReads++
	if g.reading != nil {
		g.reading()
	}
	return !g.accountGone, g.accountEnabled, g.accountReadErr
}

func (g *deleteGateway) FederatedProviders(context.Context, string) ([]string, error) {
	return g.links, g.linksErr
}

func (g *deleteGateway) Account(ctx context.Context, username string) (idp.Account, error) {
	if g.reused {
		return idp.Account{Found: true, ID: otherAccount, Username: username, Enabled: true}, nil
	}
	if g.done {
		return idp.Account{}, nil
	}
	return g.scriptGateway.Account(ctx, username)
}

func (g *deleteGateway) DeleteUser(_ context.Context, id string) (idp.Write, error) {
	g.deleted = append(g.deleted, id)
	if g.during != nil {
		g.during()
	}
	if g.err != nil {
		return idp.Write{Method: http.MethodDelete}, g.err
	}
	g.done = true
	st := g.status
	if st == 0 {
		st = http.StatusNoContent
	}
	return idp.Write{Method: http.MethodDelete, Status: st}, nil
}

// fakeConfirm is the audit trail: it accepts or not, and remembers what it was asked to confirm.
type fakeConfirm struct {
	ok     bool
	events []audit.Event
	during func() // runs before the trail answers
}

func (f *fakeConfirm) Confirm(_ context.Context, ev audit.Event) bool {
	f.events = append(f.events, ev)
	if f.during != nil {
		f.during()
	}
	return f.ok
}

type delFx struct {
	*endFx
	gw   *deleteGateway
	sink *fakeConfirm
}

func newDelFx(t *testing.T, period time.Duration, change ...func(*userlifecyclev1alpha1.UserLifecycle)) *delFx {
	t.Helper()
	ul := fullEnd()
	ul.SessionLifetimeSeconds = 3600
	ul.AccountDeletion = option.AccountDeletionOptions{AfterAccessEnded: period, Hold: hold.MinHold,
		DeclaredUsers: option.DeclaredUsersOptions{APIVersion: "example.com/v1", Resource: "declaredusers"}}
	disabledAt := metav1.NewTime(time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC))
	x := newEndFx(t, ul, append([]func(*userlifecyclev1alpha1.UserLifecycle){func(cr *userlifecyclev1alpha1.UserLifecycle) {
		cr.Status.AccountID, cr.Status.AccountDisabledAt = accountID, &disabledAt
		cr.Spec.IdentityProvider.Realm = realmOfTests
	}}, change...)...)
	f := &delFx{endFx: x, gw: &deleteGateway{scriptGateway: sent()}, sink: &fakeConfirm{ok: true}}
	f.gw.disabled = true
	x.e.gw, x.e.sink, x.e.invitations = f.gw, f.sink, true
	x.e.dyn = dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
		map[schema.GroupVersionResource]string{declaredGVR: "DeclaredUserList", auditIdentityGVR: "IdentityMappingList", gmGVR: "GroupMembershipList"})
	return f
}

// ended passes until GrantsRemoved is True.
func (f *delFx) ended(t *testing.T) {
	t.Helper()
	for i := 0; i < 12; i++ {
		f.pass(t)
		if st, _ := f.cond(t); st == "True" {
			return
		}
		f.clk.Advance(15 * time.Second)
	}
	t.Fatal("GrantsRemoved did not become True")
}

func (f *delFx) del(t *testing.T) *userlifecyclev1alpha1.AccountDeletionStatus {
	t.Helper()
	cr, err := f.get(t)
	if err != nil {
		t.Fatal(err)
	}
	return cr.Status.AccountDeletion
}

func (f *delFx) declare(t *testing.T, name string, spec map[string]any, status map[string]any) {
	t.Helper()
	obj := map[string]any{"apiVersion": "example.com/v1", "kind": "DeclaredUser", "metadata": map[string]any{"name": name, "namespace": "ns1"}, "spec": spec}
	if status != nil {
		obj["status"] = status
	}
	if _, err := f.e.dyn.Resource(declaredGVR).Namespace("ns1").Create(context.Background(), &unstructured.Unstructured{Object: obj}, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
}

func (f *delFx) wantNoDelete(t *testing.T, why string) {
	t.Helper()
	if len(f.gw.deleted) != 0 {
		t.Fatalf("%s: the account was deleted: %v", why, f.gw.deleted)
	}
}

// Off by default: with no period nothing is shown and nothing is deleted.
func TestAccountDeletionOffByDefault(t *testing.T) {
	f := newDelFx(t, 0)
	f.ended(t)
	f.clk.Advance(1000 * time.Hour)
	f.passes(t, 3)
	if d := f.del(t); d != nil {
		t.Fatalf("status.accountDeletion %+v without the setting", d)
	}
	f.wantNoDelete(t, "off")
	if len(f.sink.events) != 0 {
		t.Fatalf("%d records asked for with the setting off", len(f.sink.events))
	}
}

// The date is shown at once and nothing is deleted before it; at the date the intent is confirmed first, then the account is deleted BY ITS
// ID, with a result record under the same request id, and what follows does not touch the identity provider again.
func TestAccountDeletionAtTheDate(t *testing.T) {
	f := newDelFx(t, delPeriod)
	f.ended(t)
	d := f.del(t)
	if d == nil || d.State != userlifecyclev1alpha1.AccountDeletionWaiting || d.DueAt == nil || d.ShownAt == nil || d.CountsFrom != "" {
		t.Fatalf("status %+v, want Waiting with a date", d)
	}
	cr, _ := f.get(t)
	end := cr.GetCondition(userlifecyclev1alpha1.TypeGrantsRemoved).LastTransitionTime.Time
	if want := end.Add(delPeriod); d.DueAt.Time.Before(want) {
		t.Fatalf("due %s is before the end plus the period %s", d.DueAt, want)
	}
	f.clk.Advance(delPeriod - time.Hour)
	f.passes(t, 2)
	f.wantNoDelete(t, "before the date")
	f.clk.Advance(2 * time.Hour)
	f.passes(t, 3)
	if len(f.gw.deleted) != 1 || f.gw.deleted[0] != accountID {
		t.Fatalf("deleted %v, want the id %q once", f.gw.deleted, accountID)
	}
	if len(f.sink.events) != 1 || f.sink.events[0].Action != auditActionUserDelete || f.sink.events[0].RecordPhase != audit.RecordPhaseIntent {
		t.Fatalf("confirmed records %+v, want one intent of %s", f.sink.events, auditActionUserDelete)
	}
	if ev := f.sink.events[0]; ev.AffectedUser != at.Affected || ev.AffectedUserUID != accountID || ev.IdentityProvider.Realm != realmOfTests || ev.RequestID == "" {
		t.Fatalf("intent record %+v", ev)
	}
	d = f.del(t)
	if d.State != userlifecyclev1alpha1.AccountDeletionDeleted || d.DeletedAt == nil || d.IntentRecordedAt == nil {
		t.Fatalf("status %+v, want Deleted", d)
	}
}

// After Deleted: no read of the account, of its sessions or of memberships, no event, no record, however many passes.
func TestAccountDeletionAfterDeletedNothingMore(t *testing.T) {
	f := newDelFx(t, delPeriod)
	f.ended(t)
	f.clk.Advance(delPeriod + 2*time.Hour)
	f.passes(t, 3)
	if d := f.del(t); d == nil || d.State != userlifecyclev1alpha1.AccountDeletionDeleted {
		t.Fatalf("status %+v", d)
	}
	events, recs, calls, confirmed := len(f.ev.events), len(f.records()), len(f.calls), len(f.sink.events)
	f.clk.Advance(100 * time.Hour)
	f.passes(t, 6)
	if len(f.ev.events) != events || len(f.records()) != recs || len(f.calls) != calls || len(f.sink.events) != confirmed || len(f.gw.deleted) != 1 {
		t.Fatalf("passes after Deleted wrote: events %d->%d records %d->%d calls %d->%d confirmed %d->%d deletes %d",
			events, len(f.ev.events), recs, len(f.records()), calls, len(f.calls), confirmed, len(f.sink.events), len(f.gw.deleted))
	}
	for _, e := range f.ev.events {
		if e.Reason == reasonUserEnableNotFound {
			t.Fatalf("an AccountNotFound event after the deletion: %+v", e)
		}
	}
}

// Nothing is deleted without the confirmed intent: the trail refuses, the account stays, the status says why, and a later accepting trail
// goes on under the SAME request id.
func TestAccountDeletionNeedsTheConfirmedRecord(t *testing.T) {
	f := newDelFx(t, delPeriod)
	f.ended(t)
	f.clk.Advance(delPeriod + 2*time.Hour)
	f.sink.ok = false
	f.passes(t, 3)
	f.wantNoDelete(t, "the trail refuses")
	d := f.del(t)
	if d.State != userlifecyclev1alpha1.AccountDeletionBlocked || d.Reason != userlifecyclev1alpha1.ReasonDeletionAuditUnconfirmed || d.IntentRecordedAt != nil {
		t.Fatalf("status %+v", d)
	}
	f.sink.ok = true
	f.passes(t, 3)
	if len(f.gw.deleted) != 1 {
		t.Fatalf("deleted %v once the trail accepts", f.gw.deleted)
	}
}

// The delete fails at the provider: the intent stays recorded once, the next pass tries again, and the account is deleted by it.
func TestAccountDeletionRetriesWithoutAnotherIntent(t *testing.T) {
	f := newDelFx(t, delPeriod)
	f.ended(t)
	f.clk.Advance(delPeriod + 2*time.Hour)
	f.gw.err = errors.New("the provider is down")
	f.passes(t, 2)
	if len(f.sink.events) != 1 {
		t.Fatalf("%d intent records, want 1", len(f.sink.events))
	}
	if d := f.del(t); d.State == userlifecyclev1alpha1.AccountDeletionDeleted {
		t.Fatalf("status %+v after a failed delete", d)
	}
	f.gw.err = nil
	f.passes(t, 3)
	if d := f.del(t); d.State != userlifecyclev1alpha1.AccountDeletionDeleted {
		t.Fatalf("status %+v, want Deleted", d)
	}
	if len(f.sink.events) != 1 {
		t.Fatalf("%d intent records after the retry, want still 1", len(f.sink.events))
	}
}

// Paused: the date stays, nothing is deleted; unpaused it goes on.
func TestAccountDeletionPaused(t *testing.T) {
	f := newDelFx(t, delPeriod)
	f.ended(t)
	cr, _ := f.get(t)
	cr.Spec.AccountDeletionPaused = true
	if err := f.e.kube.Update(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	f.clk.Advance(delPeriod + 2*time.Hour)
	f.passes(t, 3)
	f.wantNoDelete(t, "paused")
	if d := f.del(t); d.State != userlifecyclev1alpha1.AccountDeletionPaused || d.DueAt == nil {
		t.Fatalf("status %+v", d)
	}
	cr, _ = f.get(t)
	cr.Spec.AccountDeletionPaused = false
	if err := f.e.kube.Update(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	f.passes(t, 3)
	if len(f.gw.deleted) != 1 {
		t.Fatalf("deleted %v after the pause", f.gw.deleted)
	}
}

// A declared account object keeps the account: found by the id in its status, or by the same realm and username when it has no status yet.
// An object of another realm or username does not.
func TestAccountDeletionDeclaredUsersBlock(t *testing.T) {
	for name, c := range map[string]struct {
		spec, status map[string]any
		blocks       bool
	}{
		"by the id in the status":     {map[string]any{"username": "other", "realm": "x"}, map[string]any{"id": accountID}, true},
		"no status yet, same name":    {map[string]any{"username": at.Affected, "realm": realmOfTests}, nil, true},
		"the name in another case":    {map[string]any{"username": strings.ToUpper(at.Affected), "realm": realmOfTests}, nil, true},
		"another realm":               {map[string]any{"username": at.Affected, "realm": "elsewhere"}, nil, false},
		"another person":              {map[string]any{"username": "somebody-else", "realm": realmOfTests}, map[string]any{"id": "other-id"}, false},
		"no realm named: not ignored": {map[string]any{"username": at.Affected}, nil, true},
	} {
		t.Run(name, func(t *testing.T) {
			f := newDelFx(t, delPeriod)
			f.declare(t, "declared", c.spec, c.status)
			f.ended(t)
			f.clk.Advance(delPeriod + 2*time.Hour)
			f.passes(t, 3)
			d := f.del(t)
			if c.blocks {
				f.wantNoDelete(t, "declared")
				if d.State != userlifecyclev1alpha1.AccountDeletionBlocked || d.Reason != userlifecyclev1alpha1.ReasonDeletionDeclaredUser {
					t.Fatalf("status %+v", d)
				}
				if err := f.e.dyn.Resource(declaredGVR).Namespace("ns1").Delete(context.Background(), "declared", metav1.DeleteOptions{}); err != nil {
					t.Fatal(err)
				}
				f.passes(t, 3)
				if len(f.gw.deleted) != 1 {
					t.Fatalf("deleted %v after the declaration was removed", f.gw.deleted)
				}
				return
			}
			if len(f.gw.deleted) != 1 {
				t.Fatalf("deleted %v, a declaration of somebody else blocks", f.gw.deleted)
			}
		})
	}
}

// What cannot be read blocks: the declared kind is not served.
func TestAccountDeletionUnreadableBlocks(t *testing.T) {
	f := newDelFx(t, delPeriod)
	f.e.ul.AccountDeletion.DeclaredUsers.Resource = ""
	f.ended(t)
	f.clk.Advance(delPeriod + 2*time.Hour)
	f.passes(t, 3)
	f.wantNoDelete(t, "the declared kind cannot be read")
	if d := f.del(t); d.Reason != userlifecyclev1alpha1.ReasonDeletionDeclaredUnreadable {
		t.Fatalf("status %+v", d)
	}
}

// An invitation or an approved request that would make the account again, or has not finished with it, blocks; a finished one does not.
func TestAccountDeletionInvitationsAndRequests(t *testing.T) {
	inv := func(phase, id string) *accountinvitationv1alpha1.AccountInvitation {
		i := &accountinvitationv1alpha1.AccountInvitation{ObjectMeta: metav1.ObjectMeta{Name: "inv-" + strings.ToLower(phase) + id, Namespace: "ns1", UID: "u-inv"}}
		i.Spec.Username, i.Status.Phase, i.Status.KeycloakUserID = at.Affected, phase, id
		return i
	}
	replacing := inv(accountinvitationv1alpha1.PhaseMailSent, accountID)
	replacing.Status.Replacement = &provisioningv1alpha1.Replacement{}
	declaredByATool := inv(accountinvitationv1alpha1.PhaseMailSent, accountID)
	declaredByATool.Labels = map[string]string{"app.kubernetes.io/managed-by": "Helm"}
	declaredByAnother := inv(accountinvitationv1alpha1.PhaseMailSent, accountID)
	declaredByAnother.Labels = map[string]string{"app.kubernetes.io/managed-by": "example"}
	throughPlatform := inv(accountinvitationv1alpha1.PhaseMailSent, accountID)
	throughPlatform.Labels = map[string]string{"app.kubernetes.io/managed-by": "krateo"}
	platformRelease := inv(accountinvitationv1alpha1.PhaseMailSent, accountID)
	platformRelease.Labels = throughPlatform.Labels
	platformRelease.Annotations = map[string]string{"meta.helm.sh/release-name": "x"}
	controlled, yes := inv(accountinvitationv1alpha1.PhaseMailSent, accountID), true
	controlled.OwnerReferences = []metav1.OwnerReference{{APIVersion: "example.com/v1", Kind: "Onboarding", Name: "first", UID: "u-first", Controller: &yes}}
	req := func(decision, id string, onboarded bool) *accessrequestv1alpha1.AccessRequest {
		r := &accessrequestv1alpha1.AccessRequest{ObjectMeta: metav1.ObjectMeta{Name: "req-" + decision + id, Namespace: "ns1"}}
		r.Spec.Username, r.Spec.Decision, r.Status.KeycloakUserID = at.Affected, decision, id
		if onboarded {
			now := metav1.Now()
			r.Status.OnboardedAt = &now
		}
		return r
	}
	goes := []string{"invitation of this account", "invitation through the platform"}
	for name, c := range map[string]struct {
		obj    client.Object
		reason string
	}{
		"invitation through the platform":               {throughPlatform, ""},
		"invitation of a release, through the platform": {platformRelease, userlifecyclev1alpha1.ReasonDeletionInvitation},
		"invitation that is replacing it":               {replacing, userlifecyclev1alpha1.ReasonDeletionInvitation},
		"invitation of another tool":                    {declaredByAnother, userlifecyclev1alpha1.ReasonDeletionInvitation},
		"invitation of an object":                       {controlled, userlifecyclev1alpha1.ReasonDeletionInvitation},
		"invitation of a tool":                          {declaredByATool, userlifecyclev1alpha1.ReasonDeletionInvitation},
		"invitation, no account yet":                    {inv(accountinvitationv1alpha1.PhaseCreating, ""), userlifecyclev1alpha1.ReasonDeletionInvitation},
		"invitation of this account":                    {inv(accountinvitationv1alpha1.PhaseMailSent, accountID), ""},
		"approved request, no account":                  {req(accessrequestv1alpha1.DecisionApproved, "", false), userlifecyclev1alpha1.ReasonDeletionRequest},
		"approved request, not signed in":               {req(accessrequestv1alpha1.DecisionApproved, accountID, false), userlifecyclev1alpha1.ReasonDeletionRequest},
		"invitation signed in":                          {inv(accountinvitationv1alpha1.PhaseSignedIn, accountID), ""},
		"invitation of another account":                 {inv(accountinvitationv1alpha1.PhaseMailSent, "other"), ""},
		"request signed in":                             {req(accessrequestv1alpha1.DecisionApproved, accountID, true), ""},
		"request rejected":                              {req(accessrequestv1alpha1.DecisionRejected, "", false), ""},
	} {
		t.Run(name, func(t *testing.T) {
			f := newDelFx(t, delPeriod)
			if err := f.e.kube.Create(context.Background(), c.obj); err != nil {
				t.Fatal(err)
			}
			f.ended(t)
			f.clk.Advance(delPeriod + 2*time.Hour)
			f.passes(t, 3)
			d := f.del(t)
			left := f.e.kube.Get(context.Background(), client.ObjectKeyFromObject(c.obj), c.obj) == nil
			if gone := slices.Contains(goes, name); left == gone {
				t.Fatalf("the object is there: %v, want %v", left, !gone)
			}
			if c.reason == "" {
				if len(f.gw.deleted) != 1 {
					t.Fatalf("deleted %v; this object does not block", f.gw.deleted)
				}
				return
			}
			f.wantNoDelete(t, name)
			if d.Reason != c.reason {
				t.Fatalf("status %+v, want reason %s", d, c.reason)
			}
		})
	}
}

// Only an account this lifecycle disabled is deleted, and only one that is still disabled.
func TestAccountDeletionOnlyWhatThisLifecycleDisabled(t *testing.T) {
	f := newDelFx(t, delPeriod, func(cr *userlifecyclev1alpha1.UserLifecycle) { cr.Status.AccountDisabledAt = nil })
	f.ended(t)
	f.clk.Advance(delPeriod + 2*time.Hour)
	f.passes(t, 3)
	f.wantNoDelete(t, "no record that this lifecycle disabled it")
	if d := f.del(t); d == nil || d.Reason != userlifecyclev1alpha1.ReasonDeletionNotOurs {
		t.Fatalf("status %+v", d)
	}
}

// A shorter period than the one shown starts the 24 hours over, and the date never comes closer than 24 hours after it was shown.
func TestAccountDeletionDateNeverLessThanAHoldAfterItIsShown(t *testing.T) {
	f := newDelFx(t, delPeriod)
	f.ended(t)
	first := f.del(t)
	f.clk.Advance(10 * time.Hour)
	f.e.ul.AccountDeletion.AfterAccessEnded = time.Hour // far shorter than what was shown
	f.pass(t)
	d := f.del(t)
	now := f.clk.Now()
	if d.DueAt.Before(&metav1.Time{Time: now.Add(hold.MinHold - time.Minute)}) {
		t.Fatalf("due %s is less than 24h after the new date was shown (%s)", d.DueAt, now)
	}
	if !d.ShownAt.Time.After(first.ShownAt.Time) {
		t.Fatalf("shown %s was not shown again after %s", d.ShownAt, first.ShownAt)
	}
	f.wantNoDelete(t, "the shorter period")
	f.clk.Advance(hold.MinHold + time.Hour)
	f.passes(t, 3)
	if len(f.gw.deleted) != 1 {
		t.Fatalf("deleted %v after the 24 hours", f.gw.deleted)
	}
}

// The first date can be due at once (a period over old people): it is shown and held for 24 hours.
func TestAccountDeletionFirstShownHeldForTwentyFourHours(t *testing.T) {
	f := newDelFx(t, time.Second)
	f.ended(t)
	f.passes(t, 3)
	f.wantNoDelete(t, "just shown")
	f.clk.Advance(hold.MinHold - time.Hour)
	f.passes(t, 2)
	f.wantNoDelete(t, "23 hours after it was shown")
	f.clk.Advance(2 * time.Hour)
	f.passes(t, 3)
	if len(f.gw.deleted) != 1 {
		t.Fatalf("deleted %v after the 24 hours", f.gw.deleted)
	}
}

// Access that comes back (GrantsRemoved not True) drops the date.
func TestAccountDeletionDateDroppedWhenAccessReturns(t *testing.T) {
	f := newDelFx(t, delPeriod)
	f.ended(t)
	if f.del(t) == nil {
		t.Fatal("no date")
	}
	f.makeBinding(t, "owned")
	f.clk.Advance(time.Minute)
	f.pass(t)
	if st, _ := f.cond(t); st == "True" {
		t.Fatal("the binding was not seen as having come back in this pass")
	}
	if d := f.del(t); d != nil {
		t.Fatalf("status %+v while GrantsRemoved is not True", d)
	}
}

func TestAccountDeletionEnvIsRefusedWithoutWhatItNeeds(t *testing.T) {
	base := func() *option.UserLifecycleOptions {
		o := fullEnd()
		o.SessionLifetimeSeconds = 3600
		o.AccountDeletion = option.AccountDeletionOptions{AfterAccessEnded: delPeriod, DeclaredUsers: option.DeclaredUsersOptions{APIVersion: "example.com/v1", Resource: "declaredusers"}}
		return o
	}
	if err := validateOptions(base()); err != nil {
		t.Fatalf("a complete set is refused: %v", err)
	}
	for name, mutate := range map[string]func(*option.UserLifecycleOptions){
		"no mark":              func(o *option.UserLifecycleOptions) { o.AccessMark.Enabled = false },
		"labelled search":      func(o *option.UserLifecycleOptions) { o.Search = option.SearchLabelled },
		"no session lifetime":  func(o *option.UserLifecycleOptions) { o.SessionLifetimeSeconds = 0 },
		"no declared kind":     func(o *option.UserLifecycleOptions) { o.AccountDeletion.DeclaredUsers = option.DeclaredUsersOptions{} },
		"declared not version": func(o *option.UserLifecycleOptions) { o.AccountDeletion.DeclaredUsers.APIVersion = "a/b/c" },
	} {
		o := base()
		mutate(o)
		if err := validateOptions(o); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	t.Setenv(EnvPrefix+"ACCOUNT_DELETION_AFTER_ACCESS_ENDED", "soon")
	if _, err := OptionsFromEnv(); err == nil {
		t.Error("a period that is not a duration is accepted")
	}
}

// ask sets or takes back the request for the deletion.
func (f *delFx) ask(t *testing.T, want bool) {
	t.Helper()
	cr, err := f.get(t)
	if err != nil {
		t.Fatal(err)
	}
	cr.Spec.AccountDeletionRequested = want
	if err := f.e.kube.Update(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
}

// A request changes nothing without its setting, and the setting changes nothing without a request.
func TestDeletionOnRequestNeedsTheSettingAndTheRequest(t *testing.T) {
	for name, c := range map[string]struct {
		after time.Duration
		ask   bool
	}{"no setting": {0, true}, "no request": {24 * time.Hour, false}} {
		t.Run(name, func(t *testing.T) {
			f := newDelFx(t, 0)
			f.e.ul.AccountDeletion.AfterRequested = c.after
			f.ended(t)
			f.ask(t, c.ask)
			f.passes(t, 2)
			f.clk.Advance(1000 * time.Hour)
			f.passes(t, 3)
			if d := f.del(t); d != nil {
				t.Fatalf("status %+v", d)
			}
			f.wantNoDelete(t, name)
		})
	}
}

// The request counts from when it was seen on a person whose access has ended, not from the end of access, and its period is waited for in full.
func TestDeletionOnRequestCountsFromTheRequest(t *testing.T) {
	f := newDelFx(t, 0)
	f.e.ul.AccountDeletion.AfterRequested = 72 * time.Hour
	f.ended(t)
	f.clk.Advance(500 * time.Hour)
	f.ask(t, true)
	asked := f.clk.Now()
	f.passes(t, 2)
	d := f.del(t)
	if d == nil || d.State != userlifecyclev1alpha1.AccountDeletionWaiting || d.RequestedAt == nil || d.DueAt.Time.Before(asked.Add(72*time.Hour-time.Second)) {
		t.Fatalf("status %+v, asked at %s", d, asked)
	}
	due := d.DueAt.Time
	f.clk.Advance(71 * time.Hour)
	f.passes(t, 2)
	f.wantNoDelete(t, "before the date")
	if d := f.del(t); !d.DueAt.Time.Equal(due) {
		t.Fatalf("the date moved from %s to %s", due, d.DueAt)
	}
	f.clk.Advance(2 * time.Hour)
	f.passes(t, 3)
	if d := f.del(t); len(f.gw.deleted) != 1 || f.gw.deleted[0] != accountID || d.State != userlifecyclev1alpha1.AccountDeletionDeleted {
		t.Fatalf("deleted %v, status %+v", f.gw.deleted, d)
	}
	if len(f.sink.events) != 1 {
		t.Fatalf("%d confirmed records, want the one intent", len(f.sink.events))
	}
}

// With both periods the earlier date counts, whichever it is; taken back, the general one counts again.
func TestDeletionOnRequestTheEarlierDateCounts(t *testing.T) {
	f := newDelFx(t, delPeriod)
	f.e.ul.AccountDeletion.AfterRequested = 24 * time.Hour
	f.ended(t)
	general := f.del(t).DueAt.Time
	f.ask(t, true)
	f.passes(t, 2)
	if d := f.del(t); !d.DueAt.Time.Before(general) || d.DueAt.Time.Before(f.clk.Now().Add(23*time.Hour)) ||
		d.CountsFrom != userlifecyclev1alpha1.DeletionCountsFromRequested || !strings.Contains(d.Message, "counted from the request") {
		t.Fatalf("date with the request %s, general %s, now %s", d.DueAt, general, f.clk.Now())
	}
	f.ask(t, false)
	f.passes(t, 2)
	if d := f.del(t); d == nil || !d.DueAt.Time.Equal(general) || d.RequestedAt != nil || d.CountsFrom != userlifecyclev1alpha1.DeletionCountsFromAccessEnded {
		t.Fatalf("taken back: %+v, want the general date %s", d, general)
	}
	f.clk.Advance(30 * time.Hour)
	f.passes(t, 2)
	f.wantNoDelete(t, "taken back")

	late := newDelFx(t, delPeriod)
	late.e.ul.AccountDeletion.AfterRequested = 24 * time.Hour
	late.ended(t)
	general = late.del(t).DueAt.Time
	late.clk.Advance(general.Sub(late.clk.Now()) - 2*time.Hour)
	late.ask(t, true)
	late.passes(t, 2)
	if d := late.del(t); !d.DueAt.Time.Equal(general) || d.RequestedAt == nil || d.CountsFrom != userlifecyclev1alpha1.DeletionCountsFromAccessEnded || !strings.Contains(d.Message, "counted from the end of access") {
		t.Fatalf("a request two hours before the general date: %+v, want the general date %s", d, general)
	}
	late.ask(t, false)
	late.passes(t, 2)
	if d := late.del(t); !d.DueAt.Time.Equal(general) || d.RequestedAt != nil {
		t.Fatalf("taken back: %+v, want the general date %s", d, general)
	}
	late.clk.Advance(3 * time.Hour)
	late.passes(t, 3)
	if len(late.gw.deleted) != 1 {
		t.Fatalf("deleted %v at the general date", late.gw.deleted)
	}
}

// The invitation that made the account and was never used goes right before it: after the deletion is recorded and stored, with a confirmed
// record of its own, and never without one.
func TestAccountDeletionTakesItsOwnInvitationAlong(t *testing.T) {
	f := newDelFx(t, delPeriod)
	ctx := context.Background()
	inv := &accountinvitationv1alpha1.AccountInvitation{ObjectMeta: metav1.ObjectMeta{Name: "mine", Namespace: "ns1", UID: "u-mine"}}
	inv.Spec.Username, inv.Status.Phase, inv.Status.KeycloakUserID = at.Affected, accountinvitationv1alpha1.PhaseMailSent, accountID
	if err := f.e.kube.Create(ctx, inv); err != nil {
		t.Fatal(err)
	}
	there := func() bool { return f.e.kube.Get(ctx, client.ObjectKeyFromObject(inv), inv) == nil }
	f.ended(t)
	accept := false
	f.sink.during = func() {
		ev := f.sink.events[len(f.sink.events)-1]
		if f.sink.ok = true; ev.Action != auditActionRemoveInvitation {
			return
		}
		f.sink.ok = accept
		if d := f.del(t); d == nil || d.IntentRecordedAt == nil {
			t.Errorf("the invitation is announced before the deletion is stored: %+v", d)
		}
		if ev.ObjectUID != "u-mine" || ev.ObjectName != "" || ev.AffectedUser != at.Affected || ev.AffectedUserUID != accountID || ev.RequestID == "" || ev.RecordPhase != audit.RecordPhaseIntent {
			t.Errorf("record %+v", ev)
		}
	}
	f.passes(t, 2)
	if !there() {
		t.Fatal("the invitation went before the date")
	}
	f.clk.Advance(delPeriod + 2*time.Hour)
	f.passes(t, 3)
	f.wantNoDelete(t, "the record of the invitation is not confirmed")
	if d := f.del(t); !there() || d.State != userlifecyclev1alpha1.AccountDeletionBlocked || d.Reason != userlifecyclev1alpha1.ReasonDeletionAuditUnconfirmed {
		t.Fatalf("invitation there %v, status %+v", there(), d)
	}
	accept = true
	f.gw.err = errors.New("the provider is down")
	f.gw.during = func() {
		if there() {
			t.Error("the account goes before its invitation")
		}
	}
	f.passes(t, 2)
	if there() || f.del(t).State == userlifecyclev1alpha1.AccountDeletionDeleted {
		t.Fatalf("invitation there %v, status %+v", there(), f.del(t))
	}
	f.gw.err = nil
	f.passes(t, 3)
	if d := f.del(t); d.State != userlifecyclev1alpha1.AccountDeletionDeleted {
		t.Fatalf("status %+v, want Deleted", d)
	}
	if n := recordsOf(f.reconcileFixture, auditActionRemoveInvitation, audit.OutcomeSuccess); n != 1 {
		t.Fatalf("%d result(s) for the invitation, want 1", n)
	}
}

// The period of the invitation (accountInvitation.retention) comes first: the account's deletion finds the invitation going, or gone, and goes on.
// It records nothing of an invitation it did not delete, and one that went while its record was made is gone as asked.
func TestAccountDeletionAfterThePeriodOfItsInvitation(t *testing.T) {
	for name, c := range map[string]struct {
		finalizer, meanwhile bool
		success, failure     int
	}{
		"it is going already":              {finalizer: true},
		"it is gone already":               {},
		"it starts to go in between":       {finalizer: true, meanwhile: true, failure: 1},
		"it goes while the record is made": {meanwhile: true, success: 1},
	} {
		t.Run(name, func(t *testing.T) {
			f := newDelFx(t, delPeriod)
			ctx := context.Background()
			inv := &accountinvitationv1alpha1.AccountInvitation{ObjectMeta: metav1.ObjectMeta{Name: "mine", Namespace: "ns1", UID: "u-mine"}}
			inv.Spec.Username, inv.Status.Phase, inv.Status.KeycloakUserID = at.Affected, accountinvitationv1alpha1.PhaseMailSent, accountID
			if c.finalizer {
				inv.Finalizers = []string{"example.com/going"}
			}
			if err := f.e.kube.Create(ctx, inv); err != nil {
				t.Fatal(err)
			}
			end := func() {
				if err := client.IgnoreNotFound(f.e.kube.Delete(ctx, &accountinvitationv1alpha1.AccountInvitation{ObjectMeta: metav1.ObjectMeta{Name: "mine", Namespace: "ns1"}})); err != nil {
					t.Error(err)
				}
			}
			f.ended(t)
			f.passes(t, 2)
			asked := 0
			f.sink.during = func() {
				if f.sink.events[len(f.sink.events)-1].Action != auditActionRemoveInvitation {
					return
				}
				if asked++; c.meanwhile {
					end()
				}
			}
			if !c.meanwhile {
				end()
			}
			f.clk.Advance(delPeriod + 2*time.Hour)
			f.passes(t, 4)
			if d := f.del(t); d == nil || d.State != userlifecyclev1alpha1.AccountDeletionDeleted || d.Reason != "" || len(f.gw.deleted) != 1 {
				t.Fatalf("status %+v, %d deletion(s), want the account deleted once", d, len(f.gw.deleted))
			}
			yes, no := recordsOf(f.reconcileFixture, auditActionRemoveInvitation, audit.OutcomeSuccess), recordsOf(f.reconcileFixture, auditActionRemoveInvitation, audit.OutcomeFailure)
			if yes != c.success || no != c.failure || asked != yes+no {
				t.Errorf("%d announced, %d success, %d failure; want %d and %d", asked, yes, no, c.success, c.failure)
			}
		})
	}
}

// unusedRequest is an approved request that made the account of these tests, and whose person never signed in.
func unusedRequest() *accessrequestv1alpha1.AccessRequest {
	decidedAt := metav1.NewTime(time.Date(2026, 11, 1, 8, 0, 0, 0, time.UTC))
	r := &accessrequestv1alpha1.AccessRequest{ObjectMeta: metav1.ObjectMeta{Name: "req", Namespace: "ns1", UID: "u-req", Finalizers: []string{"example.com/copy"},
		Annotations: map[string]string{accessrequestv1alpha1.AnnotationDecidedBy: "admin", accessrequestv1alpha1.AnnotationDecidedValue: accessrequestv1alpha1.DecisionApproved}}}
	r.Spec.Username, r.Spec.Decision = at.Affected, accessrequestv1alpha1.DecisionApproved
	r.Status.KeycloakUserID, r.Status.Phase = accountID, accessrequestv1alpha1.PhaseEmailQueued
	r.Status.DecidedBy, r.Status.DecidedAt = "admin", &decidedAt
	return r
}

// The approved request that made the account and was never used: the deletion is recorded and stored, then the request is waited for, with what
// it waits for itself, and the account goes only after it.
func TestAccountDeletionWaitsForItsOwnRequest(t *testing.T) {
	for name, c := range map[string]struct {
		in     string
		change func(*accessrequestv1alpha1.AccessRequest)
	}{
		"no controller ends requests": {"", func(*accessrequestv1alpha1.AccessRequest) {}},
		"in another namespace":        {"ns2", func(*accessrequestv1alpha1.AccessRequest) {}},
		"still provisioned":           {"ns1", func(r *accessrequestv1alpha1.AccessRequest) { r.Status.Phase = accessrequestv1alpha1.PhaseUserCreated }},
		"not attributed":              {"ns1", func(r *accessrequestv1alpha1.AccessRequest) { r.Annotations = nil }},
		"without an account":          {"ns1", func(r *accessrequestv1alpha1.AccessRequest) { r.Status.KeycloakUserID = "" }},
	} {
		t.Run(name, func(t *testing.T) {
			f := newDelFx(t, delPeriod)
			f.e.requests = c.in
			r := unusedRequest()
			c.change(r)
			if err := f.e.kube.Create(context.Background(), r); err != nil {
				t.Fatal(err)
			}
			f.ended(t)
			f.clk.Advance(delPeriod + 2*time.Hour)
			f.passes(t, 3)
			f.wantNoDelete(t, name)
			if d := f.del(t); d.Reason != userlifecyclev1alpha1.ReasonDeletionRequest || d.IntentRecordedAt != nil {
				t.Fatalf("status %+v", d)
			}
		})
	}
	f := newDelFx(t, delPeriod)
	f.e.requests = "ns1"
	ctx, r := context.Background(), unusedRequest()
	if err := f.e.kube.Create(ctx, r); err != nil {
		t.Fatal(err)
	}
	f.ended(t)
	f.passes(t, 2)
	if d := f.del(t); d.State != userlifecyclev1alpha1.AccountDeletionWaiting {
		t.Fatalf("status %+v before the date", d)
	}
	f.clk.Advance(delPeriod + 2*time.Hour)
	waits := func(says string) {
		t.Helper()
		f.passes(t, 3)
		f.wantNoDelete(t, says)
		if d := f.del(t); d.State != userlifecyclev1alpha1.AccountDeletionBlocked || d.Reason != userlifecyclev1alpha1.ReasonDeletionRequestEnding ||
			d.IntentRecordedAt == nil || !strings.Contains(d.Message, says) {
			t.Fatalf("status %+v, want %q", d, says)
		}
		if err := f.e.kube.Get(ctx, client.ObjectKeyFromObject(r), r); err != nil {
			t.Fatal(err)
		}
	}
	waits("AccessRequest ns1/req made the account")
	r.Status.SetConditions(commonv1.Condition{Type: accessrequestv1alpha1.TypeRetentionBlocked, Status: metav1.ConditionTrue,
		Reason: accessrequestv1alpha1.ReasonCRMCleanupPending, Message: "the CRM did not answer"})
	if err := f.e.kube.Update(ctx, r); err != nil {
		t.Fatal(err)
	}
	waits("CRMCleanupPending: the CRM did not answer")
	if err := f.e.kube.Delete(ctx, r); err != nil {
		t.Fatal(err)
	}
	waits("AccessRequest ns1/req made the account") // it is being deleted, and its copy is not cleaned up yet
	r.Finalizers = nil
	if err := f.e.kube.Update(ctx, r); err != nil {
		t.Fatal(err)
	}
	f.passes(t, 3)
	if d := f.del(t); d.State != userlifecyclev1alpha1.AccountDeletionDeleted || len(f.gw.deleted) != 1 {
		t.Fatalf("status %+v, deleted %v", d, f.gw.deleted)
	}
}

// Where no controller ends an invitation, its object is not deleted either: it keeps the account.
func TestAccountDeletionWithoutTheInvitationsPart(t *testing.T) {
	f := newDelFx(t, delPeriod)
	f.e.invitations = false
	inv := &accountinvitationv1alpha1.AccountInvitation{ObjectMeta: metav1.ObjectMeta{Name: "mine", Namespace: "ns1", UID: "u-mine"}}
	inv.Spec.Username, inv.Status.Phase, inv.Status.KeycloakUserID = at.Affected, accountinvitationv1alpha1.PhaseMailSent, accountID
	if err := f.e.kube.Create(context.Background(), inv); err != nil {
		t.Fatal(err)
	}
	f.ended(t)
	f.clk.Advance(delPeriod + 2*time.Hour)
	f.passes(t, 3)
	f.wantNoDelete(t, "the invitation stays")
	if err := f.e.kube.Get(context.Background(), client.ObjectKeyFromObject(inv), inv); err != nil {
		t.Fatal(err)
	}
	if d := f.del(t); d.Reason != userlifecyclev1alpha1.ReasonDeletionInvitation {
		t.Fatalf("status %+v", d)
	}
}

// Taken back with no general period: nothing is left in the status, and asked for again the whole period is waited for again.
func TestDeletionOnRequestTakenBack(t *testing.T) {
	f := newDelFx(t, 0)
	f.e.ul.AccountDeletion.AfterRequested = 24 * time.Hour
	f.ended(t)
	f.ask(t, true)
	f.passes(t, 2)
	f.clk.Advance(23 * time.Hour)
	f.ask(t, false)
	f.passes(t, 2)
	if d := f.del(t); d != nil {
		t.Fatalf("status %+v after the request was taken back", d)
	}
	f.clk.Advance(5 * time.Hour)
	f.ask(t, true)
	f.passes(t, 2)
	f.wantNoDelete(t, "asked for again")
	if d := f.del(t); d == nil || d.DueAt.Time.Before(f.clk.Now().Add(23*time.Hour)) {
		t.Fatalf("status %+v, now %s", d, f.clk.Now())
	}
}

// Taken back while the pass that would delete is running: the stored object no longer asks, and nothing is announced or deleted.
func TestDeletionOnRequestTakenBackInThePass(t *testing.T) {
	f := newDelFx(t, 0)
	f.e.ul.AccountDeletion.AfterRequested = 24 * time.Hour
	f.ended(t)
	f.ask(t, true)
	f.passes(t, 2)
	f.clk.Advance(25 * time.Hour)
	cr, err := f.get(t)
	if err != nil {
		t.Fatal(err)
	}
	f.ask(t, false)
	if err := f.e.deleteAccount(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	f.wantNoDelete(t, "taken back")
	if len(f.sink.events) != 0 {
		t.Fatalf("%d records announced", len(f.sink.events))
	}
}

// Once the deletion is recorded the request cannot be taken back: the deletion that the trail announced is finished.
func TestDeletionOnRequestIsFinishedOnceRecorded(t *testing.T) {
	f := newDelFx(t, 0)
	f.e.ul.AccountDeletion.AfterRequested = 24 * time.Hour
	f.ended(t)
	f.ask(t, true)
	f.passes(t, 2)
	f.clk.Advance(25 * time.Hour)
	f.gw.err = errors.New("the provider is down")
	f.passes(t, 2)
	if d := f.del(t); d == nil || d.IntentRecordedAt == nil {
		t.Fatalf("status %+v, want the recorded intent", d)
	}
	f.ask(t, false)
	f.gw.err = nil
	f.passes(t, 3)
	if d := f.del(t); d == nil || d.State != userlifecyclev1alpha1.AccountDeletionDeleted || len(f.gw.deleted) == 0 {
		t.Fatalf("status %+v, deleted %v", d, f.gw.deleted)
	}
}

// The deletion on request needs the same settings as the general one, and is named in the refusal.
func TestDeletionOnRequestSettings(t *testing.T) {
	o := &option.UserLifecycleOptions{AccountDeletion: option.AccountDeletionOptions{AfterRequested: 24 * time.Hour}}
	if err := validateAccountDeletion(o); err == nil || !strings.Contains(err.Error(), "ACCOUNT_DELETION_AFTER_REQUESTED needs") {
		t.Fatal(err)
	}
	t.Setenv(EnvPrefix+"ACCOUNT_DELETION_AFTER_REQUESTED", "soon")
	if _, err := OptionsFromEnv(); err == nil {
		t.Error("a period that is not a duration is accepted")
	}
}

// Held back is what is Blocked past its date: not one that waits, not one that is paused, not one before its date.
func TestHeldAccounts(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	mk := func(state, reason string, due time.Duration) userlifecyclev1alpha1.UserLifecycle {
		d := metav1.NewTime(now.Add(due))
		return userlifecyclev1alpha1.UserLifecycle{Status: userlifecyclev1alpha1.UserLifecycleStatus{AccountDeletion: &userlifecyclev1alpha1.AccountDeletionStatus{State: state, Reason: reason, DueAt: &d}}}
	}
	items := []userlifecyclev1alpha1.UserLifecycle{
		mk(userlifecyclev1alpha1.AccountDeletionBlocked, userlifecyclev1alpha1.ReasonDeletionDeclaredUser, -72*time.Hour),
		mk(userlifecyclev1alpha1.AccountDeletionBlocked, userlifecyclev1alpha1.ReasonDeletionDeclaredUser, time.Hour),
		mk(userlifecyclev1alpha1.AccountDeletionPaused, "", -72*time.Hour),
		mk(userlifecyclev1alpha1.AccountDeletionWaiting, "", -time.Hour),
		{},
	}
	got := heldAccounts(items, now)
	if len(got) != 1 || got[0].Reason != userlifecyclev1alpha1.ReasonDeletionDeclaredUser {
		t.Fatalf("held %+v", got)
	}
	if o := (&option.UserLifecycleOptions{}); o.AccountDeletion.AfterAccessEnded > 0 {
		t.Fatal("on by default")
	}
}

// A. An account linked to an outside identity provider is never deleted (the next sign-in there would make an enabled one); a read that
// fails blocks too; without links it goes on.
func TestAccountDeletionLinkedToAProviderBlocks(t *testing.T) {
	for name, c := range map[string]struct {
		links   []string
		err     error
		reason  string
		message string
	}{
		"one link":       {links: []string{"corp"}, reason: userlifecyclev1alpha1.ReasonDeletionLinked, message: "corp"},
		"two links":      {links: []string{"corp", "social"}, reason: userlifecyclev1alpha1.ReasonDeletionLinked, message: "corp, social"},
		"a refused read": {err: errors.New("forbidden"), reason: userlifecyclev1alpha1.ReasonDeletionLinksUnreadable, message: "cannot be read"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newDelFx(t, delPeriod)
			f.gw.links, f.gw.linksErr = c.links, c.err
			f.ended(t)
			f.clk.Advance(delPeriod + 2*time.Hour)
			f.passes(t, 3)
			f.wantNoDelete(t, name)
			d := f.del(t)
			if d.State != userlifecyclev1alpha1.AccountDeletionBlocked || d.Reason != c.reason || !strings.Contains(d.Message, c.message) {
				t.Fatalf("status %+v", d)
			}
			f.gw.links, f.gw.linksErr = nil, nil
			f.passes(t, 3)
			if len(f.gw.deleted) != 1 {
				t.Fatalf("deleted %v once the link is gone", f.gw.deleted)
			}
		})
	}
}

// B. After Deleted a name that is used again is said (one read per pass, no write while it stays); setting the object Active ends the old life, so
// that the next deactivation works in full for the new account.
func TestAccountDeletionTheSamePersonComesBack(t *testing.T) {
	f := newDelFx(t, delPeriod)
	f.ended(t)
	f.clk.Advance(delPeriod + 2*time.Hour)
	f.passes(t, 3)
	if d := f.del(t); d == nil || d.State != userlifecyclev1alpha1.AccountDeletionDeleted {
		t.Fatalf("status %+v", d)
	}
	f.gw.reused = true
	f.passes(t, 2)
	cr, _ := f.get(t)
	if c := cr.GetCondition(commonv1.TypeReady); c.Status == metav1.ConditionTrue || !strings.Contains(c.Message, "exists again") {
		t.Fatalf("Ready %+v while a new account has the name", c)
	}
	f.gw.reused = false
	f.passes(t, 2)
	cr, _ = f.get(t)
	if c := cr.GetCondition(commonv1.TypeReady); c.Status != metav1.ConditionTrue {
		t.Fatalf("Ready %+v once the name is free again", c)
	}
	// Active again, then Deactivated for the new account.
	f.gw.reused = true
	f.setState(t, userlifecyclev1alpha1.StateActive)
	f.passes(t, 3)
	cr, _ = f.get(t)
	if cr.Status.AccountID != "" || cr.Status.AccountDisabledAt != nil || cr.Status.AccountDeletion != nil {
		t.Fatalf("the old life is not over: id %q disabledAt %v deletion %+v", cr.Status.AccountID, cr.Status.AccountDisabledAt, cr.Status.AccountDeletion)
	}
	f.setState(t, userlifecyclev1alpha1.StateDeactivated)
	f.passes(t, 3)
	cr, _ = f.get(t)
	if cr.Status.AccountID != otherAccount || deletionFinished(cr) {
		t.Fatalf("the new deactivation did not take the new account: id %q deletion %+v", cr.Status.AccountID, cr.Status.AccountDeletion)
	}
}

// C. The account is read by id right before the call: enabled meanwhile = not deleted; gone = done without a call; a failed read = not deleted.
func TestAccountDeletionReadsTheAccountRightBeforeTheCall(t *testing.T) {
	for name, c := range map[string]struct {
		mutate     func(*deleteGateway)
		wantDelete bool
		reason     string
		state      string
	}{
		"enabled":    {func(g *deleteGateway) { g.accountEnabled = true }, false, userlifecyclev1alpha1.ReasonDeletionAccountEnabled, userlifecyclev1alpha1.AccountDeletionBlocked},
		"unreadable": {func(g *deleteGateway) { g.accountReadErr = errors.New("down") }, false, userlifecyclev1alpha1.ReasonDeletionUnreadable, userlifecyclev1alpha1.AccountDeletionBlocked},
		"gone":       {func(g *deleteGateway) { g.accountGone = true }, false, "", userlifecyclev1alpha1.AccountDeletionDeleted},
	} {
		t.Run(name, func(t *testing.T) {
			f := newDelFx(t, delPeriod)
			f.ended(t)
			f.clk.Advance(delPeriod + 2*time.Hour)
			// The look of the pass still finds the account disabled (scriptGateway); only the read by id right before the call sees the change.
			c.mutate(f.gw)
			f.passes(t, 3)
			if f.gw.enabledReads == 0 {
				t.Fatal("the account was not read before the call")
			}
			if len(f.gw.deleted) != 0 {
				t.Fatalf("a delete was sent: %v", f.gw.deleted)
			}
			d := f.del(t)
			if d.State != c.state || d.Reason != c.reason {
				t.Fatalf("status %+v", d)
			}
		})
	}
}

// C. A crash after the intent: the next pass does not read the account the usual way, but still reads it right before the call.
func TestAccountDeletionAfterACrashStillReadsTheAccount(t *testing.T) {
	f := newDelFx(t, delPeriod)
	f.ended(t)
	f.clk.Advance(delPeriod + 2*time.Hour)
	f.gw.err = errors.New("the provider is down")
	f.passes(t, 2) // intent recorded, the call fails: state is Deleting or Blocked/DeleteFailed
	tried := len(f.gw.deleted)
	if tried == 0 {
		t.Fatal("no attempt was made before the change")
	}
	f.gw.err = nil
	f.gw.accountEnabled = true // somebody enabled it meanwhile
	f.passes(t, 3)
	if len(f.gw.deleted) != tried {
		t.Fatalf("deleted %v: only the %d failed attempt(s) may have reached the provider", f.gw.deleted, tried)
	}
}

// Unsettled names hold the deletion back, asked of deletionBlock directly: a pass is stopped earlier, with AccessNotEnded, because
// GrantsRemoved is not True while the names are not settled.
func TestAccountDeletionBlockedByUnsettledNames(t *testing.T) {
	f := newDelFx(t, delPeriod)
	f.ended(t)
	cr, err := f.get(t)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		names  personNames
		reason string
	}{
		"settled":         {personNames{ok: true}, ""},
		"names not ok":    {personNames{}, userlifecyclev1alpha1.ReasonDeletionNamesUnsettled},
		"account changed": {personNames{ok: true, changed: true}, userlifecyclev1alpha1.ReasonDeletionNamesUnsettled},
	} {
		if got, msg := f.e.deletionBlock(context.Background(), cr, c.names, true); got != c.reason {
			t.Errorf("%s: held back for %q (%s), want %q", name, got, msg, c.reason)
		}
	}
}

// D. Access that never ends: the period passes with GrantsRemoved not True, and that is held back and counted as overdue.
func TestAccountDeletionAccessNeverEnds(t *testing.T) {
	f := newDelFx(t, delPeriod)
	f.makeBinding(t, "owned")
	f.e.ul.AccessMark.Enabled = true
	f.refuse = map[string]bool{"generated": true}
	f.passes(t, 3)
	f.clk.Advance(delPeriod + 2*time.Hour)
	f.passes(t, 3)
	if st, _ := f.cond(t); st == "True" {
		t.Fatal("GrantsRemoved became True although every delete of the binding is refused")
	}
	d := f.del(t)
	if d == nil || d.State != userlifecyclev1alpha1.AccountDeletionBlocked || d.Reason != userlifecyclev1alpha1.ReasonDeletionAccessNotEnded || d.DueAt == nil {
		t.Fatalf("status %+v", d)
	}
	cr, _ := f.get(t)
	if got := heldAccounts([]userlifecyclev1alpha1.UserLifecycle{*cr}, f.clk.Now()); len(got) != 1 || got[0].Reason != userlifecyclev1alpha1.ReasonDeletionAccessNotEnded {
		t.Fatalf("held %+v", got)
	}
	f.wantNoDelete(t, "access has not ended")
}

// Every reason a deletion is held back for has a class (fault or expected) in the one table; none is left to the default.
func TestEveryHeldReasonOfAnAccountHasAClass(t *testing.T) {
	for _, r := range heldReasons {
		if c, ok := overdue.Classes[r]; !ok || (c != overdue.ClassFault && c != overdue.ClassExpected) {
			t.Errorf("reason %q has no class in overdue.Classes", r)
		}
	}
}

// Set Active after the account was deleted: the access mark comes off.
func TestActiveAfterTheAccountWasDeletedTakesTheMarkOff(t *testing.T) {
	f := newDelFx(t, delPeriod)
	f.ended(t)
	f.clk.Advance(delPeriod + 25*time.Hour)
	f.passes(t, 4)
	if d := f.del(t); d == nil || d.State != userlifecyclev1alpha1.AccountDeletionDeleted || !f.marked(t, "owned") {
		t.Fatalf("the control: %+v, marked %v", d, f.marked(t, "owned"))
	}
	f.setState(t, userlifecyclev1alpha1.StateActive)
	f.passes(t, 3)
	cr, err := f.get(t)
	if err != nil {
		t.Fatal(err)
	}
	if f.marked(t, "owned") || cr.Status.AccountID != "" || cr.Status.AccountDeletion != nil {
		t.Fatalf("marked %v, status %+v", f.marked(t, "owned"), cr.Status)
	}
}
