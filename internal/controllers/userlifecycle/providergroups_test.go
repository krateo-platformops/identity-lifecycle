package userlifecycle

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/audit/audittest"
	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
	at "github.com/krateo-platformops/identity-lifecycle/internal/auditing/auditingtest"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/option"
)

const (
	pgAccount = "cccccccc-0000-4000-8000-000000000003"
	pgGroup   = "keycloak.ogen.krateo.io"
	pgKind    = "KeycloakUserGroupMembership"
)

// groupGateway is a disabled account with groups.
type groupGateway struct {
	*scriptGateway
	enableErr error
	accountID string
	groups    []idp.AccountGroup
	listErr   error
	fail      map[string]int  // group id -> the status of a refused or failed removal
	gone      map[string]bool // group id -> the removal answers 404
	onList    func()
	onLeave   func()
	removed   []string
	lists     int
	pinned    string   // the account id the controller last asked for by id
	disables  []string // the account id of each disable
}

func (g *groupGateway) Pinned(id string) idp.Gateway {
	g.pinned = id
	return g
}

// Disable disables the account when the scripted answer is no error.
func (g *groupGateway) Disable(context.Context, string) (idp.Write, error) {
	g.disables = append(g.disables, g.pinned)
	if g.disableErr == nil {
		g.disabled = true
	}
	return g.disable, g.disableErr
}

func newGroupGateway(paths ...string) *groupGateway {
	g := &groupGateway{scriptGateway: sent(), accountID: pgAccount, fail: map[string]int{}, gone: map[string]bool{}}
	g.disabled = true
	g.add(paths...)
	return g
}

func (g *groupGateway) add(paths ...string) {
	for _, p := range paths {
		g.groups = append(g.groups, idp.AccountGroup{ID: "id" + strings.ReplaceAll(p, "/", "-"), Path: p})
	}
}

func (g *groupGateway) Account(context.Context, string) (idp.Account, error) {
	return idp.Account{Found: true, ID: g.accountID, Username: at.Affected}, nil
}

func (g *groupGateway) AccountGroups(context.Context, string) ([]idp.AccountGroup, error) {
	g.lists++
	out := slices.Clone(g.groups)
	if g.onList != nil {
		g.onList()
	}
	return out, g.listErr
}

func (g *groupGateway) LeaveGroup(_ context.Context, _, id string) (idp.Write, error) {
	if g.onLeave != nil {
		g.onLeave()
	}
	if status := g.fail[id]; status != 0 {
		return idp.Write{Method: http.MethodDelete, Status: status}, fmt.Errorf("unexpected status %d", status)
	}
	g.groups = slices.DeleteFunc(g.groups, func(a idp.AccountGroup) bool { return a.ID == id })
	if g.gone[id] {
		return idp.Write{Method: http.MethodDelete, Status: http.StatusNotFound}, nil
	}
	g.removed = append(g.removed, id)
	return idp.Write{Method: http.MethodDelete, Status: http.StatusNoContent}, nil
}

// declaredObjects answers the lists of the objects that declare memberships; everything else is read from the cluster.
type declaredObjects struct {
	client.Client
	gms  []groupmembershipv1alpha1.GroupMembership
	kogs []unstructured.Unstructured
}

func (d *declaredObjects) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	switch l := list.(type) {
	case *groupmembershipv1alpha1.GroupMembershipList:
		l.Items = slices.Clone(d.gms)
		return nil
	case *unstructured.UnstructuredList:
		if l.GroupVersionKind().Kind == pgKind+"List" {
			l.Items = slices.Clone(d.kogs)
			return nil
		}
	}
	return d.Client.List(ctx, list, opts...)
}

type servedKinds struct {
	client.Client
	mapper meta.RESTMapper
}

func (s servedKinds) RESTMapper() meta.RESTMapper { return s.mapper }

// withProviderGroups turns the step on and serves the KOG's membership kind.
func withProviderGroups(e *external, keep ...string) *declaredObjects {
	if e.ul == nil {
		e.ul = &option.UserLifecycleOptions{}
	}
	e.ul.ProviderGroups = option.ProviderGroupsOptions{Enabled: true, Keep: keep, KOGGroup: pgGroup, KOGKind: pgKind}
	gv := schema.GroupVersion{Group: pgGroup, Version: "v1alpha1"}
	mapper := meta.NewDefaultRESTMapper([]schema.GroupVersion{gv})
	mapper.Add(gv.WithKind(pgKind), meta.RESTScopeNamespace)
	d := &declaredObjects{Client: e.kube}
	e.apiReader = d
	e.kube = servedKinds{Client: e.kube, mapper: mapper}
	if e.back == nil {
		e.back = &passCounter{}
	}
	if e.warned == nil {
		e.warned = &onceSet{}
	}
	return d
}

type pgFixture struct {
	*reconcileFixture
	gw    *groupGateway
	decls *declaredObjects
}

func newGroupsFixture(t *testing.T, gw *groupGateway, funcs *interceptor.Funcs, keep ...string) *pgFixture {
	t.Helper()
	f := newReconcileFixture(t, gw, funcs, deactivated())
	return &pgFixture{reconcileFixture: f, gw: gw, decls: withProviderGroups(f.e, keep...)}
}

func (f *pgFixture) passes(t *testing.T, n int) *userlifecyclev1alpha1.UserLifecycle {
	t.Helper()
	for i := 0; i < n; i++ {
		f.pass(t)
	}
	cr, err := f.get(t)
	if err != nil {
		t.Fatal(err)
	}
	return cr
}

func (f *pgFixture) expect(t *testing.T, cr *userlifecyclev1alpha1.UserLifecycle, status metav1.ConditionStatus, reason, text string) {
	t.Helper()
	c := cr.Status.GetCondition(userlifecyclev1alpha1.TypeProviderGroupsRemoved)
	if c.Status != status || string(c.Reason) != reason || !strings.Contains(c.Message, text) {
		t.Fatalf("condition %s/%s %q, want %s/%s with %q", c.Status, c.Reason, c.Message, status, reason, text)
	}
	if done := cr.Status.Phase == userlifecyclev1alpha1.PhaseDeprovisioned; done != (status == metav1.ConditionTrue) {
		t.Fatalf("phase %q with the condition %s", cr.Status.Phase, status)
	}
}

func (f *pgFixture) leaves(outcome string) int {
	return len(at.Pick(f.records(), auditActionLeaveGroup, "delete", outcome))
}

func membership(name, group string, change ...func(*groupmembershipv1alpha1.GroupMembership)) groupmembershipv1alpha1.GroupMembership {
	g := groupmembershipv1alpha1.GroupMembership{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "tenant-b", UID: "uid-gm"}}
	g.Spec.Group, g.Spec.Username = group, at.Affected
	for _, c := range change {
		c(&g)
	}
	return g
}

func kogMembership(name, group string, spec map[string]interface{}) unstructured.Unstructured {
	spec["group"] = group
	u := unstructured.Unstructured{Object: map[string]interface{}{"spec": spec}}
	u.SetAPIVersion(pgGroup + "/v1alpha1")
	u.SetKind(pgKind)
	u.SetNamespace("tenant-b")
	u.SetName(name)
	return u
}

func TestProviderGroupsOffReadsAndWritesNothing(t *testing.T) {
	gw := newGroupGateway("/devs")
	f := newReconcileFixture(t, gw, nil, deactivated())
	for i := 0; i < 4; i++ {
		f.pass(t)
	}
	cr, _ := f.get(t)
	if gw.lists != 0 || len(gw.removed) != 0 || cr.Status.RemainingProviderGroups != nil ||
		slices.ContainsFunc(cr.Status.Conditions, func(c commonv1.Condition) bool {
			return c.Type == userlifecyclev1alpha1.TypeProviderGroupsRemoved
		}) || cr.Status.Phase != userlifecyclev1alpha1.PhaseDeprovisioned {
		t.Fatalf("lists %d, removed %v, status %+v", gw.lists, gw.removed, cr.Status)
	}
}

func TestProviderGroupsAreLeftAndRecorded(t *testing.T) {
	f := newGroupsFixture(t, newGroupGateway("/devs", "/org-a/dev"), nil)
	cr := f.passes(t, 1)
	f.expect(t, cr, metav1.ConditionFalse, "Working", "taken out of 2 group(s)")
	cr = f.passes(t, 3)
	f.expect(t, cr, metav1.ConditionTrue, "NothingLeft", "")
	if len(f.gw.removed) != 2 || cr.Status.RemainingProviderGroups == nil || *cr.Status.RemainingProviderGroups != 0 {
		t.Fatalf("removed %v, remaining %v", f.gw.removed, cr.Status.RemainingProviderGroups)
	}
	recs := at.Pick(f.records(), auditActionLeaveGroup, "delete", audit.OutcomeSuccess)
	// What asked for such a membership is not known: the record marks the gap.
	f.AssertRecords(t, recs, 2, allBodies, audittest.AllowIncomplete(audit.KeyMembershipOrigin))
	for i, path := range []string{"/devs", "/org-a/dev"} {
		found := false
		for _, v := range at.Attrs(recs[i]) {
			found = found || v == path
		}
		if !found {
			t.Errorf("record %d does not name %s: %v", i, path, at.Attrs(recs[i]))
		}
	}
}

// A person added again after they were Deprovisioned is taken out again.
func TestProviderGroupsAreLookedAtAfterTheEnd(t *testing.T) {
	f := newGroupsFixture(t, newGroupGateway("/devs"), nil)
	f.expect(t, f.passes(t, 4), metav1.ConditionTrue, "NothingLeft", "")
	f.gw.add("/late")
	f.expect(t, f.passes(t, 4), metav1.ConditionTrue, "NothingLeft", "")
	if !slices.Contains(f.gw.removed, "id-late") || f.leaves(audit.OutcomeSuccess) != 2 {
		t.Fatalf("removed %v", f.gw.removed)
	}
}

func TestProviderGroupsKeptBySettings(t *testing.T) {
	f := newGroupsFixture(t, newGroupGateway("/platform/admins", "/platforms", "/devs"), nil, "/platform")
	cr := f.passes(t, 4)
	f.expect(t, cr, metav1.ConditionTrue, "NothingLeft", "kept by the settings: /platform/admins")
	if !slices.Equal(f.gw.removed, []string{"id-devs", "id-platforms"}) && !slices.Equal(f.gw.removed, []string{"id-platforms", "id-devs"}) {
		t.Fatalf("removed %v", f.gw.removed)
	}
	if ready := cr.Status.GetCondition("Ready"); !strings.Contains(ready.Message, "kept by the settings: /platform/admins") {
		t.Errorf("Ready: %q", ready.Message)
	}
}

// With the end of access on, GrantsRemoved can be True with a group kept, and says which.
func TestGrantsRemovedNamesTheKeptGroups(t *testing.T) {
	x := newEndFx(t, fullEnd())
	gw := newGroupGateway("/platform/admins", "/devs")
	x.e.gw = gw
	d := withProviderGroups(x.e, "/platform/admins")
	d.gms = []groupmembershipv1alpha1.GroupMembership{membership("declares", "/devs")}
	for i := 0; i < 8; i++ {
		x.clk.Advance(x.e.secondLook())
		x.pass(t)
	}
	cr, _ := x.get(t)
	if c := cr.Status.GetCondition(userlifecyclev1alpha1.TypeGrantsRemoved); c.Status != metav1.ConditionFalse || string(c.Reason) != "DeclaredElsewhere" {
		t.Fatalf("GrantsRemoved with a declared group: %s/%s %q", c.Status, c.Reason, c.Message)
	}
	d.gms = nil
	for i := 0; i < 8; i++ {
		x.clk.Advance(x.e.secondLook())
		x.pass(t)
	}
	cr, _ = x.get(t)
	c := cr.Status.GetCondition(userlifecyclev1alpha1.TypeGrantsRemoved)
	if c.Status != metav1.ConditionTrue || !strings.Contains(c.Message, "kept by the settings: /platform/admins") {
		t.Fatalf("GrantsRemoved %s/%s %q", c.Status, c.Reason, c.Message)
	}
}

func TestProviderGroupsDeclaredElsewhere(t *testing.T) {
	for name, declare := range map[string]func(*declaredObjects){
		"a KOG object, by name": func(d *declaredObjects) {
			d.kogs = []unstructured.Unstructured{kogMembership("m", "/devs", map[string]interface{}{"username": strings.ToUpper(at.Affected)})}
		},
		"a KOG object, by account id": func(d *declaredObjects) {
			d.kogs = []unstructured.Unstructured{kogMembership("m", "devs", map[string]interface{}{"accountId": pgAccount})}
		},
		"a GroupMembership": func(d *declaredObjects) {
			d.gms = []groupmembershipv1alpha1.GroupMembership{membership("m", "/devs")}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newGroupsFixture(t, newGroupGateway("/devs"), nil)
			declare(f.decls)
			cr := f.passes(t, 4)
			f.expect(t, cr, metav1.ConditionFalse, "DeclaredElsewhere", "/devs")
			if len(f.gw.removed) != 0 || f.leaves(audit.OutcomeSuccess) != 0 {
				t.Fatalf("removed %v", f.gw.removed)
			}
			f.decls.gms, f.decls.kogs = nil, nil
			f.expect(t, f.passes(t, 4), metav1.ConditionTrue, "NothingLeft", "")
		})
	}
}

// An object that declares another account's id is not about this person, whatever name it has.
func TestProviderGroupsIgnoreAnotherAccountsDeclaration(t *testing.T) {
	f := newGroupsFixture(t, newGroupGateway("/devs"), nil)
	f.decls.kogs = []unstructured.Unstructured{kogMembership("m", "/devs", map[string]interface{}{"username": at.Affected, "expectedUserId": idOther})}
	f.passes(t, 2)
	if !slices.Equal(f.gw.removed, []string{"id-devs"}) {
		t.Fatalf("removed %v", f.gw.removed)
	}
}

// While the declaring object is being deleted its own controller takes the person out and records it: no second record.
func TestProviderGroupsLeaveATerminatingMembershipToItsController(t *testing.T) {
	now := metav1.Now()
	f := newGroupsFixture(t, newGroupGateway("/devs"), nil)
	f.decls.gms = []groupmembershipv1alpha1.GroupMembership{membership("m", "/devs", func(g *groupmembershipv1alpha1.GroupMembership) { g.DeletionTimestamp = &now })}
	owned := kogMembership("m-kog", "/devs", map[string]interface{}{"username": at.Affected})
	owned.SetOwnerReferences([]metav1.OwnerReference{{Kind: groupmembershipv1alpha1.GroupMembershipKind, Name: "m", UID: "uid-gm"}})
	f.decls.kogs = []unstructured.Unstructured{owned}
	cr := f.passes(t, 3)
	f.expect(t, cr, metav1.ConditionFalse, "Working", "removal(s) in progress: /devs")
	if len(f.gw.removed) != 0 || f.leaves(audit.OutcomeSuccess) != 0 {
		t.Fatalf("removed %v", f.gw.removed)
	}
}

// The object was there when the groups were first read and gone, with its membership, when the declarations were: nothing is sent.
func TestProviderGroupsReadAgainAfterTheDeclarations(t *testing.T) {
	f := newGroupsFixture(t, newGroupGateway("/devs"), nil)
	f.gw.onList = func() { f.gw.groups = nil }
	cr := stored(t, f.e.kube, deactivatedSecond())
	cr.Status.AccountID = pgAccount
	if err := f.e.leaveProviderGroups(context.Background(), cr, personNames{ok: true}); err != nil {
		t.Fatal(err)
	}
	if len(f.gw.removed) != 0 || f.gw.lists != 2 || f.leaves(audit.OutcomeSuccess) != 0 {
		t.Fatalf("removed %v after %d reads", f.gw.removed, f.gw.lists)
	}
}

func deactivatedSecond() *userlifecyclev1alpha1.UserLifecycle {
	cr := deactivated()
	cr.Name, cr.UID = "offboarding-2", "uid-second"
	return cr
}

func TestProviderGroupsRefusedByTheProvider(t *testing.T) {
	f := newGroupsFixture(t, newGroupGateway("/devs", "/locked"), nil)
	f.gw.fail["id-locked"] = http.StatusForbidden
	cr := f.passes(t, 4)
	f.expect(t, cr, metav1.ConditionFalse, "Refused", "/locked (status 403)")
	if !slices.Equal(f.gw.removed, []string{"id-devs"}) || f.leaves(audit.OutcomeFailure) != 1 || *cr.Status.RemainingProviderGroups != 1 {
		t.Fatalf("removed %v, failures %d", f.gw.removed, f.leaves(audit.OutcomeFailure))
	}
	delete(f.gw.fail, "id-locked")
	f.expect(t, f.passes(t, 4), metav1.ConditionTrue, "NothingLeft", "")
}

func TestProviderGroupsAlreadyLeft(t *testing.T) {
	f := newGroupsFixture(t, newGroupGateway("/devs"), nil)
	f.gw.gone["id-devs"] = true
	f.expect(t, f.passes(t, 4), metav1.ConditionTrue, "NothingLeft", "")
	if f.leaves(audit.OutcomeSuccess) != 0 || f.ExcludedCount(t, auditActionLeaveGroup, auditing.ReasonAlreadyApplied) != 1 {
		t.Fatal("a removal that found its effect there is counted, not recorded")
	}
}

func TestProviderGroupsOfARecreatedAccountAreNotTouched(t *testing.T) {
	f := newGroupsFixture(t, newGroupGateway("/devs"), nil)
	cr, _ := f.get(t)
	cr.Status.AccountID = idOther
	if err := f.e.kube.Status().Update(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	cr = f.passes(t, 3)
	f.expect(t, cr, metav1.ConditionFalse, "AccountUnknown", "another account")
	if f.gw.lists != 0 || len(f.gw.removed) != 0 {
		t.Fatalf("lists %d, removed %v", f.gw.lists, f.gw.removed)
	}
}

func TestProviderGroupsAreLeftAFewAtATime(t *testing.T) {
	var paths []string
	for i := 0; i < maxGroupsPerPass+5; i++ {
		paths = append(paths, fmt.Sprintf("/g%02d", i))
	}
	f := newGroupsFixture(t, newGroupGateway(paths...), nil)
	f.passes(t, 1)
	if len(f.gw.removed) != maxGroupsPerPass {
		t.Fatalf("%d removals in one pass", len(f.gw.removed))
	}
	f.expect(t, f.passes(t, 4), metav1.ConditionTrue, "NothingLeft", "")
}

// A failed deletion of a grant does not keep the person in their groups, and a failed removal holds back neither the sign-out nor
// the deletions.
func TestProviderGroupsAndTheOtherStepsDoNotBlockEachOther(t *testing.T) {
	t.Run("a deletion fails", func(t *testing.T) {
		refuse := &interceptor.Funcs{Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			if _, ok := obj.(*rbacv1.RoleBinding); ok {
				return errors.New("refused")
			}
			return c.Delete(ctx, obj, opts...)
		}}
		f := newGroupsFixture(t, newGroupGateway("/devs"), refuse)
		f.passes(t, 1)
		if !slices.Equal(f.gw.removed, []string{"id-devs"}) {
			t.Fatalf("removed %v", f.gw.removed)
		}
	})
	for name, set := range map[string]func(*groupGateway){
		"a removal fails":        func(g *groupGateway) { g.fail["id-devs"] = http.StatusBadGateway },
		"the groups are unknown": func(g *groupGateway) { g.listErr = errors.New("unavailable") },
	} {
		t.Run(name, func(t *testing.T) {
			gw := newGroupGateway("/devs")
			set(gw)
			f := newGroupsFixture(t, gw, nil)
			cr := f.passes(t, 3)
			f.expect(t, cr, metav1.ConditionFalse, "Working", "")
			if cr.Status.SessionsLoggedOutAt == nil {
				t.Error("the sign-out was held back")
			}
			left := &rbacv1.RoleBindingList{}
			if err := f.e.kube.List(context.Background(), left); err != nil || len(left.Items) != 0 {
				t.Errorf("bindings left: %d %v", len(left.Items), err)
			}
		})
	}
}

// The desired state turns Active while a pass runs: no removal is sent.
func TestProviderGroupsStopWhenTheDesiredStateIsActive(t *testing.T) {
	f := newGroupsFixture(t, newGroupGateway("/devs"), nil)
	f.gw.onList = func() {
		cr, err := f.get(t)
		if err != nil {
			t.Fatal(err)
		}
		if cr.Spec.State == userlifecyclev1alpha1.StateActive {
			return
		}
		cr.Spec.State = userlifecyclev1alpha1.StateActive
		if err := f.e.kube.Update(context.Background(), cr); err != nil {
			t.Fatal(err)
		}
	}
	cr, _ := f.get(t) // the object as the pass began with it
	cr.Status.AccountID = pgAccount
	if err := f.e.leaveProviderGroups(context.Background(), cr, personNames{ok: true}); err != nil {
		t.Fatal(err)
	}
	if len(f.gw.removed) != 0 || len(f.records()) != 0 {
		t.Fatalf("removed %v", f.gw.removed)
	}
	// Back to Active, the condition and the count go.
	cr = f.passes(t, 3)
	if cr.Status.RemainingProviderGroups != nil || cr.Status.GetCondition(userlifecyclev1alpha1.TypeProviderGroupsRemoved).Status == metav1.ConditionFalse {
		t.Fatalf("status %+v", cr.Status)
	}
}

func TestGroupListIsShort(t *testing.T) {
	got := groupList([]string{"/g6", "/g5", "/g4", "/g3", "/g2", "/g1", "/g0"})
	if got != "/g0, /g1, /g2, /g3, /g4 and 2 more" {
		t.Errorf("%q", got)
	}
	if got := groupList([]string{"/" + strings.Repeat("a", 500)}); len([]rune(got)) != groupsTextLimit {
		t.Errorf("%d characters", len([]rune(got)))
	}
}

func TestProviderGroupsOptionsFromEnv(t *testing.T) {
	set := func(on, keep string) (*option.UserLifecycleOptions, error) {
		t.Setenv(EnvPrefix+"PROVIDER_GROUPS", on)
		t.Setenv(EnvPrefix+"PROVIDER_GROUPS_KEEP", keep)
		return OptionsFromEnv()
	}
	if o, err := set("", ""); err != nil || o.ProviderGroups.Enabled || len(o.ProviderGroups.Keep) != 0 {
		t.Fatalf("unset must mean off: %+v, %v", o, err)
	}
	o, err := set("true", `["/platform/admins","/Team A"]`)
	if err != nil || !o.ProviderGroups.Enabled || !slices.Equal(o.ProviderGroups.Keep, []string{"/platform/admins", "/Team A"}) ||
		o.ProviderGroups.KOGGroup != DefaultKOGGroup || o.ProviderGroups.KOGKind != DefaultKOGKind {
		t.Fatalf("%+v, %v", o, err)
	}
	for _, c := range [][2]string{{"yes", ""}, {"true", `["admins"]`}, {"true", `["/a/"]`}, {"true", "/a"}} {
		if _, err := set(c[0], c[1]); err == nil {
			t.Errorf("accepted %q %q", c[0], c[1])
		}
	}
}

func TestProviderGroupsRemovedKeptSetting(t *testing.T) {
	for value, want := range map[string]time.Duration{"": 0, "48h": 48 * time.Hour} {
		t.Setenv(EnvPrefix+"PROVIDER_GROUPS_REMOVED_KEPT", value)
		o, err := OptionsFromEnv()
		if err != nil || o.ProviderGroups.RemovedKept != want {
			t.Fatalf("%q: %v %v", value, o, err)
		}
	}
	for _, bad := range []string{"30m", "week"} {
		t.Setenv(EnvPrefix+"PROVIDER_GROUPS_REMOVED_KEPT", bad)
		if _, err := OptionsFromEnv(); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
}

func (g *groupGateway) Enable(context.Context, string) (idp.Write, error) {
	if g.enableErr != nil {
		return idp.Write{}, g.enableErr
	}
	g.disabled = false
	return idp.Write{}, nil
}
