package userlifecycle

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	k8stesting "k8s.io/client-go/testing"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	accountinvitationv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accountinvitation/v1alpha1"
	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	at "github.com/krateo-platformops/identity-lifecycle/internal/auditing/auditingtest"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
)

// The records of this controller's writes, each as a success, a refusal and a failure, checked with the schema's own check and for what
// the audit library counts as not allowed. The shapes TestRecordsPassAuditschema and the account deletion's test send are not repeated.

// answerGateway answers the enable and the revocation of a client with what it is given.
type answerGateway struct {
	*grantGateway
	w   idp.Write
	err error
}

func (g answerGateway) Enable(context.Context, string) (idp.Write, error) { return g.w, g.err }

func (g answerGateway) RevokeClientGrant(ctx context.Context, user, client string) (idp.Write, error) {
	if g.err == nil {
		return g.grantGateway.RevokeClientGrant(ctx, user, client)
	}
	return g.w, g.err
}

func answer(method string, status int, err error, grants ...string) answerGateway {
	return answerGateway{grantGateway: withGrants(grants...), w: idp.Write{Method: method, Status: status}, err: err}
}

var (
	errRefused = errors.New("refused")
	errBroken  = errors.New("connection reset")

	kubeRefused = apierrors.NewForbidden(schema.GroupResource{Resource: "objects"}, "o", errRefused)
	kubeFailed  = apierrors.NewInternalError(errBroken)
)

func TestIdentityProviderCellsPassTheAuditSchema(t *testing.T) {
	update := func(t *testing.T, gw idp.Gateway) *at.Harness {
		f := newAuditFixture(t, nil, gw, nil)
		_ = f.e.Update(context.Background(), stored(t, f.e.kube, deactivated()))
		return f.Harness
	}
	enable := func(t *testing.T, gw idp.Gateway) *at.Harness {
		f := newReconcileFixture(t, gw, nil, deactivated())
		f.passes(t, 6)
		f.setState(t, userlifecyclev1alpha1.StateActive)
		f.passes(t, 3)
		return f.Harness
	}
	disableFails := sent()
	disableFails.disable, disableFails.disableErr = idp.Write{Method: http.MethodPut}, errBroken
	logoutRefused := sent()
	logoutRefused.logout, logoutRefused.logoutErr = idp.Write{Method: http.MethodPost, Status: http.StatusForbidden}, errRefused
	for name, tc := range map[string]struct {
		do     func(*testing.T, idp.Gateway) *at.Harness
		gw     idp.Gateway
		action string
		want   string
	}{
		"disable failed":        {update, disableFails, auditActionDeactivateUser, audit.OutcomeFailure},
		"sign-out refused":      {update, logoutRefused, auditActionLogout, audit.OutcomeFailure},
		"enable":                {enable, answer(http.MethodPut, http.StatusNoContent, nil), auditActionReactivateUser, audit.OutcomeSuccess},
		"enable refused":        {enable, answer(http.MethodPut, http.StatusForbidden, errRefused), auditActionReactivateUser, audit.OutcomeFailure},
		"enable failed":         {enable, answer(http.MethodPut, 0, errBroken), auditActionReactivateUser, audit.OutcomeFailure},
		"client revoked":        {update, answer(http.MethodDelete, http.StatusNoContent, nil, "agent"), auditActionRevokeClient, audit.OutcomeSuccess},
		"client revoke refused": {update, answer(http.MethodDelete, http.StatusForbidden, errRefused, "agent"), auditActionRevokeClient, audit.OutcomeFailure},
		"client revoke failed":  {update, answer(http.MethodDelete, http.StatusBadGateway, errBroken, "agent"), auditActionRevokeClient, audit.OutcomeFailure},
	} {
		t.Run(name, func(t *testing.T) {
			tc.do(t, tc.gw).CheckRecorded(t, at.Cell(tc.action, tc.want))
		})
	}
}

func TestDeletionCellsPassTheAuditSchema(t *testing.T) {
	bindingFails := &interceptor.Funcs{Delete: func(context.Context, client.WithWatch, client.Object, ...client.DeleteOption) error {
		return kubeFailed
	}}
	for name, tc := range map[string]struct {
		funcs    *interceptor.Funcs
		identity error
		action   string
	}{
		"binding delete failed":   {funcs: bindingFails, action: auditActionRevokeBinding},
		"identity delete refused": {identity: kubeRefused, action: auditActionRevokeIdentity},
		"identity delete failed":  {identity: kubeFailed, action: auditActionRevokeIdentity},
	} {
		t.Run(name, func(t *testing.T) {
			f := newAuditFixture(t, nil, sent(), tc.funcs)
			if tc.identity != nil {
				f.dyn.PrependReactor("delete", "*", func(k8stesting.Action) (bool, runtime.Object, error) { return true, nil, tc.identity })
			}
			_ = f.e.Update(context.Background(), stored(t, f.e.kube, deactivated()))
			f.CheckRecorded(t, at.Cell(tc.action, audit.OutcomeFailure))
		})
	}
}

// breakNamespaceWrites answers every write of a namespace with err; the dry run that asks for the policy goes through.
func breakNamespaceWrites(x *endFx, err error) {
	x.e.kube = interceptor.NewClient(x.e.kube.(client.WithWatch), interceptor.Funcs{
		Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, p client.Patch, opts ...client.PatchOption) error {
			po := &client.PatchOptions{}
			po.ApplyOptions(opts)
			if _, ok := obj.(*corev1.Namespace); ok && len(po.DryRun) == 0 {
				return err
			}
			return c.Patch(ctx, obj, p, opts...)
		},
	})
}

func TestMarkCellsPassTheAuditSchema(t *testing.T) {
	for name, tc := range map[string]struct {
		set, remove error
		want        []string
	}{
		"set and removed": {want: []string{at.Cell(auditActionMarkSet, audit.OutcomeSuccess), at.Cell(auditActionMarkRemove, audit.OutcomeSuccess)}},
		"set refused":     {set: kubeRefused, want: []string{at.Cell(auditActionMarkSet, audit.OutcomeFailure)}},
		"set failed":      {set: kubeFailed, want: []string{at.Cell(auditActionMarkSet, audit.OutcomeFailure)}},
		"removal refused": {remove: kubeRefused, want: []string{at.Cell(auditActionMarkRemove, audit.OutcomeFailure)}},
		"removal failed":  {remove: kubeFailed, want: []string{at.Cell(auditActionMarkRemove, audit.OutcomeFailure)}},
	} {
		t.Run(name, func(t *testing.T) {
			x := newEndFx(t, fullEnd())
			if tc.set != nil {
				breakNamespaceWrites(x, tc.set)
			}
			x.passes(t, 3)
			if tc.set == nil {
				if tc.remove != nil {
					breakNamespaceWrites(x, tc.remove)
				}
				x.setState(t, userlifecyclev1alpha1.StateActive)
				x.passes(t, 3)
			}
			x.CheckRecorded(t, tc.want...)
		})
	}
}

// A deletion that is held back writes no record at all, whatever holds it: from the pass at which the hold is there, nothing is added to
// the records or to what is asked of the trail.
func TestAHeldBackAccountDeletionWritesNoRecord(t *testing.T) {
	create := func(obj client.Object) func(*testing.T, *delFx) {
		return func(t *testing.T, f *delFx) {
			if err := f.e.kube.Create(context.Background(), obj); err != nil {
				t.Fatal(err)
			}
		}
	}
	invitation := &accountinvitationv1alpha1.AccountInvitation{ObjectMeta: metav1.ObjectMeta{Name: "inv", Namespace: "ns1"}}
	invitation.Spec.Username, invitation.Status.Phase = at.Affected, accountinvitationv1alpha1.PhaseCreating
	request := &accessrequestv1alpha1.AccessRequest{ObjectMeta: metav1.ObjectMeta{Name: "req", Namespace: "ns1"}}
	request.Spec.Username, request.Spec.Decision = at.Affected, accessrequestv1alpha1.DecisionApproved
	for name, tc := range map[string]struct {
		change []func(*userlifecyclev1alpha1.UserLifecycle)
		hold   func(*testing.T, *delFx)
		reason string
	}{
		"paused": {hold: func(t *testing.T, f *delFx) {
			cr, _ := f.get(t)
			cr.Spec.AccountDeletionPaused = true
			if err := f.e.kube.Update(context.Background(), cr); err != nil {
				t.Fatal(err)
			}
		}},
		"no audit plane": {hold: func(_ *testing.T, f *delFx) { f.e.sink = nil }, reason: userlifecyclev1alpha1.ReasonDeletionNoAuditPlane},
		"not disabled by this lifecycle": {change: []func(*userlifecyclev1alpha1.UserLifecycle){
			func(cr *userlifecyclev1alpha1.UserLifecycle) { cr.Status.AccountDisabledAt = nil }}, reason: userlifecyclev1alpha1.ReasonDeletionNotOurs},
		"no identity provider": {change: []func(*userlifecyclev1alpha1.UserLifecycle){
			func(cr *userlifecyclev1alpha1.UserLifecycle) { cr.Spec.IdentityProvider = nil }}, reason: userlifecyclev1alpha1.ReasonDeletionNoGateway},
		"linked to another provider": {hold: func(_ *testing.T, f *delFx) { f.gw.links = []string{"corp"} }, reason: userlifecyclev1alpha1.ReasonDeletionLinked},
		"links unreadable":           {hold: func(_ *testing.T, f *delFx) { f.gw.linksErr = errBroken }, reason: userlifecyclev1alpha1.ReasonDeletionLinksUnreadable},
		"declared": {hold: func(t *testing.T, f *delFx) {
			f.declare(t, "declared", map[string]any{"username": at.Affected, "realm": realmOfTests}, nil)
		}, reason: userlifecyclev1alpha1.ReasonDeletionDeclaredUser},
		"declared accounts unreadable": {hold: func(_ *testing.T, f *delFx) { f.e.ul.AccountDeletion.DeclaredUsers.Resource = "" },
			reason: userlifecyclev1alpha1.ReasonDeletionDeclaredUnreadable},
		"invitation open": {hold: create(invitation), reason: userlifecyclev1alpha1.ReasonDeletionInvitation},
		"request open":    {hold: create(request), reason: userlifecyclev1alpha1.ReasonDeletionRequest},
		"account enabled": {hold: func(_ *testing.T, f *delFx) { f.gw.accountEnabled = true }, reason: userlifecyclev1alpha1.ReasonDeletionAccountEnabled},
		"account unreadable": {hold: func(_ *testing.T, f *delFx) { f.gw.accountReadErr = errBroken },
			reason: userlifecyclev1alpha1.ReasonDeletionUnreadable},
	} {
		t.Run(name, func(t *testing.T) {
			f := newDelFx(t, delPeriod, tc.change...)
			f.ended(t)
			if tc.hold != nil {
				tc.hold(t, f)
			}
			f.passes(t, 3)
			records, asked := len(f.Cells()), len(f.sink.events)
			f.clk.Advance(delPeriod + 2*time.Hour)
			f.passes(t, 3)
			f.wantNoDelete(t, name)
			if d := f.del(t); tc.reason != "" && (d == nil || d.Reason != tc.reason) {
				t.Fatalf("status %+v, want it held back for %s", d, tc.reason)
			}
			if got := f.Cells(); len(got) != records || len(f.sink.events) != asked {
				t.Fatalf("records written while the deletion is held back: %q, and %d asked of the trail", got[records:], len(f.sink.events)-asked)
			}
		})
	}
}

// A trail that does not accept the intent holds the deletion back: the intent is asked, and nothing else is written.
func TestAnUnconfirmedAccountDeletionWritesNoRecord(t *testing.T) {
	f := newDelFx(t, delPeriod)
	f.ended(t)
	f.passes(t, 3)
	records := len(f.Cells())
	f.sink.ok = false
	f.clk.Advance(delPeriod + 2*time.Hour)
	f.passes(t, 3)
	f.wantNoDelete(t, "the trail refuses")
	if got := f.Cells(); len(got) != records {
		t.Fatalf("records written beside the intent: %q", got[records:])
	}
	for _, ev := range f.sink.events {
		if ev.RecordPhase != audit.RecordPhaseIntent {
			t.Fatalf("a record beside the intent was asked of the trail: phase %q", ev.RecordPhase)
		}
	}
}

// Access that has not ended holds the deletion back: the revocations that fail have their records, the deletion none.
func TestAnAccountWhoseAccessHasNotEndedHasNoRecordOfADeletion(t *testing.T) {
	f := newDelFx(t, delPeriod)
	f.makeBinding(t, "owned")
	f.refuse = map[string]bool{"generated": true}
	f.passes(t, 3)
	f.clk.Advance(delPeriod + 2*time.Hour)
	f.passes(t, 3)
	if d := f.del(t); d == nil || d.Reason != userlifecyclev1alpha1.ReasonDeletionAccessNotEnded {
		t.Fatalf("status %+v", d)
	}
	f.wantNoDelete(t, "access has not ended")
	for _, cell := range f.Cells() {
		if strings.HasPrefix(cell, auditActionUserDelete+" ") {
			t.Fatalf("a record of a deletion that is held back: %q", f.Cells())
		}
	}
	if len(f.sink.events) != 0 {
		t.Fatalf("%d record(s) asked of the trail", len(f.sink.events))
	}
}

func TestAFailedAccountDeletionPassesTheAuditSchema(t *testing.T) {
	f := newDelFx(t, delPeriod)
	f.ended(t)
	f.gw.err = errBroken // no answer of the identity provider
	f.clk.Advance(delPeriod + 2*time.Hour)
	f.passes(t, 2)
	f.CheckRecorded(t, at.Cell(auditActionUserDelete, audit.OutcomeFailure))
}
