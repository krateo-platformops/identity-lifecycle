package userlifecycle

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/krateo-platformops/audit"
	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	at "github.com/krateo-platformops/identity-lifecycle/internal/auditing/auditingtest"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// The return to Active: only an account THIS UserLifecycle disabled is enabled again, once;
// nothing deleted by the deactivation is restored.

// enableGateway scripts Enable on top of the usual disable/logout script.
type enableGateway struct {
	*scriptGateway
	enables   int
	enableErr []error // consumed one per call; empty: success
	notFound  bool
	enable    idp.Write
}

func (g *enableGateway) Enable(context.Context, string) (idp.Write, error) {
	g.enables++
	if g.notFound {
		return idp.Write{}, idp.ErrUserNotFound
	}
	if len(g.enableErr) > 0 {
		err := g.enableErr[0]
		g.enableErr = g.enableErr[1:]
		return idp.Write{Method: http.MethodPut, Status: http.StatusBadGateway}, err
	}
	return g.enable, nil
}

func newEnableGateway() *enableGateway {
	return &enableGateway{scriptGateway: sent(), enable: idp.Write{Method: http.MethodPut, Status: http.StatusNoContent}}
}

func (f *reconcileFixture) setState(t *testing.T, state string) {
	t.Helper()
	cr, err := f.get(t)
	if err != nil {
		t.Fatal(err)
	}
	cr.Spec.State = state
	if err := f.e.kube.Update(t.Context(), cr); err != nil {
		t.Fatal(err)
	}
}

func (f *reconcileFixture) passes(t *testing.T, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		f.pass(t)
	}
}

func deactivatedOnce(t *testing.T, gw idp.Gateway) *reconcileFixture {
	t.Helper()
	f := newReconcileFixture(t, gw, nil, deactivated())
	f.passes(t, 6)
	return f
}

func recordsOf(f *reconcileFixture, action, outcome string) int {
	n := 0
	for _, r := range f.records() {
		a := at.Attrs(r)
		if a[audit.KeyAction] == action && a[audit.KeyOutcome] == outcome {
			n++
		}
	}
	return n
}

// Deactivated by this lifecycle (the disable was sent): back to Active enables the account
// once, clears the record, writes one audit record and says so; further passes do nothing.
func TestReactivationEnablesWhatThisLifecycleDisabled(t *testing.T) {
	gw := newEnableGateway()
	f := deactivatedOnce(t, gw)
	cr, _ := f.get(t)
	if cr.Status.AccountDisabledAt == nil {
		t.Fatal("the disable this lifecycle sent was not recorded in status.accountDisabledAt")
	}
	if gw.enables != 0 {
		t.Fatalf("%d enables while Deactivated", gw.enables)
	}
	f.setState(t, userlifecyclev1alpha1.StateActive)
	f.Rec.Reset()
	f.passes(t, 5)
	if gw.enables != 1 {
		t.Fatalf("%d enables after the return to Active, want exactly 1 (idempotent over repeated passes)", gw.enables)
	}
	cr, _ = f.get(t)
	if cr.Status.AccountDisabledAt != nil {
		t.Fatal("the record is not cleared after the enable")
	}
	if c := cr.GetCondition(userlifecyclev1alpha1.TypeAccountEnabled); c.Status != metav1.ConditionTrue || c.Reason != userlifecyclev1alpha1.ReasonAccountEnabled {
		t.Fatalf("AccountEnabled = %+v", c)
	}
	if n := recordsOf(f, auditActionReactivateUser, audit.OutcomeSuccess); n != 1 {
		t.Fatalf("%d reactivate.user success records, want 1", n)
	}
	rec := f.records()
	for _, r := range rec {
		a := at.Attrs(r)
		if a[audit.KeyAction] == auditActionReactivateUser {
			if a[audit.KeyVerb] != "put" || a[audit.KeyAffectedUser] != at.Affected || r.Body().AsString() != "account enabled" {
				t.Fatalf("record = %v body %q", a, r.Body().AsString())
			}
		}
	}
}

// The date of a deactivation goes with the return to Active, and the next deactivation gets its own.
func TestDeprovisionedAtIsRemovedOnReturn(t *testing.T) {
	gw := newEnableGateway()
	f := deactivatedOnce(t, gw)
	gw.disabled = true // the provider reports the account as disabled from here on, as it does after the disable
	f.passes(t, 5)
	cr, _ := f.get(t)
	if cr.Status.DeprovisionedAt == nil {
		t.Fatalf("no deprovisionedAt after the deactivation (the control): %+v", cr.Status)
	}
	f.setState(t, userlifecyclev1alpha1.StateActive)
	f.passes(t, 5)
	if cr, _ = f.get(t); cr.Status.DeprovisionedAt != nil {
		t.Fatalf("deprovisionedAt %v is still there although the user is Active", cr.Status.DeprovisionedAt)
	}
	f.setState(t, userlifecyclev1alpha1.StateDeactivated)
	gw.disabled = true
	f.passes(t, 6)
	if cr, _ = f.get(t); cr.Status.DeprovisionedAt == nil {
		t.Fatalf("no deprovisionedAt after the second deactivation: %+v", cr.Status)
	}
}

// Active from creation: the account is never touched.
func TestActiveFromCreationNeverTouchesTheAccount(t *testing.T) {
	gw := newEnableGateway()
	cr := deactivated()
	cr.Spec.State = userlifecyclev1alpha1.StateActive
	f := newReconcileFixture(t, gw, nil, cr)
	f.passes(t, 5)
	if gw.enables != 0 {
		t.Fatalf("%d enables for a lifecycle Active from creation", gw.enables)
	}
	if n := len(f.records()); n != 0 {
		t.Fatalf("%d records", n)
	}
}

// An account somebody else disabled (already disabled when the lifecycle arrived) is not
// enabled by the return to Active.
func TestAccountDisabledBySomeoneElseStaysDisabled(t *testing.T) {
	gw := newEnableGateway()
	gw.disabled = true // IsDisabled true: the lifecycle sends no disable
	f := deactivatedOnce(t, gw)
	cr, _ := f.get(t)
	if cr.Status.AccountDisabledAt != nil {
		t.Fatal("recorded a disable this lifecycle did not send")
	}
	f.setState(t, userlifecyclev1alpha1.StateActive)
	f.passes(t, 5)
	if gw.enables != 0 {
		t.Fatalf("%d enables of an account this lifecycle did not disable", gw.enables)
	}
}

// The account is gone: no crash loop, a status reason, no retry, and no record.
func TestReactivationWithTheUserGone(t *testing.T) {
	gw := newEnableGateway()
	f := deactivatedOnce(t, gw)
	gw.notFound = true
	f.setState(t, userlifecyclev1alpha1.StateActive)
	f.Rec.Reset()
	f.passes(t, 5)
	if gw.enables != 1 {
		t.Fatalf("%d enable attempts, want 1 (the record is dropped, not retried forever)", gw.enables)
	}
	cr, _ := f.get(t)
	if cr.Status.AccountDisabledAt != nil {
		t.Fatal("the record is kept for an account that is gone")
	}
	if c := cr.GetCondition(userlifecyclev1alpha1.TypeAccountEnabled); c.Status != metav1.ConditionFalse || c.Reason != userlifecyclev1alpha1.ReasonAccountNotFound {
		t.Fatalf("AccountEnabled = %+v, want False/UserNotFound", c)
	}
	if n := recordsOf(f, auditActionReactivateUser, audit.OutcomeSuccess) + recordsOf(f, auditActionReactivateUser, audit.OutcomeFailure); n != 0 {
		t.Fatalf("%d records for a write that was never sent", n)
	}
}

// A failed enable keeps the record and is retried; each failure is recorded; once it works
// the record is cleared and one success is recorded.
func TestReactivationRetriesAFailedEnable(t *testing.T) {
	gw := newEnableGateway()
	f := deactivatedOnce(t, gw)
	gw.enableErr = []error{errors.New("bad gateway")}
	f.setState(t, userlifecyclev1alpha1.StateActive)
	f.passes(t, 6)
	if gw.enables < 2 {
		t.Fatalf("%d enable attempts, want a retry", gw.enables)
	}
	if n := recordsOf(f, auditActionReactivateUser, audit.OutcomeFailure); n != 1 {
		t.Fatalf("%d failure records, want 1", n)
	}
	if n := recordsOf(f, auditActionReactivateUser, audit.OutcomeSuccess); n != 1 {
		t.Fatalf("%d success records, want 1", n)
	}
	cr, _ := f.get(t)
	if cr.Status.AccountDisabledAt != nil {
		t.Fatal("record not cleared after the retry succeeded")
	}
}

// Someone enabled the account meanwhile: nothing is sent, no record, the record is cleared.
func TestReactivationFindingTheAccountAlreadyEnabled(t *testing.T) {
	gw := newEnableGateway()
	f := deactivatedOnce(t, gw)
	gw.enable = idp.Write{}
	f.setState(t, userlifecyclev1alpha1.StateActive)
	f.passes(t, 4)
	if n := recordsOf(f, auditActionReactivateUser, audit.OutcomeSuccess); n != 0 {
		t.Fatalf("%d records for a write that changed nothing", n)
	}
	cr, _ := f.get(t)
	if cr.Status.AccountDisabledAt != nil {
		t.Fatal("record not cleared")
	}
}

// The audit sink being absent never holds the enable back.
func TestReactivationIsNotBlockedByTheAuditPlane(t *testing.T) {
	gw := newEnableGateway()
	f := deactivatedOnce(t, gw)
	f.e.audit = nil
	f.setState(t, userlifecyclev1alpha1.StateActive)
	f.passes(t, 4)
	if gw.enables != 1 {
		t.Fatalf("%d enables with no audit plane, want 1", gw.enables)
	}
}

// Deactivate, reactivate, deactivate again: the second deactivation records its own disable.
func TestSecondDeactivationRecordsAgain(t *testing.T) {
	gw := newEnableGateway()
	f := deactivatedOnce(t, gw)
	f.setState(t, userlifecyclev1alpha1.StateActive)
	f.passes(t, 4)
	f.setState(t, userlifecyclev1alpha1.StateDeactivated)
	f.passes(t, 6)
	cr, _ := f.get(t)
	if cr.Status.AccountDisabledAt == nil {
		t.Fatal("the second deactivation did not record its disable")
	}
}

// A lifecycle deactivated by a release without the record (no accountDisabledAt on a Deprovisioned
// status): back to Active it leaves the account alone and says why; the verdict goes at the next
// deactivation.
func TestReactivationWithoutARecordSaysSo(t *testing.T) {
	gw := newEnableGateway()
	f := deactivatedOnce(t, gw)
	cr, _ := f.get(t)
	cr.Status.AccountDisabledAt = nil // what a prior release left
	if err := f.e.kube.Status().Update(t.Context(), cr); err != nil {
		t.Fatal(err)
	}
	f.setState(t, userlifecyclev1alpha1.StateActive)
	f.passes(t, 4)
	if gw.enables != 0 {
		t.Fatalf("%d enables without a record", gw.enables)
	}
	cr, _ = f.get(t)
	if c := cr.GetCondition(userlifecyclev1alpha1.TypeAccountEnabled); c.Status != metav1.ConditionFalse || c.Reason != userlifecyclev1alpha1.ReasonNoDisableRecord {
		t.Fatalf("AccountEnabled = %+v, want False/NoDisableRecord", c)
	}
	f.setState(t, userlifecyclev1alpha1.StateDeactivated)
	f.passes(t, 6)
	cr, _ = f.get(t)
	if c := cr.GetCondition(userlifecyclev1alpha1.TypeAccountEnabled); c.Reason == userlifecyclev1alpha1.ReasonNoDisableRecord {
		t.Fatal("the NoDisableRecord verdict outlives the deactivation it described")
	}
}

// Active from creation says nothing: there was no deactivation to explain.
func TestActiveFromCreationRaisesNoCondition(t *testing.T) {
	cr := deactivated()
	cr.Spec.State = userlifecyclev1alpha1.StateActive
	f := newReconcileFixture(t, newEnableGateway(), nil, cr)
	f.passes(t, 4)
	got, _ := f.get(t)
	for _, c := range got.Status.Conditions {
		if c.Type == userlifecyclev1alpha1.TypeAccountEnabled {
			t.Fatalf("AccountEnabled = %+v for a lifecycle Active from creation", c)
		}
	}
}
