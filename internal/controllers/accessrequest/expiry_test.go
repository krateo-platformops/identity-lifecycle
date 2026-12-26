package accessrequest

import (
	"context"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"
	"go.opentelemetry.io/otel/sdk/metric"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/option"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/overdue"
)

// The expiry of requests nobody decided (accessRequest.retention.undecidedAfter), over a fake API server and a stand-in audit sink.

const undecidedPeriod = 90 * 24 * time.Hour

func newExpiryHarness(t *testing.T, after time.Duration, sinkConfirms bool, objs ...client.Object) *retHarness {
	t.Helper()
	return newExpiryHarnessWith(t, after, sinkConfirms, nil, objs...)
}

func newExpiryHarnessWith(t *testing.T, after time.Duration, sinkConfirms bool, funcs *interceptor.Funcs, objs ...client.Object) *retHarness {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := accessrequestv1alpha1.SchemeBuilder.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	b := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).WithStatusSubresource(&accessrequestv1alpha1.AccessRequest{})
	if funcs != nil {
		b = b.WithInterceptorFuncs(*funcs)
	}
	kube := b.Build()
	h := &retHarness{t: t, kube: kube, sink: &fakeSink{confirm: sinkConfirms}, rec: &recEvents{}, now: time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)}
	c := newConnector(kube, kube, option.AccessRequestOptions{Namespace: testNamespace, RetentionAfterDecision: after, RetentionUndecidedAfter: undecidedPeriod},
		logging.NewNopLogger(), h.rec, nil, nil)
	c.now = func() time.Time { return h.now }
	mp := metric.NewMeterProvider()
	t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })
	ret, err := newRetention(c, time.Second, h.sink, mp, logging.NewNopLogger())
	if err != nil {
		t.Fatal(err)
	}
	h.ret = ret
	return h
}

// oldPending is a Pending request made `age` before the harness clock.
func oldPending(name string, age time.Duration, now time.Time) *accessrequestv1alpha1.AccessRequest {
	cr := pendingRequest(name)
	cr.CreationTimestamp = metav1.NewTime(now.Add(-age))
	return cr
}

func (h *retHarness) expiryActions() (expire, deleted int) {
	for _, a := range h.sink.actions() {
		switch a {
		case auditActionExpire:
			expire++
		case auditActionRetentionDelete:
			deleted++
		}
	}
	return
}

// Switching the period on: a request already past it is shown a date at once and is NOT deleted for 24 hours; then it is, with its expiry
// record and its deletion record.
func TestExpiryWaitsTwentyFourHoursAfterTheDateIsShown(t *testing.T) {
	h := newExpiryHarness(t, 0, true)
	h.now = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	if err := h.kube.Create(context.Background(), oldPending("old", 200*24*time.Hour, h.now)); err != nil {
		t.Fatal(err)
	}
	h.sweep()
	cr := h.mustExist("old")
	if cr.Status.UndecidedExpiresAt == nil || cr.Status.UndecidedShownAt == nil {
		t.Fatalf("no date in the status: %+v", cr.Status)
	}
	if want := h.now.Add(24 * time.Hour); !cr.Status.UndecidedExpiresAt.Time.Equal(want) {
		t.Fatalf("expires %s, want the shown time plus 24h = %s", cr.Status.UndecidedExpiresAt.Time, want)
	}
	if e, d := h.expiryActions(); e != 0 || d != 0 {
		t.Fatalf("records before the date: expire %d delete %d", e, d)
	}
	h.now = h.now.Add(23 * time.Hour)
	h.sweep()
	h.mustExist("old")
	h.now = h.now.Add(2 * time.Hour)
	h.sweep()
	h.mustBeDeleted("old")
	if e, d := h.expiryActions(); e != 1 || d != 1 {
		t.Fatalf("records: expire %d, retention_delete %d, want 1 and 1", e, d)
	}
	if got := h.sink.result(auditActionRetentionDelete); got.Outcome != audit.OutcomeSuccess || got.Message != bodyExpiryDeleted {
		t.Fatalf("deletion result: %+v", got)
	}
}

// A request younger than the period is shown its date and kept.
func TestExpiryKeepsAYoungRequestAndShowsItsDate(t *testing.T) {
	h := newExpiryHarness(t, 0, true, oldPending("young", 10*24*time.Hour, time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)))
	h.sweep()
	cr := h.mustExist("young")
	want := cr.CreationTimestamp.Add(undecidedPeriod)
	if cr.Status.UndecidedExpiresAt == nil || !cr.Status.UndecidedExpiresAt.Time.Equal(want) {
		t.Fatalf("date %v, want creation plus the period = %s", cr.Status.UndecidedExpiresAt, want)
	}
}

// An administrator's decision before the expiry is recorded wins: the request is never expired, and with no window for decided requests it is kept.
func TestExpiryDecisionBeforeTheExpiryWins(t *testing.T) {
	h := newExpiryHarness(t, 0, true, oldPending("decided", 200*24*time.Hour, time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)))
	h.sweep()
	cr := h.mustExist("decided")
	cr.Spec.Decision = accessrequestv1alpha1.DecisionApproved
	if err := h.kube.Update(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	h.now = h.now.Add(48 * time.Hour)
	h.sweep()
	h.mustExist("decided")
	if e, d := h.expiryActions(); e != 0 || d != 0 {
		t.Fatalf("a decided request got records: expire %d delete %d", e, d)
	}
}

// The sink does not confirm: the expiry is LOCKED (a decision is refused from now), the request is kept with RetentionBlocked and nothing is
// recorded as done. Once the sink accepts, ONE record follows under the SAME request id and the request goes on to its end.
func TestExpiryLocksFirstThenNeedsTheConfirmedRecord(t *testing.T) {
	h := newExpiryHarness(t, 0, false, oldPending("blocked", 200*24*time.Hour, time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)))
	h.sweep()
	h.now = h.now.Add(25 * time.Hour)
	h.sweep()
	cr := h.mustExist("blocked")
	if cr.Status.Expiry == nil || cr.Status.Expiry.StartedAt == nil || cr.Status.Expiry.RecordedAt != nil || cr.Status.Expiry.RequestID == "" {
		t.Fatalf("expiry %+v, want locked, not recorded, with a request id", cr.Status.Expiry)
	}
	id := cr.Status.Expiry.RequestID
	if c := cr.GetCondition(accessrequestv1alpha1.TypeRetentionBlocked); c.Status != metav1.ConditionTrue {
		t.Fatalf("RetentionBlocked %v", c)
	}
	h.sweep()
	h.sink.confirm = true
	h.sweep()
	h.mustBeDeleted("blocked")
	n := 0
	for _, e := range h.sink.events {
		if e.Action == auditActionExpire {
			n++
			if e.RequestID != id {
				t.Fatalf("expiry record under %q, want the locked id %q", e.RequestID, id)
			}
		}
	}
	// two refused tries and one accepted: the same id every time, and exactly one accepted
	if n != 3 {
		t.Fatalf("%d expiry records offered, want 3 (two refused, one accepted)", n)
	}
}

// A decision made between the sweep's read and the lock wins: the lock fails and NO record of an expiry is written.
func TestExpiryDecisionBetweenReadAndLockWins(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	decided := false
	var h *retHarness
	funcs := &interceptor.Funcs{SubResourcePatch: func(ctx context.Context, c client.Client, sub string, obj client.Object, p client.Patch, opts ...client.SubResourcePatchOption) error {
		if ar, ok := obj.(*accessrequestv1alpha1.AccessRequest); ok && !decided && ar.Status.Expiry != nil {
			decided = true
			cur := &accessrequestv1alpha1.AccessRequest{}
			if err := c.Get(ctx, client.ObjectKeyFromObject(obj), cur); err != nil {
				return err
			}
			cur.Spec.Decision = accessrequestv1alpha1.DecisionApproved
			if err := c.Update(ctx, cur); err != nil {
				return err
			}
		}
		return c.SubResource(sub).Patch(ctx, obj, p, opts...)
	}}
	h = newExpiryHarnessWith(t, 0, true, funcs, oldPending("race", 200*24*time.Hour, now))
	h.sweep()
	h.now = h.now.Add(25 * time.Hour)
	if err := h.ret.sweep(context.Background()); err == nil {
		t.Fatal("the lock went through although a decision was made in between")
	}
	cr := h.mustExist("race")
	if cr.Status.Expiry != nil || cr.Spec.Decision != accessrequestv1alpha1.DecisionApproved {
		t.Fatalf("expiry %+v decision %s", cr.Status.Expiry, cr.Spec.Decision)
	}
	if e, d := h.expiryActions(); e != 0 || d != 0 {
		t.Fatalf("records written for a decided request: expire %d delete %d", e, d)
	}
}

// A locked expiry goes on to its end although undecidedAfter is switched off since (afterDecision stays on).
func TestExpiryGoesOnWhenThePeriodIsSwitchedOff(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	h := newExpiryHarness(t, retentionWindow, false, oldPending("lockedreq", 200*24*time.Hour, now))
	h.sweep()
	h.now = h.now.Add(25 * time.Hour)
	h.sweep() // locked, not recorded
	h.mustExist("lockedreq")
	h.ret.undecided = 0
	h.sink.confirm = true
	h.sweep()
	h.mustBeDeleted("lockedreq")
}

// Decided requests are untouched when only the expiry period is set.
func TestExpiryLeavesDecidedRequestsAlone(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	h := newExpiryHarness(t, 0, true, decidedRequest("rej", accessrequestv1alpha1.DecisionRejected, accessrequestv1alpha1.PhaseRejected, 400*24*time.Hour, now))
	h.sweep()
	h.mustExist("rej")
}

// A request whose expiry is recorded goes on to its deletion, and the CRM setting it follows is the rejected one.
func TestSettingDecisionOfAnExpiredRequestIsRejected(t *testing.T) {
	cr := pendingRequest("s")
	if got := settingDecision(cr); got != accessrequestv1alpha1.DecisionPending {
		t.Fatalf("pending request: %q", got)
	}
	at := metav1.Now()
	cr.Status.Expiry = &accessrequestv1alpha1.ExpiryStatus{RecordedAt: &at}
	if got := settingDecision(cr); got != accessrequestv1alpha1.DecisionRejected {
		t.Fatalf("expired request: %q, want rejected", got)
	}
}

// A shorter period than the one shown: the date is shown again from now and nothing acts for 24 hours.
func TestExpiryDatesShorterPeriodStartsTheWaitAgain(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	cr := oldPending("short", 100*24*time.Hour, now)
	shown, expiresShown := metav1.NewTime(now.Add(-5*24*time.Hour)), metav1.NewTime(now.Add(40*24*time.Hour))
	cr.Status.UndecidedShownAt, cr.Status.UndecidedExpiresAt = &shown, &expiresShown
	exp, sh, changed := expiryDates(cr, 30*24*time.Hour, now)
	if !changed || !sh.Equal(now) || !exp.Equal(now.Add(24*time.Hour)) {
		t.Fatalf("shown %s expires %s changed %v, want now and now+24h", sh, exp, changed)
	}
	// A longer period moves the date later and keeps the time it was first shown.
	exp, sh, _ = expiryDates(cr, 200*24*time.Hour, now)
	if !sh.Equal(shown.Time) || !exp.Equal(cr.CreationTimestamp.Add(200*24*time.Hour)) {
		t.Fatalf("longer period: shown %s expires %s", sh, exp)
	}
}

// Held back, from the objects: a locked expiry whose record is not confirmed, and a decided request kept past its window; nothing else. No
// retention at all (both periods off) means no sweep and so no series.
func TestHeldBackIsComputedFromTheObjects(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	h := newExpiryHarness(t, retentionWindow, false, oldPending("p", 200*24*time.Hour, now))
	h.sweep()
	h.now = h.now.Add(25 * time.Hour)
	h.sweep() // locked, record refused: RetentionBlocked
	l := &accessrequestv1alpha1.AccessRequestList{}
	if err := h.kube.List(context.Background(), l); err != nil {
		t.Fatal(err)
	}
	got := h.ret.heldBack(l.Items)
	if len(got) != 1 || got[0].Reason != string(accessrequestv1alpha1.ReasonAuditRecordNotConfirmed) {
		t.Fatalf("held back %+v", got)
	}
	if got[0].DueAt.After(h.now) {
		t.Fatalf("due %s is in the future", got[0].DueAt)
	}
	h.sink.confirm = true
	h.sweep()
	h.mustBeDeleted("p")
	if err := h.kube.List(context.Background(), l); err != nil {
		t.Fatal(err)
	}
	if got := h.ret.heldBack(l.Items); len(got) != 0 {
		t.Fatalf("held back after the deletion: %+v", got)
	}
}

func TestNoRetentionNoSweepNoSeries(t *testing.T) {
	c := newConnector(nil, nil, option.AccessRequestOptions{Namespace: testNamespace}, logging.NewNopLogger(), &recEvents{}, nil, nil)
	ret, err := newRetention(c, time.Second, &fakeSink{}, metric.NewMeterProvider(), logging.NewNopLogger())
	if err != nil || ret != nil {
		t.Fatalf("retention %v, error %v with both periods off", ret, err)
	}
}

func TestEveryHeldReasonOfARequestHasAClass(t *testing.T) {
	for _, r := range heldReasons {
		if c, ok := overdue.Classes[r]; !ok || (c != overdue.ClassFault && c != overdue.ClassExpected) {
			t.Errorf("reason %q has no class in overdue.Classes", r)
		}
	}
}
