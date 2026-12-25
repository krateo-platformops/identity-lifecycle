package accessrequest

import (
	"context"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm/hubspot"
)

// The reconciler and the retention sweep write the same request's status. What the sweep stored in between must survive the
// reconciler's write: the reconciler read the request before the cleanup began, the sweep stores its intent, result and record, and the
// reconciler then writes something of its own (a conflict on the resourceVersion it read).
func TestAReconcilerWriteKeepsWhatTheSweepStoredInBetween(t *testing.T) {
	h := newHarness(t, nil, nil)
	ctx := context.Background()
	copied := metav1.NewTime(h.clock().Add(-time.Hour))
	seed := h.get()
	seed.Status.CRM = &accessrequestv1alpha1.CRMStatus{Provider: "hubspot", CopiedAt: &copied, ContactBeforeCopy: accessrequestv1alpha1.CRMContactAbsent, NextAttemptAt: &copied}
	if err := h.kube.Status().Update(ctx, seed); err != nil {
		t.Fatal(err)
	}

	// The reconciler reads the request and observes it.
	cr := h.get()
	ex, err := h.c.Connect(ctx, cr)
	if err != nil {
		t.Fatal(err)
	}
	e := ex.(*external)
	if _, err := e.Observe(ctx, cr); err != nil {
		t.Fatal(err)
	}

	// The sweep stores its cleanup: the id, the intent, the result and the record (the request is cleaned up and recorded).
	at := metav1.NewTime(h.clock())
	sw := h.get()
	sw.Status.CRM.RetentionRequestID, sw.Status.CRM.RetentionIntentAt, sw.Status.CRM.CleanupStartedBy = "req-1", &at, accessrequestv1alpha1.CRMCleanupStartedByRetention
	sw.Status.CRM.RetentionDoneAt, sw.Status.CRM.RetentionResult, sw.Status.CRM.RetentionContactID = &at, accessrequestv1alpha1.CRMCleanupArchived, "42"
	sw.Status.CRM.RetentionRecordedAt = &at
	sw.Status.Audit = &accessrequestv1alpha1.AuditStatus{DecisionRecordedAt: &at}
	if err := h.kube.Status().Update(ctx, sw); err != nil {
		t.Fatal(err)
	}

	// The reconciler writes something of its own, from what it read.
	if err := e.persist(ctx, cr, func(st *accessrequestv1alpha1.AccessRequestStatus) {
		st.CRM.Failures = 3
		st.CRM.NextAttemptAt = nil // a cleared field is cleared, not kept
		st.Phase = accessrequestv1alpha1.PhaseApproved
	}); err != nil {
		t.Fatalf("persist: %v", err)
	}

	got := h.get().Status
	c := got.CRM
	if c == nil || c.Failures != 3 || c.NextAttemptAt != nil || got.Phase != accessrequestv1alpha1.PhaseApproved {
		t.Fatalf("what the reconciler wrote is stored: %+v, phase %q", c, got.Phase)
	}
	if c.RetentionRequestID != "req-1" || c.RetentionIntentAt == nil || c.RetentionDoneAt == nil || c.RetentionRecordedAt == nil ||
		c.RetentionResult != accessrequestv1alpha1.CRMCleanupArchived || c.RetentionContactID != "42" || c.CleanupStartedBy != accessrequestv1alpha1.CRMCleanupStartedByRetention {
		t.Fatalf("the sweep's cleanup was put back by the reconciler's write: %+v", c)
	}
	if got.Audit == nil || got.Audit.DecisionRecordedAt == nil {
		t.Fatal("the sweep's audit record of the decision was put back")
	}
	// The answer replaces what the pass holds: its next step sees the sweep's state.
	if cr.Status.CRM.RetentionDoneAt == nil {
		t.Fatal("after the write the pass holds the request as the apiserver does")
	}
}

// handoverHarness: a request with the CRM copy sent, then approved; its outcome write to the CRM is due after the settling time.
func handoverHarness(t *testing.T) *harness {
	t.Helper()
	h, _ := delHarness(t, newRequest("ada"), nil, eraseCfg("", ""), true)
	h.reconcile() // the copy
	if h.hs.Calls(hsForm) != 1 {
		t.Fatalf("precondition: one copy, got %d", h.hs.Calls(hsForm))
	}
	h.decide(accessrequestv1alpha1.DecisionApproved, true)
	h.reconcile() // provisioning; the outcome waits for the copy to settle
	if n := h.hs.Calls(hsContact); n != 0 {
		t.Fatalf("precondition: no outcome write yet, got %d", n)
	}
	return h
}

// Control: inside the window and with no cleanup begun the outcome is written.
func TestTheOutcomeIsWrittenBeforeTheCleanupHasBegun(t *testing.T) {
	h := handoverHarness(t)
	h.advance(copySettle + time.Second)
	h.reconcile()
	if n := h.hs.Calls(hsContact); n != 1 {
		t.Fatalf("the outcome update: want 1 call, got %d", n)
	}
}

// The sweep has begun the cleanup of the copy: the reconciler writes nothing to a contact the sweep is about to archive or erase, and
// creates none.
func TestNothingIsWrittenToTheCopyOnceTheCleanupHasBegun(t *testing.T) {
	for name, begin := range map[string]func(*accessrequestv1alpha1.CRMStatus){
		"the request id is stored":   func(c *accessrequestv1alpha1.CRMStatus) { c.RetentionRequestID = "req-1" },
		"the intent is stored":       func(c *accessrequestv1alpha1.CRMStatus) { c.RetentionIntentAt = &metav1.Time{Time: time.Now()} },
		"a failed attempt is backed": func(c *accessrequestv1alpha1.CRMStatus) { c.RetentionFailures = 1 },
		"the cleanup is done":        func(c *accessrequestv1alpha1.CRMStatus) { c.RetentionDoneAt = &metav1.Time{Time: time.Now()} },
		// The field alone, with none of the retention fields: every path that writes to the contact (the copy, the outcome update, the look, the
		// newsletter step) goes through the same check.
		"the contact is being made again": func(c *accessrequestv1alpha1.CRMStatus) { c.RecreatePhase = accessrequestv1alpha1.CRMRecreateErased },
	} {
		t.Run(name, func(t *testing.T) {
			h := handoverHarness(t)
			cr := h.get()
			begin(cr.Status.CRM)
			if err := h.kube.Status().Update(context.Background(), cr); err != nil {
				t.Fatal(err)
			}
			h.advance(copySettle + time.Second)
			h.reconcile()
			if h.hs.Calls(hsContact) != 0 || h.hs.Calls(hsForm) != 1 {
				t.Fatalf("a write reached the CRM after the cleanup began: %d outcome updates, %d form posts", h.hs.Calls(hsContact), h.hs.Calls(hsForm))
			}
			if f := h.get().Status.CRM.Failures; f != 0 {
				t.Fatalf("holding back is not a failure: failures %d", f)
			}
		})
	}
}

// Past the window the copy belongs to the cleanup, even before the sweep has reached the request.
func TestNothingIsWrittenToTheCopyPastTheRetentionWindow(t *testing.T) {
	h := handoverHarness(t)
	h.advance(retentionWindow + time.Hour)
	h.reconcile()
	if n := h.hs.Calls(hsContact); n != 0 {
		t.Fatalf("an outcome update reached the CRM past the retention window: %d", n)
	}
}

// The reconciler stops earlier than the window's end by the margin (twice the provider's longest write), so that a write sent just
// before it has ended before the cleanup, which begins at the window's end, can begin. Just before the margin it writes; inside it does
// not, says so in the CRMSynced condition, and counts no failure.
func TestTheWriteStopsOneMarginBeforeTheWindowEnds(t *testing.T) {
	margin := crmMargin(hubspot.NewProviderOn(&fakeGateway{}, hubspot.Config{}, ""))
	if margin != 2*hubspot.MaxCallsPerOperation*hubspot.CallTimeout {
		t.Fatalf("the margin is derived from the client: %s", margin)
	}
	for _, c := range []struct {
		name  string
		to    time.Duration // the time after the decision the write is attempted at
		wants int
	}{
		{"just before the margin", retentionWindow - margin - 2*time.Second, 1},
		{"inside the margin", retentionWindow - margin + 2*time.Second, 0},
		{"at the window's end", retentionWindow, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := handoverHarness(t)
			h.advance(c.to)
			h.reconcile()
			if n := h.hs.Calls(hsContact); n != c.wants {
				t.Fatalf("outcome updates: %d, want %d", n, c.wants)
			}
			cr := h.get()
			if c.wants == 0 {
				cond := cr.GetCondition(accessrequestv1alpha1.TypeCRMSynced)
				if cond.Reason != accessrequestv1alpha1.ReasonCRMHandedOver || !strings.Contains(cond.Message, "retention") {
					t.Fatalf("CRMSynced must say the copy is handed to the cleanup: %s %q", cond.Reason, cond.Message)
				}
				if cr.Status.CRM.Failures != 0 {
					t.Fatalf("holding back is not a failure: %d", cr.Status.CRM.Failures)
				}
			}
		})
	}
}

// The margin is longer than the longest a write can take: the client gives up at CallTimeout, the controller cancels the call at the
// provider's WriteTimeout, and the margin is twice that.
func TestTheMarginIsLongerThanTheLongestCall(t *testing.T) {
	p := hubspot.NewProviderOn(&fakeGateway{}, hubspot.Config{}, "")
	if crmMargin(p) <= p.WriteTimeout() || p.WriteTimeout() < hubspot.CallTimeout {
		t.Fatalf("margin %s, write timeout %s, client call %s", crmMargin(p), p.WriteTimeout(), hubspot.CallTimeout)
	}
}

// A copy that never got through before the margin: the reconciler stops (no further attempt, no failure counted) and the condition says
// the copy is handed over, not that it is being updated; the request is deleted at the window's end like every other.
func TestACopyThatNeverGotThroughIsHandedOverAndSaysSo(t *testing.T) {
	h, _ := delHarness(t, newRequest("ada"), nil, eraseCfg("", ""), true)
	h.hs.Force(hsForm, 503) // HubSpot never takes the copy
	h.reconcile()
	h.decide(accessrequestv1alpha1.DecisionApproved, true)
	h.reconcile()
	before := h.get().Status.CRM
	if before == nil || before.CopiedAt != nil || before.Failures == 0 {
		t.Fatalf("precondition: the copy failed, status %+v", before)
	}
	forms := h.hs.Calls(hsForm)
	h.advance(retentionWindow - crmMargin(h.c.crm) + time.Second)
	h.reconcile()
	cr := h.get()
	if got := h.hs.Calls(hsForm); got != forms {
		t.Fatalf("a copy was tried inside the margin: %d form posts, %d before", got, forms)
	}
	if cr.Status.CRM.Failures != before.Failures {
		t.Fatalf("holding back is not a failure: %d, was %d", cr.Status.CRM.Failures, before.Failures)
	}
	cond := cr.GetCondition(accessrequestv1alpha1.TypeCRMSynced)
	if cond.Status != metav1.ConditionFalse || cond.Reason != accessrequestv1alpha1.ReasonCRMHandedOver {
		t.Fatalf("CRMSynced must say that the copy is handed over: %s %s %q", cond.Status, cond.Reason, cond.Message)
	}
}

// A pass planned from an older object (the cache had not yet seen the write of the pass before) must not send the form again: the
// apiserver is read just before each CRM write, and a step it records as done is not repeated. No failure is counted, no audit
// write record is made, and it is not reported as a hand-over to the cleanup.
func TestAPassFromAnOlderObjectDoesNotSendTheCopyAgain(t *testing.T) {
	h := newHarness(t, nil, nil)
	ctx := context.Background()
	stale := h.get() // before the first pass: no look-up, no copy recorded
	h.reconcile()    // the look-up and the copy
	if h.hs.Calls(hsForm) != 1 {
		t.Fatalf("precondition: one form, got %d", h.hs.Calls(hsForm))
	}
	looks, recs := h.hs.Calls(hsLook), len(h.records())

	// The next pass reads the older object from the cache and plans the look-up and the copy again.
	ex, err := h.c.Connect(ctx, stale)
	if err != nil {
		t.Fatal(err)
	}
	e := ex.(*external)
	if _, err := e.Observe(ctx, stale); err != nil {
		t.Fatal(err)
	}
	if !e.plan.crm {
		t.Fatal("precondition: the older object plans a CRM write")
	}
	if err := e.Update(ctx, stale); err != nil {
		t.Fatal(err)
	}
	if n := h.hs.Calls(hsForm); n != 1 {
		t.Fatalf("the form was sent %d times", n)
	}
	if n := h.hs.Calls(hsLook); n != looks {
		t.Fatalf("the contact was looked up again: %d calls, %d before", n, looks)
	}
	if n := len(h.records()); n != recs {
		t.Fatalf("an audit record was made for a write that was not sent: %d records, %d before", n, recs)
	}
	if e.crmHeld != "" {
		t.Fatalf("a step that was already done is not a hand-over: %q", e.crmHeld)
	}
	if c := h.get().Status.CRM; c == nil || c.CopiedAt == nil || c.Failures != 0 {
		t.Fatalf("the stored copy record must be as the first pass left it: %+v", c)
	}
}

// A decision made while the copy is still settling: the pass that provisions the user ends with a requeue time, and following exactly
// the requeue times the runtime was given writes the outcome at the first pass after the settle time, not a poll later.
func TestADecisionInsideTheSettleTimeIsFollowedByAPassAtItsEndThatWrites(t *testing.T) {
	for _, tc := range []struct {
		name           string
		membershipLate bool
	}{{"the membership is a member at once", false}, {"the membership turns member in between", true}} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, nil, nil)
			start := h.clock()
			h.reconcile() // the look-up and the copy
			if h.hs.Calls(hsForm) != 1 {
				t.Fatalf("precondition: one form, got %d", h.hs.Calls(hsForm))
			}
			if tc.membershipLate {
				h.gmWaits("")
			}
			h.advance(5 * time.Second)
			h.decide(accessrequestv1alpha1.DecisionApproved, true)
			res := h.reconcile() // the user is created
			if tc.membershipLate {
				h.advance(3 * time.Second)
				h.gmBecomesMember()
				res = h.reconcile() // woken by the membership: the email
			}
			for i := 0; i < 20 && h.hs.Calls(hsContact) == 0; i++ {
				if res.RequeueAfter <= 0 || res.RequeueAfter > copySettle {
					t.Fatalf("pass %d: requeue after %s at %s after the copy; the next pass must be the one that ends the settle time", i, res.RequeueAfter, h.clock().Sub(start))
				}
				h.advance(res.RequeueAfter)
				res = h.reconcile()
			}
			if h.hs.Calls(hsContact) != 1 {
				t.Fatalf("no outcome update after following the requeue times, now %s after the copy", h.clock().Sub(start))
			}
			if d := h.clock().Sub(start); d > copySettle+3*time.Second {
				t.Fatalf("the outcome came %s after the copy, want within %s", d, copySettle+3*time.Second)
			}
		})
	}
}
