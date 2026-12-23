package accessrequest

import (
	"context"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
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
