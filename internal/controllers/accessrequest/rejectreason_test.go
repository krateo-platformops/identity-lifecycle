package accessrequest

import (
	"context"
	"testing"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
)

// reject sets decision Rejected with the reason, stamped as the decided-by
// policy does.
func (h *harness) reject(reason string) {
	h.t.Helper()
	cr := h.get()
	cr.Spec.Decision = accessrequestv1alpha1.DecisionRejected
	cr.Spec.RejectReason = reason
	cr.SetAnnotations(map[string]string{
		accessrequestv1alpha1.AnnotationDecidedBy:    testAdmin,
		accessrequestv1alpha1.AnnotationDecidedValue: accessrequestv1alpha1.DecisionRejected,
	})
	if err := h.kube.Update(context.Background(), cr); err != nil {
		h.t.Fatal(err)
	}
}

func TestRejectReasonIsCopiedToStatus(t *testing.T) {
	h := newHarness(t, nil, nil, withoutHubSpot)
	h.reconcile()
	h.reject("outside the supported regions")
	h.reconcile()
	if got := h.get().Status.RejectReason; got != "outside the supported regions" {
		t.Fatalf("status.rejectReason = %q", got)
	}

	// Negative control: a rejection without a reason shows none.
	h = newHarness(t, nil, nil, withoutHubSpot)
	h.reconcile()
	h.reject("")
	h.reconcile()
	if got := h.get().Status.RejectReason; got != "" {
		t.Fatalf("status.rejectReason = %q, want empty", got)
	}
}

// The reason is shown only where the rejection is: a request approved after
// a rejection loses it, and a reason on an unstamped decision is not copied.
func TestRejectReasonIsOnlyShownWithItsRejection(t *testing.T) {
	h := newHarness(t, nil, nil, withoutHubSpot)
	h.reconcile()
	h.reject("not now")
	h.reconcile()
	if h.get().Status.RejectReason != "not now" {
		t.Fatal("precondition: the reason is shown")
	}
	cr := h.get()
	cr.Spec.Decision, cr.Spec.RejectReason = accessrequestv1alpha1.DecisionApproved, "" // the policy requires it cleared
	cr.Annotations[accessrequestv1alpha1.AnnotationDecidedValue] = accessrequestv1alpha1.DecisionApproved
	if err := h.kube.Update(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	h.reconcile()
	if got := h.get().Status.RejectReason; got != "" {
		t.Fatalf("an approved request shows reason %q", got)
	}

	// A rejection that is not attributed is not acted on, reason included.
	h = newHarness(t, nil, nil, withoutHubSpot)
	h.reconcile()
	cr = h.get()
	cr.Spec.Decision, cr.Spec.RejectReason = accessrequestv1alpha1.DecisionRejected, "sneaked in"
	if err := h.kube.Update(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	h.reconcile()
	if got := h.get().Status.RejectReason; got != "" {
		t.Fatalf("an unattributed rejection shows reason %q", got)
	}
}
