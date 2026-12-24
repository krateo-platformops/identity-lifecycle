package accessrequest

import (
	"context"
	"testing"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
)

const otherNotice = "2026-01-01T00:00:00Z"

// replaceRequestBeforeUpdate deletes the request and makes another one of its name right before the n-th write of a request (from 1).
// The new one carries the time of a notice of its own when stamped.
func (h *subHarness) replaceRequestBeforeUpdate(n int, stamped bool) {
	h.r.kube = interceptor.NewClient(h.kube.(client.WithWatch), interceptor.Funcs{
		Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			if _, ok := obj.(*accessrequestv1alpha1.AccessRequest); ok {
				if n--; n == 0 {
					h.replaceRequest(stamped)
				}
			}
			return c.Update(ctx, obj, opts...)
		},
	})
}

func (h *subHarness) replaceRequest(stamped bool) {
	h.t.Helper()
	next := existingRequest(accessrequestv1alpha1.PhasePending, accessrequestv1alpha1.DecisionPending)
	next.UID = "second"
	if stamped {
		next.Annotations = map[string]string{accessrequestv1alpha1.AnnotationRepeatNotice: otherNotice}
	}
	if err := h.kube.Delete(context.Background(), existingRequest("", "")); err != nil {
		h.t.Fatal(err)
	}
	if err := h.kube.Create(context.Background(), next); err != nil {
		h.t.Fatal(err)
	}
}

func approvedFirst() *accessrequestv1alpha1.AccessRequest {
	ar := existingRequest(accessrequestv1alpha1.PhaseOnboarded, accessrequestv1alpha1.DecisionApproved)
	ar.UID = "first"
	return ar
}

// A notice about one request is neither recorded on the next one of its name nor sent; the next pass decides about that one.
func TestANoticeIsNotRecordedOnTheNextRequestOfTheName(t *testing.T) {
	h := newSubHarness(t, approvedFirst())
	h.replaceRequestBeforeUpdate(1, false)
	if _, err := h.reconcile(); err == nil {
		t.Error("the pass ends with an error, so that the request that is there now is looked at")
	}
	if got := h.mail.all(); len(got) != 0 {
		t.Fatalf("a mail about the request that is gone: %q", got[0].subject)
	}
	if ar, ok := h.request(); !ok || ar.UID != "second" || ar.Annotations[accessrequestv1alpha1.AnnotationRepeatNotice] != "" {
		t.Fatalf("the next request was written to: %v %v", ar.UID, ar.Annotations)
	}
	h.mustReconcile()
	if got := h.mail.all(); len(got) != 1 || got[0].subject != "Your Krateo request is already being reviewed" {
		t.Fatalf("want one mail about the request that is there now, got %+v", got)
	}
}

// A mail that failed releases the window of its own request only.
func TestAFailedNoticeLeavesTheWindowOfTheNextRequest(t *testing.T) {
	h := newSubHarness(t, approvedFirst())
	h.mail.fail = true
	h.r.reader = interceptor.NewClient(h.kube.(client.WithWatch), interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if _, ok := obj.(*accessrequestv1alpha1.AccessRequest); ok && h.mail.triesSoFar() == 1 {
				if ar, _ := h.request(); ar.UID != "second" {
					h.replaceRequest(true)
				}
			}
			return c.Get(ctx, key, obj, opts...)
		},
	})
	if _, err := h.reconcile(); err == nil {
		t.Fatal("a failed send fails the pass")
	}
	if ar, ok := h.request(); !ok || ar.UID != "second" || ar.Annotations[accessrequestv1alpha1.AnnotationRepeatNotice] != otherNotice {
		t.Fatalf("the window of the next request was released: %v %v", ar.UID, ar.Annotations)
	}
}
