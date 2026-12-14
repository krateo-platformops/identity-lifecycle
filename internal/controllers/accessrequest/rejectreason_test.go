package accessrequest

import (
	"context"
	"strings"
	"testing"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/option"
)

func withRejection(notify, includeReason bool) harnessOpt {
	return func(o *option.AccessRequestOptions) {
		o.Rejection = option.RejectionOptions{Notify: notify, IncludeReason: includeReason}
	}
}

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

func rejectionMailHarness(t *testing.T, notify, include bool) (*harness, *fakeSender) {
	t.Helper()
	h := newHarness(t, nil, nil, withoutHubSpot, withRejection(notify, include))
	fs := &fakeSender{}
	h.c.mailer = fs
	return h, fs
}

func TestRejectionEmailIsOffByDefault(t *testing.T) {
	h, fs := rejectionMailHarness(t, false, true) // includeReason alone sends nothing
	h.reconcile()
	h.reject("a reason")
	h.reconcile()
	h.reconcile()
	if n := len(fs.all()); n != 0 {
		t.Fatalf("notify is off: %d email(s) sent", n)
	}
}

func TestRejectionEmailWithoutTheReasonByDefault(t *testing.T) {
	h, fs := rejectionMailHarness(t, true, false)
	h.reconcile()
	h.reject("a private note")
	h.reconcile()
	got := fs.all()
	if len(got) != 1 || got[0].to != "ada@example.com" || !strings.Contains(got[0].subject, "not approved") {
		t.Fatalf("want one rejection email to the requester, got %+v", got)
	}
	if strings.Contains(got[0].body, "a private note") || strings.Contains(got[0].full.HTML, "a private note") {
		t.Fatal("includeReason is off: the reason must not be in the email")
	}
	if h.get().Status.RejectionNotifiedAt == nil {
		t.Fatal("the send is recorded")
	}
	// Once: later reconciles, and a repeat of the same decision, send nothing.
	h.reconcile()
	h.reconcile()
	if n := len(fs.all()); n != 1 {
		t.Fatalf("want exactly one email, got %d", n)
	}
}

func TestRejectionEmailIncludesTheReasonAsText(t *testing.T) {
	h, fs := rejectionMailHarness(t, true, true)
	h.reconcile()
	reason := `<script>alert(1)</script> & "quoted" <b>bold</b>`
	h.reject(reason)
	h.reconcile()
	got := fs.all()
	if len(got) != 1 {
		t.Fatalf("want one email, got %d", len(got))
	}
	if !strings.Contains(got[0].body, reason) {
		t.Fatalf("the text part carries the reason verbatim:\n%s", got[0].body)
	}
	html := got[0].full.HTML
	for _, raw := range []string{"<script>", "<b>bold</b>"} {
		if strings.Contains(html, raw) {
			t.Fatalf("the reason reached the HTML unescaped (%s):\n%s", raw, html)
		}
	}
	if !strings.Contains(html, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Fatalf("the HTML carries the reason as escaped text:\n%s", html)
	}
}

func TestRejectionEmailWithIncludeButNoReason(t *testing.T) {
	h, fs := rejectionMailHarness(t, true, true)
	h.reconcile()
	h.reject("")
	h.reconcile()
	got := fs.all()
	if len(got) != 1 || strings.Contains(got[0].body, "Reason") {
		t.Fatalf("one email and no empty Reason line, got %+v", got)
	}
}

func TestRejectionEmailFailureIsRetriedAndSentOnce(t *testing.T) {
	h, fs := rejectionMailHarness(t, true, false)
	h.reconcile()
	fs.fail = true
	h.reject("")
	if _, err := h.reconcileErr(); err == nil {
		t.Fatal("a failed send is an error: the runtime retries with backoff")
	}
	if h.get().Status.RejectionNotifiedAt != nil {
		t.Fatal("a failed send releases its claim")
	}
	fs.fail = false
	h.reconcile()
	h.reconcile()
	if n := len(fs.all()); n != 1 {
		t.Fatalf("want one email after the retry, got %d", n)
	}
}

func TestApprovalAndPendingSendNoRejectionEmail(t *testing.T) {
	h, fs := rejectionMailHarness(t, true, true)
	h.reconcile()
	h.reconcile()
	h.decide(accessrequestv1alpha1.DecisionApproved, true)
	h.reconcile()
	h.reconcile()
	if n := len(fs.all()); n != 0 {
		t.Fatalf("%d rejection email(s) for a request that was not rejected", n)
	}
}
