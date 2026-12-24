package accessrequest

import (
	"context"
	"testing"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/client"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm/hubspot"
)

// The CRM copy is switched on later. Requests that came in from the portal while it was off, in every state a request can be in, are looked
// at the first pass after the switch: each is looked up first (the answer is stored before the copy), then copied exactly once, and
// followed by its outcome. A request whose period is over or whose retention cleanup has begun is not copied, and says so. With the copy
// still off nothing is stored and nothing is sent.

// decideKey is decide for a request other than the harness's own.
func (h *harness) decideKey(key client.ObjectKey, decision string) {
	h.t.Helper()
	cr := h.getKey(key)
	cr.Spec.Decision = decision
	ann := cr.GetAnnotations()
	if ann == nil {
		ann = map[string]string{}
	}
	ann[accessrequestv1alpha1.AnnotationDecidedBy] = testAdmin
	ann[accessrequestv1alpha1.AnnotationDecidedValue] = decision
	cr.SetAnnotations(ann)
	if err := h.kube.Update(context.Background(), cr); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) reconcileAll(keys []client.ObjectKey) {
	h.t.Helper()
	for _, k := range keys {
		if _, err := h.reconcileKey(k); err != nil {
			h.t.Fatalf("reconcile %s: %v", k.Name, err)
		}
	}
}

func (h *harness) hsTotal() int {
	return h.hs.Calls(hsForm) + h.hs.Calls(hsLook) + h.hs.Calls(hsContact) + h.hs.Calls(hsStatus) + h.hs.Calls(hsSubscribe)
}

func TestTheCopySwitchedOnLaterCopiesWhatIsStillInItsPeriodExactlyOnce(t *testing.T) {
	for _, before := range []string{accessrequestv1alpha1.CRMContactAbsent, accessrequestv1alpha1.CRMContactPresent} {
		t.Run("the contact is "+before, func(t *testing.T) {
			h, _ := delHarness(t, newRequest("ada"), nil, eraseCfg("", ""), true, withoutCRM)
			h.hs.lookPresent = before == accessrequestv1alpha1.CRMContactPresent
			ctx := context.Background()
			past := secondRequest("ar-past", "past@example.com", "user-past")
			begun := secondRequest("ar-begun", "begun@example.com", "user-begun")
			appr := secondRequest("ar-appr", "appr@example.com", "user-appr")
			rej := secondRequest("ar-rej", "rej@example.com", "user-rej")
			for _, o := range []client.Object{past, begun, appr, rej} {
				if err := h.kube.Create(ctx, o); err != nil {
					t.Fatal(err)
				}
			}
			undecided := h.key
			kPast, kBegun, kAppr, kRej := client.ObjectKeyFromObject(past), client.ObjectKeyFromObject(begun), client.ObjectKeyFromObject(appr), client.ObjectKeyFromObject(rej)
			all := []client.ObjectKey{undecided, kPast, kBegun, kAppr, kRej}

			// With the copy off: the one whose period will be over is decided first and the clock then goes past its window; the others
			// are decided inside their period.
			h.reconcileAll(all)
			h.decideKey(kPast, accessrequestv1alpha1.DecisionApproved)
			h.reconcileAll([]client.ObjectKey{kPast})
			h.reconcileAll([]client.ObjectKey{kPast})
			h.advance(retentionWindow + time.Hour)
			h.decideKey(kBegun, accessrequestv1alpha1.DecisionApproved)
			h.decideKey(kAppr, accessrequestv1alpha1.DecisionApproved)
			h.decideKey(kRej, accessrequestv1alpha1.DecisionRejected)
			h.reconcileAll(all)
			h.reconcileAll(all)
			// A cleanup that had begun before (the copy was on once, and was switched off): it holds no copy and a cleanup's marks.
			b := h.getKey(kBegun)
			at := b.CreationTimestamp
			at.Time = h.clock()
			b.Status.CRM = &accessrequestv1alpha1.CRMStatus{Provider: "hubspot", RetentionRequestID: "req-1", RetentionIntentAt: &at, CleanupStartedBy: accessrequestv1alpha1.CRMCleanupStartedByRetention}
			if err := h.kube.Status().Update(ctx, b); err != nil {
				t.Fatal(err)
			}

			// Control: the copy is still off. Nothing is stored for the four that have no cleanup, nothing reaches the stand-in.
			h.reconcileAll(all)
			h.reconcileAll(all)
			if n := h.hsTotal(); n != 0 {
				t.Fatalf("with the copy off the stand-in got %d calls", n)
			}
			for _, k := range []client.ObjectKey{undecided, kPast, kAppr, kRej} {
				if st := h.getKey(k).Status.CRM; st != nil {
					t.Fatalf("%s: status.crm must stay empty with the copy off: %+v", k.Name, st)
				}
			}

			// Switched on.
			h.c.crm = hubspot.NewProvider(hubspot.Config{
				PortalID: "146", FormGUID: "form-guid", FormsBaseURL: h.hs.srv.URL, APIBaseURL: h.hs.srv.URL,
				ProcessingConsentText:        "I agree to the processing of my data.",
				NewsletterSubscriptionTypeID: 42, NewsletterConsentText: "Send me news.",
			}, h.hsTokenFile)
			copied := []client.ObjectKey{undecided, kAppr, kRej}
			notCopied := []client.ObjectKey{kPast, kBegun}
			check := func(when string, wantOutcomes int) {
				t.Helper()
				if n := h.hs.Calls(hsForm); n != len(copied) {
					t.Fatalf("%s: %d form submissions, want exactly one for each of the %d requests", when, n, len(copied))
				}
				if n := h.hs.Calls(hsLook); n < len(copied) {
					t.Fatalf("%s: %d look-ups, want one for each request before its copy", when, n)
				}
				for _, k := range copied {
					st := h.getKey(k).Status.CRM
					if st == nil || st.CopiedAt == nil || st.CopyAttemptedAt == nil || st.ContactBeforeCopy != before {
						t.Fatalf("%s: %s: want a copy stored with contactBeforeCopy %q, got %+v", when, k.Name, before, st)
					}
				}
				for _, k := range notCopied {
					st := h.getKey(k).Status.CRM
					if st != nil && (st.CopiedAt != nil || st.CopyAttemptedAt != nil || st.ContactBeforeCopy != "") {
						t.Fatalf("%s: %s: a request past its period or in its cleanup must not be copied: %+v", when, k.Name, st)
					}
				}
				if n := h.hs.Calls(hsContact); wantOutcomes >= 0 && n != wantOutcomes {
					t.Fatalf("%s: %d outcome updates, want %d", when, n, wantOutcomes)
				}
			}
			// The first pass: the look, then the copy (two writes at most per pass); the outcome waits for the copy to settle.
			h.reconcileAll(all)
			check("first pass", 0)
			if c := h.getKey(kPast).GetCondition(accessrequestv1alpha1.TypeCRMSynced); c.Reason != accessrequestv1alpha1.ReasonCRMHandedOver {
				t.Fatalf("a request past its period says it is handed over to the cleanup, got %s %q", c.Reason, c.Message)
			}
			// Again and again: nothing is sent a second time.
			h.reconcileAll(all)
			h.reconcileAll(all)
			check("third pass", 0)
			h.advance(copySettle + time.Second)
			h.reconcileAll(all)
			if before == accessrequestv1alpha1.CRMContactAbsent {
				check("after the settling time", 2) // the approved and the refused one: access written
			} else {
				check("after the settling time", -1)
			}
			h.reconcileAll(all)
			h.reconcileAll(all)
			if before == accessrequestv1alpha1.CRMContactAbsent {
				check("after more passes", 2)
			} else {
				check("after more passes", -1)
			}
		})
	}
}
