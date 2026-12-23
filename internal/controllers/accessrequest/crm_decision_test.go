package accessrequest

import (
	"net/http"
	"strings"
	"testing"
	"time"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm/hubspot"
)

// The two settings and the proof that the contact is ours: what the cleanup does follows the request's settled decision and the answer
// stored before the copy.
func TestHubSpotCleanupByDecisionAndProof(t *testing.T) {
	form := at0(2 * retentionWindow)
	ours := &hubspot.Contact{ID: "42", CreatedAt: form.Add(time.Second)}
	absent, present, none := accessrequestv1alpha1.CRMContactAbsent, accessrequestv1alpha1.CRMContactPresent, ""
	approved, rejected := accessrequestv1alpha1.DecisionApproved, accessrequestv1alpha1.DecisionRejected
	for _, c := range []struct {
		name                         string
		decision, before             string
		afterRejection, afterApprove string
		contact                      *hubspot.Contact
		subscribed                   bool
		wantCalls                    string
		wantBody                     string
	}{
		{"rejected, erase, new person", rejected, absent, hubspot.RemovalErase, hubspot.RemovalArchive, ours, false, "find,subscribed,erase", bodyCRMErased},
		{"rejected, archive, new person", rejected, absent, hubspot.RemovalArchive, hubspot.RemovalErase, ours, false, "find,subscribed,archive", bodyCRMArchived},
		{"rejected, keep, new person", rejected, absent, hubspot.RemovalKeep, hubspot.RemovalErase, ours, false, "find,clear", bodyCRMCleared},
		{"approved, erase, new person", approved, absent, hubspot.RemovalArchive, hubspot.RemovalErase, ours, false, "find,subscribed,erase", bodyCRMErased},
		{"approved, archive, new person", approved, absent, hubspot.RemovalErase, hubspot.RemovalArchive, ours, false, "find,subscribed,archive", bodyCRMArchived},
		{"approved, keep: fields cleared, contact there", approved, absent, hubspot.RemovalErase, hubspot.RemovalKeep, ours, false, "find,clear", bodyCRMCleared},
		{"rejected, erase, person there before, its createdate old", rejected, present, hubspot.RemovalErase, hubspot.RemovalErase, &hubspot.Contact{ID: "42", CreatedAt: form.Add(-time.Hour)}, false, "find,clear", bodyCRMCleared},
		{"rejected, erase, person there before, HubSpot's clock ahead (createdate looks new)", rejected, present, hubspot.RemovalErase, hubspot.RemovalErase, ours, false, "find,clear", bodyCRMCleared},
		{"rejected, archive, person there before, HubSpot's clock ahead", rejected, present, hubspot.RemovalArchive, hubspot.RemovalArchive, ours, false, "find,clear", bodyCRMCleared},
		{"approved, erase, person there before, HubSpot's clock ahead", approved, present, hubspot.RemovalErase, hubspot.RemovalErase, ours, false, "find,clear", bodyCRMCleared},
		{"rejected, erase, copy sent before the answer was stored: kept", rejected, none, hubspot.RemovalErase, hubspot.RemovalErase, ours, false, "find,clear", bodyCRMCleared},
		{"rejected, archive, copy sent before the answer was stored: the date rule as before", rejected, none, hubspot.RemovalArchive, hubspot.RemovalArchive, ours, false, "find,subscribed,archive", bodyCRMArchived},
		{"rejected, erase, subscriber", rejected, absent, hubspot.RemovalErase, hubspot.RemovalErase, ours, true, "find,subscribed,clear", bodyCRMCleared},
		{"approved, erase, subscriber", approved, absent, hubspot.RemovalErase, hubspot.RemovalErase, ours, true, "find,subscribed,clear", bodyCRMCleared},
	} {
		t.Run(c.name, func(t *testing.T) {
			gw := &fakeGateway{contact: c.contact, subscribed: c.subscribed}
			eg := &eraseGateway{fakeGateway: gw}
			h := hsRetHarnessFor(t, c.decision, c.before, gw, form, true)
			h.ret.c.crm = hubspot.NewProviderOn(eg, hubspot.Config{NewsletterSubscriptionTypeID: 7, AfterRejection: c.afterRejection, AfterApproval: c.afterApprove}, tokenPath(t))
			h.sweep()
			h.mustBeDeleted("old")
			if got := gw.kinds(); got != c.wantCalls {
				t.Fatalf("calls = %s, want %s", got, c.wantCalls)
			}
			if body := h.sink.result(auditActionCRMCleanup).Message; body != c.wantBody {
				t.Fatalf("body = %q, want %q", body, c.wantBody)
			}
			if c.wantBody == bodyCRMCleared {
				for _, p := range hubspot.ClearedProperties {
					if v, ok := gw.updated[p]; !ok || v != "" {
						t.Fatalf("property %s not cleared: %v", p, gw.updated)
					}
				}
			}
		})
	}
}

// The look-up is made before the copy and its answer is stored with the request, before the form is sent.
func TestCopyIsPrecededByTheLookUpAndStoresItsAnswer(t *testing.T) {
	for _, present := range []bool{false, true} {
		h := newHarness(t, nil, nil)
		h.hs.SetLookPresent(present)
		h.reconcile()
		want := accessrequestv1alpha1.CRMContactAbsent
		if present {
			want = accessrequestv1alpha1.CRMContactPresent
		}
		st := h.get().Status.CRM
		if st == nil || st.ContactBeforeCopy != want || st.CopiedAt == nil || st.CopyAttemptedAt == nil || st.CopyAttemptedAt.After(st.CopiedAt.Time) || h.hs.Calls(hsLook) != 1 || h.hs.Calls(hsForm) != 1 {
			t.Fatalf("present=%v: status %+v, look-ups %d, forms %d", present, st, h.hs.Calls(hsLook), h.hs.Calls(hsForm))
		}
	}
}

// A look-up that fails sends no copy yet and never blocks the request; the copy follows when the look-up works.
func TestFailedLookUpHoldsTheCopyOnly(t *testing.T) {
	h := newHarness(t, nil, nil)
	h.hs.Force(hsLook, http.StatusServiceUnavailable)
	h.reconcile()
	cr := h.get()
	st := cr.Status.CRM
	if st == nil || st.ContactBeforeCopy != "" || st.CopiedAt != nil || st.CopyAttemptedAt != nil || st.Failures != 1 || st.NextAttemptAt == nil || h.hs.Calls(hsForm) != 0 {
		t.Fatalf("status %+v, forms %d: the copy must wait for the look-up", st, h.hs.Calls(hsForm))
	}
	if c := cr.GetCondition(accessrequestv1alpha1.TypeCRMSynced); c.Reason != accessrequestv1alpha1.ReasonCRMFailed || strings.Contains(c.Message, hubspotToken) {
		t.Fatalf("want CRMSynced False Failed without the token, got %s %q", c.Reason, c.Message)
	}
	h.hs.Force(hsLook, 0)
	h.advance(10 * time.Minute)
	h.reconcile()
	if st := h.get().Status.CRM; st.ContactBeforeCopy != accessrequestv1alpha1.CRMContactAbsent || st.CopiedAt == nil || st.Failures != 0 || h.hs.Calls(hsForm) != 1 {
		t.Fatalf("status %+v, forms %d", st, h.hs.Calls(hsForm))
	}
}

// A copy repeated after an interruption keeps the first answer: a contact the first copy created is not mistaken for an old one.
func TestRepeatedCopyKeepsTheFirstAnswer(t *testing.T) {
	h := newHarness(t, nil, nil)
	h.hs.Force(hsForm, http.StatusServiceUnavailable)
	h.reconcile()
	first := h.get().Status.CRM.CopyAttemptedAt
	if st := h.get().Status.CRM; st.ContactBeforeCopy != accessrequestv1alpha1.CRMContactAbsent || st.CopiedAt != nil || first == nil {
		t.Fatalf("status %+v: the attempt time must be stored before the form is sent", st)
	}
	// The first copy may have created the contact before the answer was lost: a look-up now would find it.
	h.hs.SetLookPresent(true)
	h.hs.Force(hsForm, 0)
	h.advance(10 * time.Minute)
	h.reconcile()
	st := h.get().Status.CRM
	if st.ContactBeforeCopy != accessrequestv1alpha1.CRMContactAbsent || st.CopiedAt == nil || h.hs.Calls(hsLook) != 1 || !st.CopyAttemptedAt.Equal(first) {
		t.Fatalf("the first answer must stand, with no second look-up: %+v, look-ups %d", st, h.hs.Calls(hsLook))
	}
}

// A request that did not come from the portal sends no copy and asks nothing.
func TestNoLookUpWithoutACopy(t *testing.T) {
	cr := newRequest("ada")
	cr.Spec.Source = accessrequestv1alpha1.SourceAgentiko
	cr.Spec.HubSpotContactID = "98765"
	h := newHarness(t, cr, nil)
	h.reconcile()
	if h.hs.Calls(hsLook) != 0 || h.hs.Calls(hsForm) != 0 {
		t.Fatalf("look-ups %d, forms %d", h.hs.Calls(hsLook), h.hs.Calls(hsForm))
	}
}
