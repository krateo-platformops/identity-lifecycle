package accessrequest

import (
	"context"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm/hubspot"
	"github.com/krateo-platformops/identity-lifecycle/internal/consent"
)

// The newsletter tick of a NOTICE is a step of its own, after the copy: a read of the status, then a write only when nothing is
// subscribed or unsubscribed.

// noticeHarness is a harness with a request whose first tick was a notice, the newsletter ticked or not, and the copy sent.
func noticeHarness(t *testing.T, tick bool) *harness {
	t.Helper()
	cat := consentCatalog()
	cat.Processing.Kind = consent.KindNotice
	cr := newRequest("ada")
	cr.Spec.ConsentNewsletter = tick
	cr.Spec.Consent = consentRecord(cat, tick)
	h := newHarness(t, cr, nil, withCatalog(cat))
	h.reconcile() // the look-up and the copy
	if h.hs.Calls(hsForm) != 1 {
		t.Fatalf("precondition: one copy, got %d", h.hs.Calls(hsForm))
	}
	return h
}

func TestNewsletterTickOfANoticeIsSetAfterTheCopy(t *testing.T) {
	h := noticeHarness(t, true)
	// The copy settles first: nothing yet.
	h.advance(copySettle - 5*time.Second)
	h.reconcile()
	if h.hs.Calls(hsStatus) != 0 || h.hs.Calls(hsSubscribe) != 0 {
		t.Fatalf("the step ran before the copy had settled: %d reads, %d writes", h.hs.Calls(hsStatus), h.hs.Calls(hsSubscribe))
	}
	h.advance(10 * time.Second)
	h.reconcile()
	if h.hs.Calls(hsStatus) != 1 || h.hs.Calls(hsSubscribe) != 1 {
		t.Fatalf("one read and one write: %d reads, %d writes", h.hs.Calls(hsStatus), h.hs.Calls(hsSubscribe))
	}
	body := string(h.hs.Body(hsSubscribe))
	for _, want := range []string{`"statusState":"SUBSCRIBED"`, `"legalBasis":"CONSENT_WITH_NOTICE"`, `"legalBasisExplanation":"EXAMPLE newsletter text"`, `"subscriptionId":42`, `"channel":"EMAIL"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("the write lacks %s: %s", want, body)
		}
	}
	if strings.Contains(string(h.hs.Body(hsForm)), "EXAMPLE newsletter text") || strings.Contains(string(h.hs.Body(hsForm)), "legalConsentOptions") {
		t.Fatalf("the form carries the newsletter: %s", h.hs.Body(hsForm))
	}
	cr := h.get()
	st := cr.Status.CRM
	if st.NewsletterResult != accessrequestv1alpha1.CRMNewsletterSet || st.NewsletterAt == nil || st.NewsletterFailures != 0 || st.NewsletterNextAttemptAt != nil || st.Failures != 0 {
		t.Fatalf("status %+v", st)
	}
	if c := cr.GetCondition(accessrequestv1alpha1.TypeCRMSynced); c.Status != metav1.ConditionTrue {
		t.Fatalf("condition %+v", c)
	}
	// Done is done: no read and no write at any later pass.
	for i := 0; i < 3; i++ {
		h.advance(10 * time.Minute)
		h.reconcile()
	}
	if h.hs.Calls(hsStatus) != 1 || h.hs.Calls(hsSubscribe) != 1 {
		t.Fatalf("a later pass called HubSpot again: %d reads, %d writes", h.hs.Calls(hsStatus), h.hs.Calls(hsSubscribe))
	}
	// The write has a record of its own body, and no record carries a text or an address.
	found := 0
	for _, r := range h.records() {
		b := r.Body().AsString()
		if b == bodyNewsletterSet {
			found++
		}
		if strings.Contains(b, "EXAMPLE") || strings.Contains(b, "example.com") {
			t.Fatalf("a record carries a text or an address: %q", b)
		}
	}
	if found != 1 {
		t.Fatalf("%d records of the write, want 1", found)
	}
}

func TestNoNewsletterTickMakesNoCall(t *testing.T) {
	h := noticeHarness(t, false)
	h.advance(copySettle + time.Second)
	h.reconcile()
	h.advance(time.Hour)
	h.reconcile()
	if h.hs.Calls(hsStatus) != 0 || h.hs.Calls(hsSubscribe) != 0 || h.get().Status.CRM.NewsletterResult != "" {
		t.Fatalf("%d reads, %d writes, result %q", h.hs.Calls(hsStatus), h.hs.Calls(hsSubscribe), h.get().Status.CRM.NewsletterResult)
	}
}

func TestAConsentKeepsTheNewsletterInTheForm(t *testing.T) {
	cat := consentCatalog() // kind consent
	cr := newRequest("ada")
	cr.Spec.Consent = consentRecord(cat, true)
	h := newHarness(t, cr, nil, withCatalog(cat))
	h.reconcile()
	h.advance(copySettle + time.Second)
	h.reconcile()
	if h.hs.Calls(hsStatus) != 0 || h.hs.Calls(hsSubscribe) != 0 || !strings.Contains(string(h.hs.Body(hsForm)), "EXAMPLE newsletter text") {
		t.Fatalf("%d reads, %d writes, form %s", h.hs.Calls(hsStatus), h.hs.Calls(hsSubscribe), h.hs.Body(hsForm))
	}
}

// Every status the read can name.
func TestNewsletterStepByStatus(t *testing.T) {
	for _, c := range []struct {
		status, result string
		writes         int
	}{
		{"SUBSCRIBED", accessrequestv1alpha1.CRMNewsletterAlready, 0},
		{"NO_ENTRY", accessrequestv1alpha1.CRMNewsletterSet, 1},
		{"NOT_SPECIFIED", accessrequestv1alpha1.CRMNewsletterSet, 1},
		{"UNSUBSCRIBED", accessrequestv1alpha1.CRMNewsletterLeftAlone, 0},
	} {
		t.Run(c.status, func(t *testing.T) {
			h := noticeHarness(t, true)
			h.hs.SetSubStatus(c.status)
			h.advance(copySettle + time.Second)
			h.reconcile()
			st := h.get().Status.CRM
			if st.NewsletterResult != c.result || st.NewsletterAt == nil || h.hs.Calls(hsSubscribe) != c.writes {
				t.Fatalf("result %q, %d writes, status %+v", st.NewsletterResult, h.hs.Calls(hsSubscribe), st)
			}
			if c.status == "UNSUBSCRIBED" && h.hs.SubStatus() != "UNSUBSCRIBED" {
				t.Fatal("an unsubscribed person was subscribed again")
			}
		})
	}
}

// A read that is not clear, or fails: nothing is written, the step is counted apart and tried again later.
func TestNewsletterStepWithAnUnclearReadWritesNothing(t *testing.T) {
	h := noticeHarness(t, true)
	h.hs.Force(hsStatus, http.StatusInternalServerError)
	h.advance(copySettle + time.Second)
	h.reconcile()
	st := h.get().Status.CRM
	if h.hs.Calls(hsSubscribe) != 0 || st.NewsletterFailures != 1 || st.NewsletterNextAttemptAt == nil || st.Failures != 0 || st.NextAttemptAt != nil && st.NextAttemptAt.After(h.clock().Add(time.Hour)) {
		t.Fatalf("status %+v", st)
	}
	// Not before the back-off, then again; the answer is clear now.
	h.advance(10 * time.Second)
	h.reconcile()
	if h.hs.Calls(hsStatus) != 1 {
		t.Fatalf("a retry before the back-off: %d reads", h.hs.Calls(hsStatus))
	}
	h.hs.Force(hsStatus, 0)
	h.advance(crmBackoffBase)
	h.reconcile()
	if got := h.get().Status.CRM; got.NewsletterResult != accessrequestv1alpha1.CRMNewsletterSet || got.NewsletterFailures != 0 || got.NewsletterNextAttemptAt != nil || h.hs.Calls(hsSubscribe) != 1 {
		t.Fatalf("status %+v, %d writes", got, h.hs.Calls(hsSubscribe))
	}
}

// A 403 names the missing right in the condition, never the server's words, and never holds up the other writes (the outcome update).
func TestNewsletterStepRefusedByTheTokenSaysWhichRight(t *testing.T) {
	h := noticeHarness(t, true)
	h.hs.Force(hsSubscribe, http.StatusForbidden)
	h.advance(copySettle + time.Second)
	h.reconcile()
	cr := h.get()
	c := cr.GetCondition(accessrequestv1alpha1.TypeCRMSynced)
	st := cr.Status.CRM
	if c.Status != metav1.ConditionFalse || !strings.Contains(c.Message, "communication_preferences.write") || strings.Contains(c.Message, "403") || strings.Contains(c.Message, "Forbidden") {
		t.Fatalf("condition %+v", c)
	}
	if st.NewsletterFailures != 1 || st.Failures != 0 || st.NewsletterResult != "" || h.hs.Calls(hsSubscribe) != 1 {
		t.Fatalf("status %+v, %d writes", st, h.hs.Calls(hsSubscribe))
	}
	// The outcome update is not held up by it.
	h.decide(accessrequestv1alpha1.DecisionApproved, true)
	h.reconcile()
	h.advance(time.Second)
	h.reconcile()
	if h.hs.Calls(hsContact) != 1 || h.get().Status.CRM.Access != accessrequestv1alpha1.CRMAccessApproved {
		t.Fatalf("the outcome update was held up: %d calls, status %+v", h.hs.Calls(hsContact), h.get().Status.CRM)
	}
	if c := h.get().GetCondition(accessrequestv1alpha1.TypeCRMSynced); !strings.Contains(c.Message, "communication_preferences.write") {
		t.Fatalf("the outcome write put its own condition over the newsletter's: %+v", c)
	}
	// The condition is left alone between two attempts: passes in between change nothing.
	before := h.get().Status
	h.advance(5 * time.Second)
	h.reconcile()
	if got := h.get().Status; !reflect.DeepEqual(got, before) {
		t.Fatalf("a pass between two attempts changed the status:\nbefore %+v\nafter  %+v", before.CRM, got.CRM)
	}
	// The right is granted: the next attempt makes the step.
	h.hs.Force(hsSubscribe, 0)
	h.advance(2 * crmBackoffBase)
	h.reconcile()
	if got := h.get().Status.CRM; got.NewsletterResult != accessrequestv1alpha1.CRMNewsletterSet || h.hs.Calls(hsSubscribe) != 2 {
		t.Fatalf("status %+v, %d writes", got, h.hs.Calls(hsSubscribe))
	}
}

// The crash between the write and the status: the write was accepted and its result was not stored. The next pass reads first, finds the
// subscription and sends nothing again.
func TestNewsletterStepNeverSendsTwiceAfterACrashBetweenTheWriteAndTheStatus(t *testing.T) {
	h := noticeHarness(t, true)
	h.advance(copySettle + time.Second)
	h.failStatus = true
	_, _ = h.reconcileErr()
	h.failStatus = false
	if h.hs.Calls(hsSubscribe) != 1 {
		t.Fatalf("precondition: the write was sent once, got %d", h.hs.Calls(hsSubscribe))
	}
	if r := h.get().Status.CRM.NewsletterResult; r != "" {
		t.Fatalf("precondition: the result was not stored: %q", r)
	}
	h.advance(time.Minute)
	h.reconcile()
	st := h.get().Status.CRM
	if h.hs.Calls(hsSubscribe) != 1 || st.NewsletterResult != accessrequestv1alpha1.CRMNewsletterAlready || st.NewsletterAt == nil {
		t.Fatalf("%d writes, status %+v", h.hs.Calls(hsSubscribe), st)
	}
}

// Nothing is sent once the retention cleanup has begun, for a request being deleted, or before the copy was accepted.
func TestNoNewsletterStepOnceTheCleanupHasBegun(t *testing.T) {
	for name, begin := range map[string]func(*accessrequestv1alpha1.CRMStatus){
		"the request id is stored": func(c *accessrequestv1alpha1.CRMStatus) { c.RetentionRequestID = "req-1" },
		"the intent is stored":     func(c *accessrequestv1alpha1.CRMStatus) { c.RetentionIntentAt = &metav1.Time{Time: time.Now()} },
		"the cleanup is done":      func(c *accessrequestv1alpha1.CRMStatus) { c.RetentionDoneAt = &metav1.Time{Time: time.Now()} },
		"started by a deletion": func(c *accessrequestv1alpha1.CRMStatus) {
			c.CleanupStartedBy = accessrequestv1alpha1.CRMCleanupStartedByDeletion
		},
		"the contact is being made again": func(c *accessrequestv1alpha1.CRMStatus) { c.RecreatePhase = accessrequestv1alpha1.CRMRecreateCreated },
	} {
		t.Run(name, func(t *testing.T) {
			h := noticeHarness(t, true)
			cr := h.get()
			begin(cr.Status.CRM)
			if err := h.kube.Status().Update(context.Background(), cr); err != nil {
				t.Fatal(err)
			}
			h.advance(copySettle + time.Second)
			h.reconcile()
			if h.hs.Calls(hsStatus) != 0 || h.hs.Calls(hsSubscribe) != 0 {
				t.Fatalf("the step ran after the cleanup began: %d reads, %d writes", h.hs.Calls(hsStatus), h.hs.Calls(hsSubscribe))
			}
		})
	}
}

// The time rule, as a table.
func TestNewsletterAtTable(t *testing.T) {
	copied := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	later := copied.Add(10 * time.Minute)
	for _, c := range []struct {
		name string
		st   *accessrequestv1alpha1.CRMStatus
		want time.Time
		ok   bool
	}{
		{"no status", nil, time.Time{}, false},
		{"not copied", &accessrequestv1alpha1.CRMStatus{}, time.Time{}, false},
		{"copied: after the settle time", &accessrequestv1alpha1.CRMStatus{CopiedAt: metaTime(copied)}, copied.Add(copySettle), true},
		{"a back-off that is later", &accessrequestv1alpha1.CRMStatus{CopiedAt: metaTime(copied), NewsletterNextAttemptAt: metaTime(later)}, later, true},
		{"a back-off that is earlier than the settle time", &accessrequestv1alpha1.CRMStatus{CopiedAt: metaTime(copied), NewsletterNextAttemptAt: metaTime(copied)}, copied.Add(copySettle), true},
		{"done", &accessrequestv1alpha1.CRMStatus{CopiedAt: metaTime(copied), NewsletterResult: "set"}, time.Time{}, false},
		{"cleanup done", &accessrequestv1alpha1.CRMStatus{CopiedAt: metaTime(copied), RetentionDoneAt: metaTime(copied)}, time.Time{}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, ok := newsletterAt(c.st)
			if ok != c.ok || (ok && !got.Equal(c.want)) {
				t.Fatalf("got %s %v, want %s %v", got, ok, c.want, c.ok)
			}
		})
	}
}

// noticeRetentionHarness is noticeHarness with the retention window in place (the margin before its end applies to the step).
func noticeRetentionHarness(t *testing.T) *harness {
	t.Helper()
	cat := consentCatalog()
	cat.Processing.Kind = consent.KindNotice
	cr := newRequest("ada")
	cr.Spec.ConsentNewsletter = true
	cr.Spec.Consent = consentRecord(cat, true)
	h, _ := delHarness(t, cr, nil, hubspot.Config{}, true, withCatalog(cat))
	h.reconcile() // the look-up and the copy
	if h.hs.Calls(hsForm) != 1 {
		t.Fatalf("precondition: one copy, got %d", h.hs.Calls(hsForm))
	}
	return h
}

// Once the margin before the end of the retention window is reached the step is never due again, and the condition says so: it is not
// "being updated" and does not keep a failure with a retry time that is over; the cleanup takes over. Two cases: only the newsletter is
// open (it was refused earlier, the outcome is written), and the outcome update is due as well (then the hand-over of the whole copy is
// what the condition says, which is the same thing in other words).
func TestTheNewsletterStepGivenUpAtTheMarginSaysSo(t *testing.T) {
	for _, onlyNewsletter := range []bool{true, false} {
		name, want := "the outcome is due as well", "no further write to the CRM copy"
		if onlyNewsletter {
			name, want = "only the newsletter is open", "no longer sent"
		}
		t.Run(name, func(t *testing.T) {
			h := noticeRetentionHarness(t)
			h.hs.Force(hsSubscribe, http.StatusForbidden)
			h.decide(accessrequestv1alpha1.DecisionApproved, true)
			if onlyNewsletter {
				h.advance(copySettle + time.Second)
				h.reconcile() // the outcome update, and the refused newsletter step
				h.advance(time.Second)
				h.reconcile()
				st := h.get().Status.CRM
				if st.NewsletterFailures != 1 || st.Access != accessrequestv1alpha1.CRMAccessApproved {
					t.Fatalf("precondition: one refusal and the outcome written, status %+v", st)
				}
				// The poll wakes at the margin, not only at the next daily look.
				cr := h.get()
				got := h.c.pollHook(h.clock)(cr, 24*time.Hour)
				wantWake := cr.Status.DecidedAt.Add(retentionWindow).Add(-crmMargin(h.c.crm)).Sub(h.clock()) + time.Second
				if got > wantWake {
					t.Fatalf("the poll hook waits %s, the margin is in %s", got, wantWake)
				}
			} else {
				h.reconcile() // the decision is seen (the window starts here); the copy has not settled, so nothing is written for it yet
				if cr := h.get(); cr.Status.DecidedAt == nil || cr.Status.CRM.Access != "" || cr.Status.CRM.NewsletterResult != "" {
					t.Fatalf("precondition: decided, and neither the outcome nor the step written, status %+v", cr.Status)
				}
			}
			writes := h.hs.Calls(hsSubscribe)
			h.advance(retentionWindow - crmMargin(h.c.crm) + time.Second)
			h.hs.Force(hsSubscribe, 0)
			h.reconcile()
			cr := h.get()
			c := cr.GetCondition(accessrequestv1alpha1.TypeCRMSynced)
			if c.Status != metav1.ConditionFalse || c.Reason != accessrequestv1alpha1.ReasonCRMHandedOver || !strings.Contains(c.Message, want) ||
				strings.Contains(c.Message, "being updated") || strings.Contains(c.Message, "retried at") {
				t.Fatalf("condition %+v", c)
			}
			if h.hs.Calls(hsSubscribe) != writes {
				t.Fatalf("the step ran inside the margin: %d writes (was %d)", h.hs.Calls(hsSubscribe), writes)
			}
			before := cr.Status
			h.advance(time.Second)
			h.reconcile()
			if got := h.get().Status; !reflect.DeepEqual(got, before) {
				t.Fatalf("a pass after the hand-over changed the status:\nbefore %+v\nafter  %+v", before.CRM, got.CRM)
			}
		})
	}
}

// A failed outcome update is not hidden behind the newsletter's sentence, nor the other way round, and two failures do not make the
// condition change from pass to pass.
func TestTheNewsletterAndTheOutcomeUpdateFailingTogether(t *testing.T) {
	for _, first := range []string{"outcome first", "newsletter first"} {
		t.Run(first, func(t *testing.T) {
			h := noticeHarness(t, true)
			h.hs.Force(hsSubscribe, http.StatusForbidden)
			h.hs.Force(hsContact, http.StatusServiceUnavailable)
			h.decide(accessrequestv1alpha1.DecisionApproved, true)
			if first == "outcome first" {
				h.reconcile() // the outcome update fails
				h.advance(copySettle + time.Second)
				h.reconcile() // the newsletter step fails
			} else {
				h.advance(copySettle + time.Second)
				h.reconcile() // the newsletter step fails (and the outcome update, in the same pass or the next)
				h.advance(time.Second)
				h.reconcile()
			}
			cr := h.get()
			st := cr.Status.CRM
			if st.Failures == 0 || st.NewsletterFailures == 0 {
				t.Fatalf("precondition: both failed, status %+v", st)
			}
			c := cr.GetCondition(accessrequestv1alpha1.TypeCRMSynced)
			if c.Status != metav1.ConditionFalse || c.Reason != accessrequestv1alpha1.ReasonCRMFailed || strings.Contains(c.Message, "communication_preferences") {
				t.Fatalf("the outcome update's failure is hidden: %+v", c)
			}
			before := cr.Status
			for i := 0; i < 3; i++ {
				h.advance(time.Second)
				h.reconcile()
				if got := h.get().Status; !reflect.DeepEqual(got, before) {
					t.Fatalf("pass %d changed the status:\nbefore %+v\nafter  %+v", i, before.CRM, got.CRM)
				}
			}
			// The outcome update goes through: the newsletter's failure is shown again, with its retry time.
			h.hs.Force(hsContact, 0)
			h.advance(2 * crmBackoffBase)
			h.reconcile()
			cr = h.get()
			c = cr.GetCondition(accessrequestv1alpha1.TypeCRMSynced)
			if cr.Status.CRM.Access != accessrequestv1alpha1.CRMAccessApproved || c.Reason != accessrequestv1alpha1.ReasonCRMFailed || !strings.Contains(c.Message, "newsletter") {
				t.Fatalf("access %q, condition %+v", cr.Status.CRM.Access, c)
			}
		})
	}
}

// DECIDED: a refused person who ticked the newsletter stays a subscriber. The step does not look at the decision: a person rejected before
// the step ran (its 60 seconds, or a missing right for days) is still subscribed by it, and a contact that is subscribed is kept by the
// cleanup instead of removed. The notice tells the person so ("If you ticked the newsletter, we keep your name and email for it until you
// unsubscribe"). This test pins that down.
func TestARejectedPersonWhoTickedStaysSubscribedByTheStepThatHadNotRun(t *testing.T) {
	h := noticeHarness(t, true)
	h.decide(accessrequestv1alpha1.DecisionRejected, true)
	h.reconcile() // inside the first minute after the copy: neither the outcome update nor the step is due
	if h.hs.Calls(hsSubscribe) != 0 || h.get().Status.CRM.Access != "" {
		t.Fatalf("precondition: nothing yet: %d writes, access %q", h.hs.Calls(hsSubscribe), h.get().Status.CRM.Access)
	}
	// Both become due in the same pass, the outcome update first and the step after it (syncCRM's order): the rejection is stored, and
	// the step still subscribes the person.
	h.advance(copySettle + time.Second)
	h.reconcile()
	st := h.get().Status.CRM
	if st.Access != accessrequestv1alpha1.CRMAccessRejected {
		t.Fatalf("the outcome of a rejection is stored in that pass, got %q", st.Access)
	}
	if h.hs.Calls(hsStatus) != 1 || h.hs.Calls(hsSubscribe) != 1 || st.NewsletterResult != accessrequestv1alpha1.CRMNewsletterSet {
		t.Fatalf("decided: the rejected person is subscribed after the rejection: %d reads, %d writes, status %+v", h.hs.Calls(hsStatus), h.hs.Calls(hsSubscribe), st)
	}
	if got := h.hs.SubStatus(); got != "SUBSCRIBED" {
		t.Fatalf("the CRM holds %q for the person", got)
	}
}
