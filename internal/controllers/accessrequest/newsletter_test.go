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
