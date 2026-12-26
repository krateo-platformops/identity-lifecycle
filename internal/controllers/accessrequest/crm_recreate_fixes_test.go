package accessrequest

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm/hubspot"
	"github.com/krateo-platformops/identity-lifecycle/internal/consent"
)

// What the sequence does with a contact as it is in life: after the refusal wrote access "rejected" on it (the harness runs the real
// RecordOutcome), with the texts of a catalogue and no configured text, and for a person who has more than a refused request.

// withoutConfiguredText is the setup where the texts come from the catalogue only.
func withoutConfiguredText(c *hubspot.Config) { c.NewsletterConsentText = "" }

// passesToGone passes (each an hour and a bit later) until the request is gone, at most max; it returns the number of passes.
func (h *recHarness) passesToGone(max int) int {
	h.t.Helper()
	for i := 1; i <= max; i++ {
		h.pass()
		h.now = h.now.Add(time.Hour + time.Minute)
		if _, ok := h.get("old"); !ok {
			return i
		}
	}
	return max
}

// cleanupRecords counts the records of the CRM cleanup: its intents, its results, and the results that say it failed.
func (h *recHarness) cleanupRecords() (intents, results, failures int) {
	h.sink.mu.Lock()
	defer h.sink.mu.Unlock()
	for _, e := range append(append([]audit.Event(nil), h.sink.events...), h.sink.recorded...) {
		if e.Action != auditActionCRMCleanup {
			continue
		}
		switch e.RecordPhase {
		case audit.RecordPhaseIntent:
			intents++
		case audit.RecordPhaseResult:
			results++
			if e.Outcome == audit.OutcomeFailure {
				failures++
			}
		}
	}
	return
}

// assertOrdinaryEnd is what a request that is not made again ends with: gone after n passes, nothing made, one intent, one result, no failed attempt.
func (h *recHarness) assertOrdinaryEnd(n, wantPasses int) {
	h.t.Helper()
	h.mustBeDeleted("old")
	if n != wantPasses {
		h.t.Fatalf("the request went after %d passes, want %d", n, wantPasses)
	}
	if h.gw.formCalls != 0 || h.gw.formsSent != 0 {
		h.t.Fatalf("a form was sent: %d", h.gw.formCalls)
	}
	if i, r, f := h.cleanupRecords(); i != 1 || r != 1 || f != 0 {
		h.t.Fatalf("cleanup records: %d intents, %d results, %d failed; want one intent, one result, no failed attempt", i, r, f)
	}
}

// F1. The refusal's own marker (access "rejected", written by the real RecordOutcome) does not stop the sequence, with the configured text
// and with the texts of the catalogue alone.
func TestTheRefusalsOwnMarkerDoesNotStopTheSequence(t *testing.T) {
	cat := consentCatalog()
	for name, tc := range map[string]struct {
		mutate func(*accessrequestv1alpha1.AccessRequest)
		cfg    []func(*hubspot.Config)
	}{
		"configured text":          {nil, nil},
		"catalogue, no configured": {func(cr *accessrequestv1alpha1.AccessRequest) { cr.Spec.Consent = consentRecord(cat, true) }, []func(*hubspot.Config){withoutConfiguredText}},
	} {
		t.Run(name, func(t *testing.T) {
			h := newRecHarness(t, tc.mutate, tc.cfg...)
			h.ret.c.opts.Consent = cat
			h.gw.lag = 0
			if n := h.passesToGone(12); n > 4 {
				t.Fatalf("%d passes", n)
			}
			h.assertSequenceDone()
		})
	}
}

// F1. A contact that is more than ours is not erased, and the clean-up ends the ordinary way in one pass.
func TestAContactThatIsMoreThanOursIsNotErased(t *testing.T) {
	for name, props := range map[string]map[string]string{
		"approved":       {hubspot.PropertyAccess: "approved"},
		"active":         {hubspot.PropertyAccess: "active"},
		"customer stage": {hubspot.PropertyLifecycleStage: "customer"},
		"a deal":         {hubspot.PropertyDealCount: "3"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newRecHarness(t, nil)
			h.gw.lag = 0
			for k, v := range props {
				h.gw.contacts["42"].props[k] = v
			}
			n := h.passesToGone(6)
			h.assertOrdinaryEnd(n, 1)
			if h.gw.erased != 0 || len(h.gw.live()) != 1 {
				t.Fatalf("the contact was erased: %d, live %+v", h.gw.erased, h.gw.live())
			}
		})
	}
}

// F1. Another request of the same address (case ignored) that is not refused: no sequence. A refused one does not stop it.
func TestAnotherOpenRequestOfTheSamePersonMeansNoSequence(t *testing.T) {
	other := func(h *recHarness, decision string) {
		o := h.mustExist("old").DeepCopy()
		o.Name, o.UID, o.ResourceVersion = "other", types.UID("uid-other"), ""
		o.Spec.Email = strings.ToUpper(h.email)
		o.Spec.Decision = decision
		o.Status = accessrequestv1alpha1.AccessRequestStatus{}
		if err := h.kube.Create(context.Background(), o); err != nil {
			h.t.Fatal(err)
		}
	}
	for _, decision := range []string{accessrequestv1alpha1.DecisionPending, accessrequestv1alpha1.DecisionApproved} {
		t.Run(decision, func(t *testing.T) {
			h := newRecHarness(t, nil)
			h.gw.lag = 0
			other(h, decision)
			n := h.passesToGone(6)
			h.assertOrdinaryEnd(n, 1)
			if h.gw.erased != 0 {
				t.Fatal("the contact was erased although the person has another request")
			}
		})
	}
	t.Run("refused", func(t *testing.T) {
		h := newRecHarness(t, nil)
		h.gw.lag = 0
		other(h, accessrequestv1alpha1.DecisionRejected)
		h.passesToGone(12)
		h.assertSequenceDone()
	})
}

// F2. Each reason to give the sequence up after the claim ends in the same pass: one intent, one result, no failed attempt, the request gone,
// and no second start.
func TestAGivenUpSequenceEndsTheOrdinaryWayInOnePass(t *testing.T) {
	for name, tc := range map[string]struct {
		flip   func(h *recHarness)
		erased int
		live   int
	}{
		"the person unsubscribes": {func(h *recHarness) { h.gw.sub[h.email] = "UNSUBSCRIBED" }, 1, 0},
		"the contact becomes more than ours": {func(h *recHarness) {
			h.gw.contacts["42"].props[hubspot.PropertyAccess] = "active"
		}, 0, 1},
		"another request of the person arrives": {func(h *recHarness) {
			o := h.mustExist("old").DeepCopy()
			o.Name, o.UID, o.ResourceVersion = "other", types.UID("uid-other"), ""
			o.Spec.Decision = accessrequestv1alpha1.DecisionPending
			o.Status = accessrequestv1alpha1.AccessRequestStatus{}
			if err := h.kube.Create(context.Background(), o); err != nil {
				h.t.Fatal(err)
			}
		}, 0, 1},
	} {
		t.Run(name, func(t *testing.T) {
			h := newRecHarness(t, nil)
			h.gw.lag = 0
			done := false
			h.gw.onStep = func(kind string) {
				if done || kind != "read" || hasRequestPhase(h) != accessrequestv1alpha1.CRMRecreateIntended {
					return
				}
				done = true
				h.gw.mu.Lock()
				defer h.gw.mu.Unlock()
				tc.flip(h)
			}
			n := h.passesToGone(6)
			if !done {
				t.Fatal("the sequence never reached its erase")
			}
			h.assertOrdinaryEnd(n, 1)
			if h.gw.erased != tc.erased || len(h.gw.live()) != tc.live {
				t.Fatalf("erased %d, live %+v; want %d erased, %d live", h.gw.erased, h.gw.live(), tc.erased, tc.live)
			}
			if o, ok := h.subscriber("42"); ok && o.Status.Recreate != nil && o.Status.Recreate.Phase != "" {
				t.Fatalf("the mute is still on the object: %+v", o.Status.Recreate)
			}
		})
	}
}

// F3. The text the subscription records, from the first source that has one that verifies: the request's own tick, the tick on the old
// contact's object, the configured text. None: no sequence, the ordinary way, a warning, never a request held for ever.
func TestTheNewsletterTextOfTheNewSubscription(t *testing.T) {
	cat := consentCatalog()
	oldTick := func(h *recHarness) { tickOnTheOldObject(h, cat) }
	for name, tc := range map[string]struct {
		mutate   func(*accessrequestv1alpha1.AccessRequest)
		cfg      []func(*hubspot.Config)
		setup    func(h *recHarness)
		wantText string // "" = no sequence
	}{
		"the request's own tick": {
			func(cr *accessrequestv1alpha1.AccessRequest) { cr.Spec.Consent = consentRecord(cat, true) },
			[]func(*hubspot.Config){withoutConfiguredText}, nil, "EXAMPLE newsletter text"},
		"the old object's tick": {
			func(cr *accessrequestv1alpha1.AccessRequest) { cr.Spec.ConsentNewsletter = false },
			[]func(*hubspot.Config){withoutConfiguredText}, oldTick, "EXAMPLE newsletter text"},
		"the configured text": {nil, nil, nil, "I want the newsletter"},
		"none": {
			func(cr *accessrequestv1alpha1.AccessRequest) { cr.Spec.ConsentNewsletter = false },
			[]func(*hubspot.Config){withoutConfiguredText}, nil, ""},
		"the request's own tick does not verify and nothing else is there": {
			func(cr *accessrequestv1alpha1.AccessRequest) {
				cr.Spec.Consent = consentRecord(cat, true)
				cr.Spec.Consent.Newsletter.SHA256 = consent.Hash("another text")
			},
			[]func(*hubspot.Config){withoutConfiguredText}, nil, ""},
	} {
		t.Run(name, func(t *testing.T) {
			h := newRecHarness(t, tc.mutate, tc.cfg...)
			h.ret.c.opts.Consent = cat
			h.gw.lag = 0
			if tc.setup != nil {
				tc.setup(h)
			}
			n := h.passesToGone(12)
			if tc.wantText == "" {
				h.assertOrdinaryEnd(n, 1)
				if h.gw.erased != 0 || len(h.gw.live()) != 1 {
					t.Fatalf("erased %d, live %+v", h.gw.erased, h.gw.live())
				}
				if h.rec.count(reasonRecreateNoText) != 1 {
					t.Fatalf("%d warnings about the missing text, want 1", h.rec.count(reasonRecreateNoText))
				}
				return
			}
			h.assertSequenceDone()
			if len(h.gw.subscriptionTexts) != 1 || h.gw.subscriptionTexts[0] != tc.wantText {
				t.Fatalf("the subscription was set with %q, want %q", h.gw.subscriptionTexts, tc.wantText)
			}
			if h.rec.count(reasonRecreateNoText) != 0 {
				t.Fatal("a warning about the text although there was one")
			}
		})
	}
}

// F3. A text that goes missing after the erase is said at once and waited for: the request is not given up (the contact is gone).
func TestATextThatIsGoneAfterTheEraseIsSaidAndWaitedFor(t *testing.T) {
	cat := consentCatalog()
	h := newRecHarness(t, func(cr *accessrequestv1alpha1.AccessRequest) { cr.Spec.Consent = consentRecord(cat, true) }, withoutConfiguredText)
	h.ret.c.opts.Consent = cat
	h.gw.lag = 0
	h.gw.onCall["erase"] = func() { h.ret.c.opts.Consent = nil } // the catalogue is not configured any more
	h.pass()
	if h.rec.count(reasonRecreateNoText) != 1 {
		t.Fatalf("%d warnings at once, want 1", h.rec.count(reasonRecreateNoText))
	}
	if hasRequestPhase(h) != accessrequestv1alpha1.CRMRecreateErased {
		t.Fatalf("phase %q, want Erased", hasRequestPhase(h))
	}
	if h.gw.formCalls != 0 {
		t.Fatal("a form was sent without a text to subscribe with")
	}
	h.ret.c.opts.Consent = cat
	h.now = h.now.Add(time.Hour + time.Minute)
	h.drive(12)
	h.assertSequenceDone()
}

// F4. A clear refusal of the form takes back its time: a contact somebody adds by hand later is not taken for the form's. A lost answer keeps
// the time.
func TestAClearlyRefusedFormTakesBackItsTime(t *testing.T) {
	h := newRecHarness(t, nil)
	h.gw.lag = 0
	h.gw.formStatus = http.StatusBadRequest
	h.pass()
	if o, ok := h.subscriber("42"); !ok || o.Status.Recreate == nil || o.Status.Recreate.FormSentAt != nil {
		t.Fatalf("the time of a form that was clearly refused stays (object there: %v)", ok)
	}
	// A contact added by hand days later, then the form is accepted: the address is taken, no form, nobody watches it.
	h.gw.formStatus = 0
	h.now = h.now.Add(72 * time.Hour)
	h.gw.mu.Lock()
	h.gw.nextID++
	id := fmt.Sprint(h.gw.nextID)
	h.gw.contacts[id] = &recContact{id: id, email: h.email, created: h.now}
	h.gw.mu.Unlock()
	h.passesToGone(6)
	h.mustBeDeleted("old")
	if _, ok := h.subscriber(id); ok {
		t.Fatal("a contact added by hand got a watcher")
	}
	if h.gw.formCalls != 1 {
		t.Fatalf("form calls %d, want only the refused one", h.gw.formCalls)
	}

	// A lost answer keeps the time.
	h = newRecHarness(t, nil)
	h.gw.lag = 0
	h.gw.failAt, h.gw.failAfter = nth(cleanCallOrder(t, h.gw.lag), "form", false), true
	h.pass()
	if o, ok := h.subscriber("42"); !ok || o.Status.Recreate == nil || o.Status.Recreate.FormSentAt == nil {
		t.Fatal("the time of a form whose answer was lost is gone")
	}
}

// F5. The clocks may differ: a contact up to 20 seconds older than the stored time is ours; 60 seconds older is not shown to be, and that is
// said as an event. In both cases the cleanup says what happened: made again, or erased.
func TestAContactMadeSecondsBeforeTheStoredTimeIsOursAndOneMadeMinutesBeforeIsNot(t *testing.T) {
	for name, tc := range map[string]struct {
		older  time.Duration
		ours   bool
		result string
	}{
		"20 seconds": {20 * time.Second, true, bodyCRMRecreated},
		"60 seconds": {60 * time.Second, false, bodyCRMErased},
	} {
		t.Run(name, func(t *testing.T) {
			h := newRecHarness(t, nil)
			h.gw.lag = 0
			h.gw.failAt = nth(cleanCallOrder(t, h.gw.lag), "form", false)
			stored := h.now
			h.pass() // the form fails before it is sent; its time is stored
			h.gw.failAt = 0
			h.gw.mu.Lock()
			h.gw.nextID++
			id := fmt.Sprint(h.gw.nextID)
			h.gw.contacts[id] = &recContact{id: id, email: h.email, created: stored.Add(-tc.older)}
			h.gw.mu.Unlock()
			h.now = h.now.Add(time.Hour + time.Minute)
			h.passesToGone(8)
			h.mustBeDeleted("old")
			if _, ok := h.subscriber(id); ok != tc.ours {
				t.Fatalf("watched %v, want %v", ok, tc.ours)
			}
			if got := h.rec.count(reasonRecreateNotOurs); (got == 1) == tc.ours || got > 1 {
				t.Fatalf("%d warnings that the contact is not shown to be ours, ours=%v", got, tc.ours)
			}
			h.assertCleanupRecords(tc.result)
		})
	}
}

// tickOnTheOldObject: the contact existed before this request and is watched, with the newsletter tick of an earlier request on its object.
func tickOnTheOldObject(h *recHarness, cat *consent.Catalog) {
	cr := h.mustExist("old")
	cr.Status.CRM.ContactBeforeCopy = accessrequestv1alpha1.CRMContactPresent
	if err := h.kube.Status().Update(context.Background(), cr); err != nil {
		h.t.Fatal(err)
	}
	if err := watchContactWith(context.Background(), h.kube, testNamespace, hubspot.Name, "42", accessrequestv1alpha1.CRMSubscriberRemovalErase,
		h.now.Add(-time.Hour), consentRecord(cat, true).Newsletter); err != nil {
		h.t.Fatal(err)
	}
}

// failOnceReader fails the next read of one object once armed.
type failOnceReader struct {
	client.Reader
	name          string
	armed, failed bool
}

func (r *failOnceReader) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if r.armed && !r.failed && key.Name == r.name {
		r.failed = true
		return errInjected
	}
	return r.Reader.Get(ctx, key, obj, opts...)
}

// G1. A read of the old object that fails is retried, never read as "no text": the sequence still runs to the end.
func TestAFailedReadOfTheOldObjectInTheClaimIsRetriedNotReadAsNoText(t *testing.T) {
	cat := consentCatalog()
	h := newRecHarness(t, func(cr *accessrequestv1alpha1.AccessRequest) { cr.Spec.ConsentNewsletter = false }, withoutConfiguredText)
	h.ret.c.opts.Consent = cat
	h.gw.lag = 0
	tickOnTheOldObject(h, cat)
	fr := &failOnceReader{Reader: h.ret.c.reader, name: subscriberName(hubspot.Name, "42")}
	h.ret.c.reader = fr
	h.gw.onCall["read"] = func() { fr.armed = true } // the look in the claim; the next read of the object is the text's
	h.passesToGone(12)
	if !fr.failed {
		t.Fatal("the read never failed: the test proves nothing")
	}
	h.assertSequenceDone()
	if h.rec.count(reasonRecreateNoText) != 0 {
		t.Fatal("a failed read was said to be a missing text")
	}
}

// G2. A contact that is somebody else's gets no object, so the old object holds the only tick: it ends only after the subscription. The first
// subscription fails and the watcher runs in between; the request still ends, with `erased`.
func TestATakenContactWithTheTickOnlyOnTheOldObjectEndsAfterTheSubscription(t *testing.T) {
	cat := consentCatalog()
	h := newRecHarness(t, func(cr *accessrequestv1alpha1.AccessRequest) { cr.Spec.ConsentNewsletter = false }, withoutConfiguredText)
	h.ret.c.opts.Consent = cat
	h.gw.lag = 0
	tickOnTheOldObject(h, cat)
	h.gw.failSet = 1
	taken := false
	h.gw.onStep = func(kind string) { // somebody else makes the address between our erase and our read of it
		h.gw.mu.Lock()
		defer h.gw.mu.Unlock()
		if kind == "find" && h.gw.erased == 1 && !taken {
			taken = true
			h.gw.nextID++
			id := fmt.Sprint(h.gw.nextID)
			h.gw.contacts[id] = &recContact{id: id, email: h.email, created: h.now}
		}
	}
	n := h.passesToGone(10)
	h.mustBeDeleted("old")
	if n < 2 {
		t.Fatalf("%d passes: the first subscription did not fail", n)
	}
	if h.gw.subscribed != 1 || h.gw.formCalls != 0 || h.gw.erased != 1 {
		t.Fatalf("subscriptions %d, forms %d, erased %d", h.gw.subscribed, h.gw.formCalls, h.gw.erased)
	}
	h.assertCleanupRecords(bodyCRMErased)
	if h.rec.count(reasonRecreateNoText) != 0 {
		t.Fatal("the text was gone after the first subscription failed")
	}
	if _, ok := h.subscriber("42"); ok {
		t.Fatal("the old object is still there")
	}
}

// The decision is changed while the contact is being looked at (after the claim, before the erase): nothing is erased, the mute is off, and
// the request is read afresh by the next pass.
func TestARequestApprovedDuringTheLookIsNotErased(t *testing.T) {
	h := newRecHarness(t, nil)
	h.gw.lag = 0
	done := false
	h.gw.onStep = func(kind string) {
		if done || kind != "read" || hasRequestPhase(h) != accessrequestv1alpha1.CRMRecreateIntended {
			return
		}
		done = true
		cr := h.mustExist("old")
		cr.Spec.Decision = accessrequestv1alpha1.DecisionApproved
		if err := h.kube.Update(context.Background(), cr); err != nil {
			h.t.Fatal(err)
		}
	}
	h.pass()
	if !done {
		t.Fatal("the sequence never reached its look")
	}
	if h.gw.eraseCalls != 0 || h.gw.formCalls != 0 {
		t.Fatalf("erase calls %d, forms %d: a request approved during the look was erased", h.gw.eraseCalls, h.gw.formCalls)
	}
	if p := hasRequestPhase(h); p != "" {
		t.Fatalf("the phase %q was not cleared", p)
	}
	if o, ok := h.subscriber("42"); ok && o.Status.Recreate != nil {
		t.Fatal("the mute was not taken off")
	}
}

// assertCleanupRecords: the request's cleanup has exactly ONE successful result record, with the text wanted, and the end of the old
// object's watching has exactly ONE record (bodySubscriberRecreated), whichever comes first. Failed attempts are not counted.
func (h *recHarness) assertCleanupRecords(want string) {
	h.t.Helper()
	var request []string
	ends := 0
	for _, e := range h.sink.results(auditActionCRMCleanup) {
		switch {
		case e.Message == bodySubscriberRecreated:
			ends++
		case e.Outcome != audit.OutcomeFailure:
			request = append(request, e.Message)
		}
	}
	if len(request) != 1 || request[0] != want {
		h.t.Fatalf("the request's successful cleanup results: %q, want exactly one: %q", request, want)
	}
	if ends != 1 {
		h.t.Fatalf("%d records end the old object's watching, want exactly one", ends)
	}
}
