package accessrequest

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/audit/audittest"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	at "github.com/krateo-platformops/identity-lifecycle/internal/auditing/auditingtest"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm/hubspot"
)

// The newsletter consent in the audit trail: consent.record when the request is filed, consent.withdraw when the unsubscribe was acted on.
// Each record is rendered by the real Emitter and judged by the library's own check (no exceptions); the red controls show that the
// assertions here do see a missing verb, a missing key, a second record and the first tick written as a consent.

var (
	tickAt       = time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	noticeAt     = time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	tickVersion  = "nl-1/en"
	noticeVerson = "notice-1/en"
)

// consentProblems names what is wrong with the rendered record of a consent action; keys only, never values.
func consentProblems(rec sdklog.Record, action, verb, version string, given time.Time) []string {
	a := at.Attrs(rec)
	var p []string
	if a[audit.KeyAction] != action {
		p = append(p, "action")
	}
	if a[audit.KeyVerb] != verb {
		p = append(p, "verb")
	}
	if a[audit.KeyOutcome] != audit.OutcomeSuccess {
		p = append(p, "outcome")
	}
	if a[audit.KeyConsentKind] != audit.ConsentKindNewsletter {
		p = append(p, "consent.kind")
	}
	if a[audit.KeyConsentTextVersion] != version {
		p = append(p, "consent.text_version")
	}
	if a[audit.KeyConsentGivenAt] != audit.FormatConsentTime(given) {
		p = append(p, "consent.given_at")
	}
	for _, v := range audit.Check(audit.WriterController, audittest.Attributes(rec)) {
		p = append(p, "schema "+v.String())
	}
	return p
}

// render emits ev through the real Emitter and returns the one record.
func render(t *testing.T, ev audit.Event) sdklog.Record {
	t.Helper()
	ah := at.New(t, nil)
	ah.Emitter.Emit(context.Background(), ev)
	return ah.Rec.Only(t)
}

func countOf(recs []sdklog.Record, action string) int {
	n := 0
	for _, r := range recs {
		if at.Attrs(r)[audit.KeyAction] == action {
			n++
		}
	}
	return n
}

// noValueLeaks fails when a value that must not be in a consent record is in it: the address, the wording, its fingerprint.
func noValueLeaks(t *testing.T, rec sdklog.Record, secrets ...string) {
	t.Helper()
	all := []string{rec.Body().AsString()}
	for _, v := range at.Attrs(rec) {
		all = append(all, v)
	}
	for _, s := range secrets {
		for _, v := range all {
			if s != "" && strings.Contains(v, s) {
				t.Errorf("a value that must not be in a consent record is in it (%d characters long)", len(s))
			}
		}
	}
}

// ---- consent.record ----------------------------------------------------------------------------------------------------------------

func tickNewsletter(sub *accessrequestv1alpha1.AccessRequestSubmission) {
	sub.Spec.ConsentNewsletter = true
	sub.Spec.Consent = consentRecordWithText(consentCatalog(), true)
	sub.Spec.Consent.Processing.Kind = "consent"
	sub.Spec.Consent.Processing.Version = noticeVerson
	sub.Spec.Consent.Processing.At = metav1.NewTime(noticeAt)
	sub.Spec.Consent.Newsletter.Version = tickVersion
	sub.Spec.Consent.Newsletter.At = metav1.NewTime(tickAt)
}

func filed(t *testing.T, mutate func(*accessrequestv1alpha1.AccessRequestSubmission)) *subHarness {
	t.Helper()
	h := newSubHarness(t)
	sub, _ := h.sub()
	mutate(sub)
	if err := h.kube.Update(context.Background(), sub); err != nil {
		t.Fatal(err)
	}
	token := h.emailed()
	if got := h.submit(token, "ada"); got != accessrequestv1alpha1.ResultFiled {
		t.Fatalf("submit: %s", got)
	}
	return h
}

func TestFilingARequestThatTickedTheNewsletterWritesOneConsentRecord(t *testing.T) {
	h := filed(t, tickNewsletter)
	recs := h.audit.Rec.Records()
	if n := countOf(recs, audit.ActionConsentRecord); n != 1 {
		t.Fatalf("%d consent.record, want 1", n)
	}
	if n := countOf(recs, auditActionRequestCreate); n != 1 {
		t.Fatalf("%d accessrequest.create, want 1 (the other record is as it was)", n)
	}
	rec := at.Pick(recs, audit.ActionConsentRecord, "create", audit.OutcomeSuccess)
	if len(rec) != 1 {
		t.Fatalf("no consent.record with the verb create and the outcome success")
	}
	if p := consentProblems(rec[0], audit.ActionConsentRecord, "create", tickVersion, tickAt); len(p) != 0 {
		t.Fatalf("problems: %v", p)
	}
	a := at.Attrs(rec[0])
	ar, _ := h.request()
	if a[audit.KeyObjectUID] != string(ar.UID) || a[audit.KeyObjectName] != ar.Name || a[audit.KeyAffectedUser] != "ada" ||
		a[audit.KeyCauseResource] != accessrequestv1alpha1.AccessRequestSubmissionResource {
		t.Errorf("the object, the affected user or the cause of the record")
	}
	noValueLeaks(t, rec[0], subEmail, "EXAMPLE newsletter text", ar.Spec.Consent.Newsletter.SHA256)
	audittest.AssertRequiredKeysDetected(t, audit.WriterController, rec[0])
}

// The first tick (a notice or a consent to the processing) is never written as the newsletter's.
func TestTheFirstTickIsNeverWrittenAsAConsentRecord(t *testing.T) {
	h := filed(t, func(sub *accessrequestv1alpha1.AccessRequestSubmission) {
		tickNewsletter(sub)
		sub.Spec.ConsentNewsletter = false
		sub.Spec.Consent.Newsletter = nil
	})
	if n := countOf(h.audit.Rec.Records(), audit.ActionConsentRecord); n != 0 {
		t.Fatalf("%d consent.record for a request that did not tick the newsletter", n)
	}
}

// A newsletter tick with no recorded version and time (a request filed before they were recorded): no record, no invented version.
func TestARequestWithoutARecordedTickWritesNoConsentRecord(t *testing.T) {
	h := filed(t, func(sub *accessrequestv1alpha1.AccessRequestSubmission) {
		sub.Spec.ConsentNewsletter = true
		sub.Spec.Consent = nil
	})
	recs := h.audit.Rec.Records()
	if n := countOf(recs, audit.ActionConsentRecord); n != 0 {
		t.Fatalf("%d consent.record for a tick with no recorded text version", n)
	}
	if n := countOf(recs, auditActionRequestCreate); n != 1 {
		t.Fatalf("%d accessrequest.create, want 1", n)
	}
	h2 := filed(t, func(sub *accessrequestv1alpha1.AccessRequestSubmission) {
		tickNewsletter(sub)
		sub.Spec.Consent.Newsletter.Version = "no version pattern"
	})
	if n := countOf(h2.audit.Rec.Records(), audit.ActionConsentRecord); n != 0 {
		t.Fatalf("%d consent.record for a version the audit would not accept", n)
	}
}

// ---- the red controls: the assertions above do see these ---------------------------------------------------------------------------

func newsletterEvent(version string, given time.Time) audit.Event {
	return audit.Event{
		Message: bodyConsentRecorded, AffectedUser: "ada", Namespace: testNamespace,
		Group: accessrequestv1alpha1.Group, Version: accessrequestv1alpha1.Version,
		Resource: accessrequestv1alpha1.AccessRequestResource, Kind: accessrequestv1alpha1.AccessRequestKind,
		ObjectName: "ar-1", ObjectUID: "uid-ar-1", ObjectResourceVersion: "1",
		Cause: audit.CauseRef{
			Group: accessrequestv1alpha1.Group, Version: accessrequestv1alpha1.Version,
			Resource: accessrequestv1alpha1.AccessRequestSubmissionResource, Namespace: testNamespace, Name: "sub-1", UID: "uid-sub-1", Generation: 1,
		},
		Action: audit.ActionConsentRecord, Verb: "create", HTTPMethod: "POST", StatusCode: 201, Outcome: audit.OutcomeSuccess,
		ConsentKind: audit.ConsentKindNewsletter, ConsentTextVersion: version, ConsentGivenAt: given, Preview: audit.PreviewFalse,
	}
}

func hasProblem(p []string, key string) bool {
	for _, s := range p {
		if s == key || strings.Contains(s, key) {
			return true
		}
	}
	return false
}

func TestRedControlsOfTheConsentRecord(t *testing.T) {
	ok := newsletterEvent(tickVersion, tickAt)
	if p := consentProblems(render(t, ok), audit.ActionConsentRecord, "create", tickVersion, tickAt); len(p) != 0 {
		t.Fatalf("the control record itself is not clean: %v", p)
	}
	noVerb := ok
	noVerb.Verb = ""
	if p := consentProblems(render(t, noVerb), audit.ActionConsentRecord, "create", tickVersion, tickAt); !hasProblem(p, "verb") {
		t.Errorf("a missing verb is not seen: %v", p)
	}
	noVersion := ok
	noVersion.ConsentTextVersion = ""
	if p := consentProblems(render(t, noVersion), audit.ActionConsentRecord, "create", tickVersion, tickAt); !hasProblem(p, "consent.text_version") {
		t.Errorf("a missing text version is not seen: %v", p)
	}
	noTime := ok
	noTime.ConsentGivenAt = time.Time{}
	if p := consentProblems(render(t, noTime), audit.ActionConsentRecord, "create", tickVersion, tickAt); !hasProblem(p, "consent.given_at") {
		t.Errorf("a missing time is not seen: %v", p)
	}
	// The first tick taken for the consent: its version and time are not the newsletter's.
	first := newsletterEvent(noticeVerson, noticeAt)
	p := consentProblems(render(t, first), audit.ActionConsentRecord, "create", tickVersion, tickAt)
	if !hasProblem(p, "consent.text_version") || !hasProblem(p, "consent.given_at") {
		t.Errorf("the first tick written as the consent is not seen: %v", p)
	}
	// Written twice: the count of the real flow is 1, and two records count 2.
	ah := at.New(t, nil)
	ah.Emitter.Emit(context.Background(), ok)
	ah.Emitter.Emit(context.Background(), ok)
	if n := countOf(ah.Rec.Records(), audit.ActionConsentRecord); n != 2 {
		t.Errorf("two records count %d", n)
	}
}

// ---- consent.withdraw --------------------------------------------------------------------------------------------------------------

func tickRecord() *accessrequestv1alpha1.ConsentRecord {
	return &accessrequestv1alpha1.ConsentRecord{
		Version: tickVersion, SHA256: strings.Repeat("a", 64), Text: "EXAMPLE newsletter text", At: metav1.NewTime(tickAt),
	}
}

func withdrawals(h *retHarness) []audit.Event {
	h.sink.mu.Lock()
	defer h.sink.mu.Unlock()
	var out []audit.Event
	for _, e := range h.sink.events {
		if e.Action == audit.ActionConsentWithdraw {
			out = append(out, e)
		}
	}
	return out
}

// watchWith makes the object as the code does and gives it a uid, which the API server sets on every object and the fake client does not.
func (h *retHarness) watchWith(id, removal string, rec *accessrequestv1alpha1.ConsentRecord) {
	h.t.Helper()
	ctx := context.Background()
	if err := watchContactWith(ctx, h.kube, testNamespace, hubspot.Name, id, removal, h.now, rec); err != nil {
		h.t.Fatal(err)
	}
	o, ok := h.subscriber(id)
	if !ok {
		h.t.Fatal("no object watches the contact")
	}
	if err := h.kube.Delete(ctx, o); err != nil {
		h.t.Fatal(err)
	}
	o.ResourceVersion, o.UID = "", types.UID("uid-subscriber-"+id)
	if err := h.kube.Create(ctx, o); err != nil {
		h.t.Fatal(err)
	}
}

func TestTheUnsubscribeWritesOneConsentWithdrawalWithTheConsentsOwnKeys(t *testing.T) {
	for _, removal := range []string{hubspot.RemovalArchive, hubspot.RemovalErase} {
		h, sg := subscriberHarness(t, accessrequestv1alpha1.DecisionRejected, accessrequestv1alpha1.CRMContactAbsent, func(g *subGateway) { g.status = "UNSUBSCRIBED" })
		h.watchWith("42", removal, tickRecord())
		h.now = h.now.Add(DefaultSubscriberLookEvery + time.Minute)
		h.pass(h.watcher())
		if count(sg.fakeGateway, removal) != 1 {
			t.Fatalf("%s: the removal: %s", removal, sg.kinds())
		}
		w := withdrawals(h)
		if len(w) != 1 {
			t.Fatalf("%s: %d consent.withdraw, want 1", removal, len(w))
		}
		res := h.sink.result(auditActionCRMCleanup)
		if w[0].RequestID == "" || w[0].RequestID != res.RequestID || w[0].RecordPhase != audit.RecordPhaseResult {
			t.Errorf("%s: the withdrawal is a result with the removal's request id: id %q, phase %q", removal, w[0].RequestID, w[0].RecordPhase)
		}
		w[0].Preview = audit.PreviewFalse // the harness has no Namespace object to read it from
		rec := render(t, w[0])
		if p := consentProblems(rec, audit.ActionConsentWithdraw, "delete", tickVersion, tickAt); len(p) != 0 {
			t.Errorf("%s: problems: %v", removal, p)
		}
		noValueLeaks(t, rec, "ada@example.com", "EXAMPLE newsletter text", strings.Repeat("a", 64))
		audittest.AssertRequiredKeysDetected(t, audit.WriterController, rec)
		if _, ok := h.subscriber("42"); ok {
			t.Errorf("%s: the object stays after its result", removal)
		}
	}
}

// An object without the consent's keys (one made before they were kept) writes no withdrawal; the removal goes on as before.
func TestAnObjectWithoutTheConsentWritesNoWithdrawal(t *testing.T) {
	for name, rec := range map[string]*accessrequestv1alpha1.ConsentRecord{
		"no consent":    nil,
		"no version":    {SHA256: strings.Repeat("a", 64), At: metav1.NewTime(tickAt)},
		"no time":       {Version: tickVersion, SHA256: strings.Repeat("a", 64)},
		"unfit version": {Version: "no version pattern", At: metav1.NewTime(tickAt)},
	} {
		h, sg := subscriberHarness(t, accessrequestv1alpha1.DecisionRejected, accessrequestv1alpha1.CRMContactAbsent, func(g *subGateway) { g.status = "UNSUBSCRIBED" })
		h.watchWith("42", hubspot.RemovalArchive, rec)
		h.now = h.now.Add(DefaultSubscriberLookEvery + time.Minute)
		h.pass(h.watcher())
		if n := len(withdrawals(h)); n != 0 || count(sg.fakeGateway, "archive") != 1 {
			t.Errorf("%s: %d withdrawals, removal %s", name, n, sg.kinds())
		}
		if _, ok := h.subscriber("42"); ok {
			t.Errorf("%s: the object stays", name)
		}
	}
}

// Only an unsubscribe that was acted on is a withdrawal: a contact that is gone, adopted or made again is not.
func TestNoWithdrawalWhenTheWatchingEndsWithoutAnUnsubscribe(t *testing.T) {
	h, _ := subscriberHarness(t, accessrequestv1alpha1.DecisionRejected, accessrequestv1alpha1.CRMContactAbsent, func(g *subGateway) { g.contact = nil })
	h.watchWith("42", hubspot.RemovalArchive, tickRecord())
	h.now = h.now.Add(DefaultSubscriberLookEvery + time.Minute)
	h.pass(h.watcher())
	if n := len(withdrawals(h)); n != 0 {
		t.Fatalf("%d withdrawals for a contact that is gone", n)
	}
	if _, ok := h.subscriber("42"); ok {
		t.Fatal("the object stays")
	}
}

// A withdrawal the sink does not accept keeps the object; the pass that follows writes it again with the SAME request id (a repeat is
// recognised by action and request id), the contact is not removed twice, and the object goes once it is accepted.
func TestARepeatedWithdrawalCarriesTheSameRequestID(t *testing.T) {
	h, sg := subscriberHarness(t, accessrequestv1alpha1.DecisionRejected, accessrequestv1alpha1.CRMContactAbsent, func(g *subGateway) { g.status = "UNSUBSCRIBED" })
	sink := &selectiveSink{inner: h.sink, refuse: audit.ActionConsentWithdraw}
	h.ret.sink = sink
	h.watchWith("42", hubspot.RemovalArchive, tickRecord())
	h.now = h.now.Add(DefaultSubscriberLookEvery + time.Minute)
	w := h.watcher()
	h.pass(w)
	if _, ok := h.subscriber("42"); !ok {
		t.Fatal("the object went although the withdrawal was not accepted")
	}
	sink.refuse = ""
	h.pass(w)
	got := withdrawals(h)
	if len(got) != 2 || got[0].RequestID == "" || got[0].RequestID != got[1].RequestID {
		t.Fatalf("%d withdrawal records, want 2 with one request id", len(got))
	}
	if count(sg.fakeGateway, "archive") != 1 {
		t.Fatalf("the contact was removed more than once: %s", sg.kinds())
	}
	if _, ok := h.subscriber("42"); ok {
		t.Fatal("the object stays after the withdrawal was accepted")
	}
}

// An unsubscribe during a running erase-and-make-again sequence is written once, by the object of the contact that exists (the new one), never
// again by the old, muted object, which ends as "recreated" without a withdrawal.
func TestAnUnsubscribeDuringTheSequenceIsWrittenOnceNotFromBothObjects(t *testing.T) {
	h, sg := subscriberHarness(t, accessrequestv1alpha1.DecisionRejected, accessrequestv1alpha1.CRMContactAbsent, func(g *subGateway) { g.status = "UNSUBSCRIBED" })
	h.watchWith("42", hubspot.RemovalErase, tickRecord())
	h.watchWith("43", hubspot.RemovalErase, tickRecord())
	// The new object is due; the sequence on the old one has just begun (within the hour the watcher leaves it alone).
	h.now = h.now.Add(DefaultSubscriberLookEvery + time.Minute)
	old, _ := h.subscriber("42")
	old.Status.Recreate = &accessrequestv1alpha1.CRMSubscriberRecreate{Phase: accessrequestv1alpha1.CRMRecreateSubscribed, At: &metav1.Time{Time: h.now}}
	if err := h.kube.Status().Update(context.Background(), old); err != nil {
		t.Fatal(err)
	}
	w := h.watcher()
	h.pass(w)
	if n := len(withdrawals(h)); n != 1 {
		t.Fatalf("%d withdrawals after the new object's unsubscribe, want 1", n)
	}
	if _, ok := h.subscriber("42"); !ok {
		t.Fatal("the muted object was removed by the watcher")
	}
	if count(sg.fakeGateway, "erase") != 1 {
		t.Fatalf("erases: %s", sg.kinds())
	}
	// The sequence ends: the old object is ended as recreated, which writes no withdrawal.
	old, _ = h.subscriber("42")
	old.Status.Result, old.Status.DoneAt = accessrequestv1alpha1.CRMSubscriberRecreated, &metav1.Time{Time: h.now}
	if err := h.kube.Status().Update(context.Background(), old); err != nil {
		t.Fatal(err)
	}
	h.pass(w)
	if n := len(withdrawals(h)); n != 1 {
		t.Fatalf("%d withdrawals after the old object ended, want still 1", n)
	}
}
