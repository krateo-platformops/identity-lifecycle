package accessrequest

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/audit/audittest"
	"go.opentelemetry.io/otel/sdk/log"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm/hubspot"
)

// The HubSpot cleanup that precedes the deletion of a decided request, over a stand-in gateway
// that records its calls.

type hsCall struct{ kind, arg string }

type fakeGateway struct {
	hubspot.Gateway
	mu         sync.Mutex
	calls      []hsCall
	contact    *hubspot.Contact
	subscribed bool
	findErr    error
	archiveErr error
	updateErr  error
	subErr     error
	updated    map[string]string
	// onArchive, when set, runs inside the archive call: another writer touching the request while HubSpot is being called.
	onArchive func()
	// onFind, when set, runs inside the find call: another writer touching the request while HubSpot is being called.
	onFind func()
}

func (g *fakeGateway) rec(k, a string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.calls = append(g.calls, hsCall{k, a})
}

func (g *fakeGateway) kinds() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	var out []string
	for _, c := range g.calls {
		out = append(out, c.kind)
	}
	return strings.Join(out, ",")
}

func (g *fakeGateway) FindContact(_ context.Context, _ string, ref hubspot.ContactRef) (*hubspot.Contact, hubspot.Write, error) {
	g.rec("find", ref.ID+"|"+ref.Email)
	if g.onFind != nil {
		g.onFind()
	}
	return g.contact, hubspot.Write{}, g.findErr
}
func (g *fakeGateway) Subscribed(_ context.Context, _, _ string, _ int64) (hubspot.Subscription, hubspot.Write, error) {
	g.rec("subscribed", "")
	return hubspot.Subscription{Subscribed: g.subscribed}, hubspot.Write{}, g.subErr
}
func (g *fakeGateway) ArchiveContact(_ context.Context, _, id string) (hubspot.Write, error) {
	g.rec("archive", id)
	if g.onArchive != nil {
		g.onArchive()
	}
	return hubspot.Write{Method: http.MethodDelete, Status: 204}, g.archiveErr
}
func (g *fakeGateway) UpdateContact(_ context.Context, _ string, ref hubspot.ContactRef, p map[string]string) (hubspot.Write, error) {
	g.rec("clear", ref.ID)
	g.updated = p
	return hubspot.Write{Method: http.MethodPatch, Status: 200}, g.updateErr
}
func (g *fakeGateway) APIAddress() string { return "https://api.example.invalid" }

// hsRetHarness is the retention harness with the HubSpot copy on and a decided request whose
// form was submitted at formAt.
func hsRetHarness(t *testing.T, gw *fakeGateway, formAt *time.Time, sinkConfirms bool, cfgs ...func(*hubspot.Config)) *retHarness {
	t.Helper()
	return hsRetHarnessFor(t, accessrequestv1alpha1.DecisionApproved, accessrequestv1alpha1.CRMContactAbsent, gw, formAt, sinkConfirms, cfgs...)
}

// hsRetHarnessFor is hsRetHarness for a request with the given decision, whose copy found the given answer (contactBeforeCopy; empty: a
// copy sent by a version that did not ask).
func hsRetHarnessFor(t *testing.T, decision, before string, gw *fakeGateway, formAt *time.Time, sinkConfirms bool, cfgs ...func(*hubspot.Config)) *retHarness {
	t.Helper()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	phase := accessrequestv1alpha1.PhaseEmailQueued
	if decision == accessrequestv1alpha1.DecisionRejected {
		phase = accessrequestv1alpha1.PhaseRejected // retention only acts on a rejected request in the rejected phase (decided())
	}
	cr := decidedRequest("old", decision, phase, 2*retentionWindow, now)
	if formAt != nil {
		cr.Status.CRM = &accessrequestv1alpha1.CRMStatus{CopiedAt: &metav1.Time{Time: *formAt}, ContactBeforeCopy: before}
	}
	h := newRetHarness(t, retentionWindow, sinkConfirms, cr)
	tok := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tok, []byte("a-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := hubspot.Config{NewsletterSubscriptionTypeID: 7}
	for _, f := range cfgs {
		f(&cfg)
	}
	h.ret.c.crm = hubspot.NewProviderOn(gw, cfg, tok)
	return h
}

func at0(h time.Duration) *time.Time {
	t := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC).Add(-h)
	return &t
}

// created by our submission, not subscribed: ARCHIVED; the deletion follows the cleanup and its record.
func TestHubSpotCleanupArchivesAContactOurFormCreated(t *testing.T) {
	form := at0(2 * retentionWindow)
	gw := &fakeGateway{contact: &hubspot.Contact{ID: "42", CreatedAt: form.Add(time.Second)}}
	h := hsRetHarness(t, gw, form, true)
	h.sweep()
	h.mustBeDeleted("old")
	if got := gw.kinds(); got != "find,subscribed,archive" {
		t.Fatalf("calls = %s, want find,subscribed,archive", got)
	}
	if got, want := strings.Join(h.sink.actions(), ","), auditActionDecision+","+auditActionCRMCleanup+","+auditActionCRMCleanup+","+auditActionRetentionDelete; got != want {
		t.Fatalf("records = %s, want %s (the cleanup has its intent and its result before the deletion)", got, want)
	}
	if body := h.sink.result(auditActionCRMCleanup).Message; body != bodyCRMArchived {
		t.Fatalf("body = %q", body)
	}
}

// subscribed to the newsletter: kept, its krateo_demo_* properties cleared; never archived.
func TestHubSpotCleanupClearsASubscribedContact(t *testing.T) {
	form := at0(2 * retentionWindow)
	gw := &fakeGateway{contact: &hubspot.Contact{ID: "42", CreatedAt: form.Add(time.Second)}, subscribed: true}
	h := hsRetHarness(t, gw, form, true)
	h.sweep()
	h.mustBeDeleted("old")
	if got := gw.kinds(); got != "find,subscribed,clear" {
		t.Fatalf("calls = %s, want find,subscribed,clear", got)
	}
	for _, p := range hubspot.ClearedProperties {
		if v, ok := gw.updated[p]; !ok || v != "" {
			t.Fatalf("property %s not cleared: %v", p, gw.updated)
		}
	}
	if len(gw.updated) != len(hubspot.ClearedProperties) {
		t.Fatalf("cleared %v, want exactly the krateo_demo_* properties", gw.updated)
	}
}

// existed before our submission: cleared, never archived, and the subscription is not even asked.
func TestHubSpotCleanupNeverArchivesAPreExistingContact(t *testing.T) {
	form := at0(2 * retentionWindow)
	gw := &fakeGateway{contact: &hubspot.Contact{ID: "42", CreatedAt: form.Add(-time.Hour)}}
	h := hsRetHarness(t, gw, form, true)
	h.sweep()
	h.mustBeDeleted("old")
	if got := gw.kinds(); got != "find,clear" {
		t.Fatalf("calls = %s, want find,clear", got)
	}
}

// no form submitted by us (never sent, or an agentiko.eu request), or an unreadable createdate: not ours to archive.
func TestHubSpotCleanupNeverArchivesWithoutProofOfCreation(t *testing.T) {
	form := at0(2 * retentionWindow)
	for name, tc := range map[string]struct {
		form *time.Time
		ct   *hubspot.Contact
	}{
		"form never submitted":  {nil, &hubspot.Contact{ID: "42", CreatedAt: *at0(time.Hour)}},
		"createdate unreadable": {form, &hubspot.Contact{ID: "42"}},
	} {
		t.Run(name, func(t *testing.T) {
			gw := &fakeGateway{contact: tc.ct}
			h := hsRetHarness(t, gw, tc.form, true)
			h.sweep()
			h.mustBeDeleted("old")
			if got := gw.kinds(); got != "find,clear" {
				t.Fatalf("calls = %s, want find,clear", got)
			}
		})
	}
}

// the contact is found by the id the request carries (agentiko.eu), else by email.
func TestHubSpotCleanupFindsByIDWhenTheRequestCarriesOne(t *testing.T) {
	gw := &fakeGateway{contact: &hubspot.Contact{ID: "42"}}
	h := hsRetHarness(t, gw, nil, true)
	cr := h.mustExist("old")
	cr.Spec.Source, cr.Spec.HubSpotContactID = accessrequestv1alpha1.SourceAgentiko, "42"
	if err := h.kube.Update(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	h.sweep()
	if gw.calls[0].arg != "42|" {
		t.Fatalf("find = %q, want by id", gw.calls[0].arg)
	}
}

// no contact: done, recorded, and the request is deleted (not blocked).
func TestHubSpotCleanupContactNotFoundIsDone(t *testing.T) {
	gw := &fakeGateway{}
	h := hsRetHarness(t, gw, at0(2*retentionWindow), true)
	h.sweep()
	h.mustBeDeleted("old")
	if got := gw.kinds(); got != "find" {
		t.Fatalf("calls = %s, want find only", got)
	}
	if body := h.sink.result(auditActionCRMCleanup).Message; body != bodyCRMNotFound {
		t.Fatalf("body = %q", body)
	}
}

// HubSpot down: the request is KEPT (never deleted first), RetentionBlocked/CRMCleanupPending, a doubling
// backoff; once HubSpot answers it is cleaned up and deleted.
func TestHubSpotDownKeepsTheRequestAndRetries(t *testing.T) {
	form := at0(2 * retentionWindow)
	gw := &fakeGateway{contact: &hubspot.Contact{ID: "42", CreatedAt: form.Add(time.Second)}, findErr: errors.New("hubspot: find contact: unexpected status 503")}
	h := hsRetHarness(t, gw, form, true)
	h.sweep()
	cr := h.mustExist("old")
	if c := cr.GetCondition(accessrequestv1alpha1.TypeRetentionBlocked); c.Status != metav1.ConditionTrue || c.Reason != accessrequestv1alpha1.ReasonCRMCleanupPending {
		t.Fatalf("condition = %+v, want True/CRMCleanupPending", c)
	}
	hs := cr.Status.CRM
	if hs.RetentionFailures != 1 || hs.RetentionNextAttemptAt == nil || hs.RetentionDoneAt != nil {
		t.Fatalf("status.crm = %+v", hs)
	}
	first := hs.RetentionNextAttemptAt.Time
	// Before the backoff elapses: no new call.
	h.now = h.now.Add(time.Second)
	h.sweep()
	if len(gw.calls) != 1 {
		t.Fatalf("%d HubSpot calls before the backoff elapsed", len(gw.calls))
	}
	// After it: tried again, the backoff doubles.
	h.now = first.Add(time.Second)
	h.sweep()
	cr = h.mustExist("old")
	if len(gw.calls) != 2 || cr.Status.CRM.RetentionFailures != 2 {
		t.Fatalf("calls %d, failures %d", len(gw.calls), cr.Status.CRM.RetentionFailures)
	}
	if d1, d2 := first.Sub(time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)), cr.Status.CRM.RetentionNextAttemptAt.Sub(h.now); d2 <= d1 {
		t.Fatalf("backoff %s then %s: not doubling", d1, d2)
	}
	for _, e := range h.sink.events {
		// The intent of the cleanup is written before HubSpot is called; nothing says it was done, and the request stays.
		if e.Action == auditActionRetentionDelete || (e.Action == auditActionCRMCleanup && e.RecordPhase != audit.RecordPhaseIntent) {
			t.Fatalf("record %s (%s) confirmed while HubSpot is down", e.Action, e.RecordPhase)
		}
	}
	if r := h.sink.result(auditActionCRMCleanup); r.Outcome != audit.OutcomeFailure {
		t.Fatalf("the intent was left open: the result is %+v", r)
	}
	// HubSpot back.
	gw.findErr = nil
	h.now = cr.Status.CRM.RetentionNextAttemptAt.Add(time.Second)
	h.sweep()
	h.mustBeDeleted("old")
}

// An archive refused (5xx) is the same: kept, retried, nothing recorded as done.
func TestHubSpotArchiveErrorKeepsTheRequest(t *testing.T) {
	form := at0(2 * retentionWindow)
	gw := &fakeGateway{contact: &hubspot.Contact{ID: "42", CreatedAt: form.Add(time.Second)}, archiveErr: errors.New("hubspot: archive contact: unexpected status 502")}
	h := hsRetHarness(t, gw, form, true)
	h.sweep()
	cr := h.mustExist("old")
	if cr.Status.CRM.RetentionDoneAt != nil {
		t.Fatal("recorded as done after a failed archive")
	}
}

// A missing token is a failure, not a pass.
func TestHubSpotMissingTokenKeepsTheRequest(t *testing.T) {
	gw := &fakeGateway{}
	h := hsRetHarness(t, gw, at0(2*retentionWindow), true)
	h.ret.c.crm = hubspot.NewProviderOn(gw, hubspot.Config{NewsletterSubscriptionTypeID: 7}, filepath.Join(t.TempDir(), "absent"))
	h.sweep()
	h.mustExist("old")
	if len(gw.calls) != 0 {
		t.Fatal("HubSpot was called without a token")
	}
}

// The window not reached: HubSpot is not touched.
func TestHubSpotNotTouchedBeforeTheWindow(t *testing.T) {
	gw := &fakeGateway{}
	h := hsRetHarness(t, gw, at0(time.Hour), true)
	h.now = h.now.Add(-2*retentionWindow + time.Hour)
	h.sweep()
	h.mustExist("old")
	if len(gw.calls) != 0 {
		t.Fatalf("calls %s before the window", gw.kinds())
	}
}

// The cleanup is done once even when the deletion is held back (audit sink down): not repeated.
func TestHubSpotCleanupIsNotRepeated(t *testing.T) {
	form := at0(2 * retentionWindow)
	gw := &fakeGateway{contact: &hubspot.Contact{ID: "42", CreatedAt: form.Add(time.Second)}}
	h := hsRetHarness(t, gw, form, true)
	sink := &selectiveSink{inner: h.sink, refuse: auditActionRetentionDelete}
	h.ret.sink = sink
	h.sweep()
	h.sweep()
	h.mustExist("old")
	if n := strings.Count(gw.kinds(), "archive"); n != 1 {
		t.Fatalf("%d archives, want 1", n)
	}
	sink.refuse = ""
	h.sweep()
	h.mustBeDeleted("old")
	if n := strings.Count(gw.kinds(), "archive"); n != 1 {
		t.Fatalf("%d archives after the deletion, want 1", n)
	}
}

// No personal data in the cleanup record.
func TestHubSpotCleanupRecordCarriesNoPersonalData(t *testing.T) {
	form := at0(2 * retentionWindow)
	gw := &fakeGateway{contact: &hubspot.Contact{ID: "42", CreatedAt: form.Add(time.Second)}}
	h := hsRetHarness(t, gw, form, true)
	h.sweep()
	var ev audit.Event
	for _, e := range h.sink.events {
		if e.Action == auditActionCRMCleanup {
			ev = e
		}
	}
	if ev.Action == "" {
		t.Fatal("no cleanup record")
	}
	if ev.ObjectName != "" || ev.Cause.Name != "uid-old" {
		t.Fatalf("record names the request: object %q cause %q", ev.ObjectName, ev.Cause.Name)
	}
	for _, v := range []string{ev.Message, ev.ObjectName, ev.Cause.Name, ev.ServerAddress, ev.AffectedUser} {
		for _, p := range []string{"ada@example.com", "Ada", "Lovelace", "Analytical"} {
			if strings.Contains(v, p) {
				t.Fatalf("record carries %q", p)
			}
		}
	}
}

// The CRM is not written for a request once its copy was cleaned up.
func TestNoCRMWriteAfterCleanup(t *testing.T) {
	cr := newRequest("u")
	cr.Status.CRM = &accessrequestv1alpha1.CRMStatus{RetentionDoneAt: &metav1.Time{Time: time.Now()}}
	e := &external{crm: hubspot.NewProvider(hubspot.Config{}, "")}
	if step, _ := e.crmNext(cr); step != crmNone {
		t.Fatalf("step = %v after the cleanup", step)
	}
}

// Each result's record is conformant to the audit schema, through the real SDK and exporter.
func TestHubSpotCleanupRecordsConformToTheSchema(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	for _, res := range []string{accessrequestv1alpha1.CRMCleanupArchived, accessrequestv1alpha1.CRMCleanupCleared, accessrequestv1alpha1.CRMCleanupNotFound} {
		t.Run(res, func(t *testing.T) {
			exp := &countingExporter{}
			acks := auditing.NewAcks()
			lp := log.NewLoggerProvider(log.WithProcessor(log.NewSimpleProcessor(auditing.AckExporter(exp, acks))))
			defer func() { _ = lp.Shutdown(context.Background()) }()
			em := auditing.NewProviderEmitter(lp, "system:serviceaccount:krateo-system:identity-lifecycle", nil)
			sink := ackedSink{Em: em, Acks: acks, Flush: lp.ForceFlush}
			cr := decidedRequest("old", accessrequestv1alpha1.DecisionApproved, accessrequestv1alpha1.PhaseEmailQueued, 2*retentionWindow, now)
			cr.ResourceVersion = "7"
			cr.Status.CRM = &accessrequestv1alpha1.CRMStatus{RetentionResult: res}
			ev := crmCleanupEvent(cr, "hubspot")
			ev.ServerAddress = "api.example.invalid"
			ev.Preview = audit.PreviewFalse
			if !sink.Confirm(context.Background(), ev) {
				t.Fatal("not confirmed")
			}
			if len(exp.recs) != 1 {
				t.Fatalf("%d records", len(exp.recs))
			}
			audittest.AssertConformant(t, audit.WriterController, exp.recs[0])
		})
	}
}

func withUsername(c *hubspot.Config) { c.FormUsernameProperty = "username" }

// formUsernameProperty set: a KEPT contact has the form's username property cleared in the same write.
func TestHubSpotCleanupClearsTheFormUsernameProperty(t *testing.T) {
	form := at0(2 * retentionWindow)
	gw := &fakeGateway{contact: &hubspot.Contact{ID: "42", CreatedAt: form.Add(time.Second)}, subscribed: true}
	h := hsRetHarness(t, gw, form, true, withUsername)
	h.sweep()
	h.mustBeDeleted("old")
	if got := gw.kinds(); got != "find,subscribed,clear" {
		t.Fatalf("calls = %s, want one clear write", got)
	}
	want := map[string]string{"username": ""}
	for _, p := range hubspot.ClearedProperties {
		want[p] = ""
	}
	if len(gw.updated) != len(want) {
		t.Fatalf("cleared %v, want %v", gw.updated, want)
	}
	for p := range want {
		if v, ok := gw.updated[p]; !ok || v != "" {
			t.Fatalf("property %s not cleared: %v", p, gw.updated)
		}
	}
}

// the same for a pre-existing contact, and an archived contact gets no write at all.
func TestHubSpotCleanupFormUsernamePropertyOnPreExistingAndArchived(t *testing.T) {
	form := at0(2 * retentionWindow)
	pre := &fakeGateway{contact: &hubspot.Contact{ID: "42", CreatedAt: form.Add(-time.Hour)}}
	h := hsRetHarness(t, pre, form, true, withUsername)
	h.sweep()
	h.mustBeDeleted("old")
	if v, ok := pre.updated["username"]; !ok || v != "" || len(pre.updated) != len(hubspot.ClearedProperties)+1 {
		t.Fatalf("pre-existing: cleared %v", pre.updated)
	}

	arch := &fakeGateway{contact: &hubspot.Contact{ID: "42", CreatedAt: form.Add(time.Second)}}
	h = hsRetHarness(t, arch, form, true, withUsername)
	h.sweep()
	h.mustBeDeleted("old")
	if got := arch.kinds(); got != "find,subscribed,archive" || arch.updated != nil {
		t.Fatalf("archived: calls %s, writes %v", got, arch.updated)
	}
}

// With the CRM copy off (accessRequest.crm.enabled false, the only state that has ever existed) the
// controller has no provider and never writes a CRM status, under any old or new key: through the
// whole life of a portal request, and through a retention sweep that holds and one that deletes.
func TestCRMOffNeverWritesACRMStatus(t *testing.T) {
	noCRMStatus := func(t *testing.T, st accessrequestv1alpha1.AccessRequestStatus, where string) {
		t.Helper()
		if st.CRM != nil {
			t.Fatalf("%s: status.crm written with the copy off: %+v", where, st.CRM)
		}
		b, _ := json.Marshal(st)
		for _, k := range []string{`"crm"`, `"hubspot"`, `"CRMSynced"`, `"HubSpotSynced"`} {
			if strings.Contains(string(b), k) {
				t.Fatalf("%s: the status carries %s with the copy off: %s", where, k, b)
			}
		}
	}

	h := newHarness(t, nil, nil, withoutCRM)
	h.reconcile()
	noCRMStatus(t, h.get().Status, "a new portal request")
	h.decide(accessrequestv1alpha1.DecisionApproved, true)
	h.settle()
	noCRMStatus(t, h.get().Status, "an approved request")
	if got := h.hs.Calls(hsForm) + h.hs.Calls(hsContact); got != 0 {
		t.Fatalf("%d CRM calls with the copy off", got)
	}

	for name, confirms := range map[string]bool{"a sweep that holds (the audit sink refuses)": false, "a sweep that deletes": true} {
		t.Run(name, func(t *testing.T) {
			now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
			cr := decidedRequest("old", accessrequestv1alpha1.DecisionApproved, accessrequestv1alpha1.PhaseEmailQueued, 2*retentionWindow, now)
			rh := newRetHarness(t, retentionWindow, confirms, cr)
			if rh.ret.c.crm != nil {
				t.Fatal("the retention harness has a CRM provider")
			}
			rh.sweep()
			if confirms {
				rh.mustBeDeleted("old")
				return
			}
			noCRMStatus(t, rh.mustExist("old").Status, name)
		})
	}
}

// The results the provider returns are the values the status enum admits.
func TestCRMResultsAreTheStatusEnum(t *testing.T) {
	for got, want := range map[string]string{
		crm.ResultArchived: accessrequestv1alpha1.CRMCleanupArchived,
		crm.ResultCleared:  accessrequestv1alpha1.CRMCleanupCleared,
		crm.ResultNotFound: accessrequestv1alpha1.CRMCleanupNotFound,
	} {
		if got != want {
			t.Fatalf("%q != %q", got, want)
		}
	}
	if crm.AccessApproved != accessrequestv1alpha1.CRMAccessApproved || crm.AccessRejected != accessrequestv1alpha1.CRMAccessRejected ||
		crm.AccessActive != accessrequestv1alpha1.CRMAccessActive {
		t.Fatal("the access values differ")
	}
}

// The cleanup record carries the provider in krateo.audit.crm.provider, and its body names none.
func TestCRMCleanupRecordCarriesTheProvider(t *testing.T) {
	cr := newRequest("u")
	cr.Status.CRM = &accessrequestv1alpha1.CRMStatus{RetentionResult: accessrequestv1alpha1.CRMCleanupCleared}
	ev := crmCleanupEvent(cr, "hubspot")
	if ev.Action != audit.ActionAccessRequestCRMCleanup || ev.CRMProvider != "hubspot" || strings.Contains(ev.Message, "hubspot") {
		t.Fatalf("%+v", ev)
	}
	for _, e := range []audit.Event{deletionEvent(cr), decisionEvent(cr)} {
		if e.CRMProvider != "" {
			t.Fatalf("%s carries a CRM provider", e.Action)
		}
	}
}

// Another writer touches the request while HubSpot is being called: the CRM has acted, so the result is stored whatever the
// request's resource version has become. The cleanup is not repeated (a second pass would find the contact gone), and its audit
// trail is one intent and one result, of the archive, under one request id.
func TestHubSpotCleanupIsStoredAfterAConcurrentWrite(t *testing.T) {
	form := at0(2 * retentionWindow)
	gw := &fakeGateway{contact: &hubspot.Contact{ID: "42", CreatedAt: form.Add(time.Second)}}
	h := hsRetHarness(t, gw, form, true)
	gw.onArchive = func() {
		cur, ok := h.get("old")
		if !ok {
			t.Fatal("the request is gone")
		}
		if cur.Annotations["example.invalid/touched"] = "yes"; len(cur.Annotations) < 2 {
			t.Fatal("the request has no annotation of its decision: the test would take it away")
		}
		if err := h.kube.Update(context.Background(), cur); err != nil {
			t.Fatal(err)
		}
	}
	h.sweep()
	h.mustBeDeleted("old")
	archives, intents, results := 0, 0, 0
	for _, c := range gw.calls {
		if c.kind == "archive" {
			archives++
		}
	}
	ids := map[string]bool{}
	for _, e := range h.sink.events {
		if e.Action != auditActionCRMCleanup {
			continue
		}
		ids[e.RequestID] = true
		if e.RecordPhase == audit.RecordPhaseIntent {
			intents++
		} else {
			results++
		}
	}
	if archives != 1 || intents != 1 || results != 1 || len(ids) != 1 {
		t.Fatalf("archive calls %d, intents %d, results %d, request ids %d: want 1, 1, 1, 1", archives, intents, results, len(ids))
	}
}

// A pass that finds an accepted intent (status.crm.retentionIntentAt) was interrupted after the CRM may have been called: it
// sends no second intent under the same request id, and a contact that is gone is said to have been removed by an earlier try.
func TestInterruptedCleanupSendsNoSecondIntentAndSaysTheContactWasRemovedEarlier(t *testing.T) {
	form := at0(2 * retentionWindow)
	gw := &fakeGateway{} // no contact any more
	h := hsRetHarness(t, gw, form, true)
	cr := h.mustExist("old")
	acc := metav1.NewTime(h.now)
	cr.Status.CRM.RetentionRequestID, cr.Status.CRM.RetentionIntentAt = "11111111-1111-4111-8111-111111111111", &acc
	cr.Status.CRM.RetentionContactID = "42"
	if err := h.kube.Status().Update(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	h.sweep()
	h.mustBeDeleted("old")
	for _, e := range h.sink.events {
		if e.Action == auditActionCRMCleanup && e.RecordPhase == audit.RecordPhaseIntent {
			t.Fatalf("a second intent was sent for the interrupted cleanup")
		}
	}
	res := h.sink.result(auditActionCRMCleanup)
	if res.Message != bodyCRMRemovedEarlier || res.Outcome != audit.OutcomeSuccess || res.RequestID != "11111111-1111-4111-8111-111111111111" {
		t.Fatalf("the result: %q, %s, id %s", res.Message, res.Outcome, res.RequestID)
	}
}

// The result of a cleanup has the verb of its intent: the two records share a request id and describe one change, and whoever
// filters for changes must not see an intent without its result. KNOWN DIFFERENCES, as released: a cleared contact (result
// patch, intent delete) and a contact not found (result get, intent delete). They are asserted as they are, so that a change
// is noticed and decided, not made by accident.
func TestCleanupResultVerbIsTheIntentsVerb(t *testing.T) {
	form := at0(2 * retentionWindow)
	for _, c := range []struct {
		name        string
		gw          *fakeGateway
		resumed     bool
		wantVerb    string
		knownDiffer bool
	}{
		{"archived", &fakeGateway{contact: &hubspot.Contact{ID: "42", CreatedAt: form.Add(time.Second)}}, false, "delete", false},
		{"removed earlier", &fakeGateway{}, true, "delete", false},
		{"cleared (known difference)", &fakeGateway{contact: &hubspot.Contact{ID: "42", CreatedAt: form.Add(time.Second)}, subscribed: true}, false, "patch", true},
		{"not found (known difference)", &fakeGateway{}, false, "get", true},
	} {
		h := hsRetHarness(t, c.gw, form, true)
		var crBefore *accessrequestv1alpha1.AccessRequest
		if c.resumed {
			cr := h.mustExist("old")
			crBefore = cr.DeepCopy()
			acc := metav1.NewTime(h.now)
			cr.Status.CRM.RetentionRequestID, cr.Status.CRM.RetentionIntentAt = "22222222-2222-4222-8222-222222222222", &acc
			cr.Status.CRM.RetentionContactID = "42"
			if err := h.kube.Status().Update(context.Background(), cr); err != nil {
				t.Fatal(err)
			}
		}
		h.sweep()
		h.mustBeDeleted("old")
		var intent, result *audit.Event
		for i := range h.sink.events {
			e := &h.sink.events[i]
			if e.Action != auditActionCRMCleanup {
				continue
			}
			if e.RecordPhase == audit.RecordPhaseIntent {
				intent = e
			} else {
				result = e
			}
		}
		if c.resumed {
			// the intent of the interrupted attempt was sent by an earlier pass: the verb to compare with is the usual one
			intent = &audit.Event{Verb: crmCleanupIntent(crBefore, "x").Verb}
		}
		if intent == nil || result == nil {
			t.Fatalf("%s: intent %v, result %v", c.name, intent, result)
		}
		if result.Verb != c.wantVerb {
			t.Errorf("%s: result verb %q, want %q", c.name, result.Verb, c.wantVerb)
		}
		if same := result.Verb == intent.Verb; same == c.knownDiffer {
			t.Errorf("%s: result verb %q, intent verb %q (a known difference: %v)", c.name, result.Verb, intent.Verb, c.knownDiffer)
		}
	}
}

// intercepting wraps the harness's client so that a status patch can be refused.
func (h *retHarness) interceptStatusPatch(f func() error) {
	h.t.Helper()
	wc, ok := h.kube.(client.WithWatch)
	if !ok {
		h.t.Fatal("the harness client cannot be wrapped")
	}
	h.ret.c.kube = interceptor.NewClient(wc, interceptor.Funcs{
		SubResourcePatch: func(ctx context.Context, c client.Client, sub string, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
			if err := f(); err != nil {
				return err
			}
			return c.SubResource(sub).Patch(ctx, obj, patch, opts...)
		},
	})
}

// Three conflicts in a row after the CRM call: the result is read again and stored, never lost, and the cleanup is not repeated.
func TestHubSpotCleanupIsStoredAfterThreeConflictsInARow(t *testing.T) {
	form := at0(2 * retentionWindow)
	gw := &fakeGateway{contact: &hubspot.Contact{ID: "42", CreatedAt: form.Add(time.Second)}}
	h := hsRetHarness(t, gw, form, true)
	archived, conflicts := false, 0
	gw.onArchive = func() { archived = true }
	h.interceptStatusPatch(func() error {
		if archived && conflicts < 3 {
			conflicts++
			return kerrors.NewConflict(schema.GroupResource{Group: "identity.krateo.io", Resource: "accessrequests"}, "old", errors.New("the object has been modified"))
		}
		return nil
	})
	h.sweep()
	h.mustBeDeleted("old")
	if conflicts != 3 {
		t.Fatalf("%d conflicts were returned, want 3", conflicts)
	}
	n := 0
	for _, c := range gw.calls {
		if c.kind == "archive" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d archive calls, want 1 (the cleanup is not repeated)", n)
	}
	if body := h.sink.result(auditActionCRMCleanup).Message; body != bodyCRMArchived {
		t.Fatalf("result body %q", body)
	}
}

// The request is deleted and made again under the same name while the CRM is called: the result is not written to the new one.
func TestHubSpotCleanupResultIsNotWrittenToAReplacedRequest(t *testing.T) {
	form := at0(2 * retentionWindow)
	gw := &fakeGateway{contact: &hubspot.Contact{ID: "42", CreatedAt: form.Add(time.Second)}}
	h := hsRetHarness(t, gw, form, true)
	gw.onArchive = func() {
		old := h.mustExist("old")
		if err := h.kube.Delete(context.Background(), old); err != nil {
			t.Fatal(err)
		}
		now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
		fresh := decidedRequest("old", accessrequestv1alpha1.DecisionApproved, accessrequestv1alpha1.PhaseEmailQueued, 2*retentionWindow, now)
		fresh.UID = "uid-another-request"
		if err := h.kube.Create(context.Background(), fresh); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.ret.sweep(context.Background()); !errors.Is(err, errRequestReplaced) {
		t.Fatalf("sweep error = %v, want errRequestReplaced", err)
	}
	cur, ok := h.get("old")
	if !ok {
		t.Fatal("the new request was deleted")
	}
	if string(cur.UID) != "uid-another-request" {
		t.Fatalf("uid %s", cur.UID)
	}
	if st := cur.Status.CRM; st != nil && (st.RetentionDoneAt != nil || st.RetentionResult != "" || st.RetentionRecordedAt != nil) {
		t.Fatalf("the result of the old request's cleanup was written to the new one: %+v", st)
	}
}

// The request is gone when the result is to be stored: an error, nothing recreated.
func TestHubSpotCleanupResultOfAGoneRequestIsAnError(t *testing.T) {
	form := at0(2 * retentionWindow)
	gw := &fakeGateway{contact: &hubspot.Contact{ID: "42", CreatedAt: form.Add(time.Second)}}
	h := hsRetHarness(t, gw, form, true)
	gw.onArchive = func() {
		if err := h.kube.Delete(context.Background(), h.mustExist("old")); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.ret.sweep(context.Background()); !kerrors.IsNotFound(err) {
		t.Fatalf("sweep error = %v, want a not found", err)
	}
	h.mustBeDeleted("old")
}
