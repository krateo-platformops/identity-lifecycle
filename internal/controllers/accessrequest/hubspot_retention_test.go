package accessrequest

import (
	"context"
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
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/hubspot"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/option"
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
	updated    map[string]string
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
	return g.contact, hubspot.Write{}, g.findErr
}
func (g *fakeGateway) Subscribed(_ context.Context, _, _ string, _ int64) (bool, hubspot.Write, error) {
	g.rec("subscribed", "")
	return g.subscribed, hubspot.Write{}, nil
}
func (g *fakeGateway) ArchiveContact(_ context.Context, _, id string) (hubspot.Write, error) {
	g.rec("archive", id)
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
func hsRetHarness(t *testing.T, gw *fakeGateway, formAt *time.Time, sinkConfirms bool) *retHarness {
	t.Helper()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	cr := decidedRequest("old", accessrequestv1alpha1.DecisionApproved, accessrequestv1alpha1.PhaseEmailQueued, 2*retentionWindow, now)
	if formAt != nil {
		cr.Status.HubSpot = &accessrequestv1alpha1.HubSpotStatus{FormSubmittedAt: &metav1.Time{Time: *formAt}}
	}
	h := newRetHarness(t, retentionWindow, sinkConfirms, cr)
	tok := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tok, []byte("a-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	h.ret.c.opts.HubSpot = &option.HubSpotOptions{TokenFile: tok, Config: hubspot.Config{NewsletterSubscriptionTypeID: 7}}
	h.ret.c.hubspot = gw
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
	if got, want := strings.Join(h.sink.actions(), ","), auditActionDecision+","+auditActionHubSpotCleanup+","+auditActionRetentionDelete; got != want {
		t.Fatalf("records = %s, want %s (the cleanup is recorded before the deletion)", got, want)
	}
	if body := h.sink.events[1].Message; body != bodyHubSpotArchived {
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
	if body := h.sink.events[1].Message; body != bodyHubSpotNotFound {
		t.Fatalf("body = %q", body)
	}
}

// HubSpot down: the request is KEPT (never deleted first), RetentionBlocked/HubSpotCleanupPending, a doubling
// backoff; once HubSpot answers it is cleaned up and deleted.
func TestHubSpotDownKeepsTheRequestAndRetries(t *testing.T) {
	form := at0(2 * retentionWindow)
	gw := &fakeGateway{contact: &hubspot.Contact{ID: "42", CreatedAt: form.Add(time.Second)}, findErr: errors.New("hubspot: find contact: unexpected status 503")}
	h := hsRetHarness(t, gw, form, true)
	h.sweep()
	cr := h.mustExist("old")
	if c := cr.GetCondition(accessrequestv1alpha1.TypeRetentionBlocked); c.Status != metav1.ConditionTrue || c.Reason != accessrequestv1alpha1.ReasonHubSpotCleanupPending {
		t.Fatalf("condition = %+v, want True/HubSpotCleanupPending", c)
	}
	hs := cr.Status.HubSpot
	if hs.RetentionFailures != 1 || hs.RetentionNextAttemptAt == nil || hs.RetentionDoneAt != nil {
		t.Fatalf("status.hubspot = %+v", hs)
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
	if len(gw.calls) != 2 || cr.Status.HubSpot.RetentionFailures != 2 {
		t.Fatalf("calls %d, failures %d", len(gw.calls), cr.Status.HubSpot.RetentionFailures)
	}
	if d1, d2 := first.Sub(time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)), cr.Status.HubSpot.RetentionNextAttemptAt.Sub(h.now); d2 <= d1 {
		t.Fatalf("backoff %s then %s: not doubling", d1, d2)
	}
	for _, a := range h.sink.actions() {
		if a == auditActionRetentionDelete || a == auditActionHubSpotCleanup {
			t.Fatalf("record %s emitted while HubSpot is down", a)
		}
	}
	// HubSpot back.
	gw.findErr = nil
	h.now = cr.Status.HubSpot.RetentionNextAttemptAt.Add(time.Second)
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
	if cr.Status.HubSpot.RetentionDoneAt != nil {
		t.Fatal("recorded as done after a failed archive")
	}
}

// A missing token is a failure, not a pass.
func TestHubSpotMissingTokenKeepsTheRequest(t *testing.T) {
	gw := &fakeGateway{}
	h := hsRetHarness(t, gw, at0(2*retentionWindow), true)
	h.ret.c.opts.HubSpot.TokenFile = filepath.Join(t.TempDir(), "absent")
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
		if e.Action == auditActionHubSpotCleanup {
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

// HubSpot is not written for a request once its copy was cleaned up.
func TestNoHubSpotWriteAfterCleanup(t *testing.T) {
	cr := newRequest("u")
	cr.Status.HubSpot = &accessrequestv1alpha1.HubSpotStatus{RetentionDoneAt: &metav1.Time{Time: time.Now()}}
	e := &external{hs: hubspot.New(hubspot.Config{})}
	if step, _ := e.hubspotNext(cr); step != hubspotNone {
		t.Fatalf("step = %v after the cleanup", step)
	}
}

// Each result's record is conformant to the audit schema, through the real SDK and exporter.
func TestHubSpotCleanupRecordsConformToTheSchema(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	for _, res := range []string{accessrequestv1alpha1.HubSpotCleanupArchived, accessrequestv1alpha1.HubSpotCleanupCleared, accessrequestv1alpha1.HubSpotCleanupNotFound} {
		t.Run(res, func(t *testing.T) {
			exp := &countingExporter{}
			acks := auditing.NewAcks()
			lp := log.NewLoggerProvider(log.WithProcessor(log.NewSimpleProcessor(auditing.AckExporter(exp, acks))))
			defer func() { _ = lp.Shutdown(context.Background()) }()
			em := auditing.NewProviderEmitter(lp, "system:serviceaccount:krateo-system:identity-lifecycle", nil)
			sink := ackedSink{em: em, acks: acks, flush: lp.ForceFlush}
			cr := decidedRequest("old", accessrequestv1alpha1.DecisionApproved, accessrequestv1alpha1.PhaseEmailQueued, 2*retentionWindow, now)
			cr.ResourceVersion = "7"
			cr.Status.HubSpot = &accessrequestv1alpha1.HubSpotStatus{RetentionResult: res}
			ev := hubspotCleanupEvent(cr)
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

// formUsernameProperty set: a KEPT contact has the form's username property cleared in the same write.
func TestHubSpotCleanupClearsTheFormUsernameProperty(t *testing.T) {
	form := at0(2 * retentionWindow)
	gw := &fakeGateway{contact: &hubspot.Contact{ID: "42", CreatedAt: form.Add(time.Second)}, subscribed: true}
	h := hsRetHarness(t, gw, form, true)
	h.ret.c.opts.HubSpot.Config.FormUsernameProperty = "username"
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
	h := hsRetHarness(t, pre, form, true)
	h.ret.c.opts.HubSpot.Config.FormUsernameProperty = "username"
	h.sweep()
	h.mustBeDeleted("old")
	if v, ok := pre.updated["username"]; !ok || v != "" || len(pre.updated) != len(hubspot.ClearedProperties)+1 {
		t.Fatalf("pre-existing: cleared %v", pre.updated)
	}

	arch := &fakeGateway{contact: &hubspot.Contact{ID: "42", CreatedAt: form.Add(time.Second)}}
	h = hsRetHarness(t, arch, form, true)
	h.ret.c.opts.HubSpot.Config.FormUsernameProperty = "username"
	h.sweep()
	h.mustBeDeleted("old")
	if got := arch.kinds(); got != "find,subscribed,archive" || arch.updated != nil {
		t.Fatalf("archived: calls %s, writes %v", got, arch.updated)
	}
}
