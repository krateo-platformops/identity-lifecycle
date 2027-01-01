package accessrequest

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/audit/audittest"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm/hubspot"
	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"
	"go.opentelemetry.io/otel/sdk/log"
	"go.opentelemetry.io/otel/sdk/metric"
	corev1 "k8s.io/api/core/v1"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/option"
)

// The retention sweep, over a fake API server and a stand-in audit sink that confirms or
// refuses. The real exporter acknowledgement is tested at the end, through the real OTel SDK.

const retentionWindow = 24 * time.Hour

// fakeSink is a decisionSink: it records what it was asked to confirm, and confirms or not.
type fakeSink struct {
	mu      sync.Mutex
	confirm bool
	events  []audit.Event
	// recorded: what was written without waiting for the sink (the results of the retention deletes).
	recorded []audit.Event
	// inOrder: every record, confirmed or recorded, in the order it came in.
	inOrder []audit.Event
}

func (s *fakeSink) Record(_ context.Context, ev audit.Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.recorded = append(s.recorded, ev)
	s.inOrder = append(s.inOrder, ev)
}

// result is the last record of action with the phase result, confirmed or merely recorded, in the order the records came in.
func (s *fakeSink) result(action string) audit.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out audit.Event
	for _, e := range s.inOrder {
		if e.Action == action && e.RecordPhase == audit.RecordPhaseResult {
			out = e
		}
	}
	return out
}

// results are the records of action with the phase result, in the order they came in.
func (s *fakeSink) results(action string) []audit.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []audit.Event
	for _, e := range s.inOrder {
		if e.Action == action && e.RecordPhase == audit.RecordPhaseResult {
			out = append(out, e)
		}
	}
	return out
}

func (s *fakeSink) Confirm(_ context.Context, ev audit.Event) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, ev)
	s.inOrder = append(s.inOrder, ev)
	return s.confirm
}

func (s *fakeSink) actions() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, e := range s.events {
		out = append(out, e.Action)
	}
	return out
}

type recEvents struct {
	mu sync.Mutex
	ev []plumbingevent.Event
}

func (r *recEvents) Event(_ runtime.Object, e plumbingevent.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ev = append(r.ev, e)
}

func (r *recEvents) warnings() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, e := range r.ev {
		if e.Type == plumbingevent.TypeWarning && e.Reason == reasonRetentionBlock {
			n++
		}
	}
	return n
}

type retHarness struct {
	t    *testing.T
	kube client.Client
	sink *fakeSink
	rec  *recEvents
	ret  *retention
	now  time.Time
}

func newRetHarness(t *testing.T, after time.Duration, sinkConfirms bool, objs ...client.Object) *retHarness {
	t.Helper()
	return newRetHarnessWith(t, after, sinkConfirms, false, objs...)
}

// newRetHarnessWith is newRetHarness with or without the deletion of accounts.
func newRetHarnessWith(t *testing.T, after time.Duration, sinkConfirms, withAccounts bool, objs ...client.Object) *retHarness {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := accessrequestv1alpha1.SchemeBuilder.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := userlifecyclev1alpha1.SchemeBuilder.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	kube := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).
		WithStatusSubresource(&accessrequestv1alpha1.AccessRequest{}, &accessrequestv1alpha1.CRMSubscriber{}).Build()
	h := &retHarness{t: t, kube: kube, sink: &fakeSink{confirm: sinkConfirms}, rec: &recEvents{}, now: time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)}
	c := newConnector(kube, kube, option.AccessRequestOptions{Namespace: testNamespace, RetentionAfterDecision: after},
		logging.NewNopLogger(), h.rec, nil, nil)
	c.now = func() time.Time { return h.now }
	c.withAccounts = withAccounts
	mp := metric.NewMeterProvider()
	t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })
	ret, err := newRetention(c, time.Second, h.sink, mp, logging.NewNopLogger())
	if err != nil {
		t.Fatal(err)
	}
	h.ret = ret
	return h
}

// decidedRequest is a request decided `age` before the harness clock, with its phase.
func decidedRequest(name, decision, phase string, age time.Duration, now time.Time) *accessrequestv1alpha1.AccessRequest {
	cr := newRequest("user-" + name)
	cr.Name, cr.UID = name, types.UID("uid-"+nameToUID(name))
	cr.Spec.Decision = decision
	cr.Annotations = map[string]string{
		accessrequestv1alpha1.AnnotationDecidedBy:    testAdmin,
		accessrequestv1alpha1.AnnotationDecidedValue: decision,
	}
	at := metav1.NewTime(now.Add(-age))
	cr.Status.Phase, cr.Status.DecidedBy, cr.Status.DecidedAt = phase, testAdmin, &at
	return cr
}

func nameToUID(s string) string { return strings.ReplaceAll(s, " ", "-") }

func pendingRequest(name string) *accessrequestv1alpha1.AccessRequest {
	cr := newRequest("user-" + name)
	cr.Name, cr.UID = name, types.UID("uid-"+nameToUID(name))
	cr.Status.Phase = accessrequestv1alpha1.PhasePending
	return cr
}

func (h *retHarness) sweep() {
	h.t.Helper()
	if err := h.ret.sweep(context.Background()); err != nil {
		h.t.Fatal(err)
	}
}

func (h *retHarness) get(name string) (*accessrequestv1alpha1.AccessRequest, bool) {
	h.t.Helper()
	cr := &accessrequestv1alpha1.AccessRequest{}
	err := h.kube.Get(context.Background(), client.ObjectKey{Namespace: testNamespace, Name: name}, cr)
	if kerrors.IsNotFound(err) {
		return nil, false
	}
	if err != nil {
		h.t.Fatal(err)
	}
	return cr, true
}

func (h *retHarness) mustExist(name string) *accessrequestv1alpha1.AccessRequest {
	h.t.Helper()
	cr, ok := h.get(name)
	if !ok {
		h.t.Fatalf("%s was deleted, want it kept", name)
	}
	return cr
}

func (h *retHarness) mustBeDeleted(name string) {
	h.t.Helper()
	if _, ok := h.get(name); ok {
		h.t.Fatalf("%s is kept, want it deleted", name)
	}
}

// Approved and rejected requests older than the window, their decision confirmed, are
// deleted; each leaves exactly a decision record and a deletion record.
func TestDecidedRequestsPastTheWindowAreDeleted(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct{ decision, phase string }{
		{accessrequestv1alpha1.DecisionApproved, accessrequestv1alpha1.PhaseEmailQueued},
		{accessrequestv1alpha1.DecisionApproved, accessrequestv1alpha1.PhaseOnboarded},
		{accessrequestv1alpha1.DecisionApproved, accessrequestv1alpha1.PhaseConflict},
		{accessrequestv1alpha1.DecisionRejected, accessrequestv1alpha1.PhaseRejected},
	} {
		t.Run(tc.decision+"/"+tc.phase, func(t *testing.T) {
			h := newRetHarness(t, retentionWindow, true, decidedRequest("old", tc.decision, tc.phase, retentionWindow+time.Hour, now))
			h.sweep()
			h.mustBeDeleted("old")
			if got, want := strings.Join(h.sink.actions(), ","), auditActionDecision+","+auditActionRetentionDelete; got != want {
				t.Fatalf("records = %s, want %s", got, want)
			}
		})
	}
}

// Younger than the window: kept, but its decision is already recorded and persisted, so it can
// be deleted the moment the window ends.
func TestYoungDecidedRequestIsKeptAndItsDecisionRecorded(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	h := newRetHarness(t, retentionWindow, true, decidedRequest("young", accessrequestv1alpha1.DecisionApproved, accessrequestv1alpha1.PhaseEmailQueued, retentionWindow-time.Hour, now))
	h.sweep()
	cr := h.mustExist("young")
	if !recorded(cr) {
		t.Fatalf("the decision is not recorded: %+v", cr.Status.Audit)
	}
	if got := strings.Join(h.sink.actions(), ","); got != auditActionDecision {
		t.Fatalf("records = %s, want only the decision", got)
	}
	// An hour later the window has ended: deleted, and the decision is not recorded again.
	h.now = h.now.Add(time.Hour + time.Minute)
	h.sweep()
	h.mustBeDeleted("young")
	if got, want := strings.Join(h.sink.actions(), ","), auditActionDecision+","+auditActionRetentionDelete; got != want {
		t.Fatalf("records = %s, want %s", got, want)
	}
}

// A pending request is never touched, however old: nothing is recorded or deleted.
func TestPendingRequestIsKeptForever(t *testing.T) {
	h := newRetHarness(t, retentionWindow, true, pendingRequest("pending"))
	h.now = h.now.Add(10 * 365 * 24 * time.Hour)
	h.sweep()
	cr := h.mustExist("pending")
	if cr.Status.Audit != nil || len(h.sink.actions()) != 0 {
		t.Fatalf("a pending request was touched: audit %+v, records %v", cr.Status.Audit, h.sink.actions())
	}
}

// Past the window but the sink does not confirm: kept, RetentionBlocked True, one Warning
// event however many passes; confirmed later, deleted and the condition is gone with it.
func TestUnconfirmedRequestIsKeptWithAWarningUntilItCanBeRecorded(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	h := newRetHarness(t, retentionWindow, false, decidedRequest("old", accessrequestv1alpha1.DecisionApproved, accessrequestv1alpha1.PhaseEmailQueued, 3*retentionWindow, now))
	for i := 0; i < 3; i++ {
		h.sweep()
	}
	cr := h.mustExist("old")
	c := cr.GetCondition(accessrequestv1alpha1.TypeRetentionBlocked)
	if c.Status != metav1.ConditionTrue || c.Reason != accessrequestv1alpha1.ReasonAuditRecordNotConfirmed {
		t.Fatalf("condition = %+v, want True/AuditRecordNotConfirmed", c)
	}
	if a := cr.Status.Audit; a == nil || a.DecisionRecordedAt != nil || a.RecordedDecidedAt != nil {
		t.Fatalf("status.audit says the decision is recorded without a confirmation: %+v", a)
	}
	if n := h.rec.warnings(); n != 1 {
		t.Fatalf("%d Warning events, want 1 (on the transition, not each pass)", n)
	}
	for _, a := range h.sink.actions() {
		if a == auditActionRetentionDelete {
			t.Fatal("a deletion record was emitted before the decision was recorded")
		}
	}

	h.sink.confirm = true
	h.sweep()
	h.mustBeDeleted("old")
}

// The decision is confirmed but the deletion's own record is not: kept, warned.
func TestDeletionRecordMustBeConfirmedToo(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	cr := decidedRequest("old", accessrequestv1alpha1.DecisionRejected, accessrequestv1alpha1.PhaseRejected, 2*retentionWindow, now)
	h := newRetHarness(t, retentionWindow, true, cr)
	h.sink.confirm = true
	// Confirm the decision only.
	sink := &selectiveSink{inner: h.sink, refuse: auditActionRetentionDelete}
	h.ret.sink = sink
	h.sweep()
	got := h.mustExist("old")
	if !recorded(got) {
		t.Fatal("the decision record was confirmed and must be persisted")
	}
	if c := got.GetCondition(accessrequestv1alpha1.TypeRetentionBlocked); c.Status != metav1.ConditionTrue {
		t.Fatalf("condition = %+v, want True", c)
	}
	if h.rec.warnings() != 1 {
		t.Fatalf("%d Warning events, want 1", h.rec.warnings())
	}
	sink.refuse = ""
	h.sweep()
	h.mustBeDeleted("old")
}

type selectiveSink struct {
	inner  *fakeSink
	refuse string
}

func (s *selectiveSink) Confirm(ctx context.Context, ev audit.Event) bool {
	ok := s.inner.Confirm(ctx, ev)
	return ok && ev.Action != s.refuse
}

func (s *selectiveSink) Record(ctx context.Context, ev audit.Event) { s.inner.Record(ctx, ev) }

// Retention off (zero): no sweep exists, so nothing is recorded or deleted.
func TestRetentionOffDeletesNothing(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	scheme := runtime.NewScheme()
	_ = accessrequestv1alpha1.SchemeBuilder.AddToScheme(scheme)
	kube := fake.NewClientBuilder().WithScheme(scheme).
		WithObjects(decidedRequest("old", accessrequestv1alpha1.DecisionApproved, accessrequestv1alpha1.PhaseEmailQueued, 100*retentionWindow, now)).Build()
	c := newConnector(kube, kube, option.AccessRequestOptions{Namespace: testNamespace}, logging.NewNopLogger(), &recEvents{}, nil, nil)
	ret, err := newRetention(c, time.Second, &fakeSink{confirm: true}, metric.NewMeterProvider(), logging.NewNopLogger())
	if err != nil || ret != nil {
		t.Fatalf("newRetention = %v, %v: want no sweep when retention is off", ret, err)
	}
}

// An approved request still being provisioned is kept past its window, with the condition;
// once it has settled it is deleted.
func TestApprovedRequestStillProvisioningIsKept(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	h := newRetHarness(t, retentionWindow, true, decidedRequest("busy", accessrequestv1alpha1.DecisionApproved, accessrequestv1alpha1.PhaseUserCreated, 2*retentionWindow, now))
	h.sweep()
	cr := h.mustExist("busy")
	if c := cr.GetCondition(accessrequestv1alpha1.TypeRetentionBlocked); c.Reason != accessrequestv1alpha1.ReasonProvisioningInProgress {
		t.Fatalf("condition = %+v, want ProvisioningInProgress", c)
	}
	cr.Status.Phase = accessrequestv1alpha1.PhaseEmailQueued
	if err := h.kube.Status().Update(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	h.sweep()
	h.mustBeDeleted("busy")
}

// A decision with no stamp of its own (not attributed) is not a decision to the sweep: kept.
func TestUnattributedDecisionIsNeverDeleted(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	cr := decidedRequest("raw", accessrequestv1alpha1.DecisionApproved, accessrequestv1alpha1.PhaseApproved, 2*retentionWindow, now)
	cr.Annotations = nil
	cr.Status.DecidedBy, cr.Status.DecidedAt = "", nil
	h := newRetHarness(t, retentionWindow, true, cr)
	h.sweep()
	h.mustExist("raw")
	if len(h.sink.actions()) != 0 {
		t.Fatalf("records = %v, want none", h.sink.actions())
	}
}

// A record made for an earlier decision does not stand for a later one: a request turned from
// approved to rejected needs its own record before it can be deleted.
func TestARecordOfAnEarlierDecisionIsNotEnough(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	cr := decidedRequest("flip", accessrequestv1alpha1.DecisionRejected, accessrequestv1alpha1.PhaseRejected, 2*retentionWindow, now)
	earlier := metav1.NewTime(now.Add(-5 * retentionWindow))
	recordedAt := metav1.NewTime(now.Add(-5 * retentionWindow))
	cr.Status.Audit = &accessrequestv1alpha1.AuditStatus{DecisionRecordedAt: &recordedAt, RecordedDecidedAt: &earlier}
	h := newRetHarness(t, retentionWindow, false, cr)
	h.sweep()
	h.mustExist("flip")
	if got := strings.Join(h.sink.actions(), ","); got != auditActionDecision {
		t.Fatalf("records = %s, want the new decision to be recorded first", got)
	}
}

// No record carries personal data: not the name, email, company, country, phone, use case or
// reject reason of the request.
func TestRetentionRecordsCarryNoPersonalData(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	cr := decidedRequest("old", accessrequestv1alpha1.DecisionRejected, accessrequestv1alpha1.PhaseRejected, 2*retentionWindow, now)
	cr.Spec.Phone, cr.Spec.RejectReason = "+393000000000", "reason-sentinel"
	h := newRetHarness(t, retentionWindow, true, cr)
	h.sweep()
	h.mustBeDeleted("old")
	pii := []string{cr.Spec.FirstName, cr.Spec.LastName, cr.Spec.Email, cr.Spec.Company, cr.Spec.UseCase, cr.Spec.Phone, cr.Spec.RejectReason}
	for _, ev := range h.sink.events {
		s := fmt.Sprintf("%+v", ev)
		for _, p := range pii {
			if strings.Contains(s, p) {
				t.Errorf("record %s carries personal data", ev.Action)
			}
		}
	}
	for _, e := range h.rec.ev {
		for _, p := range pii {
			if strings.Contains(e.Message, p) {
				t.Errorf("an event carries personal data")
			}
		}
	}
}

// The strict env parse: a typo is an error, never "off".
func TestRetentionEnvIsParsedStrictly(t *testing.T) {
	base := map[string]string{}
	_ = base
	for _, tc := range []struct {
		val  string
		want time.Duration
		bad  bool
	}{
		{"", 0, false}, {"720h", 720 * time.Hour, false}, {"2m", 2 * time.Minute, false}, {"0", 0, false},
		{"30days", 0, true}, {"-1h", 0, true}, {"10s", 0, true},
	} {
		t.Run(tc.val, func(t *testing.T) {
			setARTestEnv(t)
			t.Setenv(arEnv+"RETENTION_AFTER_DECISION", tc.val)
			o, err := OptionsFromEnv()
			if tc.bad {
				if err == nil {
					t.Fatalf("%q accepted", tc.val)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if o.RetentionAfterDecision != tc.want {
				t.Fatalf("retention = %s, want %s", o.RetentionAfterDecision, tc.want)
			}
		})
	}
}

// The real chain: the decision and deletion records go through the real Emitter and OTel SDK,
// conform to schema v1, and are confirmed only when the exporter reports the sink accepted
// them. An exporter that fails confirms nothing.
type countingExporter struct {
	mu   sync.Mutex
	fail bool
	recs []log.Record
}

func (e *countingExporter) Export(_ context.Context, recs []log.Record) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.fail {
		return errors.New("sink unavailable")
	}
	for _, r := range recs {
		e.recs = append(e.recs, r.Clone())
	}
	return nil
}
func (*countingExporter) Shutdown(context.Context) error   { return nil }
func (*countingExporter) ForceFlush(context.Context) error { return nil }

func TestConfirmationFollowsTheExporterAcknowledgement(t *testing.T) {
	withPrev := func(ev audit.Event) audit.Event { ev.Preview = audit.PreviewFalse; return ev }
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	exp := &countingExporter{fail: true}
	acks := auditing.NewAcks()
	lp := log.NewLoggerProvider(log.WithProcessor(log.NewSimpleProcessor(auditing.AckExporter(exp, acks))))
	defer func() { _ = lp.Shutdown(context.Background()) }()
	em := auditing.NewProviderEmitter(lp, "system:serviceaccount:krateo-system:identity-lifecycle", nil)
	sink := ackedSink{Em: em, Acks: acks, Flush: lp.ForceFlush}

	cr := decidedRequest("old", accessrequestv1alpha1.DecisionApproved, accessrequestv1alpha1.PhaseEmailQueued, 2*retentionWindow, now)
	cr.ResourceVersion = "7"
	cr.Status.DecidedBy = "decider-user"

	if sink.Confirm(context.Background(), withPrev(decisionEvent(cr))) {
		t.Fatal("confirmed although the exporter failed")
	}
	exp.fail = false
	if !sink.Confirm(context.Background(), withPrev(decisionEvent(cr))) {
		t.Fatal("not confirmed although the exporter accepted the record")
	}
	if !sink.Confirm(context.Background(), withPrev(deletionEvent(cr))) {
		t.Fatal("deletion record not confirmed")
	}
	if (ackedSink{Em: nil, Acks: acks}).Confirm(context.Background(), withPrev(decisionEvent(cr))) {
		t.Fatal("confirmed with the audit plane off")
	}

	if len(exp.recs) != 2 {
		t.Fatalf("%d records exported, want 2", len(exp.recs))
	}
	for _, r := range exp.recs {
		audittest.AssertConformant(t, audit.WriterController, r)
		attrs := map[string]string{}
		for _, kv := range audittest.Attributes(r) {
			attrs[string(kv.Key)] = kv.Value.Emit()
		}
		for k, v := range attrs {
			for _, p := range []string{cr.Spec.Email, cr.Spec.FirstName, cr.Spec.LastName, cr.Spec.Company} {
				if strings.Contains(v, p) {
					t.Errorf("attribute %s carries personal data", k)
				}
			}
		}
		if attrs[audit.KeyObjectUID] != string(cr.UID) {
			t.Errorf("object uid = %q, want the request's", attrs[audit.KeyObjectUID])
		}
	}
	d := map[string]string{}
	for _, kv := range audittest.Attributes(exp.recs[0]) {
		d[string(kv.Key)] = kv.Value.Emit()
	}
	if d[audit.KeyUserName] != "decider-user" || d[audit.KeyAction] != auditActionDecision || exp.recs[0].Body().AsString() != bodyDecisionApproved {
		t.Fatalf("decision record: actor %q action %q body %q", d[audit.KeyUserName], d[audit.KeyAction], exp.recs[0].Body().AsString())
	}
}

var _ = commonv1.Condition{}

// setARTestEnv sets the minimum the controller needs to start.
func setARTestEnv(t *testing.T) {
	t.Helper()
	t.Setenv(arEnv+"ENABLED", "true")
	for k, v := range map[string]string{
		"KEYCLOAK_URL": "https://kc.example.com", "KEYCLOAK_REALM": "r", "KEYCLOAK_CLIENT_ID": "c", "KEYCLOAK_ISSUER": "https://kc.example.com/realms/r",
		"KEYCLOAK_SECRET_FILE": "/var/run/secrets/keycloak/clientSecret",
		"AUTHN_URL":            "http://authn-internal.krateo-system.svc:8090", "AUTHN_TOKEN_FILE": "/var/run/secrets/authn/token",
		"CONFIRM_LINK_BASE_URL": "https://cmp.example.com/request-access/confirm",
		"SMTP_HOST":             "smtp.example.com", "SMTP_MAILBOX": "noreply@example.com",
		"SMTP_CLIENT_ID": "a", "SMTP_SECRET_FILE": "/var/run/secrets/smtp/secret",
		"SMTP_TOKEN_URL": "https://idp.example.com/oauth2/token", "SMTP_TOKEN_SCOPE": "smtp.send",
	} {
		t.Setenv(arEnv+k, v)
	}
}

// The deletion is recorded twice with ONE request id: the intent (no outcome) confirmed before the request is
// deleted, then the result (success) after it. The result is not waited for.
func TestRetentionDeletionIsIntentThenResult(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	cr := decidedRequest("old", accessrequestv1alpha1.DecisionApproved, accessrequestv1alpha1.PhaseEmailQueued, 2*retentionWindow, now)
	h := newRetHarness(t, retentionWindow, true, cr)
	h.sweep()
	h.mustBeDeleted("old")
	var intent audit.Event
	for _, e := range h.sink.events {
		if e.Action == auditActionRetentionDelete {
			intent = e
		}
	}
	if intent.RecordPhase != audit.RecordPhaseIntent || intent.Outcome != "" || intent.RequestID == "" {
		t.Fatalf("the intent: %+v", intent)
	}
	res := h.sink.result(auditActionRetentionDelete)
	if res.RecordPhase != audit.RecordPhaseResult || res.Outcome != audit.OutcomeSuccess || res.RequestID != intent.RequestID {
		t.Fatalf("the result: %+v (intent id %s)", res, intent.RequestID)
	}
	if res.RecordKey() == intent.RecordKey() {
		t.Fatal("the intent and the result have the same record key")
	}
}

// resultRefusingSink refuses to confirm the results of one action while refuse is set.
type resultRefusingSink struct {
	inner  *fakeSink
	action string
	refuse bool
}

func (s *resultRefusingSink) Confirm(ctx context.Context, ev audit.Event) bool {
	ok := s.inner.Confirm(ctx, ev)
	return ok && !(s.refuse && ev.Action == s.action && ev.RecordPhase == audit.RecordPhaseResult)
}

func (s *resultRefusingSink) Record(ctx context.Context, ev audit.Event) { s.inner.Record(ctx, ev) }

// The request id of the CRM cleanup is stored before the intent is written: when the controller restarts between
// the cleanup and the record of its result, the result closes the same intent (no intent left without a result).
func TestCRMCleanupRequestIDSurvivesARestart(t *testing.T) {
	form := at0(2 * retentionWindow)
	gw := &fakeGateway{contact: &hubspot.Contact{ID: "42", CreatedAt: form.Add(time.Second)}}
	h := hsRetHarness(t, gw, form, true)
	sink := &resultRefusingSink{inner: h.sink, action: auditActionCRMCleanup, refuse: true}
	h.ret.sink = sink
	h.sweep() // the intent is accepted, the CRM is cleaned, the result is not accepted: the request is held
	cr := h.mustExist("old")
	var intent audit.Event
	for _, e := range h.sink.events {
		if e.Action == auditActionCRMCleanup && e.RecordPhase == audit.RecordPhaseIntent {
			intent = e
		}
	}
	if intent.RequestID == "" || cr.Status.CRM == nil || cr.Status.CRM.RetentionRequestID != intent.RequestID || cr.Status.CRM.RetentionDoneAt == nil {
		t.Fatalf("the id of the intent (%q) is stored in the status: %+v", intent.RequestID, cr.Status.CRM)
	}

	// The controller restarts: a new sweep with no memory of the first.
	mp := metric.NewMeterProvider()
	t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })
	restarted, err := newRetention(h.ret.c, time.Second, h.sink, mp, logging.NewNopLogger())
	if err != nil {
		t.Fatal(err)
	}
	h.ret = restarted
	h.sweep()
	h.mustBeDeleted("old")
	res := h.sink.result(auditActionCRMCleanup)
	if res.RecordPhase != audit.RecordPhaseResult || res.Outcome != audit.OutcomeSuccess || res.RequestID != intent.RequestID {
		t.Fatalf("after the restart the result closes the intent %s: %+v", intent.RequestID, res)
	}
	if n := strings.Count(gw.kinds(), "archive"); n != 1 {
		t.Fatalf("the CRM was cleaned %d times", n)
	}
}
