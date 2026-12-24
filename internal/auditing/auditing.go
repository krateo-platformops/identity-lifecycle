// Package auditing holds what every emit site of this controller shares on top
// of github.com/krateo-platformops/audit (schema v1, writer class controller):
// the Emitter for this controller's scope, the AUDIT-7 excluded-writes
// counter, the preview lookup and the status code an apiserver error carries.
// The controller's own principal is the library's audit.ControllerActor.
package auditing

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync/atomic"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/prometheus/client_golang/prometheus"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	otelprom "go.opentelemetry.io/otel/exporters/prometheus"
	"go.opentelemetry.io/otel/log"
	"go.opentelemetry.io/otel/metric"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// Scope is the instrumentation scope name of this controller's audit logger:
// the population the live krateo_audit queries select (audit schema v1,
// writer class controller). One per component, the "<module>/audit"
// convention of the audit library's docs/schema.md.
const Scope = "github.com/krateo-platformops/identity-lifecycle/audit"

// ScopeAction is the instrumentation scope of the groups service: its records are written by the action writer
// class, not the controller's. Whoever reads the records reads both scopes.
const ScopeAction = "github.com/krateo-platformops/identity-lifecycle/audit/action"

// NewActionEmitter builds the groups service's Emitter on lp's logger for ScopeAction: writer class action. The
// actor is always the person of each Event, so none is bound to the Emitter.
func NewActionEmitter(lp log.LoggerProvider, mp metric.MeterProvider) *audit.Emitter {
	opts := []audit.Option{audit.WithWriter(audit.WriterAction)}
	if mp != nil {
		opts = append(opts, audit.WithMeterProvider(mp))
	}
	return audit.New(lp.Logger(ScopeAction), opts...)
}

// NewProviderEmitter builds the controller's Emitter on lp's logger for
// Scope: the one place the scope is chosen.
func NewProviderEmitter(lp log.LoggerProvider, actor string, mp metric.MeterProvider) *audit.Emitter {
	return NewEmitter(lp.Logger(Scope), actor, mp)
}

// NewEmitter builds the controller's Emitter: writer class controller, the
// controller's ServiceAccount as the actor (when known, from
// audit.ControllerActor; "" leaves every record marked actor).
func NewEmitter(logger log.Logger, actor string, mp metric.MeterProvider) *audit.Emitter {
	opts := []audit.Option{audit.WithWriter(audit.WriterController)}
	if actor != "" {
		opts = append(opts, audit.WithActor(actor, audit.ClassController))
	}
	if mp != nil {
		opts = append(opts, audit.WithMeterProvider(mp))
	}
	return audit.New(logger, opts...)
}

// MetricExcluded counts the writes the AUDIT-7 predicate
// (krateo-platformops/installer#413) keeps out of the trail, by action and
// reason, never by identity: a reconcile that changes nothing, or a planned
// write that is already in effect. It is what tells "nothing changed" apart
// from "the trail missed it".
const MetricExcluded = "krateo.audit.writes.excluded"

// Reasons a write is excluded.
const (
	// ReasonUnchanged: the reconcile found the desired state in effect and
	// wrote nothing (status-only).
	ReasonUnchanged = "unchanged"
	// ReasonAlreadyApplied: a planned write found its effect already there
	// (an account already disabled, a membership already in place, an
	// object already deleted), so it changed nothing.
	ReasonAlreadyApplied = "already_applied"
	// ReasonWaiting: the reconcile can write nothing yet, because what it
	// would write to does not exist (a GroupMembership whose user or group
	// is not at the identity provider yet). Not "unchanged": the desired
	// state is not in effect, it is waiting.
	ReasonWaiting = "waiting"
)

// ActionReconcile is the krateo.action label of a whole reconcile that wrote
// nothing.
const ActionReconcile = "reconcile"

// Excluded is the excluded-writes counter. A nil *Excluded counts nothing.
type Excluded struct{ c metric.Int64Counter }

// NewExcluded registers the counter on mp (the global MeterProvider when nil).
// It fails when the counter cannot be registered: a controller that cannot
// count its exclusions must not run as if it could.
func NewExcluded(mp metric.MeterProvider) (*Excluded, error) {
	if mp == nil {
		mp = otel.GetMeterProvider()
	}
	c, err := mp.Meter("github.com/krateo-platformops/identity-lifecycle/auditing").Int64Counter(MetricExcluded,
		metric.WithDescription("Writes the AUDIT-7 predicate keeps out of the audit trail, by krateo.action and reason."))
	if err != nil {
		return nil, fmt.Errorf("cannot register %s: %w", MetricExcluded, err)
	}
	return &Excluded{c: c}, nil
}

// Add counts n excluded writes of action for reason.
func (x *Excluded) Add(ctx context.Context, action, reason string, n int) {
	if x == nil || n <= 0 {
		return
	}
	x.c.Add(ctx, int64(n), metric.WithAttributes(
		attribute.String(audit.KeyAction, action),
		attribute.String("reason", reason)))
}

// PreviewLabel is the Namespace label that marks the preview sandbox.
const (
	PreviewLabel      = "krateo.io/purpose"
	PreviewLabelValue = "preview-sandbox"
)

// Preview reads, from apiserver state, whether namespace is the preview
// sandbox: false for a cluster-scoped target (""), unknown when the
// Namespace cannot be read (the record is then marked preview). Never read
// from the object itself, whose labels its creator writes.
func Preview(ctx context.Context, r client.Reader, namespace string) audit.Preview {
	if namespace == "" {
		return audit.PreviewFalse
	}
	if r == nil {
		return audit.PreviewUnknown
	}
	ns := &corev1.Namespace{}
	if err := r.Get(ctx, types.NamespacedName{Name: namespace}, ns); err != nil {
		return audit.PreviewUnknown
	}
	return audit.PreviewOf(ns.Labels[PreviewLabel] == PreviewLabelValue)
}

// StatusCode is the status the apiserver answered with, when err carries one
// (0 otherwise: a transport error, or no answer).
func StatusCode(err error) int {
	var s apierrors.APIStatus
	if errors.As(err, &s) {
		return int(s.Status().Code)
	}
	return 0
}

// MeterProvider exports the audit counters (this package's
// MetricExcluded, and the library's krateo.audit.records.incomplete and
// krateo.audit.recorded_marker.unattached) on reg, the controller-runtime
// metrics registry served at :8080/metrics. Each counter is then a
// krateo_audit_*_total Prometheus series.
func MeterProvider(reg prometheus.Registerer) (*sdkmetric.MeterProvider, error) {
	exp, err := otelprom.New(otelprom.WithRegisterer(reg), otelprom.WithoutScopeInfo(), otelprom.WithoutTargetInfo())
	if err != nil {
		return nil, err
	}
	return sdkmetric.NewMeterProvider(sdkmetric.WithReader(exp)), nil
}

// KubeErrorType is error.type of a failed write to the API server, from the closed list of the audit library and never from the error's
// text: an answer 4xx (429 apart) is delegated_refused, 429 rate_limited, 5xx delegated_failed; a connection that never came about is
// transport, a request sent without an answer in time is no_answer; anything else is other. "" for no error.
func KubeErrorType(err error) string {
	if err == nil {
		return ""
	}
	var s apierrors.APIStatus
	if errors.As(err, &s) {
		switch code := int(s.Status().Code); {
		case code == 429:
			return audit.ErrorTypeRateLimited
		case code >= 500:
			return audit.ErrorTypeDelegatedFailed
		case code >= 400:
			return audit.ErrorTypeDelegatedRefused
		}
	}
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "dial" {
		return audit.ErrorTypeTransport
	}
	var ne net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
		return audit.ErrorTypeNoAnswer
	}
	return audit.ErrorTypeOther
}

// KubeOutcome maps an apiserver write's error to the record's outcome and
// status code. A success carries no code: the client does not surface it.
func KubeOutcome(err error) (string, int) {
	if err == nil {
		return audit.OutcomeSuccess, 0
	}
	return audit.OutcomeFailure, StatusCode(err)
}

// IdPOutcome maps an identity-provider write to the record's outcome and the
// status the provider answered, at the protocol level: anything but a 2xx
// answer is a failure, a 404 the controller treats as done included.
func IdPOutcome(w idp.Write, err error) (string, int) {
	if err == nil && w.Status > 0 && w.Status < 300 {
		return audit.OutcomeSuccess, w.Status
	}
	return audit.OutcomeFailure, w.Status
}

// Previews memoizes Preview per namespace. Use one per reconcile (it lives on
// the per-reconcile external): a pass that writes many records in one
// namespace reads its Namespace once. A failed read (PreviewUnknown) is not
// memoized, so the next record retries it. The zero value is ready to use.
type Previews struct{ m map[string]audit.Preview }

// Get is Preview, memoized.
func (p *Previews) Get(ctx context.Context, r client.Reader, namespace string) audit.Preview {
	if v, ok := p.m[namespace]; ok {
		return v
	}
	v := Preview(ctx, r, namespace)
	if v != audit.PreviewUnknown {
		if p.m == nil {
			p.m = map[string]audit.Preview{}
		}
		p.m[namespace] = v
	}
	return v
}

// A GapSink hands what the audit queue could not send (audit.Gap) to the writer's Emitter, which exists only after the queue does: the queue is
// built first, with Report, and Set is called once the Emitter is. Before Set, or with a nil Emitter, a gap is not recorded (it stays counted in
// the queue's metric).
type GapSink struct{ em atomic.Pointer[audit.Emitter] }

// Set is the Emitter the gaps are written with.
func (g *GapSink) Set(e *audit.Emitter) { g.em.Store(e) }

// Report writes the record of the gap.
func (g *GapSink) Report(ctx context.Context, gap audit.Gap) {
	if e := g.em.Load(); e != nil {
		e.Emit(ctx, audit.GapEvent(gap))
	}
}
