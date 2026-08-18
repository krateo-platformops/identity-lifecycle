// Package audit emits the canonical Krateo AuditEvent as an OTLP LogRecord
// on the shared OTel Collector -> ClickHouse otel_logs plane (D19a).
//
// It is trace-correlated: when a valid span is on ctx the SDK stamps
// TraceId/SpanId onto the record, joining otel_logs.idx_trace_id to the
// traces/logs the action caused. The cross-request business id rides W3C
// baggage (session.id), never a bespoke X-Krateo-Correlation-Id header.
//
// The OTLP LogRecord is the system of record for audit; a Kubernetes Event
// may be kept alongside it as a secondary, human-facing signal.
package audit

import (
	"context"

	"go.opentelemetry.io/otel/baggage"
	"go.opentelemetry.io/otel/log"
	"go.opentelemetry.io/otel/trace"
)

// baggageSessionKey is the W3C baggage member carrying the business/session
// correlation id. Origin (snowplow/portal) sets it; downstream controllers
// read it. This REPLACES the X-Krateo-Correlation-Id header entirely.
const baggageSessionKey = "session.id"

// Event is the caller-facing input. All fields are optional; unset fields are
// simply omitted from the record (a well-formed row is always emitted).
type Event struct {
	Message string // -> LogRecord.Body

	EndUserID string   // enduser.id
	UserName  string   // user.name
	UserRoles []string // user.roles

	Namespace  string // k8s.namespace.name
	Group      string // k8s.resource.group
	Version    string // k8s.resource.version
	Resource   string // k8s.resource.resource
	Kind       string // k8s.resource.kind
	ObjectName string // k8s.resource.name

	Action     string // krateo.action  (logical verb)
	HTTPMethod string // http.request.method
	StatusCode int    // http.response.status_code (0 => omitted)

	Outcome string // "success" | "failure" | "denied"
}

// Emitter wraps a single OTel Logs API Logger. Construct once at startup from
// the process LoggerProvider and inject it. A nil Emitter is a safe no-op, so
// callers can hold an optional Emitter without nil-guarding every call site.
type Emitter struct {
	logger log.Logger
}

// New returns an Emitter bound to logger. Obtain logger from your
// LoggerProvider via provider.Logger("github.com/krateo-platformops/identity-lifecycle/internal/audit").
func New(logger log.Logger) *Emitter { return &Emitter{logger: logger} }

// Emit writes one canonical AuditEvent. ctx MUST carry the active span (so the
// SDK stamps TraceId/SpanId) and baggage (so session.id is captured). A nil
// Emitter (audit disabled / OTEL_ENABLED unset) is a no-op.
func (e *Emitter) Emit(ctx context.Context, ev Event) {
	if e == nil || e.logger == nil {
		return
	}

	var rec log.Record

	rec.SetBody(log.StringValue(ev.Message))

	// Severity from outcome. Success => Info, anything else => Error.
	if ev.Outcome == "success" || ev.Outcome == "" {
		rec.SetSeverity(log.SeverityInfo)
		rec.SetSeverityText("INFO")
	} else {
		rec.SetSeverity(log.SeverityError)
		rec.SetSeverityText("ERROR")
	}

	attrs := []log.KeyValue{}
	add := func(k, v string) {
		if v != "" {
			attrs = append(attrs, log.String(k, v))
		}
	}
	// event.name = "audit" — the discriminator for every audit row. The
	// otel/log v0.10.0 Record carries no dedicated EventName field, so it is
	// stamped as a LogAttribute; this is exactly the shape the otel_logs query
	// filters on (LogAttributes['event.name']='audit').
	add("event.name", "audit")
	add("enduser.id", ev.EndUserID)
	add("user.name", ev.UserName)
	add("k8s.namespace.name", ev.Namespace)
	add("k8s.resource.group", ev.Group)
	add("k8s.resource.version", ev.Version)
	add("k8s.resource.resource", ev.Resource)
	add("k8s.resource.kind", ev.Kind)
	add("k8s.resource.name", ev.ObjectName)
	add("krateo.action", ev.Action)
	add("http.request.method", ev.HTTPMethod)
	add("outcome", ev.Outcome)

	if len(ev.UserRoles) > 0 {
		vals := make([]log.Value, len(ev.UserRoles))
		for i, r := range ev.UserRoles {
			vals[i] = log.StringValue(r)
		}
		attrs = append(attrs, log.Slice("user.roles", vals...))
	}
	if ev.StatusCode != 0 {
		attrs = append(attrs, log.Int("http.response.status_code", ev.StatusCode))
	}

	// Business/session correlation id from W3C baggage — NOT a header.
	if m := baggage.FromContext(ctx).Member(baggageSessionKey); m.Key() != "" {
		attrs = append(attrs, log.String("session.id", m.Value()))
	}

	// Optional belt-and-suspenders: the Logs SDK already stamps TraceId/SpanId
	// from ctx's span. We do NOT re-add them as attributes (they are LogRecord
	// fields, not LogAttributes). This block is only to guard against emitting
	// an audit event with no trace context at all — surface it for detection.
	if sc := trace.SpanContextFromContext(ctx); !sc.IsValid() {
		attrs = append(attrs, log.Bool("krateo.audit.no_trace_context", true))
	}

	rec.AddAttributes(attrs...)

	e.logger.Emit(ctx, rec) // SDK stamps Timestamp + TraceId/SpanId from ctx
}
