// Package telemetry wires krateo-identity-lifecycle's OpenTelemetry pipeline
// for the D19a canonical audit-event plane: a trace pipeline (so every
// reconcile runs inside a real span) plus a Logs SDK pipeline (so the audit
// AuditEvent is emitted as an OTLP LogRecord onto the shared OTel Collector ->
// ClickHouse otel_logs plane, trace-correlated via TraceId/SpanId).
//
// GATING (mirrors the snowplow contract): Setup is a no-op unless OTEL_ENABLED
// resolves to true. When the gate is off it registers NOTHING — no
// TracerProvider, no LoggerProvider, no propagator, no exporter — so the
// global otel.GetTracerProvider() stays the no-op default and the off-path is
// byte-identical to the pre-OTel binary. The returned LoggerProvider is nil in
// that case; callers must treat a nil provider as "audit emission disabled".
//
//	OTEL_ENABLED                         master switch          (default false)
//	OTEL_EXPORTER_OTLP_ENDPOINT          collector OTLP/HTTP base URL, e.g. http://<node>:4318
//	OTEL_EXPORTER_OTLP_TRACES_ENDPOINT   traces URL, used as-is (wins over the base)
//	OTEL_EXPORTER_OTLP_LOGS_ENDPOINT     logs URL, used as-is   (wins over the base)
//
// ENDPOINTS. Both exporters get their URL through signalEndpointURL, one rule
// for both signals; see its comment for why the signal path is appended here
// rather than left to the exporter.
package telemetry

import (
	"context"
	"log/slog"
	"net/url"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
	"github.com/krateo-platformops/plumbing/env"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/propagation"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.26.0"
)

const (
	// EnvEnabled is the master OTel switch. Default false. When unset the
	// whole telemetry pipeline (traces + logs) stays off and Setup is a
	// no-op, preserving the byte-identical off-path guarantee.
	EnvEnabled = "OTEL_ENABLED"

	// EnvOTLPEndpoint is the collector's OTLP/HTTP base URL, e.g.
	// http://<node>:4318, shared by both signals. Each signal's path is
	// appended to it (see signalEndpointURL).
	EnvOTLPEndpoint = "OTEL_EXPORTER_OTLP_ENDPOINT"

	// EnvOTLPTracesEndpoint is the traces-specific OTLP/HTTP URL. When set it
	// wins over EnvOTLPEndpoint and is used as-is (OTel spec: per-signal
	// endpoint URLs are not modified).
	EnvOTLPTracesEndpoint = "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"

	// EnvOTLPLogsEndpoint is the logs-specific OTLP/HTTP URL; same rule as
	// EnvOTLPTracesEndpoint.
	EnvOTLPLogsEndpoint = "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT"

	// TracesPath and LogsPath are the OTLP/HTTP signal paths (OTLP spec,
	// "OTLP/HTTP Request").
	TracesPath = "/v1/traces"
	LogsPath   = "/v1/logs"

	// ServiceName is the resource service.name reported on every span and
	// audit LogRecord (-> otel_logs.ServiceName, the PRIMARY KEY).
	ServiceName = "krateo-identity-lifecycle"
)

// StoppedMessage is the message of the last line of a program with an audit queue: how many records the stop could not send any more
// (notSentAtStop; 0 when every one was accepted) and how many could not be sent since the start, that number included.
const StoppedMessage = "audit: stopped"

// ShutdownFunc flushes and stops a telemetry pipeline. Always non-nil so the
// caller can `defer shutdown(ctx)` unconditionally; it is a no-op when the
// pipeline was not enabled.
type ShutdownFunc func(context.Context) error

type setupOptions struct {
	acks      *auditing.Acks
	queueSize int
	queue     *auditQueue
	mp        metric.MeterProvider
}

// auditQueue is what WithAuditQueue asks for.
type auditQueue struct {
	writer               audit.Writer
	gap                  func(context.Context, audit.Gap)
	maxBytes, maxRecords int
	noWait               bool
}

// WithAuditQueue sends the audit records through the audit library's export queue of the given writer class instead of the SDK's batch
// processor: what cannot be sent is kept and repeated, and what is lost is counted and reported. gap, when not nil, is given what could not
// be sent so that the writer's own Emitter records it (a writer that has no audit.gap record passes nil). The queue holds at most maxBytes
// (the library's estimate of the records' size; the encoding of one request comes on top) and maxRecords; the exporter's own repeats are
// switched off, so that the queue is the one that repeats. It replaces WithQueueSize.
func WithAuditQueue(w audit.Writer, gap func(context.Context, audit.Gap), maxBytes, maxRecords int) Option {
	return func(o *setupOptions) {
		o.queue = &auditQueue{writer: w, gap: gap, maxBytes: maxBytes, maxRecords: maxRecords}
	}
}

// WithAuditQueueNoWait makes a record that finds the queue full count as not sent at once, instead of after the library's wait of 2 s: for a
// caller that writes many records in a row and is told by the acknowledgements that one was not taken. It follows WithAuditQueue.
func WithAuditQueueNoWait() Option {
	return func(o *setupOptions) {
		if o.queue != nil {
			o.queue.noWait = true
		}
	}
}

// WithMeterProvider is where the audit queue counts what it could not send (krateo.audit.queue.not_sent).
func WithMeterProvider(mp metric.MeterProvider) Option { return func(o *setupOptions) { o.mp = mp } }

// Option configures Setup.
type Option func(*setupOptions)

// WithAcks records, in acks, the audit records the OTLP endpoint accepted.
// WithQueueSize sets the capacity of the audit log queue (default: the SDK's 2048). A service that writes many records
// at once and must know that every one was accepted (the groups service: one intent per person of a deleted group, up
// to 10,000) needs a queue that holds them all: the batch processor drops what does not fit, and a dropped record is
// never acknowledged.
func WithQueueSize(n int) Option { return func(o *setupOptions) { o.queueSize = n } }

func WithAcks(acks *auditing.Acks) Option { return func(o *setupOptions) { o.acks = acks } }

// Enabled reports whether telemetry resolves to enabled (OTEL_ENABLED).
func Enabled() bool {
	return env.Bool(EnvEnabled, false)
}

// Setup wires, when OTEL_ENABLED is true:
//   - an OTLP/HTTP trace exporter + batch TracerProvider registered as the
//     global TracerProvider, with the composite W3C TraceContext + Baggage
//     propagator (so an inbound traceparent/baggage from snowplow links the
//     controller's action, and outbound baggage — session.id — is carried);
//   - an OTLP/HTTP log exporter + batch LoggerProvider sharing the SAME
//     Resource (service.name/service.version identical on logs and spans).
//
// It returns the LoggerProvider (to build the audit Logger) and a single
// shutdown that flushes both pipelines. When the gate is off it returns a nil
// provider and a no-op ShutdownFunc and registers nothing.
//
// build is recorded as the service.version resource attribute.
//
// With WithAcks the log exporter is wrapped so that acks learns which audit records the OTLP
// endpoint accepted (see auditing.AckExporter).
func Setup(ctx context.Context, build string, opts ...Option) (*sdklog.LoggerProvider, ShutdownFunc, error) {
	var so setupOptions
	for _, o := range opts {
		o(&so)
	}
	noop := func(context.Context) error { return nil }

	if !Enabled() {
		return nil, noop, nil
	}

	// Shared Resource: service.name/service.version identical on spans and
	// audit LogRecords so the otel_logs <-> otel_traces join is exact.
	res, err := resource.New(ctx,
		resource.WithAttributes(
			semconv.ServiceName(ServiceName),
			semconv.ServiceVersion(build),
		),
	)
	if err != nil && res == nil {
		res = resource.Default()
	}

	// --- trace pipeline ---
	traceOpts := []otlptracehttp.Option{}
	if ep, ok := endpointURL(EnvOTLPTracesEndpoint, TracesPath); ok {
		traceOpts = append(traceOpts, otlptracehttp.WithEndpointURL(ep))
	}
	traceExp, err := otlptracehttp.New(ctx, traceOpts...)
	if err != nil {
		return nil, noop, err
	}
	tp := sdktrace.NewTracerProvider(
		sdktrace.WithBatcher(traceExp, sdktrace.WithBatchTimeout(5*time.Second)),
		sdktrace.WithResource(res),
	)
	otel.SetTracerProvider(tp)
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{},
		propagation.Baggage{},
	))

	// --- logs pipeline (audit plane) ---
	logOpts := []otlploghttp.Option{}
	if ep, ok := endpointURL(EnvOTLPLogsEndpoint, LogsPath); ok {
		logOpts = append(logOpts, otlploghttp.WithEndpointURL(ep))
	}
	if so.queue != nil {
		// The queue repeats, and says when it gives up: the exporter's own repeats would hide that from it.
		logOpts = append(logOpts, otlploghttp.WithRetry(otlploghttp.RetryConfig{Enabled: false}))
	}
	logExp, err := otlploghttp.New(ctx, logOpts...)
	if err != nil {
		// Best effort: tear down the trace pipeline we already stood up so
		// we do not leak an exporter on partial failure.
		_ = tp.Shutdown(ctx)
		return nil, noop, err
	}
	var exporter sdklog.Exporter = logExp
	if so.acks != nil {
		exporter = auditing.AckExporter(logExp, so.acks)
	}
	var processor sdklog.Processor
	var queue *audit.Queue
	if q := so.queue; q != nil {
		qo := []audit.QueueOption{audit.WithQueueWriter(q.writer), audit.WithQueueLimits(q.maxBytes, q.maxRecords), audit.WithQueueLogger(slog.Default())}
		if q.gap != nil {
			qo = append(qo, audit.WithQueueGapReporter(q.gap))
		}
		if so.mp != nil {
			qo = append(qo, audit.WithQueueMeterProvider(so.mp))
		}
		if q.noWait {
			qo = append(qo, audit.WithQueueWait(0))
		}
		queue = audit.NewQueue(exporter, qo...)
		processor = queue
	} else {
		var batchOpts []sdklog.BatchProcessorOption
		if so.queueSize > 0 {
			batchOpts = append(batchOpts, sdklog.WithMaxQueueSize(so.queueSize))
		}
		processor = sdklog.NewBatchProcessor(exporter, batchOpts...)
	}
	lp := sdklog.NewLoggerProvider(
		sdklog.WithResource(res),
		sdklog.WithProcessor(processor),
	)

	shutdown := func(c context.Context) error {
		// Flush logs first (audit is the system of record), then traces.
		errLog := lp.Shutdown(c)
		errTrace := tp.Shutdown(c)
		if queue != nil {
			atStop, all := queue.NotSentBy(audit.GapShutdown), queue.NotSent()
			level := slog.LevelInfo
			if atStop > 0 {
				level = slog.LevelWarn
			}
			slog.Log(context.WithoutCancel(c), level, StoppedMessage, "notSentAtStop", atStop, "notSentSinceStart", all)
		}
		if errLog != nil {
			return errLog
		}
		return errTrace
	}

	return lp, shutdown, nil
}

// endpointURL is the URL one signal's exporter posts to, and whether one is
// configured at all (if not, the exporter keeps its own default).
//
// The signal-specific variable (signalEnv), when set, is returned verbatim.
// Without this branch the WithEndpointURL option built from the base variable
// would override it, since exporter options take precedence over the
// environment. Otherwise OTEL_EXPORTER_OTLP_ENDPOINT goes through
// signalEndpointURL.
func endpointURL(signalEnv, signalPath string) (string, bool) {
	if ep := env.String(signalEnv, ""); ep != "" {
		return ep, true
	}
	if ep := env.String(EnvOTLPEndpoint, ""); ep != "" {
		return signalEndpointURL(ep, signalPath), true
	}
	return "", false
}

// signalEndpointURL turns the shared OTLP base URL into one signal's URL.
//
// WHY (snowplow#596). Both exporters' WithEndpointURL take the URL literally.
// otlptracehttp (since v1.45.0) sets an empty path to "/", and otlploghttp
// v0.21.0 records the empty path as explicitly set, so neither appends its
// default signal path. With the platform's bare base,
// http://$(HOST_IP):4318, every span batch AND every audit LogRecord would
// POST to "/" and the collector answers 404. An empty or "/" path therefore
// gets signalPath, as the OTLP spec appends it to the base endpoint. A
// non-root path is kept as-is, so an operator who already wrote the full
// signal URL is not double-suffixed (same rule as snowplow's
// otelresource.SignalEndpointURL, alert-provider and access-review).
//
// An unparseable or host-less value is returned unchanged; the exporter
// reports it.
func signalEndpointURL(raw, signalPath string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return raw
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = signalPath
	}
	return u.String()
}
