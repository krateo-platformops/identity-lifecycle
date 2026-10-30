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
//	OTEL_ENABLED                  master switch                (default false)
//	OTEL_EXPORTER_OTLP_ENDPOINT   collector OTLP/HTTP endpoint
package telemetry

import (
	"context"
	"time"

	"github.com/krateo-platformops/plumbing/env"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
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

	// EnvOTLPEndpoint is the OTLP/HTTP collector endpoint (e.g.
	// "otel-collector.krateo-system.svc:4318"). Consumed via the standard
	// OTEL_EXPORTER_OTLP_ENDPOINT env contract by both otlptracehttp and
	// otlploghttp.
	EnvOTLPEndpoint = "OTEL_EXPORTER_OTLP_ENDPOINT"

	// ServiceName is the resource service.name reported on every span and
	// audit LogRecord (-> otel_logs.ServiceName, the PRIMARY KEY).
	ServiceName = "krateo-identity-lifecycle"
)

// ShutdownFunc flushes and stops a telemetry pipeline. Always non-nil so the
// caller can `defer shutdown(ctx)` unconditionally; it is a no-op when the
// pipeline was not enabled.
type ShutdownFunc func(context.Context) error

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
func Setup(ctx context.Context, build string) (*sdklog.LoggerProvider, ShutdownFunc, error) {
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
	if ep := env.String(EnvOTLPEndpoint, ""); ep != "" {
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
	if ep := env.String(EnvOTLPEndpoint, ""); ep != "" {
		logOpts = append(logOpts, otlploghttp.WithEndpointURL(ep))
	}
	logExp, err := otlploghttp.New(ctx, logOpts...)
	if err != nil {
		// Best effort: tear down the trace pipeline we already stood up so
		// we do not leak an exporter on partial failure.
		_ = tp.Shutdown(ctx)
		return nil, noop, err
	}
	lp := sdklog.NewLoggerProvider(
		sdklog.WithResource(res),
		sdklog.WithProcessor(sdklog.NewBatchProcessor(logExp)),
	)

	shutdown := func(c context.Context) error {
		// Flush logs first (audit is the system of record), then traces.
		errLog := lp.Shutdown(c)
		errTrace := tp.Shutdown(c)
		if errLog != nil {
			return errLog
		}
		return errTrace
	}

	return lp, shutdown, nil
}
