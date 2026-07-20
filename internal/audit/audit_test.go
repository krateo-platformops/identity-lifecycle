package audit

import (
	"context"
	"sync"
	"testing"

	"go.opentelemetry.io/otel/baggage"
	otellog "go.opentelemetry.io/otel/log"
	sdklog "go.opentelemetry.io/otel/sdk/log"
)

// capturingExporter records every LogRecord the SDK flushes so the test can
// assert the canonical AuditEvent shape.
type capturingExporter struct {
	mu      sync.Mutex
	records []sdklog.Record
}

func (c *capturingExporter) Export(_ context.Context, recs []sdklog.Record) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.records = append(c.records, recs...)
	return nil
}
func (c *capturingExporter) Shutdown(context.Context) error   { return nil }
func (c *capturingExporter) ForceFlush(context.Context) error { return nil }

func newTestEmitter(t *testing.T) (*Emitter, *capturingExporter, *sdklog.LoggerProvider) {
	t.Helper()
	exp := &capturingExporter{}
	lp := sdklog.NewLoggerProvider(
		sdklog.WithProcessor(sdklog.NewSimpleProcessor(exp)),
	)
	return New(lp.Logger("test")), exp, lp
}

func attr(r sdklog.Record, key string) (otellog.Value, bool) {
	var (
		val   otellog.Value
		found bool
	)
	r.WalkAttributes(func(kv otellog.KeyValue) bool {
		if kv.Key == key {
			val, found = kv.Value, true
			return false
		}
		return true
	})
	return val, found
}

func TestEmitCanonicalShape(t *testing.T) {
	em, exp, lp := newTestEmitter(t)
	defer lp.Shutdown(context.Background())

	// session.id must be read from W3C baggage, never a header.
	m, err := baggage.NewMember("session.id", "sess-123")
	if err != nil {
		t.Fatal(err)
	}
	bag, err := baggage.New(m)
	if err != nil {
		t.Fatal(err)
	}
	ctx := baggage.ContextWithBaggage(context.Background(), bag)

	em.Emit(ctx, Event{
		Message:    "disabled user",
		EndUserID:  "alice",
		UserName:   "alice",
		UserRoles:  []string{"admin"},
		Namespace:  "tenant-a",
		Group:      "rbac.authorization.k8s.io",
		Version:    "v1",
		Resource:   "rolebindings",
		Kind:       "RoleBinding",
		ObjectName: "grant-1",
		Action:     "deactivate.user",
		Outcome:    "success",
	})

	if len(exp.records) != 1 {
		t.Fatalf("expected 1 audit record, got %d", len(exp.records))
	}
	rec := exp.records[0]

	if got := rec.Body().AsString(); got != "disabled user" {
		t.Fatalf("body = %q", got)
	}
	if rec.Severity() != otellog.SeverityInfo {
		t.Fatalf("success must map to SeverityInfo, got %v", rec.Severity())
	}
	for key, want := range map[string]string{
		"event.name":         "audit",
		"enduser.id":         "alice",
		"user.name":          "alice",
		"k8s.namespace.name": "tenant-a",
		"k8s.resource.group": "rbac.authorization.k8s.io",
		"k8s.resource.kind":  "RoleBinding",
		"k8s.resource.name":  "grant-1",
		"krateo.action":      "deactivate.user",
		"outcome":            "success",
		"session.id":         "sess-123", // read from W3C baggage, not a header
	} {
		v, ok := attr(rec, key)
		if !ok {
			t.Fatalf("missing attribute %q", key)
		}
		if v.AsString() != want {
			t.Fatalf("attribute %q = %q, want %q", key, v.AsString(), want)
		}
	}
}

func TestEmitFailureIsError(t *testing.T) {
	em, exp, lp := newTestEmitter(t)
	defer lp.Shutdown(context.Background())

	em.Emit(context.Background(), Event{Message: "x", Outcome: "failure"})

	if len(exp.records) != 1 {
		t.Fatalf("expected 1 record, got %d", len(exp.records))
	}
	if exp.records[0].Severity() != otellog.SeverityError {
		t.Fatalf("failure must map to SeverityError, got %v", exp.records[0].Severity())
	}
	// No span on ctx => detection flag must be set.
	if v, ok := attr(exp.records[0], "krateo.audit.no_trace_context"); !ok || !v.AsBool() {
		t.Fatalf("expected no_trace_context flag when ctx has no span")
	}
}

func TestNilEmitterIsNoop(t *testing.T) {
	var em *Emitter // nil
	em.Emit(context.Background(), Event{Message: "should not panic"})
}
