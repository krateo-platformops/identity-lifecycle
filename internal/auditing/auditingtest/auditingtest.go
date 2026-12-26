// Package auditingtest is what the emit-site tests of this controller share
// (AUDIT-4): the real OTel Logs, trace and metric SDKs wired to an Emitter,
// the per-record checks every arm runs, and a stand-in OTLP/HTTP collector
// whose records go through the schema's own CLI, `auditschema check`.
//
// Failure messages name keys and reasons, never values: audit values carry
// identity.
package auditingtest

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/audit/audittest"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp"
	otellog "go.opentelemetry.io/otel/log"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
	collogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// Actor is the controller principal the tests' Emitters name.
const Actor = "system:serviceaccount:krateo-system:identity-lifecycle"

// Sentinels. Each test feeds them into every value an emit site can see (the
// IdP's and the apiserver's error text, the request fields): Identity and
// Token must reach neither the body nor any attribute; Affected (the user the
// action is done to) may appear in krateo.audit.affected_user.name only.
const (
	Affected = "sentinel-affected-user-6b1d"
	Identity = "sentinel-identity-9c4e"
)

// Token is token-shaped (a JWT's three base64url segments). It is built at
// run time so that no token-shaped literal sits in the source for the secret
// scanners to flag.
var Token = jwtShaped("sentinel-token")

func jwtShaped(s string) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"RS256"}`)) + "." + enc([]byte(s)) + "." + enc([]byte("signature-"+s))
}

// SandboxNamespace is the namespace the tests label as the preview sandbox.
const SandboxNamespace = "tenant-sandbox"

// A Harness is an Emitter on the real SDKs, with what it emitted.
type Harness struct {
	Rec     *audittest.Recorder // nil when the Harness emits to another logger
	Spans   *tracetest.SpanRecorder
	Meters  *sdkmetric.ManualReader
	MP      *sdkmetric.MeterProvider
	Tracer  trace.Tracer
	Emitter *audit.Emitter
	// Excluded counts on MP.
	Excluded *auditing.Excluded
}

// New builds a Harness. A nil logger emits to an audittest Recorder.
func New(t testing.TB, logger otellog.Logger) *Harness {
	t.Helper()
	h := &Harness{Spans: tracetest.NewSpanRecorder(), Meters: sdkmetric.NewManualReader()}
	h.MP = sdkmetric.NewMeterProvider(sdkmetric.WithReader(h.Meters))
	if logger == nil {
		h.Rec = audittest.NewRecorder(t)
		logger = h.Rec.Logger(auditing.Scope)
	}
	h.Tracer = sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(h.Spans)).Tracer("test")
	h.Emitter = auditing.NewEmitter(logger, Actor, h.MP)
	x, err := auditing.NewExcluded(h.MP)
	if err != nil {
		t.Fatal(err)
	}
	h.Excluded = x
	return h
}

// Pick returns the records of action with the given verb and outcome.
func Pick(recs []sdklog.Record, action, verb, outcome string) []sdklog.Record {
	var out []sdklog.Record
	for _, r := range recs {
		a := Attrs(r)
		if a[audit.KeyAction] == action && a[audit.KeyVerb] == verb && a[audit.KeyOutcome] == outcome {
			out = append(out, r)
		}
	}
	return out
}

// Attrs is a record's attributes, each value as Emit renders it.
func Attrs(r sdklog.Record) map[string]string {
	out := map[string]string{}
	for _, kv := range audittest.Attributes(r) {
		out[string(kv.Key)] = kv.Value.Emit()
	}
	return out
}

// AssertRecords is every arm's check, on each record of a site:
//   - it conforms to schema v1 for writer class controller (opts name the gaps a record may mark, e.g. audittest.AllowIncomplete), and the checker
//     reports each required key missing once it is taken out (the falsifier);
//   - its actor is the controller's ServiceAccount, and the affected user is
//     the Affected sentinel;
//   - its body is in bodies, and no sentinel is in it; Identity and Token are
//     in no attribute, Affected only in krateo.audit.affected_user.name;
//   - it was emitted under a span that ended marked krateo.audit.recorded,
//     and no emit missed its span.
func (h *Harness) AssertRecords(t testing.TB, recs []sdklog.Record, want int, bodies map[string]bool, opts ...audittest.Option) {
	t.Helper()
	if len(recs) != want {
		t.Fatalf("got %d record(s), want %d", len(recs), want)
	}
	marked := map[trace.SpanID]bool{}
	for _, s := range h.Spans.Ended() {
		for _, kv := range s.Attributes() {
			if kv.Key == audit.SpanKeyRecorded && kv.Value.AsBool() {
				marked[s.SpanContext().SpanID()] = true
			}
		}
	}
	for i, r := range recs {
		audittest.AssertConformant(t, audit.WriterController, r, opts...)
		audittest.AssertRequiredKeysDetected(t, audit.WriterController, r, opts...)
		audittest.AssertEnumsDetected(t, audit.WriterController, r, opts...)

		attrs := Attrs(r)
		// cause_ref (audit v0.5.0): every row names the CR reconciled.
		if attrs[audit.KeyCauseResource] == "" || attrs[audit.KeyCauseUID] == "" || attrs[audit.KeyCauseName] == "" {
			t.Errorf("record %d: no cause_ref (resource %q, uid set %v)", i, attrs[audit.KeyCauseResource], attrs[audit.KeyCauseUID] != "")
		}
		if attrs[audit.KeyUserName] != Actor {
			t.Errorf("record %d: user.name is not the controller's ServiceAccount", i)
		}
		if attrs[audit.KeyAffectedUser] != Affected {
			t.Errorf("record %d: krateo.audit.affected_user.name is not the user the action was done to", i)
		}
		body := r.Body().AsString()
		if !bodies[body] {
			t.Errorf("record %d: body is not in the closed set", i)
		}
		for _, s := range []string{Identity, Token, Affected} {
			if strings.Contains(body, s) {
				t.Errorf("record %d: a sentinel reached the body", i)
			}
		}
		for k, v := range attrs {
			if strings.Contains(v, Identity) || strings.Contains(v, Token) {
				t.Errorf("record %d: a sentinel reached attribute %s", i, k)
			}
			// The recipients of a binding are people by design (User/<name>): the person a grant was revoked from is named there.
			if strings.Contains(v, Affected) && k != audit.KeyAffectedUser && k != audit.KeyAccessRecipients {
				t.Errorf("record %d: the affected user reached attribute %s", i, k)
			}
		}
		if !marked[r.SpanID()] {
			t.Errorf("record %d: its span did not end marked %s", i, audit.SpanKeyRecorded)
		}
	}
	if n := h.Counter(t, audit.MetricRecordedMarkerUnattached, nil); n != 0 {
		t.Errorf("%s = %d, want 0", audit.MetricRecordedMarkerUnattached, n)
	}
}

// Counter sums the data points of an int64 counter whose attributes include
// match.
func (h *Harness) Counter(t testing.TB, name string, match map[string]string) int64 {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := h.Meters.Collect(context.Background(), &rm); err != nil {
		t.Fatal(err)
	}
	var n int64
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != name {
				continue
			}
			sum, ok := m.Data.(metricdata.Sum[int64])
			if !ok {
				t.Fatalf("%s is %T, want an int64 sum", name, m.Data)
			}
		points:
			for _, dp := range sum.DataPoints {
				for k, v := range match {
					if got, ok := dp.Attributes.Value(attribute.Key(k)); !ok || got.AsString() != v {
						continue points
					}
				}
				n += dp.Value
			}
		}
	}
	return n
}

// ExcludedCount is the excluded-writes counter for action and reason.
func (h *Harness) ExcludedCount(t testing.TB, action, reason string) int64 {
	return h.Counter(t, auditing.MetricExcluded, map[string]string{audit.KeyAction: action, "reason": reason})
}

// A Collector is a stand-in OTLP/HTTP logs endpoint, fed by the OTLP/HTTP
// exporter the controller ships with.
type Collector struct {
	mu   sync.Mutex
	reqs []*collogspb.ExportLogsServiceRequest
}

// NewCollector starts a Collector and returns the logger of a provider that
// exports to it, record by record.
func NewCollector(t testing.TB) (*Collector, otellog.Logger) {
	t.Helper()
	c, lp := NewCollectorProvider(t)
	return c, lp.Logger(auditing.Scope)
}

// NewCollectorProvider starts a Collector and returns the provider that exports to it, record by record, for a writer
// that makes its own logger (the identity provider events reader).
func NewCollectorProvider(t testing.TB) (*Collector, *sdklog.LoggerProvider) {
	t.Helper()
	c := &Collector{}
	srv := httptest.NewServer(c)
	t.Cleanup(srv.Close)
	exp, err := otlploghttp.New(context.Background(), otlploghttp.WithEndpointURL(srv.URL+"/v1/logs"))
	if err != nil {
		t.Fatal(err)
	}
	lp := sdklog.NewLoggerProvider(sdklog.WithProcessor(sdklog.NewSimpleProcessor(exp)))
	t.Cleanup(func() { _ = lp.Shutdown(context.Background()) })
	return c, lp
}

func (c *Collector) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "read", http.StatusBadRequest)
		return
	}
	req := &collogspb.ExportLogsServiceRequest{}
	if err := proto.Unmarshal(body, req); err != nil {
		http.Error(w, "decode", http.StatusBadRequest)
		return
	}
	c.mu.Lock()
	c.reqs = append(c.reqs, req)
	c.mu.Unlock()
	w.Header().Set("Content-Type", "application/x-protobuf")
}

// Count is the number of records received.
func (c *Collector) Count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, r := range c.reqs {
		for _, rl := range r.ResourceLogs {
			for _, sl := range rl.ScopeLogs {
				n += len(sl.LogRecords)
			}
		}
	}
	return n
}

// merged is every request as one, with drop removed from the first record
// when set (the control).
func (c *Collector) merged(drop string) *collogspb.ExportLogsServiceRequest {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := &collogspb.ExportLogsServiceRequest{}
	for _, r := range c.reqs {
		out.ResourceLogs = append(out.ResourceLogs, proto.Clone(r).(*collogspb.ExportLogsServiceRequest).ResourceLogs...)
	}
	if drop != "" && len(out.ResourceLogs) > 0 {
		lr := out.ResourceLogs[0].ScopeLogs[0].LogRecords[0]
		kept := lr.Attributes[:0]
		for _, kv := range lr.Attributes {
			if kv.Key != drop {
				kept = append(kept, kv)
			}
		}
		lr.Attributes = kept
	}
	return out
}

// CheckAuditschema writes what the Collector received as OTLP/JSON and runs
// `go tool auditschema check -writer controller` on it (the tool directive in
// go.mod pins the CLI to the audit library this module builds with): want
// records, none breaking the schema. A control proves the instrument: the same
// file without user.name on one record must fail the check.
func (c *Collector) CheckAuditschema(t testing.TB, want int) {
	t.Helper()
	c.CheckAuditschemaFor(t, audit.WriterController, want, audit.KeyUserName)
}

// CheckAuditschemaFor is CheckAuditschema for the records of another writer. The control removes the key drop (one the
// schema requires of that writer on the first record) and must fail, naming it missing.
func (c *Collector) CheckAuditschemaFor(t testing.TB, writer audit.Writer, want int, drop string) {
	t.Helper()
	gobin, err := exec.LookPath("go")
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal("go is required in CI to run auditschema")
		}
		t.Skip("go not on PATH")
	}
	dir := t.TempDir()

	good := filepath.Join(dir, "records.json")
	writeJSON(t, good, c.merged(""))
	out, code := run(t, gobin, writer, good)
	if code != 0 || !strings.Contains(out, "0 of "+strconv.Itoa(want)+" record(s) break schema 1 for writer "+string(writer)) {
		t.Fatalf("auditschema check exit %d, want 0 over %d records:\n%s", code, want, out)
	}
	t.Logf("auditschema: %s", strings.TrimSpace(out))

	bad := filepath.Join(dir, "control.json")
	writeJSON(t, bad, c.merged(drop))
	out, code = run(t, gobin, writer, bad)
	if code != 1 || !strings.Contains(out, "record 0: "+drop+": missing") {
		t.Fatalf("control: auditschema check exit %d, want 1 naming %s missing:\n%s", code, drop, out)
	}
	t.Logf("auditschema, control: %s", strings.ReplaceAll(strings.TrimSpace(out), "\n", " | "))
}

func writeJSON(t testing.TB, path string, req *collogspb.ExportLogsServiceRequest) {
	t.Helper()
	b, err := protojson.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func run(t testing.TB, gobin string, writer audit.Writer, path string) (string, int) {
	t.Helper()
	var buf bytes.Buffer
	cmd := exec.Command(gobin, "tool", "auditschema", "check", "-writer", string(writer), path) // #nosec G204 -- test helper: gobin is exec.LookPath("go"), writer is a constant of the audit library chosen by the test, path is a file in t.TempDir(); no input from outside the test
	cmd.Stdout, cmd.Stderr = &buf, &buf
	err := cmd.Run()
	if ee, ok := err.(*exec.ExitError); ok {
		return buf.String(), ee.ExitCode()
	}
	if err != nil {
		t.Fatalf("run auditschema: %v\n%s", err, buf.String())
	}
	return buf.String(), 0
}

// EnvSamples names a file: when set, Sample appends to it each record it is given, with the schema checker's verdict (for the owners of the
// audit library, who read the records a writer really makes). Names in those records are made up.
const EnvSamples = "AUDIT_SAMPLES_FILE"

// Sample appends the record to the file named by EnvSamples, as sorted key = value lines under label, with the verdict of the library's strict
// check for writer class controller. Without the variable it does nothing.
func Sample(t testing.TB, label string, rec sdklog.Record) {
	t.Helper()
	path := os.Getenv(EnvSamples)
	if path == "" {
		return
	}
	attrs := audittest.Attributes(rec)
	lines := make([]string, 0, len(attrs))
	for _, kv := range attrs {
		lines = append(lines, "  "+string(kv.Key)+" = "+kv.Value.Emit())
	}
	sort.Strings(lines)
	var b strings.Builder
	b.WriteString("== " + label + "\n  body = " + rec.Body().AsString() + "\n  event_name = " + rec.EventName() + "\n")
	b.WriteString(strings.Join(lines, "\n") + "\n")
	if vs := audit.CheckRecordStrict(audit.WriterController, rec.EventName(), attrs); len(vs) == 0 {
		b.WriteString("  CHECK: conforms (no violation)\n\n")
	} else {
		b.WriteString("  CHECK:")
		for _, v := range vs {
			b.WriteString(" [" + v.String() + "]")
		}
		b.WriteString("\n\n")
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) // #nosec G304 G703 -- test helper: path is a file that whoever runs the tests names in an environment variable; no input from outside the test run
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(b.String()); err != nil {
		t.Fatal(err)
	}
}
