package telemetry

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	"go.opentelemetry.io/otel"
	collogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	coltracepb "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	"google.golang.org/protobuf/proto"
)

// endpointCase is one row of the per-signal table. The same rows run for
// traces and logs, so the two signals cannot diverge.
type endpointCase struct {
	name   string
	base   string // OTEL_EXPORTER_OTLP_ENDPOINT
	signal string // the signal-specific variable
	want   string // "{path}" is replaced with the signal path
	wantOK bool
}

var endpointCases = []endpointCase{
	{name: "bare base gets the signal path", base: "http://h:4318", want: "http://h:4318{path}", wantOK: true},
	{name: "root path gets the signal path", base: "http://h:4318/", want: "http://h:4318{path}", wantOK: true},
	{name: "non-root path is kept", base: "http://h:4318/custom", want: "http://h:4318/custom", wantOK: true},
	{name: "https base gets the signal path", base: "https://h:4318", want: "https://h:4318{path}", wantOK: true},
	{name: "signal-specific is verbatim", signal: "http://s:4318", want: "http://s:4318", wantOK: true},
	{name: "signal-specific wins over base, verbatim", base: "http://h:4318", signal: "http://s:4318/x", want: "http://s:4318/x", wantOK: true},
	{name: "host-less value is unchanged", base: "h:4318", want: "h:4318", wantOK: true},
	{name: "nothing set", wantOK: false},
}

func runEndpointTable(t *testing.T, signalEnv, signalPath string) {
	t.Helper()
	cases := append([]endpointCase{}, endpointCases...)
	// A base that already names this signal's full URL is not double-suffixed.
	cases = append(cases, endpointCase{
		name: "full signal URL is not double-suffixed", base: "http://h:4318" + signalPath,
		want: "http://h:4318" + signalPath, wantOK: true,
	})
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Clear the other signal's variable too: it must not leak in.
			t.Setenv(EnvOTLPTracesEndpoint, "")
			t.Setenv(EnvOTLPLogsEndpoint, "")
			t.Setenv(EnvOTLPEndpoint, tc.base)
			t.Setenv(signalEnv, tc.signal)
			want := strings.ReplaceAll(tc.want, "{path}", signalPath)
			got, ok := endpointURL(signalEnv, signalPath)
			if ok != tc.wantOK || got != want {
				t.Fatalf("endpointURL(%s) = (%q, %v), want (%q, %v)", signalEnv, got, ok, want, tc.wantOK)
			}
		})
	}
}

func TestEndpointURL_Traces(t *testing.T) { runEndpointTable(t, EnvOTLPTracesEndpoint, TracesPath) }

func TestEndpointURL_Logs(t *testing.T) { runEndpointTable(t, EnvOTLPLogsEndpoint, LogsPath) }

// collector is an OTLP/HTTP stand-in: it records every request and decodes
// the span and log batches posted to the paths it accepts.
type collector struct {
	tracesPath, logsPath string

	mu       sync.Mutex
	requests []string
	spans    []string // span names
	logs     []string // log record bodies
}

func (c *collector) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.requests = append(c.requests, r.Method+" "+r.URL.Path)
	switch r.URL.Path {
	case c.tracesPath:
		var req coltracepb.ExportTraceServiceRequest
		if err := proto.Unmarshal(body, &req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		for _, rs := range req.GetResourceSpans() {
			for _, ss := range rs.GetScopeSpans() {
				for _, s := range ss.GetSpans() {
					c.spans = append(c.spans, s.GetName())
				}
			}
		}
	case c.logsPath:
		var req collogspb.ExportLogsServiceRequest
		if err := proto.Unmarshal(body, &req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		for _, rl := range req.GetResourceLogs() {
			for _, sl := range rl.GetScopeLogs() {
				for _, lr := range sl.GetLogRecords() {
					c.logs = append(c.logs, lr.GetBody().GetStringValue())
				}
			}
		}
	default:
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/x-protobuf")
	w.WriteHeader(http.StatusOK)
}

// TestSetup_SignalsReachTheirPaths runs the real Setup, both OTLP/HTTP
// exporters and the real audit Emitter against a collector stand-in, and
// asserts that a span arrives at the traces path and an audit-shaped
// LogRecord (the C4 audit plane) at the logs path.
func TestSetup_SignalsReachTheirPaths(t *testing.T) {
	cases := []struct {
		name                 string
		base                 bool   // set OTEL_EXPORTER_OTLP_ENDPOINT to the bare server URL
		traces, logs         string // signal-specific paths on the server; "" leaves the variable unset
		wantTraces, wantLogs string
	}{
		{name: "bare base", base: true, wantTraces: "/v1/traces", wantLogs: "/v1/logs"},
		{
			name: "signal-specific win, verbatim", base: true,
			traces: "/custom/traces", logs: "/custom/logs",
			wantTraces: "/custom/traces", wantLogs: "/custom/logs",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			col := &collector{tracesPath: tc.wantTraces, logsPath: tc.wantLogs}
			srv := httptest.NewServer(col)
			t.Cleanup(srv.Close)

			t.Setenv(EnvEnabled, "true")
			t.Setenv(EnvOTLPEndpoint, "")
			t.Setenv(EnvOTLPTracesEndpoint, "")
			t.Setenv(EnvOTLPLogsEndpoint, "")
			if tc.base {
				t.Setenv(EnvOTLPEndpoint, srv.URL)
			}
			if tc.traces != "" {
				t.Setenv(EnvOTLPTracesEndpoint, srv.URL+tc.traces)
			}
			if tc.logs != "" {
				t.Setenv(EnvOTLPLogsEndpoint, srv.URL+tc.logs)
			}

			prevTP, prevProp := otel.GetTracerProvider(), otel.GetTextMapPropagator()
			t.Cleanup(func() {
				otel.SetTracerProvider(prevTP)
				otel.SetTextMapPropagator(prevProp)
			})

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			lp, shutdown, err := Setup(ctx, "test")
			if err != nil {
				t.Fatalf("Setup: %v", err)
			}
			if lp == nil {
				t.Fatal("Setup returned a nil LoggerProvider with OTEL_ENABLED=true")
			}

			// The audit record is emitted inside a span, as the controllers do.
			const msg = "joined group admins"
			sctx, span := otel.Tracer("test").Start(ctx, "probe")
			audit.New(lp.Logger("github.com/krateo-platformops/audit")).Emit(sctx, audit.Event{
				Message:    msg,
				EndUserID:  "alice",
				UserName:   "alice",
				Namespace:  "krateo-system",
				Group:      "identity.krateo.io",
				Version:    "v1alpha1",
				Resource:   "groupmemberships",
				Kind:       "GroupMembership",
				ObjectName: "alice-admins",
				Action:     "join_group",
				Outcome:    "success",
			})
			span.End()

			// Shutdown flushes both batchers, so both exports have happened
			// (or failed) by the time it returns.
			if err := shutdown(ctx); err != nil {
				t.Fatalf("shutdown (flush): %v", err)
			}

			col.mu.Lock()
			defer col.mu.Unlock()
			has := func(want string) bool {
				for _, r := range col.requests {
					if r == want {
						return true
					}
				}
				return false
			}
			for _, want := range []string{"POST " + tc.wantTraces, "POST " + tc.wantLogs} {
				if !has(want) {
					t.Errorf("collector never saw %q; requests: %v", want, col.requests)
				}
			}
			if len(col.spans) != 1 || col.spans[0] != "probe" {
				t.Errorf("spans at %s = %v, want [probe]", tc.wantTraces, col.spans)
			}
			if len(col.logs) != 1 || col.logs[0] != msg {
				t.Errorf("audit records at %s = %v, want [%q]", tc.wantLogs, col.logs, msg)
			}
		})
	}
}
