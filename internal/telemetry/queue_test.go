package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
	at "github.com/krateo-platformops/identity-lifecycle/internal/auditing/auditingtest"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	collogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	logspb "go.opentelemetry.io/proto/otlp/logs/v1"
	"google.golang.org/protobuf/proto"
)

// The audit export queue as Setup wires it (WithAuditQueue): the library's own tests prove the queue; these prove that this controller's wiring
// (the exporter's own repeats off, the queue's writer class, the gap reporter handed to the controller's Emitter, the meter provider) does what
// the handover of audit v0.34.0 says.

// A logsReceiver is an OTLP/HTTP logs endpoint that can be away (503), and that refuses the request in which a record with the body "poison"
// is (400), as a receiver does that looked at the records and found one it will not take.
type logsReceiver struct {
	away   atomic.Bool
	mu     sync.Mutex
	bodies []string
	gaps   [][]attribute.KeyValue
	seen   int
	// gapsAlone is given each audit.gap record by itself, for the schema's own check; meters are the controller's.
	gapsAlone at.Collector
	meters    *sdkmetric.ManualReader
}

func (r *logsReceiver) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	b, _ := io.ReadAll(req.Body)
	msg := &collogspb.ExportLogsServiceRequest{}
	if err := proto.Unmarshal(b, msg); err != nil {
		http.Error(w, "decode", http.StatusBadRequest)
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seen++
	if r.away.Load() {
		http.Error(w, "away", http.StatusServiceUnavailable)
		return
	}
	var bodies []string
	var gaps [][]attribute.KeyValue
	for _, rl := range msg.ResourceLogs {
		for _, sl := range rl.ScopeLogs {
			for _, lr := range sl.LogRecords {
				body := lr.GetBody().GetStringValue()
				if body == "poison" {
					http.Error(w, "refused", http.StatusBadRequest)
					return
				}
				bodies = append(bodies, body)
				var attrs []attribute.KeyValue
				for _, kv := range lr.Attributes {
					switch v := kv.Value.Value.(type) {
					case *commonpb.AnyValue_StringValue:
						attrs = append(attrs, attribute.String(kv.Key, v.StringValue))
					case *commonpb.AnyValue_IntValue:
						attrs = append(attrs, attribute.Int64(kv.Key, v.IntValue))
					case *commonpb.AnyValue_BoolValue:
						attrs = append(attrs, attribute.Bool(kv.Key, v.BoolValue))
					}
				}
				for _, a := range attrs {
					if string(a.Key) == audit.KeyAction && a.Value.AsString() == audit.ActionAuditGap {
						gaps = append(gaps, attrs)
						r.keepAlone(rl, sl, lr)
					}
				}
			}
		}
	}
	r.bodies = append(r.bodies, bodies...)
	r.gaps = append(r.gaps, gaps...)
	w.Header().Set("Content-Type", "application/x-protobuf")
}

// keepAlone gives gapsAlone a request that holds the one record lr.
func (r *logsReceiver) keepAlone(rl *logspb.ResourceLogs, sl *logspb.ScopeLogs, lr *logspb.LogRecord) {
	one := &collogspb.ExportLogsServiceRequest{ResourceLogs: []*logspb.ResourceLogs{{Resource: rl.Resource,
		ScopeLogs: []*logspb.ScopeLogs{{Scope: sl.Scope, LogRecords: []*logspb.LogRecord{lr}}}}}}
	b, err := proto.Marshal(one)
	if err != nil {
		panic(err)
	}
	r.gapsAlone.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/v1/logs", bytes.NewReader(b)))
}

func (r *logsReceiver) count(body string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, b := range r.bodies {
		if b == body {
			n++
		}
	}
	return n
}

// queueSetup runs Setup with the audit queue against r and returns the controller's Emitter (its gaps go to the same Emitter), the provider and
// a func that reads krateo.audit.queue.not_sent.
func queueSetup(t *testing.T, r *logsReceiver) (*audit.Emitter, func(context.Context) error, func(*testing.T) int64) {
	t.Helper()
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)
	t.Setenv(EnvEnabled, "true")
	t.Setenv(EnvOTLPEndpoint, srv.URL)
	t.Setenv(EnvOTLPTracesEndpoint, "")
	t.Setenv(EnvOTLPLogsEndpoint, "")
	prevTP, prevProp := otel.GetTracerProvider(), otel.GetTextMapPropagator()
	t.Cleanup(func() { otel.SetTracerProvider(prevTP); otel.SetTextMapPropagator(prevProp) })

	reader := sdkmetric.NewManualReader()
	r.meters = reader
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	gaps := &auditing.GapSink{}
	lp, shutdown, err := Setup(context.Background(), "test", WithMeterProvider(mp),
		WithAuditQueue(audit.WriterController, gaps.Report, 1<<20, 1000))
	if err != nil {
		t.Fatal(err)
	}
	if lp == nil {
		t.Fatal("no LoggerProvider")
	}
	em := auditing.NewProviderEmitter(lp, "system:serviceaccount:krateo-system:identity-lifecycle", mp)
	gaps.Set(em)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = shutdown(ctx)
	})
	notSent := func(t *testing.T) int64 {
		var rm metricdata.ResourceMetrics
		if err := reader.Collect(context.Background(), &rm); err != nil {
			t.Fatal(err)
		}
		var n int64
		for _, sm := range rm.ScopeMetrics {
			for _, m := range sm.Metrics {
				if m.Name == audit.MetricQueueNotSent {
					for _, dp := range m.Data.(metricdata.Sum[int64]).DataPoints {
						n += dp.Value
					}
				}
			}
		}
		return n
	}
	return em, lp.ForceFlush, notSent
}

func emitN(em *audit.Emitter, bodies ...string) {
	for _, b := range bodies {
		em.Emit(context.Background(), audit.Event{Message: b, Action: audit.ActionMembershipJoin, Outcome: audit.OutcomeSuccess,
			AffectedUser: "ada-" + b, Namespace: "tenants", Group: "identity.krateo.io", Version: "v1alpha1", Resource: "groupmemberships",
			Kind: "GroupMembership", ObjectName: "gm-" + b, ObjectUID: "uid-" + b, Verb: "create", HTTPMethod: "POST"})
	}
}

// The receiver is away: nothing arrives, nothing is lost (the exporter's own repeats are off, the queue repeats); when it is back every record
// arrives, once, and the count of records not sent stays 0.
func TestQueueKeepsTheRecordsWhileTheReceiverIsAway(t *testing.T) {
	r := &logsReceiver{}
	r.away.Store(true)
	em, flush, notSent := queueSetup(t, r)
	bodies := []string{"r0", "r1", "r2", "r3", "r4"}
	emitN(em, bodies...)
	time.Sleep(1500 * time.Millisecond)
	for _, b := range bodies {
		if r.count(b) != 0 {
			t.Fatalf("%s reached a receiver that was away", b)
		}
	}
	r.away.Store(false)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := flush(ctx); err != nil {
		t.Fatalf("flush: %v", err)
	}
	for _, b := range bodies {
		if n := r.count(b); n != 1 {
			t.Errorf("%s arrived %d times, want once", b, n)
		}
	}
	if n := notSent(t); n != 0 {
		t.Errorf("%s = %d, want 0", audit.MetricQueueNotSent, n)
	}
	if len(r.gaps) != 0 {
		t.Errorf("%d audit.gap record(s) although nothing was lost", len(r.gaps))
	}
}

// The receiver refuses the request in which one record is: the others arrive, the one is counted (reason refused) and an audit.gap record
// that names the count is written by this controller's Emitter and conforms to the schema.
func TestQueueSplitsARefusedBatchAndWritesAGap(t *testing.T) {
	r := &logsReceiver{}
	em, flush, notSent := queueSetup(t, r)
	emitN(em, "a", "b", "poison", "c", "d")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := flush(ctx); err != nil {
		t.Fatalf("flush: %v", err)
	}
	// The gap record is itself in the queue when the reporter writes it: flush again for it.
	deadline := time.Now().Add(20 * time.Second)
	for {
		_ = flush(ctx)
		r.mu.Lock()
		n := len(r.gaps)
		r.mu.Unlock()
		if n > 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	for _, b := range []string{"a", "b", "c", "d"} {
		if n := r.count(b); n != 1 {
			t.Errorf("%s arrived %d times, want once", b, n)
		}
	}
	if n := r.count("poison"); n != 0 {
		t.Errorf("the refused record arrived")
	}
	if n := notSent(t); n != 1 {
		t.Errorf("%s = %d, want 1", audit.MetricQueueNotSent, n)
	}
	if len(r.gaps) != 1 {
		t.Fatalf("%d audit.gap record(s), want 1", len(r.gaps))
	}
	attrs := r.gaps[0]
	var count, reason string
	for _, a := range attrs {
		switch string(a.Key) {
		case audit.KeyGapCount:
			count = strconv.FormatInt(a.Value.AsInt64(), 10)
		case audit.KeyGapReason:
			reason = a.Value.AsString()
		}
	}
	if count != "1" || reason != audit.GapRefused {
		t.Errorf("gap count %q reason %q, want 1 and %q", count, reason, audit.GapRefused)
	}
	if vs := audit.Check(audit.WriterController, attrs); len(vs) != 0 {
		t.Errorf("the audit.gap record breaks the schema: %v", vs)
	}
	(&at.Harness{Meters: r.meters}).AssertAllAllowed(t)
	r.gapsAlone.CheckAuditschemaFor(t, audit.WriterController, 1, audit.KeyGapCount)
}

// lastLine runs f with the default logger caught and returns the attributes of the last line, which has to be StoppedMessage.
func lastLine(t *testing.T, f func()) (slog.Level, map[string]int64) {
	t.Helper()
	var b bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&b, nil)))
	defer slog.SetDefault(prev)
	f()
	lines := bytes.Split(bytes.TrimSpace(b.Bytes()), []byte("\n"))
	var l struct {
		Msg   string     `json:"msg"`
		Level slog.Level `json:"level"`
		Stop  *int64     `json:"notSentAtStop"`
		All   *int64     `json:"notSentSinceStart"`
	}
	if err := json.Unmarshal(lines[len(lines)-1], &l); err != nil || l.Msg != StoppedMessage || l.Stop == nil || l.All == nil {
		t.Fatalf("the last line is %s (%v)", lines[len(lines)-1], err)
	}
	return l.Level, map[string]int64{"stop": *l.Stop, "all": *l.All}
}

// The last line says how many records the stop could not send: none while the receiver answers, all that wait when it does not.
func TestTheLastLineCountsWhatTheStopCouldNotSend(t *testing.T) {
	for _, away := range []bool{false, true} {
		r := &logsReceiver{}
		r.away.Store(away)
		srv := httptest.NewServer(r)
		t.Setenv(EnvEnabled, "true")
		t.Setenv(EnvOTLPEndpoint, srv.URL)
		t.Setenv(EnvOTLPTracesEndpoint, "")
		t.Setenv(EnvOTLPLogsEndpoint, "")
		prevTP, prevProp := otel.GetTracerProvider(), otel.GetTextMapPropagator()
		level, n := lastLine(t, func() {
			lp, shutdown, err := Setup(context.Background(), "test", WithAuditQueue(audit.WriterController, nil, 1<<20, 1000))
			if err != nil {
				t.Fatal(err)
			}
			emitN(auditing.NewProviderEmitter(lp, "system:serviceaccount:krateo-system:identity-lifecycle", nil), "a", "b", "c")
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			begin := time.Now()
			_ = shutdown(ctx)
			if d := time.Since(begin); d > 8*time.Second {
				t.Errorf("the shutdown took %s with a limit of 2 s", d)
			}
		})
		otel.SetTracerProvider(prevTP)
		otel.SetTextMapPropagator(prevProp)
		srv.Close()
		want, wantLevel := int64(0), slog.LevelInfo
		if away {
			want, wantLevel = 3, slog.LevelWarn
		}
		if n["stop"] != want || n["all"] != want || level != wantLevel {
			t.Errorf("receiver away %t: %v at %s, want %d at %s", away, n, level, want, wantLevel)
		}
		if !away && r.count("a")+r.count("b")+r.count("c") != 3 {
			t.Error("the stop did not send the three records")
		}
	}
}

// With WithAuditQueueNoWait a record that finds the queue full is given up at once.
func TestAFullQueueDoesNotHoldTheCaller(t *testing.T) {
	r := &logsReceiver{}
	r.away.Store(true)
	srv := httptest.NewServer(r)
	defer srv.Close()
	t.Setenv(EnvEnabled, "true")
	t.Setenv(EnvOTLPEndpoint, srv.URL)
	t.Setenv(EnvOTLPTracesEndpoint, "")
	t.Setenv(EnvOTLPLogsEndpoint, "")
	prevTP, prevProp := otel.GetTracerProvider(), otel.GetTextMapPropagator()
	defer func() { otel.SetTracerProvider(prevTP); otel.SetTextMapPropagator(prevProp) }()
	lp, shutdown, err := Setup(context.Background(), "test", WithAuditQueue(audit.WriterController, nil, 1<<20, 2), WithAuditQueueNoWait())
	if err != nil {
		t.Fatal(err)
	}
	begin := time.Now()
	emitN(auditing.NewProviderEmitter(lp, "system:serviceaccount:krateo-system:identity-lifecycle", nil), "a", "b", "c", "d", "e")
	if d := time.Since(begin); d > time.Second {
		t.Errorf("five records into a queue of two took %s", d)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	_ = shutdown(ctx)
}
