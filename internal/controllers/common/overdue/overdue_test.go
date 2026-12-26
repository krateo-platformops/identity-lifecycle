package overdue

import (
	"context"
	"testing"
	"time"

	"go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

func collect(t *testing.T, r *metric.ManualReader) map[string]metricdata.Metrics {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := r.Collect(context.Background(), &rm); err != nil {
		t.Fatal(err)
	}
	out := map[string]metricdata.Metrics{}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			out[m.Name] = m
		}
	}
	return out
}

func values(m metricdata.Metrics) map[string]int64 {
	out := map[string]int64{}
	for _, dp := range m.Data.(metricdata.Gauge[int64]).DataPoints {
		key := ""
		for _, kv := range dp.Attributes.ToSlice() {
			key += string(kv.Key) + "=" + kv.Value.AsString() + ";"
		}
		out[key] = dp.Value
	}
	return out
}

// Before the first pass (a replica that is not the leader) nothing is reported; after a pass with nothing held back every series is 0; a held-back
// deletion shows by reason and age; a pass that is too old reports nothing again.
func TestGaugeLifecycle(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	rd := metric.NewManualReader()
	mp := metric.NewMeterProvider(metric.WithReader(rd))
	g, err := New(mp, "test", KindAccount, []string{"A", "B"}, time.Minute, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	if got := collect(t, rd); len(got) != 0 {
		t.Fatalf("series before the first pass: %v", got)
	}
	g.Set(nil)
	got := collect(t, rd)
	for name, want := range map[string]int{MetricHeld: 3, MetricOldestAge: 2} {
		if n := len(values(got[name])); n != want {
			t.Fatalf("%s: %d series, want %d", name, n, want)
		}
		for k, v := range values(got[name]) {
			if v != 0 {
				t.Fatalf("%s %s = %d with nothing held back", name, k, v)
			}
		}
	}
	g.Set([]Item{{Reason: "A", DueAt: now.Add(-72 * time.Hour)}, {Reason: "zzz", DueAt: now.Add(-time.Hour)}})
	got = collect(t, rd)
	h := values(got[MetricHeld])
	if h["class=fault;kind=account;reason=A;"] != 1 || h["class=fault;kind=account;reason=Other;"] != 1 || h["class=fault;kind=account;reason=B;"] != 0 {
		t.Fatalf("held %v", h)
	}
	if got := values(got[MetricOldestAge])["class=fault;kind=account;"]; got != 72*3600 {
		t.Fatalf("oldest %d, want %d", got, 72*3600)
	}
	now = now.Add(2 * time.Minute) // the last pass is old: not the leader any more
	if got := collect(t, rd); len(got) != 0 {
		t.Fatalf("series from a stale pass: %v", got)
	}
}
