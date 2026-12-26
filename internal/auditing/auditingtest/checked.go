package auditingtest

import (
	"context"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/krateo-platformops/audit"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

// Cell names a record by what it says happened: the action and the outcome ("" on an intent).
func Cell(action, outcome string) string { return action + " " + outcome }

// Cells are the records the Harness holds, each as its Cell.
func (h *Harness) Cells() []string {
	var out []string
	for _, r := range h.Rec.Records() {
		a := Attrs(r)
		out = append(out, Cell(a[audit.KeyAction], a[audit.KeyOutcome]))
	}
	return out
}

// NotAllowed is what the audit library counted as written although the writer's rules do not allow it: the attributes of each count, which
// come from fixed lists and hold no value of a record.
func (h *Harness) NotAllowed(t testing.TB) []string {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := h.Meters.Collect(context.Background(), &rm); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if sum, ok := m.Data.(metricdata.Sum[int64]); ok && m.Name == audit.MetricNotAllowed {
				for _, dp := range sum.DataPoints {
					out = append(out, dp.Attributes.Encoded(attribute.DefaultEncoder()))
				}
			}
		}
	}
	slices.Sort(out)
	return out
}

// CheckRecorded asserts that every cell of want was written, that no record is counted as not allowed, and that every record the Harness
// holds, sent to a stand-in collector over OTLP/HTTP, passes the schema's own check for writer class controller.
func (h *Harness) CheckRecorded(t testing.TB, want ...string) {
	t.Helper()
	got := h.Cells()
	for _, w := range want {
		if !slices.Contains(got, w) {
			t.Errorf("no record %q (written: %q)", w, got)
		}
	}
	if found := h.NotAllowed(t); len(found) != 0 {
		t.Errorf("records counted under %s: %v", audit.MetricNotAllowed, found)
	}
	col := &Collector{}
	srv := httptest.NewServer(col)
	defer srv.Close()
	exp, err := otlploghttp.New(context.Background(), otlploghttp.WithEndpointURL(srv.URL+"/v1/logs"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = exp.Shutdown(context.Background()) }()
	if err := exp.Export(context.Background(), h.Rec.Records()); err != nil {
		t.Fatal(err)
	}
	col.CheckAuditschema(t, len(got))
}

// AssertAllAllowed asserts that no record written through the Harness is counted as not allowed.
func (h *Harness) AssertAllAllowed(t testing.TB) {
	t.Helper()
	if found := h.NotAllowed(t); len(found) != 0 {
		t.Errorf("records counted under %s: %v", audit.MetricNotAllowed, found)
	}
}
