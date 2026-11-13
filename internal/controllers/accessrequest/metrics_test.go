package accessrequest

import (
	"context"
	"testing"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
)

// The counter as an Alert reads it: through the Prometheus registry the
// controller serves on :8080/metrics.
func TestEmailFailuresPrometheusName(t *testing.T) {
	reg := prometheus.NewRegistry()
	mp, err := auditing.MeterProvider(reg)
	if err != nil {
		t.Fatal(err)
	}
	f, err := newEmailFailures(mp)
	if err != nil {
		t.Fatal(err)
	}
	f.add(context.Background(), "http_500")
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		if mf.GetName() != "krateo_accessrequest_email_failures_total" {
			continue
		}
		for _, m := range mf.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetName() == "reason" && l.GetValue() == "http_500" && m.GetCounter().GetValue() == 1 {
					return
				}
			}
		}
	}
	t.Fatal("krateo_accessrequest_email_failures_total{reason=\"http_500\"} 1 is not served")
}
