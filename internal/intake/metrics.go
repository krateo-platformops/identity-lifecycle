package intake

import (
	"net/http"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Metrics are the intake's counters. No label carries a request's content:
// route and reason are closed sets.
type Metrics struct {
	reg         *prometheus.Registry
	limited     *prometheus.CounterVec
	unavailable *prometheus.CounterVec
	filed       *prometheus.CounterVec
}

// NewMetrics registers the intake's counters on a registry of their own.
func NewMetrics() *Metrics {
	m := &Metrics{
		reg: prometheus.NewRegistry(),
		limited: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "krateo_accessrequest_intake_rate_limited_total",
			Help: "Intake requests refused with 429, by route and bucket (client, global).",
		}, []string{"route", "bucket"}),
		unavailable: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "krateo_accessrequest_intake_unavailable_total",
			Help: "Intake requests answered 503, by route and reason (cap: the stored-request quota is full; apiserver).",
		}, []string{"route", "reason"}),
		filed: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "krateo_accessrequest_intake_filed_total",
			Help: "Requests filed (created) by the intake, by route.",
		}, []string{"route"}),
	}
	m.reg.MustRegister(m.limited, m.unavailable, m.filed)
	return m
}

// Handler serves the counters (on the metrics port, never on the public one).
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.reg, promhttp.HandlerOpts{})
}
