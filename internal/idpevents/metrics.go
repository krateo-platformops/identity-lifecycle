package idpevents

import (
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// Metrics are the reader's counters and gauges. A nil *Metrics counts nothing.
type Metrics struct {
	written        *prometheus.CounterVec
	omitted        *prometheus.CounterVec
	skipped        *prometheus.CounterVec
	refused        *prometheus.CounterVec
	flushFailures  *prometheus.CounterVec
	sourceFailures *prometheus.CounterVec
	futureWaiting  *prometheus.CounterVec
	windowShort    *prometheus.CounterVec
}

// NewMetrics registers the counters on reg.
func NewMetrics(reg prometheus.Registerer) (*Metrics, error) {
	vec := func(name, help string, labels ...string) *prometheus.CounterVec {
		return prometheus.NewCounterVec(prometheus.CounterOpts{Name: "identity_provider_events_" + name, Help: help}, labels)
	}
	m := &Metrics{
		written:        vec("written_total", "Audit records the collector accepted, by realm.", "realm"),
		omitted:        vec("omitted_keys_total", "Records written without a key the schema refused, by realm.", "realm"),
		skipped:        vec("skipped_total", "Events that got no record, by realm, provider type and reason.", "realm", "type", "reason"),
		refused:        vec("refused_total", "Events whose record was refused and not written, by realm and reason.", "realm", "reason"),
		flushFailures:  vec("flush_failures_total", "Batches the collector did not accept (tried again), by realm.", "realm"),
		sourceFailures: vec("source_failures_total", "Reads of the provider that failed (tried again), by realm.", "realm"),
		futureWaiting:  vec("future_time_total", "Events held back because their time is ahead of this clock, by realm.", "realm"),
		windowShort:    vec("window_shortened_total", "Times the overlap window was shortened because it held more events than the position keeps, by realm.", "realm"),
	}
	for _, c := range []prometheus.Collector{m.windowShort, m.written, m.omitted, m.skipped, m.refused, m.flushFailures, m.sourceFailures, m.futureWaiting} {
		if err := reg.Register(c); err != nil {
			return nil, err
		}
	}
	return m, nil
}

// RegisterRealm registers the gauges of one realm's reader: how far behind it is and where its position is.
func (m *Metrics) RegisterRealm(reg prometheus.Registerer, r *RealmReader, behindAfter time.Duration) error {
	if m == nil {
		return nil
	}
	lbl := prometheus.Labels{"realm": r.Realm}
	for _, g := range []prometheus.Collector{
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name: "identity_provider_events_behind_seconds", ConstLabels: lbl,
			Help: "Seconds since this realm's stored events were last read to their end. Grows while the provider or the collector is away.",
		}, func() float64 { return r.Lag().Seconds() }),
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name: "identity_provider_events_behind", ConstLabels: lbl,
			Help: "1 when the reader is behind by more than the configured time, else 0.",
		}, func() float64 {
			if r.Lag() > behindAfter {
				return 1
			}
			return 0
		}),
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name: "identity_provider_events_position_timestamp_seconds", ConstLabels: lbl,
			Help: "The time of the newest event dealt with, in seconds since the Unix epoch.",
		}, func() float64 { return float64(r.PositionTime()) / 1000 }),
	} {
		if err := reg.Register(g); err != nil {
			return err
		}
	}
	return nil
}

func add(c *prometheus.CounterVec, n int, lv ...string) {
	if n > 0 {
		c.WithLabelValues(lv...).Add(float64(n))
	}
}

// Written counts n records the collector accepted.
func (m *Metrics) Written(realm string, n int) {
	if m != nil {
		add(m.written, n, realm)
	}
}

// Omitted counts a record written without a key the schema refused.
func (m *Metrics) Omitted(realm string) {
	if m != nil {
		add(m.omitted, 1, realm)
	}
}

// FlushFailure counts a batch the collector did not accept.
func (m *Metrics) FlushFailure(realm string) {
	if m != nil {
		add(m.flushFailures, 1, realm)
	}
}

// SourceFailure counts a failed read of the provider.
func (m *Metrics) SourceFailure(realm string) {
	if m != nil {
		add(m.sourceFailures, 1, realm)
	}
}

// FutureWaiting counts an event held back for its time.
func (m *Metrics) FutureWaiting(realm string) {
	if m != nil {
		add(m.futureWaiting, 1, realm)
	}
}

// WindowShortened counts a position whose overlap window was cut short.
func (m *Metrics) WindowShortened(realm string) {
	if m != nil {
		add(m.windowShort, 1, realm)
	}
}

// Refused counts an event whose record was refused.
func (m *Metrics) Refused(realm, reason string) {
	if m != nil {
		add(m.refused, 1, realm, reason)
	}
}

// Skipped counts an event that got no record.
func (m *Metrics) Skipped(realm, typ, why string) {
	if m != nil {
		add(m.skipped, 1, realm, typ, why)
	}
}
