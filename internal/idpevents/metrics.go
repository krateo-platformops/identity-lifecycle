package idpevents

import (
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// The first part of the names of the metrics, by kind of event. Each kind has its own, so that an alert on the one is
// not changed by switching the other on.
const (
	userMetrics  = "identity_provider_events_"
	adminMetrics = "identity_provider_admin_events_"
)

// Metrics are the counters and gauges of the readers of one kind. A nil *Metrics counts nothing.
type Metrics struct {
	prefix         string
	written        *prometheus.CounterVec
	omitted        *prometheus.CounterVec
	skipped        *prometheus.CounterVec
	refused        *prometheus.CounterVec
	flushFailures  *prometheus.CounterVec
	sourceFailures *prometheus.CounterVec
	futureWaiting  *prometheus.CounterVec
	windowShort    *prometheus.CounterVec
	lookupsGivenUp *prometheus.CounterVec
}

// NewMetrics registers the counters of the readers of user events on reg.
func NewMetrics(reg prometheus.Registerer) (*Metrics, error) { return newMetrics(reg, userMetrics) }

func newMetrics(reg prometheus.Registerer, prefix string) (*Metrics, error) {
	vec := func(name, help string, labels ...string) *prometheus.CounterVec {
		return prometheus.NewCounterVec(prometheus.CounterOpts{Name: prefix + name, Help: help}, labels)
	}
	m := &Metrics{
		prefix:         prefix,
		written:        vec("written_total", "Audit records the collector accepted, by realm.", "realm"),
		omitted:        vec("omitted_keys_total", "Records written without a key the schema refused, by realm.", "realm"),
		skipped:        vec("skipped_total", "Events that got no record, by realm, provider type and reason.", "realm", "type", "reason"),
		refused:        vec("refused_total", "Events whose record was refused and not written, by realm and reason.", "realm", "reason"),
		flushFailures:  vec("flush_failures_total", "Batches the collector did not accept (tried again), by realm.", "realm"),
		sourceFailures: vec("source_failures_total", "Reads of the provider that failed (tried again), by realm.", "realm"),
		futureWaiting:  vec("future_time_total", "Events held back because their time is ahead of this clock, by realm.", "realm"),
		windowShort:    vec("window_shortened_total", "Times the overlap window was shortened because it held more events than the position keeps, by realm.", "realm"),
		lookupsGivenUp: vec("lookups_given_up_total", "Records written without an account's name, its groups or a group's path, because the provider kept failing that question, by realm.", "realm"),
	}
	for _, c := range []prometheus.Collector{m.lookupsGivenUp, m.windowShort, m.written, m.omitted, m.skipped, m.refused, m.flushFailures, m.sourceFailures, m.futureWaiting} {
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
			Name: m.prefix + "behind_seconds", ConstLabels: lbl,
			Help: "Seconds since this realm's stored events were last read to their end. Grows while the provider or the collector is away.",
		}, func() float64 { return r.Lag().Seconds() }),
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name: m.prefix + "behind", ConstLabels: lbl,
			Help: "1 when the reader is behind by more than the configured time, else 0.",
		}, func() float64 {
			if r.Lag() > behindAfter {
				return 1
			}
			return 0
		}),
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name: m.prefix + "position_timestamp_seconds", ConstLabels: lbl,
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

// LookupGivenUp counts a record written without what could not be looked up.
func (m *Metrics) LookupGivenUp(realm string) {
	if m != nil {
		add(m.lookupsGivenUp, 1, realm)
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

// AdminMetrics are what only the readers of admin events count: what a realm stores, what was removed from it, and how
// the list of programs fits. A nil *AdminMetrics counts nothing.
type AdminMetrics struct {
	*Metrics
	storing      *prometheus.GaugeVec
	storingFails *prometheus.CounterVec
	missing      *prometheus.GaugeVec
	removals     *prometheus.CounterVec
}

// NewAdminMetrics registers the metrics of the readers of admin events on reg.
func NewAdminMetrics(reg prometheus.Registerer) (*AdminMetrics, error) {
	base, err := newMetrics(reg, adminMetrics)
	if err != nil {
		return nil, err
	}
	gauge := func(name, help string, labels ...string) *prometheus.GaugeVec {
		return prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: adminMetrics + name, Help: help}, labels)
	}
	counter := func(name, help string, labels ...string) *prometheus.CounterVec {
		return prometheus.NewCounterVec(prometheus.CounterOpts{Name: adminMetrics + name, Help: help}, labels)
	}
	m := &AdminMetrics{
		Metrics:      base,
		storing:      gauge("storing", "1 when the realm stores its events of this kind (admin or user), 0 when it does not: what happens now is then not in the audit trail.", "realm", "events"),
		storingFails: counter("storing_check_failures_total", "Times it could not be read whether the realm stores its events, by realm.", "realm"),
		missing:      gauge("missing", "Admin events dealt with that are no longer stored although they are too young to have been removed by age, by realm.", "realm"),
		removals:     counter("removals_total", "Times such a removal was found, by realm.", "realm"),
	}
	for _, c := range []prometheus.Collector{m.storing, m.storingFails, m.missing, m.removals} {
		if err := reg.Register(c); err != nil {
			return nil, err
		}
	}
	return m, nil
}

// RegisterPrograms registers one gauge for each listed program: whether a change of it has been read since the start.
func (m *AdminMetrics) RegisterPrograms(reg prometheus.Registerer, p *Programs) error {
	if m == nil || p == nil {
		return nil
	}
	for i, x := range p.list {
		if err := reg.Register(prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name: adminMetrics + "program_seen", ConstLabels: prometheus.Labels{"program": x.Name},
			Help: "1 when a change made by this listed program has been read since the start. 0 for long can mean that its ids in the list are old.",
		}, func() float64 {
			if p.Seen(i) {
				return 1
			}
			return 0
		})); err != nil {
			return err
		}
	}
	return nil
}

func (m *AdminMetrics) setStoring(realm, kind string, on bool) {
	if m == nil {
		return
	}
	v := 0.0
	if on {
		v = 1
	}
	m.storing.WithLabelValues(realm, kind).Set(v)
}

func (m *AdminMetrics) storingUnknown(realm string) {
	if m != nil {
		m.storingFails.WithLabelValues(realm).Inc()
	}
}

func (m *AdminMetrics) setMissing(realm string, n int) {
	if m != nil {
		m.missing.WithLabelValues(realm).Set(float64(n))
	}
}

func (m *AdminMetrics) removed(realm string) {
	if m != nil {
		m.removals.WithLabelValues(realm).Inc()
	}
}
