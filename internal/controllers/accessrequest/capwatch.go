package accessrequest

import (
	"context"
	"fmt"
	"sync"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/metric"
	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
)

// The stored-request cap, made visible. The intake answers 503 once the
// namespace's ResourceQuota on accessrequests is full; the intake can create
// nothing else (no Event), so the controller reads the quota and:
//   - exports krateo.accessrequest.stored and krateo.accessrequest.cap
//     (krateo_accessrequest_stored, krateo_accessrequest_cap on :8080/metrics);
//   - emits a Warning Event AccessRequestCapReached on the ResourceQuota when
//     it fills, and a Normal one when it has room again.
const (
	MetricStored = "krateo.accessrequest.stored"
	MetricCap    = "krateo.accessrequest.cap"

	quotaResource = corev1.ResourceName("count/accessrequests.identity.krateo.io")

	reasonCapReached  plumbingevent.Reason = "AccessRequestCapReached"
	reasonCapRelieved plumbingevent.Reason = "AccessRequestCapRelieved"
	actionCheckCap    plumbingevent.Action = "CheckCap"
)

type capWatch struct {
	reader    client.Reader
	rec       plumbingevent.Recorder
	key       client.ObjectKey
	every     time.Duration
	now       func() time.Time
	stored    metric.Int64Gauge
	capacity  metric.Int64Gauge
	mu        sync.Mutex
	last      time.Time
	full      bool
	checked   bool
	lastError error
}

func newCapWatch(reader client.Reader, rec plumbingevent.Recorder, namespace, name string, mp metric.MeterProvider) (*capWatch, error) {
	if mp == nil {
		mp = otel.GetMeterProvider()
	}
	m := mp.Meter(tracerName)
	stored, err := m.Int64Gauge(MetricStored, metric.WithDescription("AccessRequests stored in the requests' namespace (the quota's used count)."))
	if err != nil {
		return nil, err
	}
	capacity, err := m.Int64Gauge(MetricCap, metric.WithDescription("The stored-request cap (the quota's hard count); the intake answers 503 at it."))
	if err != nil {
		return nil, err
	}
	return &capWatch{reader: reader, rec: rec, key: client.ObjectKey{Namespace: namespace, Name: name},
		every: time.Minute, now: time.Now, stored: stored, capacity: capacity}, nil
}

// check reads the quota at most once per interval. It never fails the
// reconcile: a missing quota (maxStoredRequests 0) or a read error is kept for
// the next check.
func (w *capWatch) check(ctx context.Context) {
	if w == nil || w.key.Name == "" {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	now := w.now()
	if w.checked && now.Sub(w.last) < w.every {
		return
	}
	w.checked, w.last = true, now
	q := &corev1.ResourceQuota{}
	if err := w.reader.Get(ctx, w.key, q); err != nil {
		w.lastError = err
		return
	}
	hard, okh := q.Status.Hard[quotaResource]
	used, oku := q.Status.Used[quotaResource]
	if !okh || !oku {
		return
	}
	h, u := hard.Value(), used.Value()
	w.stored.Record(ctx, u)
	w.capacity.Record(ctx, h)
	full := u >= h
	switch {
	case full && !w.full:
		w.rec.Event(q, plumbingevent.Warning(reasonCapReached, actionCheckCap,
			fmt.Errorf("%d of %d AccessRequests stored: the intake refuses new requests with 503 until some are deleted", u, h)))
	case !full && w.full:
		w.rec.Event(q, plumbingevent.Normal(reasonCapRelieved, actionCheckCap,
			fmt.Sprintf("%d of %d AccessRequests stored: the intake files requests again", u, h)))
	}
	w.full = full
}
