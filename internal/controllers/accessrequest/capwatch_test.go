package accessrequest

import (
	"context"
	"sync"
	"testing"
	"time"

	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	at "github.com/krateo-platformops/identity-lifecycle/internal/auditing/auditingtest"
	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
)

type recordedEvents struct {
	mu sync.Mutex
	ev []plumbingevent.Event
}

func (r *recordedEvents) Event(_ runtime.Object, e plumbingevent.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ev = append(r.ev, e)
}

func (r *recordedEvents) all() []plumbingevent.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]plumbingevent.Event(nil), r.ev...)
}

func setQuota(t *testing.T, kube client.Client, used, hard int64) {
	t.Helper()
	q := &corev1.ResourceQuota{}
	if err := kube.Get(context.Background(), client.ObjectKey{Namespace: testNamespace, Name: "il-access-requests"}, q); err != nil {
		t.Fatal(err)
	}
	q.Status.Hard = corev1.ResourceList{quotaResource: *resource.NewQuantity(hard, resource.DecimalSI)}
	q.Status.Used = corev1.ResourceList{quotaResource: *resource.NewQuantity(used, resource.DecimalSI)}
	if err := kube.Status().Update(context.Background(), q); err != nil {
		t.Fatal(err)
	}
}

func gauge(t *testing.T, ah *at.Harness, name string) int64 {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := ah.Meters.Collect(context.Background(), &rm); err != nil {
		t.Fatal(err)
	}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if g, ok := m.Data.(metricdata.Gauge[int64]); ok && m.Name == name && len(g.DataPoints) > 0 {
				return g.DataPoints[0].Value
			}
		}
	}
	t.Fatalf("no gauge %s", name)
	return 0
}

// The stored-request cap is visible to admins: gauges, and an Event on the
// ResourceQuota when it fills (and when it has room again).
func TestCapWatchEventsAndGauges(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)
	q := &corev1.ResourceQuota{ObjectMeta: metav1.ObjectMeta{Name: "il-access-requests", Namespace: testNamespace}}
	kube := fake.NewClientBuilder().WithScheme(scheme).WithObjects(q).WithStatusSubresource(q).Build()
	setQuota(t, kube, 3, 3)
	rec := &recordedEvents{}
	ah := at.New(t, nil)
	w, err := newCapWatch(kube, rec, testNamespace, "il-access-requests", ah.MP)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	w.now = func() time.Time { return now }

	w.check(context.Background())
	if ev := rec.all(); len(ev) != 1 || ev[0].Reason != reasonCapReached || ev[0].Type != plumbingevent.TypeWarning {
		t.Fatalf("a full quota emits one Warning AccessRequestCapReached, got %+v", ev)
	}
	if gauge(t, ah, MetricStored) != 3 || gauge(t, ah, MetricCap) != 3 {
		t.Fatal("gauges stored=3 cap=3")
	}
	w.check(context.Background())
	if len(rec.all()) != 1 {
		t.Fatal("within the interval nothing is re-read or re-emitted")
	}

	setQuota(t, kube, 1, 3)
	now = now.Add(2 * time.Minute)
	w.check(context.Background())
	if ev := rec.all(); len(ev) != 2 || ev[1].Reason != reasonCapRelieved {
		t.Fatalf("room again emits AccessRequestCapRelieved, got %+v", ev)
	}
	if gauge(t, ah, MetricStored) != 1 {
		t.Fatal("stored gauge follows the quota")
	}
}
