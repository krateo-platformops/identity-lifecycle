package groups

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	coordinationv1client "k8s.io/client-go/kubernetes/typed/coordination/v1"
)

// leaseStore is the part of an API server the order uses: an update of an older version is a conflict, which client-go's own
// fake does not check.
type leaseStore struct {
	coordinationv1client.LeaseInterface
	mu      sync.Mutex
	leases  map[string]*coordinationv1.Lease
	version int
	fail    error
	slow    func() // called before an update is answered, after it was made
}

func newLeases() *leaseStore {
	s := &leaseStore{leases: map[string]*coordinationv1.Lease{}}
	for i := range ChangeLeases {
		n := fmt.Sprintf("changes-%02d", i)
		s.leases[n] = &coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Name: n, ResourceVersion: "0"}}
	}
	return s
}

var leaseResource = schema.GroupResource{Group: "coordination.k8s.io", Resource: "leases"}

func (s *leaseStore) Leases(string) coordinationv1client.LeaseInterface { return s }

func (s *leaseStore) Get(ctx context.Context, name string, _ metav1.GetOptions) (*coordinationv1.Lease, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail != nil {
		return nil, s.fail
	}
	if l := s.leases[name]; l != nil {
		return l.DeepCopy(), nil
	}
	return nil, apierrors.NewNotFound(leaseResource, name)
}

func (s *leaseStore) Create(_ context.Context, l *coordinationv1.Lease, _ metav1.CreateOptions) (*coordinationv1.Lease, error) {
	return nil, apierrors.NewForbidden(leaseResource, l.Name, errTest)
}

func (s *leaseStore) Update(ctx context.Context, l *coordinationv1.Lease, _ metav1.UpdateOptions) (*coordinationv1.Lease, error) {
	s.mu.Lock()
	if s.fail != nil {
		defer s.mu.Unlock()
		return nil, s.fail
	}
	if s.leases[l.Name].ResourceVersion != l.ResourceVersion {
		defer s.mu.Unlock()
		return nil, apierrors.NewConflict(leaseResource, l.Name, errTest)
	}
	s.version++
	l = l.DeepCopy()
	l.ResourceVersion = fmt.Sprint(s.version)
	s.leases[l.Name] = l
	slow := s.slow
	s.mu.Unlock()
	if slow != nil {
		slow()
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return l.DeepCopy(), nil
}

func (s *leaseStore) set(f func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f()
}

func (s *leaseStore) holder(name string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if h := s.leases[name].Spec.HolderIdentity; h != nil {
		return *h
	}
	return ""
}

// hold makes somebody else the holder.
func (s *leaseStore) hold(name, who string, seconds int32) {
	s.set(func() {
		s.version++
		now := metav1.NowMicro()
		s.leases[name] = &coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Name: name, ResourceVersion: fmt.Sprint(s.version)},
			Spec: coordinationv1.LeaseSpec{HolderIdentity: &who, LeaseDurationSeconds: &seconds, AcquireTime: &now, RenewTime: &now}}
	})
}

func orderOn(s *leaseStore) *LeaseOrder {
	return &LeaseOrder{Leases: s, Namespace: "ns", Prefix: "changes", duration: 2 * time.Second, renew: 800 * time.Millisecond, retry: 20 * time.Millisecond, wait: 20 * time.Second}
}

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !f(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("never: " + what)
		}
	}
}

// Two copies, many changes of one group: never two at once, and every one gets its turn.
func TestLeaseOrderIsOneAfterTheOther(t *testing.T) {
	s := newLeases()
	copies := []*LeaseOrder{orderOn(s), orderOn(s)}
	var in, most, n atomic.Int32
	var wg sync.WaitGroup
	for i := range 30 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, done, err := copies[i%2].Take(context.Background(), "g1")
			if err != nil {
				t.Error(err)
				return
			}
			if now := in.Add(1); now > most.Load() {
				most.Store(now)
			}
			time.Sleep(10 * time.Millisecond)
			in.Add(-1)
			n.Add(1)
			done()
		}()
	}
	wg.Wait()
	if most.Load() != 1 || n.Load() != 30 {
		t.Fatalf("%d at once, %d turns", most.Load(), n.Load())
	}
	if h := s.holder(copies[0].leaseOf("g1")); h != "" {
		t.Fatalf("still held by %q", h)
	}
}

func TestLeaseOfAGroup(t *testing.T) {
	o := orderOn(newLeases())
	seen := map[string]bool{}
	for i := range 1000 {
		n := o.leaseOf(fmt.Sprintf("0b9c1e5a-1111-4222-8333-%012d", i))
		if s := o.Leases.(*leaseStore); s.leases[n] == nil {
			t.Fatalf("%q is no Lease of the chart", n)
		}
		seen[n] = true
	}
	if len(seen) != ChangeLeases || o.leaseOf("a") != o.leaseOf("a") {
		t.Fatalf("%d Leases are used", len(seen))
	}
	// The chart makes as many, and gives the right to as many.
	b, err := os.ReadFile("../../helm/identity-lifecycle/templates/groups.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprintf("{{- $leases := %d }}", ChangeLeases); strings.Count(string(b), want) != 1 || strings.Count(string(b), "range $i := until $leases") != 2 {
		t.Fatalf("the chart does not make %d Leases", ChangeLeases)
	}
}

// A copy that died holds the turn until its Lease has run out; one that renews it, for as long as it does.
func TestLeaseOfACopyThatDied(t *testing.T) {
	s := newLeases()
	o := orderOn(s)
	name := o.leaseOf("g1")
	s.hold(name, "a copy that died", 1)
	start := time.Now()
	_, done, err := o.Take(context.Background(), "g1")
	if err != nil {
		t.Fatal(err)
	}
	if waited := time.Since(start); waited < 900*time.Millisecond {
		t.Fatalf("taken after %s", waited)
	}
	done()

	o.wait = 1500 * time.Millisecond
	_, done, err = o.Take(context.Background(), "g1")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := o.Take(context.Background(), "g1"); err != errTaken {
		t.Fatalf("while it is held: %v", err)
	}
	done()
}

func TestLeaseOrderStopsWaiting(t *testing.T) {
	s := newLeases()
	o := orderOn(s)
	name := o.leaseOf("g1")
	// the caller goes away while another has the turn
	s.hold(name, "other", 60)
	ctx, leave := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer leave()
	if _, _, err := o.Take(ctx, "g1"); err != context.DeadlineExceeded {
		t.Fatal(err)
	}
	if h := s.holder(name); h != "other" {
		t.Fatalf("held by %q", h)
	}
	// the caller goes away while the call that takes the turn is on its way: it is given back
	s.hold(name, "", 1)
	ctx, leave = context.WithCancel(context.Background())
	var once sync.Once
	took := make(chan string, 1)
	s.set(func() {
		s.slow = func() { once.Do(func() { took <- s.holder(name); leave(); time.Sleep(50 * time.Millisecond) }) }
	})
	if _, done, err := o.Take(ctx, "g1"); err == nil {
		done() // the turn came first
	}
	if h := <-took; h == "" {
		t.Fatal("control: it was not taken")
	}
	eventually(t, "the turn is given back", func() bool { return s.holder(name) == "" })
}

// A Lease that is not there yet, and an API server that does not answer, are waited for; then the error says what was missing.
func TestLeaseOrderErrors(t *testing.T) {
	s := newLeases()
	o := orderOn(s)
	o.wait = 300 * time.Millisecond
	s.set(func() { delete(s.leases, o.leaseOf("g1")) })
	// Each try asks for the Lease (not found) and then to make it (forbidden): the wait can end after either.
	if _, _, err := o.Take(context.Background(), "g1"); !apierrors.IsForbidden(err) && !apierrors.IsNotFound(err) {
		t.Fatal(err)
	}
	o.wait = 10 * time.Second
	time.AfterFunc(100*time.Millisecond, func() { s.hold(o.leaseOf("g1"), "", 1) })
	_, done, err := o.Take(context.Background(), "g1")
	if err != nil {
		t.Fatal(err)
	}
	done()
	s = newLeases()
	o = orderOn(s)
	o.wait = 300 * time.Millisecond
	s.set(func() { s.fail = errTest })
	if _, _, err := o.Take(context.Background(), "g1"); err != errTest {
		t.Fatal(err)
	}
	s.set(func() { s.fail = nil })
	o.wait = 10 * time.Second
	if _, done, err = o.Take(context.Background(), "g1"); err != nil {
		t.Fatal(err)
	}
	done()
}

// A turn that cannot be renewed ends before the Lease does, and what is another's by then is neither taken again nor given back.
func TestLeaseOrderLosesTheTurn(t *testing.T) {
	s := newLeases()
	o := orderOn(s)
	name := o.leaseOf("g1")
	held, done, err := o.Take(context.Background(), "g1")
	if err != nil {
		t.Fatal(err)
	}
	s.set(func() { s.fail = errTest })
	failing := time.Now()
	select {
	case <-held.Done():
	case <-time.After(o.duration):
		t.Fatalf("still held after %s", time.Since(failing))
	}
	s.set(func() { s.fail = nil })
	done()

	held, done, err = o.Take(context.Background(), "g1")
	if err != nil {
		t.Fatal(err)
	}
	s.hold(name, "other", 60)
	select {
	case <-held.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("still held while it is another's")
	}
	done()
	if h := s.holder(name); h != "other" {
		t.Fatalf("held by %q", h)
	}

	// another had it and gave it back in between
	s.hold(name, "", 1)
	held, done, err = o.Take(context.Background(), "g1")
	if err != nil {
		t.Fatal(err)
	}
	s.hold(name, "", 1)
	select {
	case <-held.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("taken a second time")
	}
	done()
}
