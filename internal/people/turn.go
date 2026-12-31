package people

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	coordinationv1client "k8s.io/client-go/kubernetes/typed/coordination/v1"
	"k8s.io/client-go/tools/leaderelection"
	"k8s.io/client-go/tools/leaderelection/resourcelock"
)

// Changes are made one at a time in the whole installation: two administrators ending each other at the same moment must
// not both pass the count, and a check after the write would be no repair. Within a process one change runs at a time;
// between processes a Lease says which one may (a replaced pod can still run while its successor starts).
//
// A Lease does not fence: a process frozen for longer than the Lease between its last look and the write could write late.

// WriteDeadline is how long one write of a record may take.
const WriteDeadline = 10 * time.Second

// ErrNoTurn: this process does not certainly hold the Lease for long enough.
var ErrNoTurn = errors.New("people: not this process's turn to write")

// A Lease says for how long this process certainly holds it from now.
type Lease interface {
	Left() time.Duration
}

// A Turn lets one change run at a time.
type Turn struct {
	lease Lease
	slot  chan struct{}
}

// NewTurn is a turn on a lease.
func NewTurn(l Lease) *Turn { return &Turn{lease: l, slot: make(chan struct{}, 1)} }

// Held is a turn that is being had.
type Held struct{ lease Lease }

// ForWrite is the context of the write: it ends before the lease can be another's.
func (h Held) ForWrite(ctx context.Context) (context.Context, context.CancelFunc, error) {
	if left := h.lease.Left(); left <= WriteDeadline {
		return nil, nil, fmt.Errorf("%w: %s left", ErrNoTurn, left)
	}
	ctx, cancel := context.WithTimeout(ctx, WriteDeadline)
	return ctx, cancel, nil
}

// Do runs f when it is this change's turn. ErrNoTurn when this process may not write.
func (t *Turn) Do(ctx context.Context, f func(Held) error) error {
	select {
	case t.slot <- struct{}{}:
	case <-ctx.Done():
		return fmt.Errorf("%w: %w", ErrNoTurn, ctx.Err())
	}
	defer func() { <-t.slot }()
	if t.lease.Left() <= WriteDeadline {
		return ErrNoTurn
	}
	return f(Held{t.lease})
}

// The times of the Lease.
const (
	leaseDuration = 30 * time.Second
	renewDeadline = 20 * time.Second
	retryPeriod   = 5 * time.Second
)

// A KubeLease holds a named Lease that exists already (get and update are all it needs). It is not given up at the end:
// whoever comes next waits out its whole duration.
type KubeLease struct {
	lock     *timedLock
	duration time.Duration
	renew    time.Duration
	retry    time.Duration
}

// NewKubeLease is the lease namespace/name for this process's identity.
func NewKubeLease(leases coordinationv1client.LeasesGetter, namespace, name, identity string) *KubeLease {
	return &KubeLease{
		lock: &timedLock{duration: leaseDuration, Interface: &resourcelock.LeaseLock{
			LeaseMeta:  metav1.ObjectMeta{Namespace: namespace, Name: name},
			Client:     leases,
			LockConfig: resourcelock.ResourceLockConfig{Identity: identity},
		}},
		duration: leaseDuration, renew: renewDeadline, retry: retryPeriod,
	}
}

// Left implements Lease.
func (k *KubeLease) Left() time.Duration { return k.lock.left() }

// Run holds the lease, and tries again when it is lost, until ctx ends.
func (k *KubeLease) Run(ctx context.Context) error {
	for ctx.Err() == nil {
		le, err := leaderelection.NewLeaderElector(leaderelection.LeaderElectionConfig{
			Lock: k.lock, LeaseDuration: k.duration, RenewDeadline: k.renew, RetryPeriod: k.retry,
			Callbacks: leaderelection.LeaderCallbacks{OnStartedLeading: func(context.Context) {}, OnStoppedLeading: func() {}},
		})
		if err != nil {
			return fmt.Errorf("the lease: %w", err)
		}
		le.Run(ctx)
	}
	return nil
}

// timedLock notes when the lease was last taken or renewed. The time is taken before the call: another process counts from
// when it saw the renewal, which is later.
type timedLock struct {
	resourcelock.Interface
	duration time.Duration

	mu      sync.Mutex
	renewed time.Time
}

func (t *timedLock) note(start time.Time, r resourcelock.LeaderElectionRecord, err error) error {
	if err == nil && r.HolderIdentity == t.Identity() {
		t.mu.Lock()
		defer t.mu.Unlock()
		t.renewed = start
	}
	return err
}

// Create implements resourcelock.Interface.
func (t *timedLock) Create(ctx context.Context, r resourcelock.LeaderElectionRecord) error {
	start := time.Now()
	return t.note(start, r, t.Interface.Create(ctx, r))
}

// Update implements resourcelock.Interface.
func (t *timedLock) Update(ctx context.Context, r resourcelock.LeaderElectionRecord) error {
	start := time.Now()
	return t.note(start, r, t.Interface.Update(ctx, r))
}

func (t *timedLock) left() time.Duration {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.renewed.IsZero() {
		return 0
	}
	return max(0, t.duration-time.Since(t.renewed))
}
