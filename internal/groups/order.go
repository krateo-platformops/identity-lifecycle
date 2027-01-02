package groups

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"sync"
	"time"

	"github.com/go-logr/logr"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/uuid"
	coordinationv1client "k8s.io/client-go/kubernetes/typed/coordination/v1"
	"k8s.io/client-go/tools/leaderelection"
	"k8s.io/client-go/tools/leaderelection/resourcelock"
)

// The changes of one group are made one after the other, from the first read of the group to the end of the change, in
// every copy of the service: a deletion names everybody who loses the group, so nobody may be added between its reading
// of the people and the deletion. A Lease holds across copies (groups.replicas, and the two of a rolling update).
//
// A Lease does not fence: a process frozen for longer than the Lease in the middle of a change could go on late. And what
// is changed directly at the identity provider, or by a controller, is not in this order: a deletion therefore reads the
// people once more right before it (Service.remove).

// An Order gives the changes of one group their turns.
type Order interface {
	// Take waits for the turn of a change of the group with this id. held carries ctx's values and not its end: it ends
	// when the turn is given back with done, or lost. Every turn taken must be given back.
	Take(ctx context.Context, groupID string) (held context.Context, done func(), err error)
}

// errTaken: another change had the turn for the whole wait.
var errTaken = errors.New("groups: another change is still being made")

// ChangeLeases is how many Leases the changes share: a group's id always leads to the same one, so the number of objects
// does not grow with the groups. Two groups on the same Lease wait for each other. The chart makes them, and the service
// may only get and update those; every copy must count the same number, so it is no setting.
const ChangeLeases = 16

// The times of a turn. They end in this order when the API server goes away: the holder stops (renewDeadline after it
// began to renew), then the Lease runs out for the others.
const (
	leaseDuration = 12 * time.Second // what a copy that died in the middle of a change keeps the others waiting
	renewDeadline = 5 * time.Second
	retryPeriod   = 500 * time.Millisecond
	// turnWait is how long a change waits for its turn. Longer than leaseDuration: whoever finds the Lease of a copy that
	// died counts its time from the moment it first saw it.
	turnWait = 15 * time.Second
)

// LeaseOrder is an Order on Leases that exist already, named <Prefix>-00 and so on.
type LeaseOrder struct {
	Leases    coordinationv1client.LeasesGetter
	Namespace string
	Prefix    string

	// for tests; 0 is the constant
	duration, renew, retry, wait time.Duration
}

var _ Order = (*LeaseOrder)(nil)

func (o *LeaseOrder) leaseOf(groupID string) string {
	h := fnv.New32a()
	_, _ = h.Write([]byte(groupID))
	return fmt.Sprintf("%s-%02d", o.Prefix, h.Sum32()%ChangeLeases)
}

// Take implements Order with client-go's leader election: one election per change, with an identity of its own.
func (o *LeaseOrder) Take(ctx context.Context, groupID string) (context.Context, func(), error) {
	or := func(d, def time.Duration) time.Duration {
		if d > 0 {
			return d
		}
		return def
	}
	renew := or(o.renew, renewDeadline)
	lock := &changeLock{callTimeout: renew, Interface: &resourcelock.LeaseLock{
		LeaseMeta:  metav1.ObjectMeta{Namespace: o.Namespace, Name: o.leaseOf(groupID)},
		Client:     o.Leases,
		LockConfig: resourcelock.ResourceLockConfig{Identity: string(uuid.NewUUID())},
	}}
	got := make(chan context.Context, 1)
	le, err := leaderelection.NewLeaderElector(leaderelection.LeaderElectionConfig{
		Lock: lock, Name: o.leaseOf(groupID), ReleaseOnCancel: true,
		LeaseDuration: or(o.duration, leaseDuration), RenewDeadline: renew, RetryPeriod: or(o.retry, retryPeriod),
		Callbacks: leaderelection.LeaderCallbacks{
			OnStartedLeading: func(held context.Context) { got <- held },
			OnStoppedLeading: func() {},
		},
	})
	if err != nil {
		return nil, nil, fmt.Errorf("the order of changes: %w", err)
	}
	// The election would log two lines per change, and an error for each one that is first elsewhere.
	run, stop := context.WithCancel(logr.NewContext(context.WithoutCancel(ctx), logr.Discard()))
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		le.Run(run)
	}()
	timer := time.NewTimer(or(o.wait, turnWait))
	defer timer.Stop()
	select {
	case held := <-got:
		return held, func() { stop(); <-ended }, nil
	case <-ctx.Done():
		err = ctx.Err()
	case <-timer.C:
		if err = lock.lastError(); err == nil {
			err = errTaken
		}
	}
	stop() // a turn that came at the same moment is given back by the election
	return nil, nil, err
}

// changeLock is the Lease of one change.
type changeLock struct {
	resourcelock.Interface
	callTimeout time.Duration

	mu     sync.Mutex
	last   error  // of the last call; nil when it was answered
	holder string // as last read or written
	taken  bool
}

// errLost: the turn was another change's since it was taken.
var errLost = errors.New("groups: the turn was lost")

// whole is ctx without its cancellation, with its deadline: a call that is cut off may have taken the Lease, and nobody
// would give it back.
func (l *changeLock) whole(ctx context.Context) (context.Context, context.CancelFunc) {
	base := context.WithoutCancel(ctx)
	if d, ok := ctx.Deadline(); ok {
		return context.WithDeadline(base, d)
	}
	return context.WithTimeout(base, l.callTimeout)
}

func (l *changeLock) note(err error) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.last = err
	if apierrors.IsConflict(err) {
		l.last = nil // somebody else was first: that is an answer
	}
	return err
}

func (l *changeLock) lastError() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.last
}

// Get implements resourcelock.Interface.
func (l *changeLock) Get(ctx context.Context) (*resourcelock.LeaderElectionRecord, []byte, error) {
	ctx, cancel := l.whole(ctx)
	defer cancel()
	r, raw, err := l.Interface.Get(ctx)
	if err == nil {
		l.mu.Lock()
		l.holder = r.HolderIdentity
		l.mu.Unlock()
	}
	return r, raw, l.note(err)
}

// Create implements resourcelock.Interface.
func (l *changeLock) Create(ctx context.Context, r resourcelock.LeaderElectionRecord) error {
	return l.write(ctx, r, l.Interface.Create)
}

// Update implements resourcelock.Interface.
func (l *changeLock) Update(ctx context.Context, r resourcelock.LeaderElectionRecord) error {
	return l.write(ctx, r, l.Interface.Update)
}

// write is for one turn only. The election would take a Lease again that was another's in between, and when it gives back it
// clears the holder it finds, whoever that is: both end here.
func (l *changeLock) write(ctx context.Context, r resourcelock.LeaderElectionRecord, call func(context.Context, resourcelock.LeaderElectionRecord) error) error {
	l.mu.Lock()
	lost := l.taken && l.holder != l.Identity()
	l.mu.Unlock()
	if lost {
		return l.note(errLost)
	}
	ctx, cancel := l.whole(ctx)
	defer cancel()
	err := l.note(call(ctx, r))
	if err == nil {
		l.mu.Lock()
		l.holder, l.taken = r.HolderIdentity, true
		l.mu.Unlock()
	}
	return err
}
