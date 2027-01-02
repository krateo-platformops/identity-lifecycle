package accountlist

import (
	"context"
	"sync"
	"time"

	"github.com/krateo-platformops/provider-runtime/pkg/logging"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/workqueue"
)

const (
	// MetricWrites counts the tries to write an entry. Attribute: outcome.
	MetricWrites = "krateo.identity.account_list.writes"

	// LogNotWritten is the fixed text of the log line of a try that failed: an alert can look for it.
	LogNotWritten = "account list entry not written"

	workers  = 4
	minRetry = 5 * time.Second
	maxRetry = 5 * time.Minute
)

// A putter writes one entry (Store).
type putter interface {
	Put(ctx context.Context, e Entry) (written bool, err error)
}

// A Writer sends the entries that are stored in the status of the UserLifecycles, and repeats each until the storage has confirmed it. It
// writes nothing to Kubernetes: the controller asks it (Follow) what is confirmed, and is told to look again (changed) when something is.
// What it knows is in memory only: after a restart the stored entries are handed over and sent again, under the same names.
type Writer struct {
	store   putter
	log     logging.Logger
	changed func(ctx context.Context, object string)
	writes  metric.Int64Counter
	now     func() time.Time
	queue   workqueue.TypedRateLimitingInterface[item]

	mu sync.Mutex
	of map[types.UID]map[string]*state // by object and entry name
}

// item is one entry of one object in the queue.
type item struct {
	uid  types.UID
	name string
}

type state struct {
	entry   Entry
	object  string
	since   time.Time
	written time.Time // zero: not confirmed
	cause   string    // why the last try failed
}

// NewWriter makes the writer. changed is called with the name of the object whose entry was confirmed, or failed for a new cause.
func NewWriter(store putter, log logging.Logger, mp metric.MeterProvider, scope string, changed func(ctx context.Context, object string)) (*Writer, error) {
	c, err := mp.Meter(scope).Int64Counter(MetricWrites, metric.WithDescription("Tries to write an entry of the account list, by outcome: written, already_there, failed."))
	if err != nil {
		return nil, err
	}
	return &Writer{store: store, log: log, changed: changed, writes: c, now: time.Now, of: map[types.UID]map[string]*state{},
		queue: workqueue.NewTypedRateLimitingQueue(workqueue.NewTypedItemExponentialFailureRateLimiter[item](minRetry, maxRetry))}, nil
}

// NeedLeaderElection: only the replica that reconciles writes.
func (w *Writer) NeedLeaderElection() bool { return true }

// Start sends until ctx ends.
func (w *Writer) Start(ctx context.Context) error {
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for w.next(ctx) {
			}
		}()
	}
	<-ctx.Done()
	w.queue.ShutDown()
	wg.Wait()
	return nil
}

// Follow hands over the entries that are STORED as pending for the object, and nothing else: an entry that is not stored could be sent and
// then forgotten. It answers, for each, when it was confirmed (zero: not yet), and the cause of the last try that failed. Entries of the
// object that are not pending any more are forgotten. It never waits.
func (w *Writer) Follow(uid types.UID, object string, pending []Entry) (written []time.Time, cause string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	known := w.of[uid]
	next := make(map[string]*state, len(pending))
	written = make([]time.Time, len(pending))
	for i, e := range pending {
		name := e.Name()
		s := known[name]
		if s == nil || !s.entry.Same(e) {
			s = &state{entry: e, object: object, since: w.now()}
			w.queue.Add(item{uid, name})
		}
		next[name], written[i] = s, s.written
		if s.written.IsZero() && s.cause != "" {
			cause = s.cause
		}
	}
	for name := range known {
		if next[name] == nil {
			w.queue.Forget(item{uid, name})
		}
	}
	if len(next) == 0 {
		delete(w.of, uid)
	} else {
		w.of[uid] = next
	}
	return written, cause
}

func (w *Writer) state(it item) *state {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.of[it.uid][it.name]
}

func (w *Writer) next(ctx context.Context) bool {
	it, quit := w.queue.Get()
	if quit {
		return false
	}
	defer w.queue.Done(it)
	s := w.state(it)
	if s == nil || !s.written.IsZero() {
		w.queue.Forget(it)
		return true
	}
	wrote, err := w.store.Put(ctx, s.entry)
	outcome := "written"
	switch {
	case err != nil:
		outcome = "failed"
	case !wrote:
		outcome = "already_there"
	}
	w.writes.Add(ctx, 1, metric.WithAttributes(attribute.String("outcome", outcome)))
	if err != nil {
		if ctx.Err() != nil {
			return true // stopping: the entry is stored, and sent again after the start
		}
		cause := causeOf(err)
		w.log.Info(LogNotWritten, "uid", string(it.uid), "kind", s.entry.Kind, "cause", cause, "error", err.Error(),
			"tries", w.queue.NumRequeues(it)+1, "ageSeconds", int64(w.now().Sub(s.since)/time.Second))
		w.mu.Lock()
		first := s.cause != cause
		s.cause = cause
		w.mu.Unlock()
		w.queue.AddRateLimited(it)
		if first {
			w.changed(ctx, s.object)
		}
		return true
	}
	w.mu.Lock()
	s.written, s.cause = w.now(), ""
	w.mu.Unlock()
	w.queue.Forget(it)
	w.changed(ctx, s.object)
	return true
}
