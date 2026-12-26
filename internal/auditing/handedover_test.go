package auditing

import (
	"context"
	"errors"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	"go.opentelemetry.io/otel/attribute"
	sdklog "go.opentelemetry.io/otel/sdk/log"
)

// receiver is an OTLP endpoint in memory: away (every request fails like a refused connection), refusing (a final answer) or taking.
type receiver struct {
	mu    sync.Mutex
	err   error
	tries int
	got   map[string]int // records taken, by the object's uid
}

func (r *receiver) set(err error) { r.mu.Lock(); r.err = err; r.mu.Unlock() }

func (r *receiver) count(uid string) (taken, tries int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.got[uid], r.tries
}

func (r *receiver) Export(_ context.Context, recs []sdklog.Record) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.tries++
	if r.err != nil {
		return r.err
	}
	if r.got == nil {
		r.got = map[string]int{}
	}
	for i := range recs {
		recs[i].WalkAttributes(func(kv attribute.KeyValue) bool {
			if kv.Key == audit.KeyObjectUID {
				r.got[kv.Value.AsString()]++
			}
			return true
		})
	}
	return nil
}
func (*receiver) Shutdown(context.Context) error   { return nil }
func (*receiver) ForceFlush(context.Context) error { return nil }

var errFinal = errors.New("refused for good")

func queuedSink(t *testing.T, r *receiver) (AckedSink, *audit.Queue) {
	t.Helper()
	acks := NewAcks()
	q := audit.NewQueue(AckExporter(r, acks), audit.WithQueueWriter(audit.WriterController),
		audit.WithQueueBackoff(time.Millisecond, 5*time.Millisecond), audit.WithQueueWait(time.Millisecond),
		audit.WithQueueFinalError(func(err error) bool { return errors.Is(err, errFinal) }))
	lp := sdklog.NewLoggerProvider(sdklog.WithProcessor(q))
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = lp.Shutdown(ctx)
	})
	return AckedSink{Em: NewProviderEmitter(lp, "system:serviceaccount:example:controller", nil), Acks: acks, Flush: lp.ForceFlush}, q
}

func deletion(uid string) audit.Event {
	return audit.Event{Action: "access_request.retention_delete", Verb: "delete", Outcome: audit.OutcomeSuccess, Preview: audit.PreviewFalse,
		Group: "identity.krateo.io", Version: "v1alpha1", Resource: "accessrequests", ObjectName: "ar-1", Namespace: "example", ObjectUID: uid, ObjectResourceVersion: "7"}
}

// confirmFor is one try of a caller that gives up after d.
func confirmFor(s AckedSink, ev audit.Event, d time.Duration) bool {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	return s.Confirm(ctx, ev)
}

// While the receiver is away the caller tries again and again. The record is in the queue once, and arrives once.
func TestARecordIsWrittenOnceHoweverOftenItIsTriedDuringAnOutage(t *testing.T) {
	r := &receiver{}
	r.set(syscall.ECONNREFUSED)
	s, q := queuedSink(t, r)
	const tries = 12
	for i := 0; i < tries; i++ {
		if confirmFor(s, deletion("u-1"), 20*time.Millisecond) {
			t.Fatal("confirmed although the receiver is away")
		}
		if w := q.Waiting().Records; w != 1 {
			t.Fatalf("try %d: %d records wait in the queue, want 1", i+1, w)
		}
	}
	if _, n := r.count("u-1"); n < 2 {
		t.Fatalf("the queue tried %d times: the outage was not one", n)
	}
	r.set(nil)
	if !confirmFor(s, deletion("u-1"), 5*time.Second) {
		t.Fatal("not confirmed although the receiver is back")
	}
	if got, _ := r.count("u-1"); got != 1 {
		t.Fatalf("the record arrived %d times, want once", got)
	}
	if s.Acks.Len() != 0 || len(s.Acks.waiting) != 0 {
		t.Fatalf("left in memory: %d acknowledgements, %d hand-overs", s.Acks.Len(), len(s.Acks.waiting))
	}
}

// A record that arrives between two tries counts at the next try, without a second one.
func TestARecordThatArrivesBetweenTwoTriesCounts(t *testing.T) {
	r := &receiver{}
	r.set(syscall.ECONNREFUSED)
	s, q := queuedSink(t, r)
	if confirmFor(s, deletion("u-2"), 20*time.Millisecond) {
		t.Fatal("confirmed although the receiver is away")
	}
	r.set(nil)
	if err := q.ForceFlush(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Another caller's flush in between must not make the accepted record look lost.
	if err := s.Acks.Flush(context.Background(), s.Flush); err != nil {
		t.Fatal(err)
	}
	if !confirmFor(s, deletion("u-2"), 5*time.Second) {
		t.Fatal("the record arrived and is not confirmed")
	}
	if got, _ := r.count("u-2"); got != 1 {
		t.Fatalf("the record arrived %d times, want once", got)
	}
}

// What the queue has given up is written again: nothing is lost by waiting for it.
func TestARecordTheQueueGaveUpIsWrittenAgain(t *testing.T) {
	r := &receiver{}
	r.set(errFinal)
	s, _ := queuedSink(t, r)
	if confirmFor(s, deletion("u-3"), 5*time.Second) {
		t.Fatal("confirmed although the receiver refused it")
	}
	if s.Acks.Waiting(AckKey("access_request.retention_delete", "u-3", "7")) {
		t.Fatal("a record the queue gave up still counts as waiting")
	}
	r.set(nil)
	if !confirmFor(s, deletion("u-3"), 5*time.Second) {
		t.Fatal("not written again")
	}
	if got, _ := r.count("u-3"); got != 1 {
		t.Fatalf("the record arrived %d times, want once", got)
	}
}

// A flush settles only what was handed over before it started, and nothing at all when it fails.
func TestAFlushSettlesOnlyWhatWasHandedOverBefore(t *testing.T) {
	a := NewAcks()
	a.HandedOver("before")
	if err := a.Flush(context.Background(), func(context.Context) error { return errors.New("time is up") }); err == nil {
		t.Fatal("the flush's error is lost")
	}
	if !a.Waiting("before") {
		t.Fatal("a failed flush says nothing about a record, and yet it counts as lost")
	}
	if err := a.Flush(context.Background(), func(context.Context) error { a.HandedOver("during"); return nil }); err != nil {
		t.Fatal(err)
	}
	if a.Waiting("before") || !a.Waiting("during") {
		t.Fatalf("before waiting=%v, during waiting=%v; want false and true", a.Waiting("before"), a.Waiting("during"))
	}
}
