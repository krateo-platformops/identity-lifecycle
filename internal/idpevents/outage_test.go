package idpevents

import (
	"context"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	"go.opentelemetry.io/otel/attribute"
	sdklog "go.opentelemetry.io/otel/sdk/log"

	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
)

// collector is a collector in memory that can be away.
type collector struct {
	mu   sync.Mutex
	away bool
	got  map[string]int // by event id
}

func (c *collector) set(away bool) { c.mu.Lock(); c.away = away; c.mu.Unlock() }

func (c *collector) Export(_ context.Context, recs []sdklog.Record) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.away {
		return syscall.ECONNREFUSED
	}
	for i := range recs {
		recs[i].WalkAttributes(func(kv attribute.KeyValue) bool {
			if kv.Key == audit.KeySourceEventID {
				c.got[kv.Value.AsString()]++
			}
			return true
		})
	}
	return nil
}
func (*collector) Shutdown(context.Context) error   { return nil }
func (*collector) ForceFlush(context.Context) error { return nil }

// However many passes fail while the collector is away, the queue holds the batch once and every event arrives once; what came in the
// meantime follows.
func TestAnOutageOfTheCollectorDoublesNothing(t *testing.T) {
	c := &collector{got: map[string]int{}, away: true}
	acks := auditing.NewAcks()
	q := audit.NewQueue(auditing.AckExporter(c, acks), audit.WithQueueWriter(audit.WriterIdentityProvider),
		audit.WithQueueBackoff(time.Millisecond, 5*time.Millisecond), audit.WithQueueWait(time.Millisecond))
	lp := sdklog.NewLoggerProvider(sdklog.WithProcessor(q))
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = lp.Shutdown(ctx)
	}()
	h := newHarness(t)
	set := DefaultSettings()
	set.PageSize, set.BatchSize, set.FlushTimeout = 4, 7, 20*time.Millisecond
	r := NewRealmReader("example", h.src, &AuditSink{Em: NewEmitter(lp, nil), Acks: acks, FlushAll: lp.ForceFlush}, h.store, set, h.logs.logger(), nil)
	r.Now = h.clock.now
	r.markCaughtUp()

	const before, during = 5, 12
	for i := 0; i < before; i++ {
		h.src.add(ev(i, time.Duration(i)*time.Second))
	}
	for i := 0; i < 10; i++ {
		if _, err := r.Pass(context.Background()); err == nil {
			t.Fatal("a pass succeeded although the collector is away")
		}
		if w := q.Waiting().Records; w < 1 || w > int64(set.BatchSize) {
			t.Fatalf("pass %d: %d records wait in the queue, want at most one batch (%d)", i+1, w, set.BatchSize)
		}
		if i == 4 {
			for n := before; n < before+during; n++ {
				h.src.add(ev(n, time.Duration(n)*time.Second))
			}
		}
	}
	c.set(false)
	r.Set.FlushTimeout = 5 * time.Second
	for i := 0; i < 20 && !mustPass(t, r); i++ {
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.got) != before+during {
		t.Fatalf("%d events arrived, want %d", len(c.got), before+during)
	}
	for id, n := range c.got {
		if n != 1 {
			t.Errorf("event %s arrived %d times, want once", id, n)
		}
	}
	if acks.Len() != 0 {
		t.Errorf("%d acknowledgements left in memory", acks.Len())
	}
}
