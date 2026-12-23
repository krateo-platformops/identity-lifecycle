package idpevents

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
	"go.opentelemetry.io/otel/attribute"
	sdklog "go.opentelemetry.io/otel/sdk/log"
)

// capture is a log exporter that keeps what it is given.
type capture struct {
	mu   sync.Mutex
	recs []sdklog.Record
}

func (c *capture) Export(_ context.Context, rs []sdklog.Record) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, r := range rs {
		c.recs = append(c.recs, r.Clone())
	}
	return nil
}
func (c *capture) Shutdown(context.Context) error   { return nil }
func (c *capture) ForceFlush(context.Context) error { return nil }

// realSink is an AuditSink on the real library, whose exporter is wrapped by the real acknowledgement exporter.
func realSink() (*AuditSink, *capture) {
	c := &capture{}
	acks := auditing.NewAcks()
	lp := sdklog.NewLoggerProvider(sdklog.WithProcessor(sdklog.NewSimpleProcessor(auditing.AckExporter(c, acks))))
	return &AuditSink{Em: NewEmitter(lp, nil), Acks: acks, FlushAll: lp.ForceFlush}, c
}

// dump writes every key and value and the body of every record into one text.
func dump(c *capture) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var b strings.Builder
	for i := range c.recs {
		r := &c.recs[i]
		b.WriteString(r.EventName() + "\n" + r.Body().String() + "\n")
		r.WalkAttributes(func(kv attribute.KeyValue) bool {
			b.WriteString(string(kv.Key) + "=" + kv.Value.Emit() + "\n")
			return true
		})
	}
	return b.String()
}

func TestTheRealLibraryAcceptsEveryRecordAndNothingPlantedReachesARecordOrALog(t *testing.T) {
	h := newHarness(t, func(s *Settings) { s.PageSize = 6; s.BatchSize = 5 })
	h.src.add(loadFixture(t)...)
	for id, name := range map[string]string{"u-alice": "alice", "u-bob": "bob"} {
		h.src.accounts[id] = Account{Name: name}
	}
	h.src.accounts["u-svc"] = Account{Name: "service-account-example-job", Service: true}
	sink, c := realSink()
	r := NewRealmReader("example", h.src, sink, h.store, h.r.Set, h.logs.logger(), nil)
	r.Now = h.clock.now
	if !mustPass(t, r) {
		t.Fatal("the pass did not reach the end")
	}

	// 20 events: CODE_TO_TOKEN, UPDATE_PASSWORD, EXECUTE_ACTIONS and SEND_VERIFY_EMAIL get no record.
	if len(c.recs) != 16 {
		t.Fatalf("want 16 records, got %d", len(c.recs))
	}
	for i := range c.recs {
		rec := &c.recs[i]
		var attrs []attribute.KeyValue
		rec.WalkAttributes(func(kv attribute.KeyValue) bool { attrs = append(attrs, kv); return true })
		for _, v := range audit.CheckRecord(audit.WriterIdentityProvider, rec.EventName(), attrs) {
			// The one gap the schema allows and marks: the class of an account that is gone.
			if v.Key == audit.KeyActorClass && v.Reason == audit.ReasonIncomplete {
				continue
			}
			t.Errorf("record %d (%s): %s", i, rec.EventName(), v)
		}
		if rec.Timestamp().UnixMilli() < at(0) || rec.Timestamp().After(epoch.Add(time.Minute)) {
			t.Errorf("record %d: time %v is not the event's", i, rec.Timestamp())
		}
	}

	records, logs := dump(c), h.logs.String()
	if found := leaks(records); len(found) > 0 {
		t.Errorf("planted values are in the records: %v", found)
	}
	if found := leaks(logs); len(found) > 0 {
		t.Errorf("planted values are in the log: %v", found)
	}
	// Controls: the searches would find a planted value, and the dump does hold what the records are meant to say.
	if len(leaks("a line with TYPED.Alice in it")) == 0 || len(leaks("code=PLANTED-CODE&x")) == 0 {
		t.Fatal("control: the search does not find a planted value")
	}
	for _, want := range []string{"alice", "192.0.2.10", "example-portal", "00000000-0000-4000-8000-000000000001", "example-upstream"} {
		if !strings.Contains(records, want) {
			t.Errorf("control: the dump of the records has no %q, so it may not be reading them", want)
		}
	}
	if !strings.Contains(logs, "backfill from") {
		t.Errorf("control: the log capture has no backfill line:\n%s", logs)
	}
	h.logs.logger().Info("control", "value", "TYPED.Alice")
	if len(leaks(h.logs.String())) == 0 {
		t.Error("control: a planted value written to the log is not found by the search")
	}
}

func TestTheRealLibraryRefusesATimeAheadOfTheClockAndTheReaderWaits(t *testing.T) {
	h := newHarness(t)
	sink, c := realSink()
	e1, e2 := ev(1, time.Second), ev(2, 2*time.Second)
	e2.Time = time.Now().Add(time.Hour).UnixMilli() // the provider's clock is an hour ahead
	h.src.add(e1, e2)
	r := NewRealmReader("example", h.src, sink, h.store, h.r.Set, h.logs.logger(), nil)
	r.Now = h.clock.now
	if done := mustPass(t, r); done {
		t.Fatal("a pass that holds an event back is not at the end")
	}
	if len(c.recs) != 1 {
		t.Fatalf("want only the first record, got %d", len(c.recs))
	}
	if pos, _ := h.store.Get("example"); pos.Time != e1.Time {
		t.Fatalf("the position went past the held-back event: %+v", pos)
	}
}
