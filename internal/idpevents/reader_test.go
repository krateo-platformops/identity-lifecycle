package idpevents

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
)

func TestBackfillWritesStoredEventsInOrderWithTheirOwnTime(t *testing.T) {
	h := newHarness(t)
	var want []string
	// 25 events a few seconds apart, added in a scrambled order.
	for i := 24; i >= 0; i-- {
		h.src.add(ev(i, time.Duration(i)*7*time.Second))
	}
	for i := 0; i < 25; i++ {
		want = append(want, fmt.Sprintf("e%05d", i))
	}
	if !mustPass(t, h.r) {
		t.Fatal("the pass did not reach the end")
	}
	got := h.sink.ids("example")
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("records are not the stored events in order:\n got %v\nwant %v", got, want)
	}
	for _, e := range h.sink.written {
		n := 0
		fmt.Sscanf(e.SourceEvent.ID, "e%d", &n)
		if e.Time.UnixMilli() != at(time.Duration(n)*7*time.Second) {
			t.Fatalf("%s: record time %v is not the event's time", e.SourceEvent.ID, e.Time)
		}
	}
	if n := strings.Count(h.logs.String(), "backfill from 2026-12-01T00:00:00Z to 2026-12-02T00:00:00Z"); n != 1 {
		t.Fatalf("want one backfill line with the true times, got %d in:\n%s", n, h.logs.String())
	}
	if pos, ok := h.store.Get("example"); !ok || pos.Time != at(24*7*time.Second) {
		t.Fatalf("position %+v", pos)
	}
	// 25 events in batches of 7: 4 flushes.
	if len(h.sink.batches) != 4 {
		t.Fatalf("want 4 batches of at most 7, got %d", len(h.sink.batches))
	}
}

func TestEventsOfOneMillisecondAtAPageBorderAreNeitherLostNorDoubled(t *testing.T) {
	h := newHarness(t)
	// Page size 4. Three events at 1s, then eleven in the same millisecond straddling several borders, then two more.
	h.src.add(ev(1, time.Second), ev(2, time.Second), ev(3, time.Second))
	for i := 10; i < 21; i++ {
		h.src.add(ev(i, 2*time.Second))
	}
	h.src.add(ev(30, 3*time.Second), ev(31, 3*time.Second))
	mustPass(t, h.r)
	got := distinct(h.sink.ids("example"))
	if len(got) != 16 {
		t.Fatalf("want 16 distinct events, got %d: %v", len(got), got)
	}
	for id, n := range got {
		if n != 1 {
			t.Fatalf("%s written %d times", id, n)
		}
	}
}

func TestSecondPassWritesNothingAgainAndAsksFromTheOverlap(t *testing.T) {
	h := newHarness(t)
	for i := 0; i < 10; i++ {
		h.src.add(ev(i, time.Duration(i)*time.Minute))
	}
	mustPass(t, h.r)
	before := len(h.sink.written)
	h.src.reads = nil
	mustPass(t, h.r)
	if len(h.sink.written) != before {
		t.Fatalf("a second pass wrote %d records again", len(h.sink.written)-before)
	}
	// The newest event is at 9 minutes; the overlap is 5 minutes: it asks from minute 4, not from the start.
	if len(h.src.reads) == 0 || h.src.reads[0] != at(4*time.Minute) {
		t.Fatalf("reads %v, want the first from %d", h.src.reads, at(4*time.Minute))
	}
}

func TestRestartBetweenBatchesWritesEveryEventOnceAndNoIdTwice(t *testing.T) {
	h := newHarness(t)
	for i := 0; i < 30; i++ {
		h.src.add(ev(i, time.Duration(i)*20*time.Second))
	}
	// The collector takes the first batch and then goes away.
	calls := 0
	wrap := &flakySink{fakeSink: h.sink, failFrom: 2, calls: &calls}
	h.r.Sink = wrap
	if _, err := h.r.Pass(context.Background()); err == nil {
		t.Fatal("a pass with the collector away must fail")
	}
	pos, _ := h.store.Get("example")
	if want := at(6 * 20 * time.Second); pos.Time != want {
		t.Fatalf("the position moved to %d, want the end of the first batch %d", pos.Time, want)
	}
	// The process restarts (new reader, same store) once the collector is back.
	wrap.failFrom = 0
	r2 := h.reader("example", h.r.Set)
	r2.Sink = wrap
	mustPass(t, r2)
	counts := h.sink.acceptCount
	if len(counts) != 30 {
		t.Fatalf("want 30 events accepted, got %d", len(counts))
	}
	for id, n := range counts {
		if n != 1 {
			t.Fatalf("%s was accepted %d times", id, n)
		}
	}
}

// flakySink fails the flush from its failFrom-th call on (1-based); 0 never fails.
type flakySink struct {
	*fakeSink
	failFrom int
	calls    *int
}

func (f *flakySink) Flush(ctx context.Context) error {
	*f.calls++
	if f.failFrom > 0 && *f.calls >= f.failFrom {
		f.fakeSink.mu.Lock()
		f.fakeSink.staged = nil // the SDK drops a batch it could not export
		f.fakeSink.mu.Unlock()
		return errors.New("the collector is away")
	}
	return f.fakeSink.Flush(ctx)
}

func TestACollectorThatLosesTheBatchWithoutAnErrorStopsTheReader(t *testing.T) {
	h := newHarness(t)
	h.src.add(ev(1, time.Second))
	h.sink.dropOnFlush = true
	if _, err := h.r.Pass(context.Background()); err == nil || !strings.Contains(err.Error(), "did not accept") {
		t.Fatalf("want a refusal to move on, got %v", err)
	}
	if _, ok := h.store.Get("example"); ok {
		t.Fatal("the position moved on a batch nobody accepted")
	}
	h.sink.dropOnFlush = false
	mustPass(t, h.r)
	if got := h.sink.ids("example"); len(got) != 1 {
		t.Fatalf("want the event written once it is accepted, got %v", got)
	}
}

func TestAnEventThatArrivesLateInsideTheOverlapIsWrittenOnce(t *testing.T) {
	h := newHarness(t)
	h.src.add(ev(1, 10*time.Minute), ev(2, 11*time.Minute))
	mustPass(t, h.r)
	// An event of minute 9 is stored only now (3 minutes behind the position: inside the 5-minute overlap).
	h.src.add(ev(3, 9*time.Minute))
	mustPass(t, h.r)
	mustPass(t, h.r)
	got := distinct(h.sink.ids("example"))
	if len(got) != 3 || got["e00003"] != 1 {
		t.Fatalf("want e00003 written once, got %v", got)
	}
}

func TestAnEventOlderThanTheOverlapThatArrivesLateIsNotRead(t *testing.T) {
	// The limit of the overlap, written down: an event stored later than the overlap after its own time is not
	// found by the passes that follow. (The window is five minutes by default and a value sets it.)
	h := newHarness(t)
	h.src.add(ev(1, 30*time.Minute))
	mustPass(t, h.r)
	h.src.add(ev(2, 10*time.Minute))
	mustPass(t, h.r)
	if got := h.sink.ids("example"); len(got) != 1 {
		t.Fatalf("got %v", got)
	}
}

func TestACrashBetweenTheCollectorAndThePositionWritesOnlyTheLastBatchAgain(t *testing.T) {
	h := newHarness(t)
	for i := 0; i < 20; i++ {
		h.src.add(ev(i, time.Duration(i)*time.Hour)) // an hour apart: nothing in the overlap
	}
	h.store.SaveErr = errors.New("the API server is away")
	if _, err := h.r.Pass(context.Background()); err == nil {
		t.Fatal("want the failed save to stop the pass")
	}
	// The same process asks again: what the collector accepted is not written again.
	h.store.SaveErr = nil
	mustPass(t, h.r)
	for id, n := range h.sink.acceptCount {
		if n != 1 {
			t.Fatalf("%s accepted %d times in one process", id, n)
		}
	}
	// A new process has lost what was accepted. The one batch whose position was not saved is written again, with
	// the same ids, and nothing else is: readers count distinct ids.
	h2 := newHarness(t)
	h2.src.events = h.src.events
	h2.store.SaveErr = errors.New("the API server is away")
	_, _ = h2.r.Pass(context.Background())
	first := h2.sink.ids("example")
	h2.store.SaveErr = nil
	h2.sink = &fakeSink{}
	mustPass(t, h2.reader("example", h2.r.Set))
	again := distinct(h2.sink.ids("example"))
	if len(first) != 7 || len(again) != 20 {
		t.Fatalf("first process wrote %d, the new one %d distinct", len(first), len(again))
	}
	both := 0
	for _, id := range first {
		if again[id] == 1 {
			both++
		}
	}
	if both != 7 {
		t.Fatalf("the batch written twice has %d ids in common, want 7", both)
	}
	for id, n := range h2.sink.acceptCount {
		if n != 1 {
			t.Fatalf("%s was accepted %d times in one process", id, n)
		}
	}
}

func TestRefusedRecordsAreCountedPassedOverAndNeverBlockTheRest(t *testing.T) {
	h := newHarness(t)
	h.src.add(ev(1, time.Second), ev(2, 2*time.Second), ev(3, 3*time.Second), ev(4, 4*time.Second))
	h.sink.emitErr = func(e audit.Event) error {
		switch e.SourceEvent.ID {
		case "e00001":
			return audit.ErrTimeRequired
		case "e00002":
			return errors.New("something unknown")
		case "e00003":
			return &audit.EmitError{Writer: audit.WriterIdentityProvider, Omitted: []string{audit.KeyClientAddress}}
		}
		return nil
	}
	mustPass(t, h.r)
	got := h.sink.ids("example")
	// e00003 was written (without a key); e00004 normally; e00001 and e00002 were refused.
	if fmt.Sprint(got) != "[e00003 e00004]" {
		t.Fatalf("written: %v", got)
	}
	mustPass(t, h.r)
	if len(h.sink.written) != 2 {
		t.Fatalf("a refused record was tried again: %d", len(h.sink.written))
	}
	logs := h.logs.String()
	for _, want := range []string{"e00001", "e00002", "e00003", "time_required", "unknown", "omitted"} {
		if !strings.Contains(logs, want) {
			t.Fatalf("the log does not name %q:\n%s", want, logs)
		}
	}
}

func TestAClockAheadHoldsBackTheEventAndKeepsTheOrder(t *testing.T) {
	h := newHarness(t)
	h.src.add(ev(1, time.Second), ev(2, 2*time.Second), ev(3, 3*time.Second), ev(4, 4*time.Second))
	ahead := true
	h.sink.emitErr = func(e audit.Event) error {
		if ahead && e.SourceEvent.ID == "e00003" {
			return audit.ErrTimeInFuture
		}
		return nil
	}
	if done := mustPass(t, h.r); done {
		t.Fatal("a pass that holds an event back is not at the end")
	}
	if got := h.sink.ids("example"); fmt.Sprint(got) != "[e00001 e00002]" {
		t.Fatalf("got %v", got)
	}
	if pos, _ := h.store.Get("example"); pos.Time != at(2*time.Second) {
		t.Fatalf("the position went past the held-back event: %d", pos.Time)
	}
	h.clock.advance(time.Minute)
	if h.r.Lag() < time.Minute {
		t.Fatal("the lag does not grow while an event is held back")
	}
	// The clock catches up.
	ahead = false
	h.clock.advance(time.Minute)
	if !mustPass(t, h.r) {
		t.Fatal("the pass did not reach the end")
	}
	if got := h.sink.ids("example"); fmt.Sprint(got) != "[e00001 e00002 e00003 e00004]" {
		t.Fatalf("got %v", got)
	}
}

func TestAnEventAheadOfTheClockIsGivenUpAfterAnHour(t *testing.T) {
	h := newHarness(t)
	h.src.add(ev(1, time.Second), ev(2, 2*time.Second), ev(3, 3*time.Second))
	h.sink.emitErr = func(e audit.Event) error {
		if e.SourceEvent.ID == "e00002" {
			return audit.ErrTimeInFuture
		}
		return nil
	}
	mustPass(t, h.r)
	h.clock.advance(30 * time.Minute)
	mustPass(t, h.r)
	if got := h.sink.ids("example"); fmt.Sprint(got) != "[e00001]" {
		t.Fatalf("still held at 30 minutes: %v", got)
	}
	h.clock.advance(31 * time.Minute)
	if !mustPass(t, h.r) {
		t.Fatal("after an hour the event is given up and the pass reaches the end")
	}
	if got := h.sink.ids("example"); fmt.Sprint(got) != "[e00001 e00003]" {
		t.Fatalf("got %v", got)
	}
	if !strings.Contains(h.logs.String(), "time_in_future") {
		t.Fatalf("giving up is not logged:\n%s", h.logs.String())
	}
}

func TestADeletedAccountKeepsItsIdAndHasNoName(t *testing.T) {
	h := newHarness(t)
	e := ev(1, time.Second)
	e.UserID = "u-gone"
	h.src.add(e)
	mustPass(t, h.r)
	got := h.sink.written[0]
	if got.UserID != "u-gone" || got.UserName != "" || got.ActorClass != "" {
		t.Fatalf("a deleted account must keep only its id: %+v", got)
	}
}

func TestALookupThatFailsIsNotAnAccountThatIsGone(t *testing.T) {
	h := newHarness(t)
	h.src.add(ev(1, time.Second), ev(2, 2*time.Second))
	h.src.accountErr["u1"] = errors.New("the provider answered status 500")
	if _, err := h.r.Pass(context.Background()); err == nil {
		t.Fatal("want the failed lookup to stop the pass")
	}
	if len(h.sink.written) != 0 {
		t.Fatalf("an event was written without its name: %+v", h.sink.written)
	}
	delete(h.src.accountErr, "u1")
	mustPass(t, h.r)
	if got := h.sink.written[0]; got.UserName != "alice" || len(h.sink.written) != 2 {
		t.Fatalf("got %+v", h.sink.written)
	}
}

func TestTwoRealmsAreReadApartEvenWithTheSameIds(t *testing.T) {
	h := newHarness(t)
	h.src.add(ev(1, time.Second), ev(2, 2*time.Second))
	other := h.reader("other", h.r.Set)
	mustPass(t, h.r)
	mustPass(t, other)
	if a, b := h.sink.ids("example"), h.sink.ids("other"); len(a) != 2 || len(b) != 2 {
		t.Fatalf("each realm writes its own records: %v %v", a, b)
	}
	pa, _ := h.store.Get("example")
	pb, _ := h.store.Get("other")
	if pa.Time == 0 || pb.Time == 0 {
		t.Fatalf("positions %+v %+v", pa, pb)
	}
}

func TestABatchNeverSpansMoreThanTheLimitOfDays(t *testing.T) {
	h := newHarness(t, func(s *Settings) { s.BatchSize = 500; s.MaxBatchSpan = 30 * 24 * time.Hour })
	// One event every ten days for 100 days: no batch may span more than 30.
	for i := 0; i <= 10; i++ {
		h.src.add(ev(i, time.Duration(i)*10*24*time.Hour))
	}
	h.clock.advance(200 * 24 * time.Hour)
	mustPass(t, h.r)
	if len(h.sink.batches) < 3 {
		t.Fatalf("want at least 3 batches for 100 days, got %d", len(h.sink.batches))
	}
	for i, b := range h.sink.batches {
		span := b[len(b)-1].Time.Sub(b[0].Time)
		if span > 30*24*time.Hour {
			t.Fatalf("batch %d spans %v", i, span)
		}
	}
	if n := len(distinct(h.sink.ids("example"))); n != 11 {
		t.Fatalf("want 11 events, got %d", n)
	}
}

func TestTheFirstStartCanBeLimitedToAnAge(t *testing.T) {
	h := newHarness(t, func(s *Settings) { s.MaxAge = 48 * time.Hour })
	h.clock.advance(10 * 24 * time.Hour) // now: epoch + 11 days
	h.src.add(ev(1, time.Hour))          // 11 days old: too old
	h.src.add(ev(2, 9*24*time.Hour))     // exactly 2 days old: inside (the limit is inclusive)
	h.src.add(ev(3, 10*24*time.Hour))
	mustPass(t, h.r)
	got := h.sink.ids("example")
	if fmt.Sprint(got) != "[e00002 e00003]" {
		t.Fatalf("got %v", got)
	}
}

func TestAnEmptyFirstPassStoresAPositionSoThatTheBackfillIsAnnouncedOnce(t *testing.T) {
	h := newHarness(t)
	mustPass(t, h.r)
	if _, ok := h.store.Get("example"); !ok {
		t.Fatal("no position after the first start")
	}
	mustPass(t, h.r)
	if n := strings.Count(h.logs.String(), "backfill"); n != 1 {
		t.Fatalf("the backfill was announced %d times", n)
	}
}

func TestTheOverlapKeepsOnlyTheNewestIdsWhenThereAreTooMany(t *testing.T) {
	h := newHarness(t, func(s *Settings) { s.MaxIDs = 5; s.BatchSize = 100; s.PageSize = 100 })
	for i := 0; i < 20; i++ {
		h.src.add(ev(i, time.Duration(i)*time.Second))
	}
	mustPass(t, h.r)
	pos, _ := h.store.Get("example")
	if len(pos.IDs) != 5 || pos.IDs[4].ID != "e00019" {
		t.Fatalf("ids %+v", pos.IDs)
	}
}

func TestTypesWithoutARecordAreCountedAndNamedOncePerTypeAndHour(t *testing.T) {
	h := newHarness(t)
	for i := 0; i < 5; i++ {
		e := ev(i, time.Duration(i)*time.Second)
		e.Type = "SEND_VERIFY_EMAIL"
		h.src.add(e)
	}
	mustPass(t, h.r)
	if n := strings.Count(h.logs.String(), "SEND_VERIFY_EMAIL"); n != 1 {
		t.Fatalf("want one line for the type, got %d:\n%s", n, h.logs.String())
	}
	if len(h.sink.written) != 0 {
		t.Fatal("a type without an action was written")
	}
	h.clock.advance(2 * time.Hour)
	e := ev(9, 3*time.Hour)
	e.Type = "SEND_VERIFY_EMAIL"
	h.src.add(e)
	mustPass(t, h.r)
	if n := strings.Count(h.logs.String(), "SEND_VERIFY_EMAIL"); n != 2 {
		t.Fatalf("want a second line after an hour, got %d", n)
	}
}

func TestAPageOfOneMillisecondBiggerThanTheLimitIsAnErrorNotALoop(t *testing.T) {
	h := newHarness(t, func(s *Settings) { s.PageSize = 2; s.MaxPageSize = 8 })
	for i := 0; i < 20; i++ {
		h.src.add(ev(i, time.Second))
	}
	if _, err := h.r.Pass(context.Background()); err == nil || !strings.Contains(err.Error(), "share one millisecond") {
		t.Fatalf("got %v", err)
	}
}

func TestRunRetriesWithBackOffAndSkipsNothing(t *testing.T) {
	minBackoff, maxBackoff = 5*time.Millisecond, 20*time.Millisecond
	t.Cleanup(func() { minBackoff, maxBackoff = 2*time.Second, 5*time.Minute })
	h := newHarness(t, func(s *Settings) { s.Poll = 10 * time.Millisecond })
	for i := 0; i < 12; i++ {
		h.src.add(ev(i, time.Duration(i)*time.Second))
	}
	h.src.failReads = 3
	h.sink.flushErr = errors.New("the collector is away")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	beats := 0
	go func() { h.r.Run(ctx, func() { beats++ }); close(done) }()
	time.Sleep(150 * time.Millisecond)
	h.sink.mu.Lock()
	h.sink.flushErr = nil
	h.sink.mu.Unlock()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && len(distinct(h.sink.ids("example"))) < 12 {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	got := h.sink.ids("example")
	sort.Strings(got)
	if len(distinct(got)) != 12 {
		t.Fatalf("after the outage every event is written: %v", got)
	}
	if beats == 0 {
		t.Fatal("the loop never said it was alive")
	}
}

func TestTheReaderSaysItIsBehindOnlyAfterTheLimit(t *testing.T) {
	h := newHarness(t)
	if h.r.Behind() {
		t.Fatal("behind at the start")
	}
	h.clock.advance(11 * time.Minute)
	if !h.r.Behind() {
		t.Fatal("not behind after 11 minutes without reaching the end")
	}
	mustPass(t, h.r)
	if h.r.Behind() {
		t.Fatal("still behind after a pass reached the end")
	}
}

// aheadOfTheClock makes the sink refuse, as the library does, an event more than five minutes after the harness clock.
func aheadOfTheClock(h *harness) {
	h.sink.emitErr = func(e audit.Event) error {
		if e.Time.After(h.clock.now().Add(5 * time.Minute)) {
			return audit.ErrTimeInFuture
		}
		return nil
	}
}

func TestAGivenUpEventAheadOfTheClockDoesNotPullThePositionIntoTheFuture(t *testing.T) {
	h := newHarness(t)
	aheadOfTheClock(h)
	base := h.clock.now().Sub(epoch)
	h.src.add(ev(1, base-time.Minute))
	h.src.add(ev(2, base+24*time.Hour)) // a day ahead of this clock
	mustPass(t, h.r)
	h.clock.advance(61 * time.Minute)
	if !mustPass(t, h.r) {
		t.Fatal("the event ahead of the clock is given up and the pass reaches the end")
	}
	if pos, _ := h.store.Get("example"); pos.Time > h.clock.now().UnixMilli() {
		t.Fatalf("the position (%d) is ahead of the clock (%d)", pos.Time, h.clock.now().UnixMilli())
	}
	// A normal event now: it must be written, and the given-up one is not tried again.
	h.src.add(ev(3, h.clock.now().Sub(epoch)-time.Second))
	mustPass(t, h.r)
	mustPass(t, h.r)
	if got := h.sink.ids("example"); fmt.Sprint(got) != "[e00001 e00003]" {
		t.Fatalf("got %v", got)
	}
	if n := strings.Count(h.logs.String(), "time_in_future"); n != 1 {
		t.Fatalf("the refused event was dealt with %d times, want exactly once", n)
	}
}

func TestAFirstStartWithAClockAheadDoesNotSkipTheEventsOfTheRealTime(t *testing.T) {
	h := newHarness(t)
	real := h.clock.now()
	h.clock.advance(24 * time.Hour) // the clock is a day ahead at the first start
	mustPass(t, h.r)
	h.clock.advance(-24 * time.Hour) // and is corrected
	h.src.add(ev(1, real.Sub(epoch)-30*time.Second))
	mustPass(t, h.r)
	if got := h.sink.ids("example"); fmt.Sprint(got) != "[e00001]" {
		t.Fatalf("an event of the real time was skipped: %v", got)
	}
}

func TestALongPassShowsSignsOfLifeAfterEveryPageAndEveryBatch(t *testing.T) {
	h := newHarness(t)
	for i := 0; i < 20; i++ {
		h.src.add(ev(i, time.Duration(i)*time.Second))
	}
	beats := 0
	h.r.Beat = func() { beats++ }
	mustPass(t, h.r)
	batches := len(h.sink.batches)
	if batches < 3 {
		t.Fatalf("the test needs several batches, got %d", batches)
	}
	if beats < batches {
		t.Fatalf("%d beats for %d batches", beats, batches)
	}
}

func TestABurstBeyondThePositionShortensTheWindowAndNothingIsWrittenTwiceAfterARestart(t *testing.T) {
	h := newHarness(t, func(s *Settings) { s.MaxIDs = 5; s.BatchSize = 100; s.PageSize = 100 })
	for i := 0; i < 20; i++ {
		h.src.add(ev(i, time.Duration(i)*time.Second))
	}
	mustPass(t, h.r)
	pos, _ := h.store.Get("example")
	if len(pos.IDs) != 5 || pos.From == 0 {
		t.Fatalf("the window was not shortened: ids %d, from %d", len(pos.IDs), pos.From)
	}
	if !strings.Contains(h.logs.String(), "window is shortened") {
		t.Fatal("shortening the window is not logged")
	}
	// A restart with a sink that remembers nothing: the shortened window must be enough to write nothing twice.
	h.sink = &fakeSink{}
	r2 := h.reader("example", h.r.Set)
	mustPass(t, r2)
	if got := h.sink.ids("example"); len(got) != 0 {
		t.Fatalf("written again after a restart: %v", got)
	}
	// And a new event after the burst is still written.
	h.src.add(ev(99, 30*time.Second))
	mustPass(t, r2)
	if got := h.sink.ids("example"); fmt.Sprint(got) != "[e00099]" {
		t.Fatalf("got %v", got)
	}
}
