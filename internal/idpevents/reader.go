package idpevents

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/krateo-platformops/audit"
)

// Settings of a realm's reader.
type Settings struct {
	// Poll is how long to wait between two passes once the reader has caught up.
	Poll time.Duration
	// Overlap is how far back each pass starts before the position, so that an event stored late is still seen. The ids
	// dealt with in that window are kept in the position, so an event inside it is not written twice.
	Overlap time.Duration
	// BatchSize is the most records handed to the collector before the position moves.
	BatchSize int
	// MaxBatchSpan is the most time a batch may cover from its first event to its last: the audit store refuses an
	// insert that touches too many days at once.
	MaxBatchSpan time.Duration
	// MaxAge limits how far back the first start reads; zero reads everything the provider still has.
	MaxAge time.Duration
	// BehindAfter is the lag above which the reader says it is behind.
	BehindAfter time.Duration
	// FutureGiveUp is how long an event whose time is ahead of this clock is held back before it is given up.
	FutureGiveUp time.Duration
	// PageSize is how many events one read of the provider asks for.
	PageSize int
	// MaxPageSize bounds the page when many events share one millisecond.
	MaxPageSize int
	// MaxIDs bounds the ids kept in the position (the newest are kept).
	MaxIDs int
	// FlushTimeout bounds one flush to the collector.
	FlushTimeout time.Duration
	// LookupGiveUp is how long the reader waits for a look-up that fails while the provider answers otherwise. After it the
	// record is written and says what is not known, and for an hour other failing look-ups are waited for a minute each.
	LookupGiveUp time.Duration
	// LookupLimit bounds one look-up.
	LookupLimit time.Duration
	// TypeLogEvery is how often one line per skipped type is logged.
	TypeLogEvery time.Duration
}

// DefaultSettings are the settings of a reader that was given none.
func DefaultSettings() Settings {
	return Settings{
		Poll: 30 * time.Second, Overlap: 5 * time.Minute, BatchSize: 500, MaxBatchSpan: 30 * 24 * time.Hour,
		BehindAfter: 10 * time.Minute, FutureGiveUp: time.Hour, PageSize: 500, MaxPageSize: 64000,
		MaxIDs: 10000, FlushTimeout: 30 * time.Second, TypeLogEvery: time.Hour,
		LookupGiveUp: 10 * time.Minute, LookupLimit: lookupLimit,
	}
}

// A RealmReader reads one realm's events and writes their records.
type RealmReader struct {
	Realm   string
	Src     Source
	Sink    Sink
	Store   PositionStore
	Set     Settings
	Now     func() time.Time
	Log     *slog.Logger
	Metrics *Metrics
	// Feed is the kind of events this reader reads; nil means the user events of Src.
	Feed feed
	// Beat, when set, is called after every page read, every look-up and every batch stored, so that a long pass shows signs of life
	// however slowly the provider answers. A reader that hangs gives none.
	Beat func()

	mu           sync.Mutex
	caughtUpAt   time.Time
	futureSince  map[string]time.Time
	typeLogged   map[string]time.Time
	giveUpLogged time.Time
	posTime      atomic.Int64

	look lookups // used by Pass only
}

// NewAdminReader returns a reader of a realm's admin events: the same loop, with a position of its own.
func NewAdminReader(realm string, f *AdminFeed, sink Sink, store PositionStore, set Settings, log *slog.Logger, m *Metrics) *RealmReader {
	if log != nil {
		log = log.With("events", "admin")
	}
	r := NewRealmReader(realm, nil, sink, store, set, log, m)
	r.Feed = f
	return r
}

func (r *RealmReader) feed() feed {
	if r.Feed == nil {
		return userFeed{src: r.Src}
	}
	return r.Feed
}

// Key names this reader among all readers of the process: it is also the key of its position.
func (r *RealmReader) Key() string { return r.feed().positionKey(r.Realm) }

// NewRealmReader returns a reader whose clock starts now: it is not "behind" before BehindAfter has passed.
func NewRealmReader(realm string, src Source, sink Sink, store PositionStore, set Settings, log *slog.Logger, m *Metrics) *RealmReader {
	r := &RealmReader{Realm: realm, Src: src, Sink: sink, Store: store, Set: set, Now: time.Now, Log: log, Metrics: m}
	r.caughtUpAt = r.Now()
	return r
}

// Lag is how long it is since the reader last read this realm's stored events to their end.
func (r *RealmReader) Lag() time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.Now().Sub(r.caughtUpAt)
}

// PositionTime is the time (milliseconds) of the newest event dealt with, 0 before the first.
func (r *RealmReader) PositionTime() int64 { return r.posTime.Load() }

func (r *RealmReader) beat() {
	if r.Beat != nil {
		r.Beat()
	}
}

func (r *RealmReader) markCaughtUp() {
	r.mu.Lock()
	r.caughtUpAt = r.Now()
	r.mu.Unlock()
}

func (r *RealmReader) logger() *slog.Logger {
	if r.Log == nil {
		return slog.New(slog.DiscardHandler)
	}
	return r.Log
}

// batchLen is how many of the oldest events form the next batch: at most size, and none more than span after the first.
func batchLen(p []entry, size int, span time.Duration) int {
	k := 0
	for k < len(p) && k < size && (k == 0 || p[k].time-p[0].time <= span.Milliseconds()) {
		k++
	}
	return k
}

// Pass reads this realm's stored events from the position to their end, writing a record for each, and moves the
// position after each batch the collector accepted. It returns true when it reached the end. It returns false without
// an error when an event's time is ahead of this clock (the reader holds it back and tries again on the next pass), or when
// the pass has asked the provider for as much as one pass may: the next pass goes on from the stored position.
// After an error the position is where the last accepted batch left it, and the next pass starts again from there.
func (r *RealmReader) Pass(ctx context.Context) (bool, error) {
	f := r.feed()
	key := f.positionKey(r.Realm)
	pos, found, err := r.Store.Load(ctx, key)
	if err != nil {
		return false, fmt.Errorf("read the position: %w", err)
	}
	now := r.Now()
	first := !found
	var cursor int64
	committed := map[string]int64{}
	if first {
		pos = Position{Version: positionVersion}
		if r.Set.MaxAge > 0 {
			cursor = now.Add(-r.Set.MaxAge).UnixMilli()
		}
	} else {
		cursor = max(0, pos.Time-r.Set.Overlap.Milliseconds(), pos.From)
		for _, s := range pos.IDs {
			committed[s.ID] = s.Time
		}
		r.posTime.Store(pos.Time)
	}
	seen := make(map[string]int64, len(committed))
	for id, t := range committed {
		seen[id] = t
	}

	// What was dealt with before is looked for among what is read: a watching feed is told when something is gone.
	watch, _ := f.(watcher)
	before := pos
	again := map[string]bool{}
	compared := first || watch == nil

	var pending []entry
	r.look.begin(r.beat, r.Set.LookupLimit)
	mapper := f.begin(&r.look)
	pageSize := r.Set.PageSize
	announced := false
	for {
		page, err := f.read(ctx, cursor, pageSize)
		if err != nil {
			r.Metrics.SourceFailure(r.Realm)
			r.look.providerAway(r.Now())
			return false, fmt.Errorf("read the stored events: %w", err)
		}
		r.look.providerAnswers(r.Now(), r.Set.LookupGiveUp)
		r.beat()
		sort.SliceStable(page, func(i, j int) bool { return page[i].time < page[j].time })
		if first && !announced {
			announced = true
			if len(page) > 0 {
				r.logger().Info(fmt.Sprintf("backfill from %s to %s", time.UnixMilli(page[0].time).UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339)), "realm", r.Realm)
			} else {
				r.logger().Info("backfill: the provider holds no stored events", "realm", r.Realm)
			}
		}
		full := len(page) >= pageSize
		if !compared {
			for _, e := range page {
				again[e.id] = true
			}
			if !full || page[len(page)-1].time > before.Time {
				compared = true
				watch.storedAgain(r.Realm, before, again, now)
			}
		}
		for _, e := range page {
			if e.id == "" {
				// Without its id an event cannot be told from its copy: it is not written.
				r.Metrics.Refused(r.Realm, "no_id")
				r.logger().Warn("An event without an id is not written", "realm", r.Realm, "type", e.label)
				continue
			}
			if _, dup := seen[e.id]; dup {
				continue
			}
			seen[e.id] = e.time
			pending = append(pending, e)
		}
		for len(pending) > 0 {
			k := batchLen(pending, r.Set.BatchSize, r.Set.MaxBatchSpan)
			if k == len(pending) && k < r.Set.BatchSize && full {
				break // a later page may still add to this batch
			}
			n, err := r.commit(ctx, mapper, &pos, committed, pending[:k])
			if err != nil {
				return false, err
			}
			r.beat()
			if n < k {
				return false, nil
			}
			pending = pending[k:]
		}
		if !full {
			break
		}
		if next := page[len(page)-1].time; next > cursor {
			cursor = next
			pageSize = r.Set.PageSize
			for id, t := range seen {
				if t < cursor {
					delete(seen, id)
				}
			}
		} else {
			// A whole page in one millisecond: ask for more at once.
			pageSize *= 2
			if pageSize > r.Set.MaxPageSize {
				return false, fmt.Errorf("more than %d stored events share one millisecond", r.Set.MaxPageSize)
			}
		}
	}
	if first && len(committed) == 0 {
		// Nothing stored: remember that the first start happened, so that this is not a backfill again. What is stored is
		// where the reading started, never this clock's now: a clock that is ahead would make the reader skip every event
		// until the time it shows.
		pos.Time = cursor
		if err := r.Store.Save(ctx, key, pos); err != nil {
			return false, fmt.Errorf("store the position: %w", err)
		}
		r.posTime.Store(pos.Time)
	}
	r.markCaughtUp()
	if watch != nil {
		watch.afterPass(ctx, r.Realm, r.Now())
	}
	return true, nil
}

// commit deals with one batch: it writes the records, waits until the collector has accepted them, and only then
// moves the position. It returns how many events from the front of the batch were dealt with: fewer than all when an
// event is held back for its time or the pass has asked the provider for as much as it may (no error), or something could not
// be looked up (the error).
func (r *RealmReader) commit(ctx context.Context, mapper passMapper, pos *Position, committed map[string]int64, batch []entry) (int, error) {
	var queued []string
	done := 0
	var failure error
	for _, e := range batch {
		if mapper.exhausted() {
			break
		}
		stop, err := r.handle(ctx, mapper, e, &queued)
		if err != nil {
			failure = fmt.Errorf("look an account or a group up: %w", err)
			break
		}
		if stop {
			break
		}
		done++
	}
	if done > 0 {
		if len(queued) > 0 {
			// A batch that was started is finished, also when the process is asked to stop: records handed over and a
			// position not stored would be written again by the next start.
			fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), r.Set.FlushTimeout)
			err := r.Sink.Flush(fctx)
			cancel()
			if err != nil {
				r.Metrics.FlushFailure(r.Realm)
				return 0, fmt.Errorf("hand the records to the collector: %w", err)
			}
			for _, id := range queued {
				if !r.Sink.Accepted(r.Realm, id) {
					r.Metrics.FlushFailure(r.Realm)
					return 0, errors.New("the collector did not accept the batch")
				}
			}
		}
		last := batch[done-1]
		for _, e := range batch[:done] {
			committed[e.id] = e.time
		}
		// The position never goes past this clock: an event ahead of it that was given up has its id kept in the position
		// (its time is at or after the floor), so it is not tried again, but it must not pull the position into the
		// future, or the real events of the time in between would never be read.
		pos.Time = max(pos.Time, min(last.time, r.Now().UnixMilli()))
		floor := pos.Time - r.Set.Overlap.Milliseconds()
		ids := make([]Seen, 0, len(committed))
		for id, t := range committed {
			if t < floor {
				delete(committed, id)
				continue
			}
			ids = append(ids, Seen{ID: id, Time: t})
		}
		if len(ids) > r.Set.MaxIDs {
			// More events in the window than the position can keep. Never drop ids and go on reading from the old start:
			// that would write them twice after a restart. Shorten the window instead: it starts after the newest id that
			// does not fit (whole milliseconds, and never after the position's own time), and a pass starts there.
			sort.Slice(ids, func(i, j int) bool { return ids[i].Time > ids[j].Time })
			from := min(ids[r.Set.MaxIDs].Time+1, pos.Time)
			kept := ids[:0]
			for _, s := range ids {
				if s.Time >= from {
					kept = append(kept, s)
				} else {
					delete(committed, s.ID)
				}
			}
			ids = kept
			pos.From = max(pos.From, from)
			r.Metrics.WindowShortened(r.Realm)
			r.logger().Warn("The overlap window holds more events than the position can keep: the window is shortened", "realm", r.Realm, "kept", len(ids), "limit", r.Set.MaxIDs)
		}
		sort.Slice(ids, func(i, j int) bool {
			if ids[i].Time != ids[j].Time {
				return ids[i].Time < ids[j].Time
			}
			return ids[i].ID < ids[j].ID
		})
		pos.IDs = ids
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		err := r.Store.Save(sctx, r.Key(), *pos)
		cancel()
		if err != nil {
			return 0, fmt.Errorf("store the position: %w", err)
		}
		r.posTime.Store(pos.Time)
		// The stored position now protects these events (the ones in its window by their ids, the older ones by being
		// before where the next pass starts), so the sink need not remember them.
		for _, id := range queued {
			r.Sink.Forget(r.Realm, id)
		}
		r.Metrics.Written(r.Realm, len(queued))
	}
	return done, failure
}

// handle writes the record of one event. stop is true when the event cannot be dealt with yet. An error is a failed
// look-up.
func (r *RealmReader) handle(ctx context.Context, mapper passMapper, e entry, queued *[]string) (stop bool, err error) {
	if r.Sink.Accepted(r.Realm, e.id) || r.Sink.Waiting(r.Realm, e.id) {
		// An earlier try of this batch handed it over: accepted since, or still on its way (the queue repeats it until the collector is
		// back). Not written again; the batch waits for it like for the others.
		*queued = append(*queued, e.id)
		return false, nil
	}
	if e.time <= 0 {
		r.refuse(e, "time_required")
		return false, nil
	}
	r.look.used = false
	m, err := mapper.mapEntry(ctx, r.Realm, e)
	for err != nil {
		if !r.giveUpLookup(ctx, e, err) {
			return false, err
		}
		// What was given up is not asked again, so each turn has one failing question less.
		m, err = mapper.mapEntry(ctx, r.Realm, e)
	}
	if r.look.used {
		r.Metrics.LookupGivenUp(r.Realm)
	}
	if m.Skip != "" {
		r.skipped(e.label, m.Skip)
		return false, nil
	}
	if m.LeftOut > 0 {
		r.logger().Warn("Changed-field names were left out of a record", "realm", r.Realm, "type", e.label, "id", e.id, "left_out", m.LeftOut)
	}
	err = r.Sink.Emit(ctx, m.Event)
	var emitErr *audit.EmitError
	switch {
	case err == nil:
	case errors.Is(err, audit.ErrTimeInFuture):
		now := r.Now()
		r.mu.Lock()
		if r.futureSince == nil {
			r.futureSince = map[string]time.Time{}
		}
		since, ok := r.futureSince[e.id]
		if !ok {
			since = now
			r.futureSince[e.id] = now
		}
		giveUp := now.Sub(since) > r.Set.FutureGiveUp
		if giveUp {
			delete(r.futureSince, e.id)
		}
		r.mu.Unlock()
		if !giveUp {
			r.Metrics.FutureWaiting(r.Realm)
			r.logger().Warn("An event is held back: its time is ahead of this clock", "realm", r.Realm, "type", e.label, "id", e.id)
			return true, nil
		}
		r.refuse(e, "time_in_future")
		return false, nil
	case errors.Is(err, audit.ErrTimeRequired):
		r.refuse(e, "time_required")
		return false, nil
	case errors.As(err, &emitErr):
		// The record WAS written, without the keys the schema refused: never send it again.
		r.Metrics.Omitted(r.Realm)
		r.logger().Warn("A record was written without keys the schema refused", "realm", r.Realm, "type", e.label, "id", e.id, "omitted", emitErr.Omitted)
	default:
		r.refuse(e, "unknown")
		return false, nil
	}
	r.mu.Lock()
	delete(r.futureSince, e.id)
	r.mu.Unlock()
	*queued = append(*queued, e.id)
	return false, nil
}

// refuse counts and logs an event whose record was not written. It logs the type and the id, never a detail.
func (r *RealmReader) refuse(e entry, reason string) {
	r.Metrics.Refused(r.Realm, reason)
	r.logger().Warn("An event's record was refused and is not written", "realm", r.Realm, "type", e.label, "id", e.id, "reason", reason)
}

// skipped counts an event that gets no record, and says so once per type and reason in TypeLogEvery.
func (r *RealmReader) skipped(t, reason string) {
	r.Metrics.Skipped(r.Realm, t, reason)
	key := t + "/" + reason
	now := r.Now()
	r.mu.Lock()
	if r.typeLogged == nil {
		r.typeLogged = map[string]time.Time{}
	}
	last, ok := r.typeLogged[key]
	say := !ok || now.Sub(last) >= r.Set.TypeLogEvery
	if say {
		r.typeLogged[key] = now
	}
	r.mu.Unlock()
	if say {
		r.logger().Info("Events of this type get no record", "realm", r.Realm, "type", t, "reason", reason)
	}
}

// giveUpLookup decides about an event with a look-up that failed: true means that the record is to be written without the answer. That is
// so after the reader has waited for it (see lookups: LookupGiveUp for the first one, a minute for others soon after), or at once for a
// failure that is no news, and only while the provider still answers the question for the events themselves: a provider that is away is
// waited for as long as it takes, and that time counts for nothing. A refusal (403) waits like every other failure: a name that was left
// out is not added later.
func (r *RealmReader) giveUpLookup(ctx context.Context, e entry, cause error) bool {
	var f *failedLookup
	if ctx.Err() != nil || !errors.As(cause, &f) {
		return false
	}
	now := r.Now()
	waited := false
	if !r.look.expected(f.lookup, now) {
		if f.retryIn = r.look.wait(e.id, f.lookup, r.Set.LookupGiveUp, now); f.retryIn > 0 {
			return false
		}
		waited = true
	}
	r.look.asked++
	if _, err := r.feed().read(ctx, e.time, 1); err != nil {
		r.Metrics.SourceFailure(r.Realm)
		r.look.providerAway(r.Now())
		return false
	}
	r.look.providerAnswers(r.Now(), r.Set.LookupGiveUp)
	r.look.giveUp(f.lookup, waited, now)
	r.mu.Lock()
	say := r.giveUpLogged.IsZero() || now.Sub(r.giveUpLogged) >= r.Set.TypeLogEvery
	if say {
		r.giveUpLogged = now
	}
	r.mu.Unlock()
	if say {
		r.logger().Warn("An account or a group could not be looked up while the provider answers otherwise: the record is written and says what is not known. This line comes once an hour, the metric counts every one",
			"realm", r.Realm, "type", e.label, "id", e.id, "error", cause.Error())
	}
	return true
}
