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
	// TypeLogEvery is how often one line per skipped type is logged.
	TypeLogEvery time.Duration
}

// DefaultSettings are the settings of a reader that was given none.
func DefaultSettings() Settings {
	return Settings{
		Poll: 30 * time.Second, Overlap: 5 * time.Minute, BatchSize: 500, MaxBatchSpan: 30 * 24 * time.Hour,
		BehindAfter: 10 * time.Minute, FutureGiveUp: time.Hour, PageSize: 500, MaxPageSize: 64000,
		MaxIDs: 10000, FlushTimeout: 30 * time.Second, TypeLogEvery: time.Hour,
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
	// Beat, when set, is called after every page read and every batch stored, so that a long pass shows signs of life.
	Beat func()

	mu          sync.Mutex
	caughtUpAt  time.Time
	futureSince map[string]time.Time
	typeLogged  map[string]time.Time
	posTime     atomic.Int64
}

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
func batchLen(p []UserEvent, size int, span time.Duration) int {
	k := 0
	for k < len(p) && k < size && (k == 0 || p[k].Time-p[0].Time <= span.Milliseconds()) {
		k++
	}
	return k
}

// Pass reads this realm's stored events from the position to their end, writing a record for each, and moves the
// position after each batch the collector accepted. It returns true when it reached the end. It returns false without
// an error when an event's time is ahead of this clock: the reader holds it back and tries again on the next pass.
// After an error the position is where the last accepted batch left it, and the next pass starts again from there.
func (r *RealmReader) Pass(ctx context.Context) (bool, error) {
	pos, found, err := r.Store.Load(ctx, r.Realm)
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

	var pending []UserEvent
	mapper := &Mapper{Src: r.Src}
	pageSize := r.Set.PageSize
	announced := false
	for {
		page, err := r.Src.UserEvents(ctx, cursor, pageSize)
		if err != nil {
			r.Metrics.SourceFailure(r.Realm)
			return false, fmt.Errorf("read the stored events: %w", err)
		}
		r.beat()
		sort.SliceStable(page, func(i, j int) bool { return page[i].Time < page[j].Time })
		if first && !announced {
			announced = true
			if len(page) > 0 {
				r.logger().Info(fmt.Sprintf("backfill from %s to %s", time.UnixMilli(page[0].Time).UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339)), "realm", r.Realm)
			} else {
				r.logger().Info("backfill: the provider holds no stored events", "realm", r.Realm)
			}
		}
		full := len(page) >= pageSize
		for _, e := range page {
			if e.ID == "" {
				// Without its id an event cannot be told from its copy: it is not written.
				r.Metrics.Refused(r.Realm, "no_id")
				r.logger().Warn("An event without an id is not written", "realm", r.Realm, "type", TypeLabel(e.Type))
				continue
			}
			if _, dup := seen[e.ID]; dup {
				continue
			}
			seen[e.ID] = e.Time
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
		if next := page[len(page)-1].Time; next > cursor {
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
		if err := r.Store.Save(ctx, r.Realm, pos); err != nil {
			return false, fmt.Errorf("store the position: %w", err)
		}
		r.posTime.Store(pos.Time)
	}
	r.markCaughtUp()
	return true, nil
}

// commit deals with one batch: it writes the records, waits until the collector has accepted them, and only then
// moves the position. It returns how many events from the front of the batch were dealt with: fewer than all when an
// event is held back for its time (no error) or its account could not be looked up (the error).
func (r *RealmReader) commit(ctx context.Context, mapper *Mapper, pos *Position, committed map[string]int64, batch []UserEvent) (int, error) {
	var queued []string
	done := 0
	var failure error
	for _, e := range batch {
		stop, err := r.handle(ctx, mapper, e, &queued)
		if err != nil {
			failure = fmt.Errorf("look an account up: %w", err)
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
			committed[e.ID] = e.Time
		}
		// The position never goes past this clock: an event ahead of it that was given up has its id kept in the position
		// (its time is at or after the floor), so it is not tried again, but it must not pull the position into the
		// future, or the real events of the time in between would never be read.
		pos.Time = max(pos.Time, min(last.Time, r.Now().UnixMilli()))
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
		err := r.Store.Save(sctx, r.Realm, *pos)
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
// account look-up.
func (r *RealmReader) handle(ctx context.Context, mapper *Mapper, e UserEvent, queued *[]string) (stop bool, err error) {
	if r.Sink.Accepted(r.Realm, e.ID) || r.Sink.Waiting(r.Realm, e.ID) {
		// An earlier try of this batch handed it over: accepted since, or still on its way (the queue repeats it until the collector is
		// back). Not written again; the batch waits for it like for the others.
		*queued = append(*queued, e.ID)
		return false, nil
	}
	if e.Time <= 0 {
		r.refuse(e, "time_required")
		return false, nil
	}
	m, err := mapper.Map(ctx, r.Realm, e)
	if err != nil {
		return false, err
	}
	if m.Skip != "" {
		r.skipped(e.Type, m.Skip)
		return false, nil
	}
	if m.LeftOut > 0 {
		r.logger().Warn("Changed-field names were left out of a record", "realm", r.Realm, "type", TypeLabel(e.Type), "id", e.ID, "left_out", m.LeftOut)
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
		since, ok := r.futureSince[e.ID]
		if !ok {
			since = now
			r.futureSince[e.ID] = now
		}
		giveUp := now.Sub(since) > r.Set.FutureGiveUp
		if giveUp {
			delete(r.futureSince, e.ID)
		}
		r.mu.Unlock()
		if !giveUp {
			r.Metrics.FutureWaiting(r.Realm)
			r.logger().Warn("An event is held back: its time is ahead of this clock", "realm", r.Realm, "type", TypeLabel(e.Type), "id", e.ID)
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
		r.logger().Warn("A record was written without keys the schema refused", "realm", r.Realm, "type", TypeLabel(e.Type), "id", e.ID, "omitted", emitErr.Omitted)
	default:
		r.refuse(e, "unknown")
		return false, nil
	}
	r.mu.Lock()
	delete(r.futureSince, e.ID)
	r.mu.Unlock()
	*queued = append(*queued, e.ID)
	return false, nil
}

// refuse counts and logs an event whose record was not written. It logs the type and the id, never a detail.
func (r *RealmReader) refuse(e UserEvent, reason string) {
	r.Metrics.Refused(r.Realm, reason)
	r.logger().Warn("An event's record was refused and is not written", "realm", r.Realm, "type", TypeLabel(e.Type), "id", e.ID, "reason", reason)
}

// skipped counts an event that gets no record, and says so once per type and reason in TypeLogEvery.
func (r *RealmReader) skipped(typ, reason string) {
	t := TypeLabel(typ)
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
