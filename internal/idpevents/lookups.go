package idpevents

import (
	"context"
	"errors"
	"time"
)

// A lookupKind is one kind of question about what an event names. Each kind can fail while the others work.
type lookupKind string

const (
	lookupAccount       lookupKind = "account"
	lookupGroups        lookupKind = "groups of an account"
	lookupGroup         lookupKind = "group"
	lookupAdministrator lookupKind = "administrator"
)

// A lookup is one question: its kind, and the id it asks about.
type lookup struct {
	kind lookupKind
	id   string
}

// failedLookup is a question the provider did not answer. Its text is the cause and the kind, never the id.
type failedLookup struct {
	lookup
	cause error
	// retryIn is set when the event waits for this look-up: how long to pause before the next try.
	retryIn time.Duration
}

func (f *failedLookup) Error() string { return string(f.kind) + ": " + f.cause.Error() }
func (f *failedLookup) Unwrap() error { return f.cause }

// errNotKnown is the answer to a question that was given up: what it asks about is not known.
var errNotKnown = errors.New("not known")

const (
	// lookupLimit is how long one look-up may take, with all its pages and tries. It is far below stuckAfter, so a slow
	// provider never looks like a reader that hangs.
	lookupLimit = time.Minute
	// shortWait is how long a failing look-up is waited for when the reader gave one up less than rememberFor ago: a few tries.
	shortWait = time.Minute
	// rememberFor is how long a give-up has an effect: on the same account or group (since its last failure), on how long the next one
	// is waited for, and on a kind that is silent.
	rememberFor = time.Hour
	// maxRemembered bounds how many of them are remembered: the one with the oldest failure makes room.
	maxRemembered = 1000
	// silentAfter is how many different accounts or groups are waited for and given up in a row, with no answer of their kind in
	// between, before the kind is silent.
	silentAfter = 3
	// maxReturns is how often a failing look-up gets a few more tries because the provider was away meanwhile.
	maxReturns = 3
)

// lookups are a reader's look-ups: each has a limit in time and is a sign of life when it ends, and what failed is remembered. A
// failing look-up holds its event, and so the whole reader, back. The limit on that is the reader's, not the event's:
//   - the first one is waited for as long as Settings.LookupGiveUp;
//   - while the last give-up is less than an hour ago, every other one gets a few tries within a minute (shortWait);
//   - the same account or group is not waited for again until an hour after its last failure;
//   - a kind that is silent (see silentAfter) is not waited for, for an hour: that is a missing right, for example. One answer ends it.
//
// Only time in which the provider answers the question for the events themselves counts. An outage changes nothing of what is
// remembered, and a look-up that was waited for when it began has a few tries left when it is over.
//
// It is used by Pass only, never by two goroutines at once. A nil *lookups only asks.
type lookups struct {
	beat  func()
	limit time.Duration

	// The provider's outages: since when it is away (zero: it is not), and how long it was away before, in all.
	awaySince time.Time
	away      time.Duration

	// The event that waits, and its look-ups that failed.
	event   string
	waiting map[lookup]*waitingLookup

	lastGiveUp time.Time                      // the last one that was waited for
	remembered map[lookup]time.Time           // given up, by the time of the last failure
	unanswered map[lookupKind]map[string]bool // given up in a row without an answer of the kind, at most silentAfter
	silent     map[lookupKind]time.Time       // since when

	asked  int             // questions in this pass
	passed map[lookup]bool // given up in this pass: not asked again before the next one
	used   bool            // the event that is being mapped lacks one of them
}

// A waitingLookup is a failing look-up an event waits for.
type waitingLookup struct {
	since   time.Time // the first failure
	away    time.Duration
	tries   int
	returns int
}

// begin is called at the start of each pass.
func (l *lookups) begin(beat func(), limit time.Duration) {
	l.beat, l.limit, l.asked, l.passed = beat, limit, 0, map[lookup]bool{}
}

// expected reports whether the failure of a look-up is no news, so that no event waits for it.
func (l *lookups) expected(q lookup, now time.Time) bool {
	last, ok := l.remembered[q]
	since, silent := l.silent[q.kind]
	return (ok && now.Sub(last) < rememberFor) || (silent && now.Sub(since) < rememberFor)
}

// limitOf is how long a look-up is waited for, where full is the time for the first one.
func (l *lookups) limitOf(w *waitingLookup, full time.Duration) time.Duration {
	if !l.lastGiveUp.IsZero() && w.since.Sub(l.lastGiveUp) < rememberFor {
		return min(full, shortWait)
	}
	return full
}

// waited is for how long a look-up has been waited for, without the time the provider was away.
func (l *lookups) waited(w *waitingLookup, now time.Time) time.Duration {
	return now.Sub(w.since) - (l.away - w.away)
}

// wait notes that an event waits for a look-up that failed once more. It returns how long to pause before the next try, and 0 when the
// look-up has been waited for long enough.
func (l *lookups) wait(event string, q lookup, full time.Duration, now time.Time) time.Duration {
	if l.event != event || l.waiting == nil {
		l.event, l.waiting = event, map[lookup]*waitingLookup{}
	}
	w := l.waiting[q]
	if w == nil {
		w = &waitingLookup{since: now, away: l.away}
		l.waiting[q] = w
	}
	left := l.limitOf(w, full) - l.waited(w, now)
	if left <= 0 {
		return 0
	}
	pause := maxBackoff
	if w.tries < 16 {
		pause = min(minBackoff<<w.tries, maxBackoff)
	}
	w.tries++
	return min(pause, left)
}

// providerAway notes that the question for the events was not answered.
func (l *lookups) providerAway(now time.Time) {
	if l.awaySince.IsZero() {
		l.awaySince = now
	}
}

// providerAnswers notes that the question for the events was answered. After an outage a look-up that is waited for has at least a few
// tries left, however long it was waited for before: it may have failed because the provider was about to go away.
func (l *lookups) providerAnswers(now time.Time, full time.Duration) {
	if l.awaySince.IsZero() {
		return
	}
	l.away += now.Sub(l.awaySince)
	l.awaySince = time.Time{}
	for _, w := range l.waiting {
		if w.returns >= maxReturns {
			continue
		}
		w.returns++
		w.tries = 0
		if spare := shortWait - (l.limitOf(w, full) - l.waited(w, now)); spare > 0 {
			w.away -= spare // as if it had been away for that much longer
		}
	}
}

// giveUp remembers a look-up that is not waited for any longer. waited is true when the event waited its time for it.
func (l *lookups) giveUp(q lookup, waited bool, now time.Time) {
	if waited {
		l.lastGiveUp = now
		ids := l.unanswered[q.kind]
		if ids == nil {
			ids = map[string]bool{}
			if l.unanswered == nil {
				l.unanswered = map[lookupKind]map[string]bool{}
			}
			l.unanswered[q.kind] = ids
		}
		if len(ids) < silentAfter {
			ids[q.id] = true
		}
		if len(ids) >= silentAfter {
			if l.silent == nil {
				l.silent = map[lookupKind]time.Time{}
			}
			l.silent[q.kind] = now
		}
	}
	delete(l.waiting, q)
	if l.remembered == nil {
		l.remembered = map[lookup]time.Time{}
	}
	if _, ok := l.remembered[q]; !ok && len(l.remembered) >= maxRemembered {
		var oldest lookup
		first := true
		for k, t := range l.remembered {
			if first || t.Before(l.remembered[oldest]) {
				oldest, first = k, false
			}
		}
		delete(l.remembered, oldest)
	}
	l.remembered[q] = now
	if l.passed == nil {
		l.passed = map[lookup]bool{}
	}
	l.passed[q] = true
}

// lookUp asks one question. The error is ErrNotFound (gone: the provider did answer), errNotKnown (given up), the error of ctx, or a
// *failedLookup.
func lookUp[T any](ctx context.Context, l *lookups, q lookup, ask func(context.Context, string) (T, error)) (T, error) {
	var none T
	if l == nil {
		l = &lookups{}
	}
	if l.passed[q] {
		l.used = true
		return none, errNotKnown
	}
	limit := l.limit
	if limit <= 0 {
		limit = lookupLimit
	}
	qctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	l.asked++
	v, err := ask(qctx, q.id)
	if l.beat != nil {
		l.beat()
	}
	switch {
	case err == nil, errors.Is(err, ErrNotFound):
		delete(l.unanswered, q.kind)
		delete(l.silent, q.kind)
		delete(l.remembered, q)
		delete(l.waiting, q)
		return v, err
	case ctx.Err() != nil:
		return none, ctx.Err()
	}
	return none, &failedLookup{lookup: q, cause: err}
}
