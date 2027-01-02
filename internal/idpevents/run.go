package idpevents

import (
	"context"
	"errors"
	"time"
)

// The back-off after a failed pass: from the first to the last, doubling. Variables, so that a test can shorten them.
var (
	minBackoff = 2 * time.Second
	maxBackoff = 5 * time.Minute
)

// behindLogEvery is how often the reader says it is behind.
const behindLogEvery = 5 * time.Minute

// Wait sleeps for d, or until ctx is done, and tells the health check at least every few seconds that the reader is
// only waiting: a pod that waits for a collector or a provider that is away must not be killed for it.
func Wait(ctx context.Context, d time.Duration, beat func()) {
	const slice = 5 * time.Second
	for d > 0 {
		if beat != nil {
			beat()
		}
		step := min(d, slice)
		t := time.NewTimer(step)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		d -= step
	}
}

// Run passes over the realm again and again until ctx is done. After a failed pass it waits with a growing back-off
// (2 seconds up to 5 minutes) and tries again from the stored position, so nothing is skipped. An event that waits for a look-up has
// pauses of its own, which begin with the shortest and end with the time it is waited for. beat tells the health
// check that the loop is alive; it is called at least every few seconds, also while waiting.
func (r *RealmReader) Run(ctx context.Context, beat func()) {
	r.Beat = beat
	backoff := minBackoff
	var lastBehind time.Time
	for ctx.Err() == nil {
		if beat != nil {
			beat()
		}
		_, err := r.Pass(ctx)
		wait := r.Set.Poll
		var f *failedLookup
		switch {
		case ctx.Err() != nil:
			return
		case errors.As(err, &f) && f.retryIn > 0:
			// The provider answers, one of its answers is missing.
			wait, backoff = f.retryIn, minBackoff
			r.logger().Warn("An event waits for a look-up that failed; trying again", "realm", r.Realm, "error", err.Error(), "retry_in", wait.String())
		case err != nil:
			r.logger().Warn("A pass failed; trying again from the stored position", "realm", r.Realm, "error", err.Error(), "retry_in", backoff.String())
			wait = backoff
			backoff = min(backoff*2, maxBackoff)
		default:
			backoff = minBackoff
		}
		if lag := r.Lag(); lag > r.Set.BehindAfter && (lastBehind.IsZero() || r.Now().Sub(lastBehind) >= behindLogEvery) {
			lastBehind = r.Now()
			r.logger().Warn("The reader is behind: the realm's stored events were last read to their end longer ago than the limit",
				"realm", r.Realm, "behind_seconds", int64(lag.Seconds()), "limit_seconds", int64(r.Set.BehindAfter.Seconds()))
		}
		Wait(ctx, wait, beat)
	}
}

// Behind reports whether the reader is behind by more than its limit, for the status answer.
func (r *RealmReader) Behind() bool { return r.Lag() > r.Set.BehindAfter }
