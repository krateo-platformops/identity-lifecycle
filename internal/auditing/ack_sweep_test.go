package auditing

import (
	"testing"
	"time"
)

// Mark removes the expired acknowledgements at most once a minute, not on every call: with a big backlog a walk of the
// whole map per record is quadratic.
func TestMarkSweepsExpiredEntriesAtMostOncePerMinute(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	a := NewAcks()
	a.now = func() time.Time { return now }
	a.Mark("first") // sweeps (nothing to remove) and starts the minute
	a.m["old"] = now.Add(-2 * ackTTL)
	now = now.Add(10 * time.Second)
	a.Mark("second")
	if !a.Confirmed("old") {
		t.Fatal("an expired entry was swept within a minute of the last sweep")
	}
	now = now.Add(time.Minute)
	a.Mark("third")
	if a.Confirmed("old") {
		t.Fatal("an expired entry survived a sweep")
	}
	if !a.Confirmed("first") || !a.Confirmed("second") || !a.Confirmed("third") {
		t.Fatal("a live entry was swept")
	}
	if a.Len() != 3 {
		t.Fatalf("Len = %d", a.Len())
	}
}
