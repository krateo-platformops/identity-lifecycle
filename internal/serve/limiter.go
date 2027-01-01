package serve

import (
	"sync"
	"time"
)

// Limiter allows n requests per key and window (fixed window); for requests the key is the person and the window a minute. It stops one person, or a script holding one
// person's token, from walking the realm through this service; it is not a defence against many people.
type Limiter struct {
	mu  sync.Mutex
	n   int
	per time.Duration
	now func() time.Time
	m   map[string]*window
}

type window struct {
	start time.Time
	count int
}

// NewLimiter is a limiter of n requests per key and minute. A limit of 0 or less limits nothing.
func NewLimiter(n int, now func() time.Time) *Limiter {
	return NewWindowLimiter(n, time.Minute, now)
}

// NewWindowLimiter is the same with a window of its own.
func NewWindowLimiter(n int, per time.Duration, now func() time.Time) *Limiter {
	return &Limiter{n: n, per: per, now: now, m: map[string]*window{}}
}

// Allow reports whether user may go on; when not, retry is the seconds until the window ends.
func (l *Limiter) Allow(user string) (ok bool, retry int) {
	if l == nil || l.n <= 0 {
		return true, 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	t := l.now()
	if len(l.m) > 10000 {
		for k, w := range l.m {
			if t.Sub(w.start) >= l.per {
				delete(l.m, k)
			}
		}
	}
	w := l.m[user]
	if w == nil || t.Sub(w.start) >= l.per {
		l.m[user] = &window{start: t, count: 1}
		return true, 0
	}
	if w.count >= l.n {
		return false, int(l.per.Seconds()-t.Sub(w.start).Seconds()) + 1
	}
	w.count++
	return true, 0
}
