package groups

import (
	"sync"
	"time"
)

// limiter allows n requests per key and window (fixed window); for requests the key is the person and the window a minute. It stops one person, or a script holding one
// person's token, from walking the realm through this service; it is not a defence against many people.
type limiter struct {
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

func newLimiter(n int, now func() time.Time) *limiter {
	return newWindowLimiter(n, time.Minute, now)
}

func newWindowLimiter(n int, per time.Duration, now func() time.Time) *limiter {
	return &limiter{n: n, per: per, now: now, m: map[string]*window{}}
}

// allow reports whether user may go on; when not, retry is the seconds until the window ends.
func (l *limiter) allow(user string) (ok bool, retry int) {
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
