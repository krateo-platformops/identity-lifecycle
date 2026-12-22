package groups

import (
	"sync"
	"time"
)

// limiter allows n requests per person per minute (fixed window). It stops one person, or a script holding one
// person's token, from walking the realm through this service; it is not a defence against many people.
type limiter struct {
	mu  sync.Mutex
	n   int
	now func() time.Time
	m   map[string]*window
}

type window struct {
	start time.Time
	count int
}

func newLimiter(n int, now func() time.Time) *limiter {
	return &limiter{n: n, now: now, m: map[string]*window{}}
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
			if t.Sub(w.start) >= time.Minute {
				delete(l.m, k)
			}
		}
	}
	w := l.m[user]
	if w == nil || t.Sub(w.start) >= time.Minute {
		l.m[user] = &window{start: t, count: 1}
		return true, 0
	}
	if w.count >= l.n {
		return false, int(time.Minute.Seconds()-t.Sub(w.start).Seconds()) + 1
	}
	w.count++
	return true, 0
}
