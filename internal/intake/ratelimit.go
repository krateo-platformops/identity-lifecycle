package intake

import (
	"context"
	"math"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// A limiter is a per-client-IP token bucket: defence in depth behind the
// gateway's own rate limit. A client's bucket is kept in memory only, and is
// dropped once the client has been idle for idle() (swept every sweepEvery by
// Server.Sweep, and again when maxClients is reached); past maxClients, new
// clients share one overflow bucket rather than growing the map.
type limiter struct {
	rate  rate.Limit
	burst int
	// idle is how long after its last request a client's bucket is dropped.
	idle time.Duration

	mu       sync.Mutex
	clients  map[string]*bucket
	overflow *rate.Limiter
	now      func() time.Time
}

type bucket struct {
	lim  *rate.Limiter
	seen time.Time
}

const (
	maxClients = 10000
	// idleAfter is the least time a client is kept after its last request. A
	// limiter whose bucket needs longer than this to fill keeps it that long
	// instead (see idleFor).
	idleAfter = 10 * time.Minute
	// sweepEvery is how often Server.Sweep drops the idle clients.
	sweepEvery = time.Minute
)

// idleFor is how long a client of a bucket with this rate and burst is kept
// after its last request: idleAfter, or the time the bucket needs to fill up
// completely when that is longer. Rate and burst are settings, so this is
// derived, not assumed: a bucket idle for its whole fill time holds a full
// burst, exactly what a fresh one holds, so dropping it never lets a client
// off a limit it is still under. A bucket that never refills is never dropped.
func idleFor(r rate.Limit, burst int) time.Duration {
	if r <= 0 {
		return time.Duration(math.MaxInt64)
	}
	fill := time.Duration(float64(burst) / float64(r) * float64(time.Second))
	if fill < 0 { // overflow
		return time.Duration(math.MaxInt64)
	}
	return max(idleAfter, fill)
}

func newLimiter(perMinute float64, burst int) *limiter {
	r := rate.Limit(perMinute / 60)
	return &limiter{
		rate: r, burst: burst, idle: idleFor(r, burst),
		clients:  map[string]*bucket{},
		overflow: rate.NewLimiter(r, burst),
		now:      time.Now,
	}
}

func (l *limiter) allow(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	b, ok := l.clients[ip]
	if !ok {
		if len(l.clients) >= maxClients {
			l.sweepLocked(now)
		}
		if len(l.clients) >= maxClients {
			return l.overflow.AllowN(now, 1)
		}
		b = &bucket{lim: rate.NewLimiter(l.rate, l.burst)}
		l.clients[ip] = b
	}
	b.seen = now
	return b.lim.AllowN(now, 1)
}

// sweepLocked drops the clients idle for longer than l.idle. l.mu is held.
func (l *limiter) sweepLocked(now time.Time) {
	for k, v := range l.clients {
		if now.Sub(v.seen) > l.idle {
			delete(l.clients, k)
		}
	}
}

// sweep drops the clients idle for longer than l.idle.
func (l *limiter) sweep() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sweepLocked(l.now())
}

// size is the number of clients kept.
func (l *limiter) size() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.clients)
}

// Sweep drops the idle clients of every per-client limiter once a minute until
// ctx ends, then returns. Run it in a goroutine of the server's lifetime:
//
//	go srv.Sweep(ctx)
func (s *Server) Sweep(ctx context.Context) { s.sweepLoop(ctx, sweepEvery) }

func (s *Server) sweepLoop(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			for _, l := range s.limiters() {
				l.sweep()
			}
		}
	}
}

// limiters are every per-client limiter of the intake: the forms, the page's
// checks and submits, the resends, the config route, the OpenAPI document and the per-token checks.
func (s *Server) limiters() []*limiter {
	var out []*limiter
	for _, l := range []*limiter{s.form.client, s.page.client, s.resendPair.client, s.cfgBuckets.client, s.docBuckets.client, s.hubspotBucket.client, s.token} {
		if l != nil {
			out = append(out, l)
		}
	}
	return out
}

// clientKey is the rate-limit key of a request: its client address, an IPv6
// one cut to its /64 (one host usually holds a whole /64, so per-address
// keys would let it rotate through 2^64 buckets).
func clientKey(r *http.Request, trusted []*net.IPNet) string {
	ip := clientIP(r, trusted)
	p := net.ParseIP(ip)
	if p == nil || p.To4() != nil {
		return ip
	}
	return p.Mask(net.CIDRMask(64, 128)).String() + "/64"
}

// clientIP is the client's address: the peer, or, when the peer is a trusted
// proxy, the right-most X-Forwarded-For entry that is not a trusted proxy.
func clientIP(r *http.Request, trusted []*net.IPNet) string {
	peer, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		peer = r.RemoteAddr
	}
	if !inNets(peer, trusted) {
		return peer
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		h := strings.TrimSpace(hops[i])
		if h == "" {
			continue
		}
		if net.ParseIP(h) == nil {
			return peer // a malformed chain: rate-limit the proxy itself
		}
		if !inNets(h, trusted) {
			return h
		}
	}
	return peer
}

func inNets(ip string, nets []*net.IPNet) bool {
	p := net.ParseIP(ip)
	if p == nil {
		return false
	}
	for _, n := range nets {
		if n.Contains(p) {
			return true
		}
	}
	return false
}

func parseCIDRs(list string) ([]*net.IPNet, error) {
	var out []*net.IPNet
	for _, s := range strings.Split(list, ",") {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, nil
}
