package intake

import (
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// A limiter is a per-client-IP token bucket: defence in depth behind the
// gateway's own rate limit. Idle buckets are swept; past maxClients, new
// clients share one overflow bucket rather than growing the map.
type limiter struct {
	rate  rate.Limit
	burst int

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
	idleAfter  = 10 * time.Minute
)

func newLimiter(perMinute float64, burst int) *limiter {
	r := rate.Limit(perMinute / 60)
	return &limiter{
		rate: r, burst: burst,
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
			for k, v := range l.clients {
				if now.Sub(v.seen) > idleAfter {
					delete(l.clients, k)
				}
			}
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
