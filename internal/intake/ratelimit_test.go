package intake

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/time/rate"
)

// fakeClock is the injected clock of the limiter tests.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock() *fakeClock { return &fakeClock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)} }

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func clocked(perMinute float64, burst int) (*limiter, *fakeClock) {
	c := newFakeClock()
	l := newLimiter(perMinute, burst)
	l.now = c.now
	return l, c
}

func TestIdleClientIsForgottenAfterTheIdleTime(t *testing.T) {
	l, c := clocked(10, 5)
	if !l.allow("198.51.100.7") || l.size() != 1 {
		t.Fatalf("one client must be kept after its request, got %d", l.size())
	}
	// Exactly the idle time is not yet past it; the client is kept.
	c.advance(idleAfter)
	l.sweep()
	if l.size() != 1 {
		t.Fatalf("at the idle time the client must still be kept, got %d", l.size())
	}
	// A request renews the time.
	l.allow("198.51.100.7")
	c.advance(idleAfter - time.Second)
	l.sweep()
	if l.size() != 1 {
		t.Fatalf("a request must renew the idle time, got %d clients", l.size())
	}
	// Past the idle time after the last request it is gone, with one client in the map (nowhere near maxClients).
	c.advance(2 * time.Second)
	l.sweep()
	if l.size() != 0 {
		t.Fatalf("after the idle time the client must be gone, got %d", l.size())
	}
}

func TestIdleForIsNeverShorterThanTheFillTime(t *testing.T) {
	// The settings that matter: the defaults (fill in under a minute) and slow ones whose bucket needs longer than idleAfter to fill.
	for _, tc := range []struct {
		perMinute float64
		burst     int
		want      time.Duration
	}{
		{10, 5, idleAfter},
		{2, 2, idleAfter},
		{600, 100, idleAfter},
		{0.05, 1, 20 * time.Minute},
		{0.01, 3, 300 * time.Minute},
		{0.25, 10, 40 * time.Minute},
	} {
		got := idleFor(rate.Limit(tc.perMinute/60), tc.burst)
		if d := got - tc.want; d < -time.Millisecond || d > time.Millisecond {
			t.Errorf("idleFor(%v/min, burst %d) = %v, want %v", tc.perMinute, tc.burst, got, tc.want)
		}
		fill := time.Duration(float64(tc.burst) / (tc.perMinute / 60) * float64(time.Second))
		if got < fill {
			t.Errorf("idleFor(%v/min, burst %d) = %v is shorter than the fill time %v", tc.perMinute, tc.burst, got, fill)
		}
	}
	if got := idleFor(0, 5); got < 1000*time.Hour {
		t.Errorf("a bucket that never refills must never be dropped, got %v", got)
	}
}

// A swept client must be indistinguishable from one kept: for several settings (the idle time is longer than idleAfter for the slow
// ones), exhaust a client, wait until it is dropped, and let it ask again; a twin limiter that never sweeps must give the same answers.
func TestSweepNeverLoosensALimit(t *testing.T) {
	for _, tc := range []struct {
		perMinute float64
		burst     int
	}{{10, 5}, {2, 2}, {0.05, 1}, {0.25, 10}, {1, 30}} {
		swept, c1 := clocked(tc.perMinute, tc.burst)
		kept, c2 := clocked(tc.perMinute, tc.burst)
		for i := 0; i < tc.burst+2; i++ {
			swept.allow("k")
			kept.allow("k")
		}
		step := swept.idle + time.Second
		c1.advance(step)
		c2.advance(step)
		swept.sweep()
		if swept.size() != 0 {
			t.Fatalf("%v/min burst %d: the client must be dropped after %v", tc.perMinute, tc.burst, step)
		}
		for i := 0; i < tc.burst+3; i++ {
			a, b := swept.allow("k"), kept.allow("k")
			if a != b {
				t.Fatalf("%v/min burst %d: request %d after the idle time: swept limiter says %v, the limiter that keeps the client says %v", tc.perMinute, tc.burst, i, a, b)
			}
		}
	}
}

func TestExhaustedClientCannotGetAFreshBucketBySweeping(t *testing.T) {
	// One token every 20 minutes, burst 1: the bucket needs 20 minutes to fill, longer than idleAfter, so the client is kept that long.
	l, c := clocked(0.05, 1)
	if !l.allow("k") || l.allow("k") {
		t.Fatal("the first request must pass and the second must be limited")
	}
	// 12 idle minutes: past idleAfter, short of the fill time. The sweep must keep the client and it must still be limited.
	c.advance(12 * time.Minute)
	l.sweep()
	if l.size() != 1 {
		t.Fatal("an exhausted client was swept while its bucket was still filling")
	}
	if l.allow("k") {
		t.Fatal("waiting for the sweep gave a fresh bucket: allowed 12 minutes after the last token")
	}
	c.advance(7 * time.Minute)
	l.sweep()
	if l.size() != 1 || l.allow("k") {
		t.Fatal("19 minutes after the last token the client must be kept and limited")
	}
	// The bucket is full 20 minutes after the token was spent.
	c.advance(2 * time.Minute)
	if !l.allow("k") {
		t.Fatal("after the fill time the client must be allowed again")
	}
}

func TestSweepAtTheLimitStillClearsIdleClients(t *testing.T) {
	l, c := clocked(10, 5)
	for i := 0; i < maxClients; i++ {
		l.allow(fmt.Sprintf("c%d", i))
	}
	c.advance(idleAfter + time.Second)
	if !l.allow("new") || l.size() != 1 {
		t.Fatalf("at maxClients the idle clients must be cleared for a new one, got %d clients", l.size())
	}
}

func TestSweepLoopCoversEveryLimiterAndEndsWithItsContext(t *testing.T) {
	f := newFixture(t)
	s := f.srv
	ls := s.limiters()
	if len(ls) != 6 {
		t.Fatalf("want the six per-client limiters (form, page, resend, config, document, token), got %d", len(ls))
	}
	want := map[*limiter]string{s.form.client: "form", s.page.client: "page", s.resendPair.client: "resend", s.cfgBuckets.client: "config", s.docBuckets.client: "document", s.token: "token"}
	c := newFakeClock()
	for _, l := range ls {
		if _, ok := want[l]; !ok {
			t.Fatal("limiters() returned a limiter that is not one of the intake's")
		}
		delete(want, l)
		l.now = c.now
		l.allow("198.51.100.7")
	}
	if len(want) != 0 {
		t.Fatalf("limiters() misses %v", want)
	}
	c.advance(idleAfter + time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.sweepLoop(ctx, 5*time.Millisecond); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		total := 0
		for _, l := range ls {
			total += l.size()
		}
		if total == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the sweep loop left %d clients after the idle time", total)
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the sweep loop did not end with its context")
	}
}

// Run under -race: requests, the sweep loop and the clock all at once.
func TestSweepRacesWithRequests(t *testing.T) {
	f := newFixture(t)
	s := f.srv
	c := newFakeClock()
	for _, l := range s.limiters() {
		l.now = c.now
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.sweepLoop(ctx, time.Millisecond); close(done) }()
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 300; i++ {
				for _, l := range s.limiters() {
					l.allow(fmt.Sprintf("c%d-%d", g, i%25))
				}
				if i%50 == 0 {
					c.advance(idleAfter + time.Second)
				}
			}
		}(g)
	}
	wg.Wait()
	cancel()
	<-done
}

// containsAddress reports whether any of the texts holds one of the addresses (an IPv6 one by its /64 prefix as well).
func containsAddress(texts []string, addrs ...string) (string, bool) {
	for _, t := range texts {
		for _, a := range addrs {
			if strings.Contains(t, a) {
				return a, true
			}
		}
	}
	return "", false
}

// The client's address is kept in the limiter's memory and nowhere else: no log line, no metric, no response body carries it.
func TestClientAddressIsNotLoggedNorExported(t *testing.T) {
	trusted, _ := parseCIDRs("10.0.0.0/8")
	f := newFixture(t, func(c *Config) { c.RatePerMinute, c.Burst, c.TrustedProxies = 1, 1, trusted })
	var mu sync.Mutex
	var logs []string
	record := func(msg string, kv ...any) {
		mu.Lock()
		defer mu.Unlock()
		logs = append(logs, fmt.Sprint(append([]any{msg}, kv...)...))
	}
	f.srv.log, f.srv.warn = record, record

	const v4, v6net = "198.51.100.23", "2001:db8:abcd:12"
	addrs := []string{v4, v6net, "2001:db8:abcd:12::7"}
	var bodies []string
	send := func(xff string, body any) {
		b, _ := json.Marshal(body)
		r := httptest.NewRequest(http.MethodPost, PathRequests, bytes.NewReader(b))
		r.Header.Set("Content-Type", "application/json")
		r.RemoteAddr = "10.1.2.3:4000"
		r.Header.Set("X-Forwarded-For", xff)
		w := httptest.NewRecorder()
		f.srv.ServeHTTP(w, r)
		bodies = append(bodies, w.Body.String(), fmt.Sprint(w.Header()))
	}
	// The first request of each client is accepted, the others are limited (burst 1); the three IPv6 ones share a /64.
	send(v4, validPortal())
	send(v4, validPortal())
	send(v4, map[string]any{"email": "x"})
	send("2001:db8:abcd:12::7", validPortal())
	send("2001:db8:abcd:12::8", validPortal())
	send("2001:db8:abcd:12::9", map[string]any{"email": "x"})

	mm := httptest.NewRecorder()
	f.srv.Metrics().Handler().ServeHTTP(mm, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	metrics := mm.Body.String()

	// Positive controls: the instruments see what they should.
	if !strings.Contains(metrics, `krateo_accessrequest_intake_rate_limited_total{bucket="client",route="portal"}`) {
		t.Fatalf("control: the metrics output does not hold the rate-limited counter, so an absent address proves nothing:\n%s", metrics)
	}
	if _, ok := containsAddress([]string{"limited client 198.51.100.23"}, addrs...); !ok {
		t.Fatal("control: the address check does not detect an address")
	}
	record("probe", "client", v4)
	mu.Lock()
	probe := logs[len(logs)-1]
	logs = logs[:len(logs)-1]
	mu.Unlock()
	if _, ok := containsAddress([]string{probe}, addrs...); !ok {
		t.Fatal("control: the captured log does not hold what was logged")
	}
	for _, key := range []string{v4, "2001:db8:abcd:12::/64"} {
		f.srv.form.client.mu.Lock()
		_, kept := f.srv.form.client.clients[key]
		f.srv.form.client.mu.Unlock()
		if !kept {
			t.Fatalf("control: the limiter does not hold %q, so the requests did not reach it", key)
		}
	}

	mu.Lock()
	defer mu.Unlock()
	if a, found := containsAddress(append(append([]string{metrics}, logs...), bodies...), addrs...); found {
		t.Fatalf("the client address %q appears in a log line, a metric or a response", a)
	}
}
