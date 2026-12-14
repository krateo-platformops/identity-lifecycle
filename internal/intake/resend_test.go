package intake

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/krateo-platformops/identity-lifecycle/internal/naming"
)

func (f *fixture) get(path string) *httptest.ResponseRecorder {
	f.t.Helper()
	w := httptest.NewRecorder()
	f.srv.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
	return w
}

func resendFixture(t *testing.T) *fixture {
	return newFixture(t, func(c *Config) {
		c.ResendRatePerMinute, c.ResendBurst = 600, 100
		c.ResendFloor = time.Millisecond
	})
}

// A resend files one ticket, for the submission the address names and with
// no token and no username, and is answered 202 with the one accepted body.
func TestResendFilesATicketAndAnswersAccepted(t *testing.T) {
	f := resendFixture(t)
	w := f.post(PathResend, map[string]string{"email": " Ada@Example.com "}, nil)
	assertNoCORS(t, w)
	if w.Code != http.StatusAccepted || w.Body.String() != string(bodyAccepted) {
		t.Fatalf("want 202 accepted, got %d %s", w.Code, w.Body.String())
	}
	cs := f.confirmations()
	if len(cs) != 1 {
		t.Fatalf("want one ticket, got %d", len(cs))
	}
	sp := cs[0].Spec
	if !sp.Resend || sp.Submission != naming.SubmissionName("ada@example.com") || sp.TokenHash != "" || sp.Username != "" || sp.Final {
		t.Fatalf("ticket %+v", sp)
	}
}

// Whatever the address (and a second ask for the same one), the answer is the
// same: status, the full header set and the length, and the bytes. The intake
// keeps no per-address state, so nothing it says depends on the address.
func TestResendAnswersTheSameForEveryAddress(t *testing.T) {
	f := resendFixture(t)
	var first *httptest.ResponseRecorder
	for _, e := range []string{"known@example.com", "unknown@example.com", "x@y.io", "known@example.com", "KNOWN@example.com"} {
		w := f.post(PathResend, map[string]string{"email": e}, nil)
		if first == nil {
			first = w
			if w.Code != http.StatusAccepted {
				t.Fatalf("want 202, got %d", w.Code)
			}
			continue
		}
		if w.Code != first.Code || w.Body.String() != first.Body.String() || w.Body.Len() != first.Body.Len() ||
			!reflect.DeepEqual(w.Header(), first.Header()) {
			t.Fatalf("%s: answer differs: %d %v %q vs %d %v %q", e, w.Code, w.Header(), w.Body, first.Code, first.Header(), first.Body)
		}
	}
	// Every ask files its own ticket: nothing is dropped here (the controller's gate decides).
	if n := len(f.confirmations()); n != 5 {
		t.Fatalf("want one ticket per ask, got %d", n)
	}
}

// The per-client bucket answers 429 (it does not depend on the address).
func TestResendPerClientLimit(t *testing.T) {
	f := newFixture(t, func(c *Config) {
		c.ResendRatePerMinute, c.ResendBurst = 1, 1
		c.ResendFloor = time.Millisecond
	})
	if w := f.post(PathResend, map[string]string{"email": "a@example.com"}, nil); w.Code != http.StatusAccepted {
		t.Fatalf("first: %d", w.Code)
	}
	w := f.post(PathResend, map[string]string{"email": "b@example.com"}, nil)
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" {
		t.Fatalf("want 429, got %d", w.Code)
	}
}

// A malformed address or body is a 400 naming the field, and files nothing.
func TestResendValidation(t *testing.T) {
	f := resendFixture(t)
	for _, b := range []any{map[string]string{"email": "nope"}, map[string]string{"email": ""}, `{"email":"a@example.com","x":1}`, `{}`} {
		if w := f.post(PathResend, b, nil); w.Code != http.StatusBadRequest {
			t.Fatalf("%v: want 400, got %d", b, w.Code)
		}
	}
	if n := len(f.confirmations()); n != 0 {
		t.Fatalf("nothing is filed, got %d", n)
	}
}

// The apiserver being unavailable is 503, whatever the address.
func TestResendUnavailable(t *testing.T) {
	f := resendFixture(t)
	f.fail = http.ErrHandlerTimeout
	if w := f.post(PathResend, map[string]string{"email": "a@example.com"}, nil); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("want 503, got %d", w.Code)
	}
}

// Every answer, filed or refused, takes at least the floor measured AFTER
// Create: a slow apiserver is not hidden by a floor that ran before it, and a
// fast one is padded up to it.
func TestResendFloor(t *testing.T) {
	const floor = 200 * time.Millisecond
	for name, tc := range map[string]struct {
		delay time.Duration
		fail  error
	}{
		"fast create":  {},
		"slow create":  {delay: 300 * time.Millisecond},
		"503 on fail":  {fail: http.ErrHandlerTimeout},
		"503 and slow": {delay: 300 * time.Millisecond, fail: http.ErrHandlerTimeout},
	} {
		f := newFixture(t, func(c *Config) {
			c.ResendRatePerMinute, c.ResendBurst = 600, 100
			c.ResendFloor = floor
		})
		f.delay, f.fail = tc.delay, tc.fail
		start := time.Now()
		w := f.post(PathResend, map[string]string{"email": "a@example.com"}, nil)
		d := time.Since(start)
		want := floor
		if tc.delay > want {
			want = tc.delay
		}
		if d < want {
			t.Fatalf("%s: took %s, under %s", name, d, want)
		}
		// Ordering, not a tight bound: were the floor served after Create it would add up.
		if tc.delay > 0 && d >= tc.delay+floor-20*time.Millisecond {
			t.Fatalf("%s: took %s: the floor must not be added after Create (create alone %s)", name, d, tc.delay)
		}
		if tc.fail != nil && w.Code != http.StatusServiceUnavailable || tc.fail == nil && w.Code != http.StatusAccepted {
			t.Fatalf("%s: code %d", name, w.Code)
		}
	}
}

func TestResendMethod(t *testing.T) {
	f := resendFixture(t)
	if w := f.get(PathResend); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("want 405, got %d", w.Code)
	}
}

// The config route serves the confirmation lifetime as configured, and is
// 404 where it was not told one.
func TestConfigServesTheConfiguredTTL(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.ConfirmationTTL = 36 * time.Hour; c.ResendInterval = 90 * time.Second })
	w := f.get(PathConfig)
	want := `{"confirmationTtlSeconds":129600,"resendEnabled":true,"resendIntervalSeconds":90}` + "\n"
	if w.Code != http.StatusOK || w.Body.String() != want {
		t.Fatalf("got %d %q", w.Code, w.Body.String())
	}
	assertNoCORS(t, w)
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("config must not be cached")
	}
	if w := f.post(PathConfig, "{}", nil); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST: want 405, got %d", w.Code)
	}
	if w := newFixture(t).get(PathConfig); w.Code != http.StatusNotFound {
		t.Fatalf("unset: want 404, got %d", w.Code)
	}
}

// resendEnabled=false retracts the route (404 like an unknown route, files
// nothing) and the config route reports resend unavailable, without the interval.
func TestResendDisabledRetractsTheRouteAndTheConfigSaysSo(t *testing.T) {
	f := newFixture(t, func(c *Config) {
		c.ConfirmationTTL = time.Hour
		c.ResendDisabled = true
		c.ResendInterval = time.Minute
	})
	w := f.post(PathResend, map[string]string{"email": "a@example.com"}, nil)
	unknown := f.post("/request-access/api/v1/nothing", map[string]string{}, nil)
	if w.Code != http.StatusNotFound || w.Code != unknown.Code || w.Body.String() != unknown.Body.String() {
		t.Fatalf("want the unknown route's 404, got %d %q vs %d %q", w.Code, w.Body, unknown.Code, unknown.Body)
	}
	if n := len(f.confirmations()); n != 0 {
		t.Fatalf("nothing filed, got %d", n)
	}
	if g := f.get(PathResend); g.Code != http.StatusNotFound {
		t.Fatalf("GET: want 404, got %d", g.Code)
	}
	if c := f.get(PathConfig); c.Code != http.StatusOK || c.Body.String() != `{"confirmationTtlSeconds":3600,"resendEnabled":false}`+"\n" {
		t.Fatalf("config: %d %q", c.Code, c.Body)
	}
	// On (the default), the same fixture serves it.
	on := resendFixture(t)
	if w := on.post(PathResend, map[string]string{"email": "a@example.com"}, nil); w.Code != http.StatusAccepted {
		t.Fatalf("enabled: %d", w.Code)
	}
}
