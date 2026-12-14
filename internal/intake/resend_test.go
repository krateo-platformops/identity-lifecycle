package intake

import (
	"net/http"
	"net/http/httptest"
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
		c.ResendInterval = time.Minute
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

// Whatever the address, pending or not, known or not, the answer is the same
// bytes and status (the intake never reads a submission).
func TestResendAnswersTheSameForEveryAddress(t *testing.T) {
	f := resendFixture(t)
	var codes, bodies []string
	for _, e := range []string{"known@example.com", "unknown@example.com", "x@y.io"} {
		w := f.post(PathResend, map[string]string{"email": e}, nil)
		codes = append(codes, http.StatusText(w.Code))
		bodies = append(bodies, w.Body.String())
	}
	for i := range codes {
		if codes[i] != codes[0] || bodies[i] != bodies[0] || codes[i] != "Accepted" {
			t.Fatalf("answers differ: %v %v", codes, bodies)
		}
	}
}

// A second resend for the same address inside the interval is dropped
// silently: the same 202, and no second ticket (so a 429 never tells that the
// address was asked for).
func TestResendPerAddressLimitIsSilent(t *testing.T) {
	f := resendFixture(t)
	first := f.post(PathResend, map[string]string{"email": "ada@example.com"}, nil)
	second := f.post(PathResend, map[string]string{"email": "ADA@example.com"}, nil)
	if first.Code != second.Code || first.Body.String() != second.Body.String() {
		t.Fatalf("limited answer differs: %d %q vs %d %q", first.Code, first.Body, second.Code, second.Body)
	}
	if n := len(f.confirmations()); n != 1 {
		t.Fatalf("want one ticket, got %d", n)
	}
	// Another address is not affected.
	f.post(PathResend, map[string]string{"email": "bob@example.com"}, nil)
	if n := len(f.confirmations()); n != 2 {
		t.Fatalf("want two tickets, got %d", n)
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

// Every accepted answer, filed or dropped, takes at least the floor.
func TestResendFloor(t *testing.T) {
	f := newFixture(t, func(c *Config) {
		c.ResendRatePerMinute, c.ResendBurst = 600, 100
		c.ResendFloor = 150 * time.Millisecond
	})
	for i := 0; i < 2; i++ { // the second is dropped by the per-address bucket
		start := time.Now()
		f.post(PathResend, map[string]string{"email": "a@example.com"}, nil)
		if d := time.Since(start); d < 150*time.Millisecond {
			t.Fatalf("answer %d took %s, under the floor", i, d)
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
	want := `{"confirmationTtlSeconds":129600,"resendIntervalSeconds":90}` + "\n"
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
