package authn

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// A stand-in for authn's internal listener that answers exactly authn's table (docs/api.md, "/usernames/reserve and
// /usernames/release answers"): the status and the Status body's details.causes[0].reason of each row.
type tableAuthn struct {
	srv  *httptest.Server
	mu   sync.Mutex
	code int
	body string
	last struct {
		path string
		hdr  http.Header
		body []byte
	}
	calls int
}

func newTableAuthn(t *testing.T) *tableAuthn {
	f := &tableAuthn{}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.calls++
		f.last.path, f.last.hdr = r.URL.Path, r.Header.Clone()
		f.last.body, _ = io.ReadAll(r.Body)
		if r.Method != http.MethodPost || (r.URL.Path != ReservePath && r.URL.Path != ReleasePath) {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(f.code)
		_, _ = w.Write([]byte(f.body))
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *tableAuthn) answer(code int, body string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.code, f.body = code, body
}

var testClaimant = Claimant{Strategy: "oidc", Issuer: "https://idp.example/realms/r", Subject: "11111111-2222-3333-4444-555555555555"}

func reserveClient(t *testing.T, f *tableAuthn) *Client {
	return New(Config{URL: f.srv.URL, TokenFile: tokenFile(t, fixtureToken), UsernameReserve: true})
}

// Every row of authn's table is one Outcome, and every Outcome belongs to exactly one class.
func TestReserveAndReleaseEveryRowOfAuthnsTable(t *testing.T) {
	f := newTableAuthn(t)
	c := reserveClient(t, f)
	cases := []struct {
		name    string
		release bool
		code    int
		body    string
		want    Outcome
		changed bool
		cause   string
		class   string
	}{
		{"reserved now", false, 200, `{"reserved":true,"changed":true}`, Reserved, true, "", "done"},
		{"reserved already", false, 200, `{"reserved":true,"changed":false}`, Reserved, false, "", "done"},
		{"released", true, 200, `{"released":true}`, Released, true, "", "done"},
		{"nothing to release", true, 200, `{"released":false}`, Released, false, "", "done"},
		{"in use", true, 409, statusBody(409, "Conflict", "NameInUse"), InUse, false, "NameInUse", "done"},
		{"NameClaimed", false, 409, statusBody(409, "Conflict", "NameClaimed"), Taken, false, "NameClaimed", "final"},
		{"NameBound", false, 409, statusBody(409, "Conflict", "NameBound"), Taken, false, "NameBound", "final"},
		{"NameProvisioned", false, 409, statusBody(409, "Conflict", "NameProvisioned"), Taken, false, "NameProvisioned", "final"},
		{"NameHeldLegacy", false, 409, statusBody(409, "Conflict", "NameHeldLegacy"), Taken, false, "NameHeldLegacy", "final"},
		{"NameReserved", false, 409, statusBody(409, "Conflict", "NameReserved"), Taken, false, "NameReserved", "final"},
		{"NameInvalid", false, 422, statusBody(422, "Invalid", "NameInvalid"), Invalid, false, "NameInvalid", "final"},
		{"not allowed (reserve)", false, 403, statusBody(403, "Forbidden", "UsernameReserveNotAllowed"), NotAllowed, false, "UsernameReserveNotAllowed", "slowly"},
		{"not allowed (release)", true, 403, statusBody(403, "Forbidden", "UsernameReserveNotAllowed"), NotAllowed, false, "UsernameReserveNotAllowed", "slowly"},
		{"another 403 is the credentials", false, 403, statusBody(403, "Forbidden", "AudienceMismatch"), Misconfigured, false, "AudienceMismatch", "slowly"},
		{"401", false, 401, statusBody(401, "Unauthorized", "MissingBearer"), Misconfigured, false, "MissingBearer", "slowly"},
		{"400 is a malformed request of ours", false, 400, statusBody(400, "BadRequest", "InvalidRequestBody"), Misconfigured, false, "InvalidRequestBody", "slowly"},
		{"503 decided nothing (reserve)", false, 503, statusBody(503, "ServiceUnavailable", "UsernameReserveFailed"), Unavailable, false, "UsernameReserveFailed", "soon"},
		{"503 decided nothing (release)", true, 503, statusBody(503, "ServiceUnavailable", "UsernameReserveFailed"), Unavailable, false, "UsernameReserveFailed", "soon"},
		{"500 without a body", false, 500, `oops`, Unavailable, false, "Unknown", "soon"},
		{"200 without the verdict", false, 200, `{}`, Unavailable, false, "UnreadableAnswer", "soon"},
		{"200 for a release is not a reserve", false, 200, `{"released":true}`, Unavailable, false, "UnreadableAnswer", "soon"},
		{"200 not JSON", true, 200, `<html>`, Unavailable, false, "UnreadableAnswer", "soon"},
		{"a 409 the table does not give for a release", true, 409, statusBody(409, "Conflict", "NameClaimed"), Unavailable, false, "NameClaimed", "soon"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f.answer(tc.code, tc.body)
			var r Result
			var w Write
			if tc.release {
				r, w = c.Release(context.Background(), "ada", testClaimant)
			} else {
				r, w = c.Reserve(context.Background(), "ada", testClaimant)
			}
			if r.Outcome != tc.want || r.Changed != tc.changed || r.Cause != tc.cause {
				t.Fatalf("got %+v, want %s changed=%v cause=%q", r, tc.want, tc.changed, tc.cause)
			}
			if w.Method != http.MethodPost || w.Status != tc.code {
				t.Fatalf("the Write for the audit record: %+v", w)
			}
			// exactly one class
			classes := map[string]bool{"done": r.Done(), "soon": r.RetrySoon(), "slowly": r.RetrySlowly(), "final": r.Final()}
			n := 0
			for name, in := range classes {
				if in {
					n++
					if name != tc.class {
						t.Fatalf("in class %q, want %q", name, tc.class)
					}
				}
			}
			if n != 1 {
				t.Fatalf("an outcome belongs to exactly one class, %s is in %d: %v", r.Outcome, n, classes)
			}
			if r.Message() == "" || strings.Contains(r.Message(), "unknown outcome") {
				t.Fatalf("message %q", r.Message())
			}
		})
	}
}

func TestEveryOutcomeIsInExactlyOneClass(t *testing.T) {
	for _, o := range []Outcome{Reserved, Released, InUse, Off, Unavailable, NotAllowed, Misconfigured, Taken, Invalid} {
		r := Result{Outcome: o, Username: "ada"}
		n := 0
		for _, in := range []bool{r.Done(), r.RetrySoon(), r.RetrySlowly(), r.Final()} {
			if in {
				n++
			}
		}
		if n != 1 {
			t.Errorf("%s is in %d classes", o, n)
		}
	}
	if (Result{Outcome: "Something"}).Done() || (Result{Outcome: "Something"}).Final() {
		t.Error("an unknown outcome is in no class that goes on")
	}
}

func TestReserveSendsTheContractBody(t *testing.T) {
	f := newTableAuthn(t)
	f.answer(200, `{"reserved":true,"changed":true}`)
	c := reserveClient(t, f)
	if r, _ := c.Reserve(context.Background(), "ada", testClaimant); r.Outcome != Reserved {
		t.Fatal(r)
	}
	if f.last.path != ReservePath || f.last.hdr.Get("Authorization") != "Bearer "+fixtureToken {
		t.Fatalf("%s %v", f.last.path, f.last.hdr)
	}
	var b map[string]any
	if err := json.Unmarshal(f.last.body, &b); err != nil {
		t.Fatal(err)
	}
	cl, _ := b["claimant"].(map[string]any)
	if b["username"] != "ada" || cl["strategy"] != "oidc" || cl["issuer"] != testClaimant.Issuer || cl["subject"] != testClaimant.Subject || len(b) != 2 || len(cl) != 3 {
		t.Fatalf("body %s", f.last.body)
	}
	f.answer(200, `{"released":false}`)
	if r, _ := c.Release(context.Background(), "ada", testClaimant); r.Outcome != Released || f.last.path != ReleasePath {
		t.Fatal(r, f.last.path)
	}
}

// Off, nothing is sent and the caller goes on: an invitation must not fail because a feature is off.
func TestReserveOffSendsNothingAndGoesOn(t *testing.T) {
	f := newTableAuthn(t)
	c := New(Config{URL: f.srv.URL, TokenFile: tokenFile(t, fixtureToken)})
	for _, r := range []Result{first(c.Reserve(context.Background(), "ada", testClaimant)), first(c.Release(context.Background(), "ada", testClaimant))} {
		if r.Outcome != Off || !r.Done() || r.Changed || r.Message() != "names aren't reserved on this installation" {
			t.Fatalf("%+v %q", r, r.Message())
		}
	}
	if f.calls != 0 {
		t.Fatalf("%d requests while off", f.calls)
	}
}

func first(r Result, _ Write) Result { return r }

// The Message names the username and nothing of the claimant, whatever the outcome.
func TestReserveMessagesNameNoClaimant(t *testing.T) {
	f := newTableAuthn(t)
	c := reserveClient(t, f)
	for _, tc := range []struct {
		code int
		body string
	}{
		{200, `{"reserved":true,"changed":true}`},
		{409, statusBody(409, "Conflict", "NameClaimed")},
		{422, statusBody(422, "Invalid", "NameInvalid")},
		{403, statusBody(403, "Forbidden", "UsernameReserveNotAllowed")},
		{503, statusBody(503, "ServiceUnavailable", "UsernameReserveFailed")},
		{401, statusBody(401, "Unauthorized", "MissingBearer")},
	} {
		f.answer(tc.code, tc.body)
		r, _ := c.Reserve(context.Background(), "ada", testClaimant)
		for _, secret := range []string{testClaimant.Subject, testClaimant.Issuer, "sentinel-identity-9c4e", fixtureToken} {
			if strings.Contains(r.Message(), secret) {
				t.Fatalf("%s: the message carries %q: %s", r.Outcome, secret, r.Message())
			}
		}
	}
	// the NotAllowed message says what to do
	f.answer(403, statusBody(403, "Forbidden", "UsernameReserveNotAllowed"))
	r, _ := c.Reserve(context.Background(), "ada", testClaimant)
	if !strings.Contains(r.Message(), "spec.usernameReserve.allowed: true") {
		t.Fatal(r.Message())
	}
}

// A redirect is never followed: the token and the body would go to another address.
func TestReserveFollowsNoRedirect(t *testing.T) {
	for _, path := range []string{"reserve", "release"} {
		var hits atomic.Int32
		other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, other.URL+"/x", http.StatusTemporaryRedirect)
		}))
		c := New(Config{URL: srv.URL, TokenFile: tokenFile(t, fixtureToken), UsernameReserve: true})
		var r Result
		if path == "reserve" {
			r, _ = c.Reserve(context.Background(), "ada", testClaimant)
		} else {
			r, _ = c.Release(context.Background(), "ada", testClaimant)
		}
		srv.Close()
		other.Close()
		if r.Outcome != Unavailable || hits.Load() != 0 {
			t.Fatalf("%s: %+v, the redirect target received %d requests", path, r, hits.Load())
		}
	}
}

func TestReserveWithoutATokenIsMisconfigured(t *testing.T) {
	f := newTableAuthn(t)
	c := New(Config{URL: f.srv.URL, TokenFile: "/nonexistent/token", UsernameReserve: true})
	r, _ := c.Reserve(context.Background(), "ada", testClaimant)
	if r.Outcome != Misconfigured || r.Cause != "NoToken" || !r.RetrySlowly() || f.calls != 0 {
		t.Fatalf("%+v calls=%d", r, f.calls)
	}
}

func TestReserveTransportFailureIsUnavailable(t *testing.T) {
	f := newTableAuthn(t)
	c := reserveClient(t, f)
	f.srv.Close()
	r, _ := c.Reserve(context.Background(), "ada", testClaimant)
	if r.Outcome != Unavailable || r.Cause != "Transport" || !r.RetrySoon() {
		t.Fatalf("%+v", r)
	}
}

// The check says whether the account signed in or the name is only reserved (authn >= 0.82.0); missing is unknown.
func TestCheckSignedIn(t *testing.T) {
	f := newFakeAuthn(t)
	c := New(Config{URL: f.srv.URL, TokenFile: tokenFile(t, fixtureToken)})
	cl := &Claimant{Strategy: "oidc", Issuer: "https://idp.example/realms/r", Subject: "id-1"}
	for _, tc := range []struct {
		name   string
		answer string
		claim  *Claimant
		want   string
		by     string
	}{
		{"signed in", `{"available":false,"reason":"name_claimed","claimedBy":"you","signedIn":true}`, cl, SignedInYes, ClaimedByYou},
		{"only reserved", `{"available":false,"reason":"name_claimed","claimedBy":"you","signedIn":false}`, cl, SignedInNo, ClaimedByYou},
		{"field missing", `{"available":false,"reason":"name_claimed","claimedBy":"you"}`, cl, SignedInUnknown, ClaimedByYou},
		{"another account's claim never says signed in", `{"available":false,"reason":"name_claimed","claimedBy":"another","signedIn":true}`, cl, SignedInUnknown, ClaimedByAnother},
		{"without a claimant", `{"available":false,"reason":"name_claimed","signedIn":true}`, nil, SignedInUnknown, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f.set(200, tc.answer)
			v, _, err := c.Check(context.Background(), "ada", tc.claim)
			if err != nil || v.SignedIn != tc.want || v.ClaimedBy != tc.by {
				t.Fatalf("%+v %v", v, err)
			}
		})
	}
}
