package authn

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func lookupServer(t *testing.T, code int, hdr, body string) (*Client, *atomic.Int32, *[]byte) {
	var calls atomic.Int32
	var sent []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != http.MethodPost || r.URL.Path != "/usernames/lookup" || r.Header.Get("Authorization") != "Bearer "+fixtureToken {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		sent, _ = io.ReadAll(r.Body)
		if hdr != "" {
			w.Header().Set("Retry-After", hdr)
		}
		w.WriteHeader(code)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return New(Config{URL: srv.URL, TokenFile: tokenFile(t, fixtureToken)}), &calls, &sent
}

func TestLookupSendsTheIdentityAndReadsTheAnswer(t *testing.T) {
	c, _, sent := lookupServer(t, 200, "", `{"usernames":[{"username":"jo-example","signedIn":true},{"username":"jo","signedIn":false}],"complete":false,"unassigned":["jx"]}`)
	l, err := c.Lookup(context.Background(), testClaimant)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]map[string]string
	if err := json.Unmarshal(*sent, &got); err != nil || len(got) != 1 || len(got["identity"]) != 3 ||
		got["identity"]["strategy"] != testClaimant.Strategy || got["identity"]["issuer"] != testClaimant.Issuer || got["identity"]["subject"] != testClaimant.Subject {
		t.Fatalf("sent %s", *sent)
	}
	if l.Complete || len(l.Names) != 2 || l.Names[0] != (LookupName{"jo-example", true}) || l.Names[1] != (LookupName{"jo", false}) {
		t.Fatalf("read %+v", l)
	}
	if !l.Has("jo") || l.Has("JO") || l.Has("j") || l.Has("jx") || !l.HasUnassigned("jx") || l.HasUnassigned("jo") {
		t.Fatalf("Has or HasUnassigned on %+v", l)
	}
	none, _, _ := lookupServer(t, 200, "", `{"usernames":[],"complete":true}`)
	l, err = none.Lookup(context.Background(), testClaimant)
	if err != nil || l.Names == nil || len(l.Names) != 0 || !l.Complete {
		t.Fatalf("none: %+v, %v", l, err)
	}
}

func TestLookupEveryOtherAnswerIsAnError(t *testing.T) {
	for _, tc := range []struct {
		name  string
		code  int
		hdr   string
		body  string
		class Class
		cause string
		after time.Duration
	}{
		{"no usernames", 200, "", `{"complete":true}`, ClassUnavailable, "UnreadableAnswer", 0},
		{"usernames null", 200, "", `{"usernames":null,"complete":true}`, ClassUnavailable, "UnreadableAnswer", 0},
		{"no complete", 200, "", `{"usernames":[]}`, ClassUnavailable, "UnreadableAnswer", 0},
		{"a name without signedIn", 200, "", `{"usernames":[{"username":"a"}],"complete":true}`, ClassUnavailable, "UnreadableAnswer", 0},
		{"an empty name", 200, "", `{"usernames":[{"username":"","signedIn":true}],"complete":true}`, ClassUnavailable, "UnreadableAnswer", 0},
		{"cut short", 200, "", `{"usernames":[],"complete":tr`, ClassUnavailable, "UnreadableAnswer", 0},
		{"another 2xx", 202, "", `{"usernames":[],"complete":true}`, ClassUnavailable, "Unknown", 0},
		{"503", 503, "7", statusBody(503, "ServiceUnavailable", "UsernameLookupFailed"), ClassUnavailable, "UsernameLookupFailed", 7 * time.Second},
		{"not allowed", 403, "", statusBody(403, "Forbidden", "UsernameLookupNotAllowed"), ClassMisconfigured, "UsernameLookupNotAllowed", 0},
		{"401", 401, "", statusBody(401, "Unauthorized", "MissingBearer"), ClassMisconfigured, "MissingBearer", 0},
		{"unknown issuer", 400, "", statusBody(400, "BadRequest", "IssuerUnknown"), ClassRejected, "IssuerUnknown", 0},
		{"429", 429, "90000000", "", ClassUnavailable, "Unknown", 24 * time.Hour},
	} {
		c, calls, _ := lookupServer(t, tc.code, tc.hdr, tc.body)
		l, err := c.Lookup(context.Background(), testClaimant)
		e, ok := AsError(err)
		if !ok || e.Class != tc.class || e.Cause != tc.cause || e.Status != tc.code || e.RetryAfter != tc.after {
			t.Errorf("%s: %+v (%v)", tc.name, e, err)
		}
		if l.Names != nil || l.Complete || l.Unassigned != nil {
			t.Errorf("%s: an answer beside the error: %+v", tc.name, l)
		}
		if calls.Load() != 1 {
			t.Errorf("%s: %d calls", tc.name, calls.Load())
		}
		if err != nil && (!strings.HasPrefix(err.Error(), "authn username lookup: ") || strings.Contains(err.Error(), testClaimant.Subject) ||
			!strings.HasPrefix(errors.Unwrap(err).Error(), "authn username lookup failed (")) {
			t.Errorf("%s: texts %q / %q", tc.name, err, errors.Unwrap(err))
		}
	}
}

func TestLookupSendsNothingWithoutAWholeIdentity(t *testing.T) {
	c, calls, _ := lookupServer(t, 200, "", `{"usernames":[],"complete":true}`)
	for _, who := range []Claimant{
		{Issuer: "i", Subject: "s"}, {Strategy: "oidc", Subject: "s"}, {Strategy: "oidc", Issuer: "i"},
	} {
		_, err := c.Lookup(context.Background(), who)
		if e, ok := AsError(err); !ok || e.Cause != "IncompleteIdentity" {
			t.Errorf("%+v: %v", who, err)
		}
	}
	if calls.Load() != 0 {
		t.Fatalf("%d calls", calls.Load())
	}
}

func TestRetryAfter(t *testing.T) {
	now := time.Date(2026, 1, 5, 10, 0, 0, 0, time.UTC)
	for in, want := range map[string]time.Duration{
		"": 0, "0": 0, "30": 30 * time.Second, "-1": 0, "soon": 0,
		"Mon, 05 Jan 2026 10:00:45 GMT": 45 * time.Second, "Mon, 05 Jan 2026 09:00:00 GMT": 0,
		"Fri, 05 Jan 2035 10:00:00 GMT": 24 * time.Hour,
	} {
		if got := retryAfter(in, now); got != want {
			t.Errorf("%q: %s, want %s", in, got, want)
		}
	}
}

func TestJudge(t *testing.T) {
	names := func(n ...LookupName) []LookupName { return append([]LookupName{}, n...) }
	in := func(u string) LookupName { return LookupName{u, true} }
	res := func(u string) LookupName { return LookupName{u, false} }
	for _, tc := range []struct {
		name     string
		l        Lookup
		err      error
		caller   string
		provider string
		want     Judgement
	}{
		{"the caller's", Lookup{Names: names(in("ada")), Complete: true}, nil, "ada", "x", Judgement{Ownership: Own, Name: "ada"}},
		{"the caller's second name", Lookup{Names: names(in("ada"), res("ada2")), Complete: true}, nil, "ada2", "ada", Judgement{Ownership: Own, Name: "ada"}},
		{"the caller's although incomplete", Lookup{Names: names(in("ada"))}, nil, "ada", "x", Judgement{Ownership: Own}},
		{"somebody else", Lookup{Names: names(in("bo")), Complete: true}, nil, "ada", "x", Judgement{Ownership: Other, Name: "bo"}},
		{"nobody's name", Lookup{Names: names(), Complete: true}, nil, "ada", "x", Judgement{Ownership: Other}},
		{"unassigned", Lookup{Names: names(in("bo")), Complete: true, Unassigned: []string{"ada"}}, nil, "ada", "x", Judgement{Ownership: Unclear, Name: "bo"}},
		{"incomplete", Lookup{Names: names(in("bo")), Unassigned: []string{"zz"}}, nil, "ada", "x", Judgement{Ownership: Unclear}},
		{"the zero answer", Lookup{}, nil, "ada", "x", Judgement{Ownership: Unclear}},
		{"no caller name", Lookup{Names: names(), Complete: true}, nil, "", "x", Judgement{Ownership: Unclear}},
		{"failed", Lookup{}, &Error{RetryAfter: time.Second}, "ada", "x", Judgement{Ownership: Unclear, RetryAfter: time.Second}},
		{"failed, any error", Lookup{Names: names(), Complete: true}, errors.New("x"), "ada", "x", Judgement{Ownership: Unclear}},
		{"compared exactly", Lookup{Names: names(in("Ada")), Complete: true}, nil, "ada", "x", Judgement{Ownership: Other, Name: "Ada"}},
		{"signed in before reserved", Lookup{Names: names(res("joexample"), in("jj")), Complete: true}, nil, "ada", "Jo.Example", Judgement{Ownership: Other, Name: "jj"}},
		{"the provider's form among the signed in", Lookup{Names: names(in("aa"), in("joexample")), Complete: true}, nil, "ada", "Jo.Example", Judgement{Ownership: Other, Name: "joexample"}},
		{"else the first", Lookup{Names: names(in("bb"), in("aa")), Complete: true}, nil, "ada", "Jo.Example", Judgement{Ownership: Other, Name: "bb"}},
		{"only reserved names", Lookup{Names: names(res("aa"), res("joexample")), Complete: true}, nil, "ada", "Jo.Example", Judgement{Ownership: Other, Name: "joexample"}},
	} {
		if got := Judge(tc.l, tc.err, tc.caller, tc.provider); got != tc.want {
			t.Errorf("%s: %+v, want %+v", tc.name, got, tc.want)
		}
	}
}
