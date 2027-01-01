package authn

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func refusalBody(cause, extra string) string {
	return `{"kind":"Status","status":"Failure","details":{"causes":[{"reason":"` + cause + `"` + extra + `}]}}`
}

// Every documented answer of the three calls, and what it means.
func TestBlockUnblockAndRetireReadEveryAnswer(t *testing.T) {
	until := time.Date(2026, 12, 2, 3, 4, 5, 0, time.UTC)
	for name, c := range map[string]struct {
		call, path string
		code       int
		body       string
		want       NameResult
		class      Class
	}{
		"block":                      {"block", SessionEndPath, 200, `{"ended":true,"blocked":true,"held":false,"alreadyBlocked":false}`, NameResult{Outcome: NameDone}, ""},
		"block, blocked before":      {"block", SessionEndPath, 200, `{"ended":true,"blocked":true,"held":false,"alreadyBlocked":true}`, NameResult{Outcome: NameDone, AlreadyBlocked: true}, ""},
		"block, not said":            {"block", SessionEndPath, 200, `{"ended":true,"blocked":true,"held":false}`, NameResult{Outcome: NameDone, AlreadyBlocked: true}, ""},
		"block, not blocked":         {"block", SessionEndPath, 200, `{"ended":true,"blocked":false}`, NameResult{Outcome: NameFailed, Cause: "UnreadableAnswer"}, ClassUnavailable},
		"block, no JSON":             {"block", SessionEndPath, 200, `ok`, NameResult{Outcome: NameFailed, Cause: "UnreadableAnswer"}, ClassUnavailable},
		"block, the list is full":    {"block", SessionEndPath, 507, refusalBody("BlockedListFull", ""), NameResult{Outcome: NameDone, ListFull: true, AlreadyBlocked: true, Cause: "BlockedListFull"}, ""},
		"block, another's":           {"block", SessionEndPath, 409, refusalBody("NameClaimed", ""), NameResult{Outcome: NameNotTheirs, Cause: "NameClaimed"}, ""},
		"block, not a person":        {"block", SessionEndPath, 409, refusalBody("NotAPerson", ""), NameResult{Outcome: NameNotTheirs, Cause: "NotAPerson"}, ""},
		"block, nowhere to keep it":  {"block", SessionEndPath, 409, refusalBody("PeopleNamespaceNotSet", ""), NameResult{Outcome: NameFailed, Cause: "PeopleNamespaceNotSet"}, ClassMisconfigured},
		"block, no right":            {"block", SessionEndPath, 403, refusalBody("SessionEndNotAllowed", ""), NameResult{Outcome: NameFailed, Cause: "SessionEndNotAllowed"}, ClassMisconfigured},
		"block, half-way":            {"block", SessionEndPath, 503, refusalBody("SessionEndFailed", ""), NameResult{Outcome: NameFailed, Cause: "SessionEndFailed"}, ClassUnavailable},
		"unblock":                    {"unblock", SessionUnblockPath, 200, `{"changed":true}`, NameResult{Outcome: NameDone}, ""},
		"unblock, nothing to lift":   {"unblock", SessionUnblockPath, 200, `{"changed":false}`, NameResult{Outcome: NameDone}, ""},
		"unblock, retired":           {"unblock", SessionUnblockPath, 409, refusalBody("NameRetired", ""), NameResult{Outcome: NameRetired, Cause: "NameRetired"}, ""},
		"unblock, half-way":          {"unblock", SessionUnblockPath, 503, refusalBody("SessionEndFailed", ""), NameResult{Outcome: NameFailed, Cause: "SessionEndFailed"}, ClassUnavailable},
		"retire":                     {"retire", RetirePath, 200, `{"retired":true}`, NameResult{Outcome: NameDone}, ""},
		"retire, not retired":        {"retire", RetirePath, 200, `{"retired":false}`, NameResult{Outcome: NameFailed, Cause: "UnreadableAnswer"}, ClassUnavailable},
		"retire, not blocked":        {"retire", RetirePath, 409, refusalBody("NotBlocked", ""), NameResult{Outcome: NameNotBlocked, Cause: "NotBlocked"}, ""},
		"retire, not ended":          {"retire", RetirePath, 409, refusalBody("NotEndedYet", `,"notBefore":"2026-12-02T03:04:05Z"`), NameResult{Outcome: NameNotEnded, NotBefore: until, Cause: "NotEndedYet"}, ""},
		"retire, not ended, no time": {"retire", RetirePath, 409, refusalBody("NotEndedYet", ""), NameResult{Outcome: NameNotEnded, Cause: "NotEndedYet"}, ""},
		"retire, another's":          {"retire", RetirePath, 409, refusalBody("NameClaimed", ""), NameResult{Outcome: NameNotTheirs, Cause: "NameClaimed"}, ""},
		"retire, whose is not known": {"retire", RetirePath, 409, refusalBody("IdentityUnknown", ""), NameResult{Outcome: NameFailed, Cause: "IdentityUnknown"}, ClassUnavailable},
		"retire, no right":           {"retire", RetirePath, 403, refusalBody("UsernameRetireNotAllowed", ""), NameResult{Outcome: NameFailed, Cause: "UsernameRetireNotAllowed"}, ClassMisconfigured},
		"retire, not served":         {"retire", RetirePath, 404, `404 page not found`, NameResult{Outcome: NameFailed, Cause: "Unknown"}, ClassMisconfigured},
		"retire, half-way":           {"retire", RetirePath, 503, refusalBody("UsernameRetireFailed", ""), NameResult{Outcome: NameFailed, Cause: "UsernameRetireFailed"}, ClassUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			var sent map[string]any
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				raw, _ := io.ReadAll(r.Body)
				if r.Method != http.MethodPost || r.URL.Path != c.path || json.Unmarshal(raw, &sent) != nil {
					w.WriteHeader(http.StatusTeapot)
					return
				}
				w.WriteHeader(c.code)
				_, _ = w.Write([]byte(c.body))
			}))
			defer srv.Close()
			cl := New(Config{URL: srv.URL, TokenFile: tokenFile(t, fixtureToken)})
			call := map[string]func(context.Context, string, Claimant, *Cause) NameResult{"block": cl.Block, "unblock": cl.Unblock, "retire": cl.Retire}[c.call]
			got := call(context.Background(), "jo", testClaimant, &Cause{Resource: "userlifecycles", Name: "x"})
			if got.Outcome != c.want.Outcome || got.Cause != c.want.Cause || got.ListFull != c.want.ListFull || got.AlreadyBlocked != c.want.AlreadyBlocked || !got.NotBefore.Equal(c.want.NotBefore) {
				t.Fatalf("read %+v, want %+v", got, c.want)
			}
			if (got.Err != nil) != (got.Outcome == NameFailed) || (got.Err != nil && got.Err.Class != c.class) {
				t.Fatalf("error %+v, want class %q", got.Err, c.class)
			}
			if got.Write.Status != c.code || got.Write.Method != http.MethodPost {
				t.Fatalf("write %+v", got.Write)
			}
			who, _ := sent["claimant"].(map[string]any)
			if sent["username"] != "jo" || who["subject"] != testClaimant.Subject || who["issuer"] != testClaimant.Issuer || who["strategy"] != testClaimant.Strategy {
				t.Fatalf("sent %v", sent)
			}
			if b, there := sent["block"]; there != (c.call == "block") || (there && b != true) {
				t.Fatalf("sent block %v (there: %v)", b, there)
			}
		})
	}
}

// Without a whole identity nothing is sent: authn would compare the username with nobody.
func TestNoCallWithoutTheWholeIdentity(t *testing.T) {
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	defer srv.Close()
	cl := New(Config{URL: srv.URL, TokenFile: tokenFile(t, fixtureToken)})
	for _, who := range []Claimant{{}, {Strategy: "oidc", Issuer: "i"}, {Strategy: "oidc", Subject: "s"}, {Issuer: "i", Subject: "s"}} {
		for _, call := range []func(context.Context, string, Claimant, *Cause) NameResult{cl.Block, cl.Unblock, cl.Retire} {
			if got := call(context.Background(), "jo", who, nil); got.Outcome != NameFailed || got.Cause != "IncompleteIdentity" {
				t.Fatalf("%+v: %+v", who, got)
			}
		}
	}
	if called {
		t.Fatal("authn was called without a whole identity")
	}
}

// A retired username is held by nobody who can sign in, and is told from another identity's.
func TestARetiredUsernameIsItsOwnAnswer(t *testing.T) {
	for body, want := range map[string]Holder{
		`{"available":false,"reason":"name_claimed","claimedBy":"another","retired":true}`: HolderRetired,
		`{"available":false,"reason":"name_claimed","claimedBy":"another"}`:                HolderAnother,
		`{"available":false,"reason":"name_claimed","claimedBy":"you","retired":true}`:     HolderPerson,
		`{"available":false,"reason":"reserved","retired":true}`:                           HolderLocal,
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) }))
		v, _, err := New(Config{URL: srv.URL, TokenFile: tokenFile(t, fixtureToken)}).Check(context.Background(), "jo", &testClaimant)
		srv.Close()
		if err != nil || HolderOf(v) != want {
			t.Errorf("%s: %v %v, want %v", body, HolderOf(v), err, want)
		}
	}
}
