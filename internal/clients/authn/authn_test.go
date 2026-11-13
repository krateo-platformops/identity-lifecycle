package authn

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"go.opentelemetry.io/otel/baggage"
	"go.opentelemetry.io/otel/propagation"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

// fakeAuthn answers as authn's internal listener does; it records the last
// request's headers and body.
type fakeAuthn struct {
	srv    *httptest.Server
	mu     sync.Mutex
	code   int
	answer string
	hdr    http.Header
	body   []byte
	calls  int
}

func newFakeAuthn(t *testing.T) *fakeAuthn {
	f := &fakeAuthn{code: 200, answer: `{"available":true}`}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.calls++
		f.hdr = r.Header.Clone()
		f.body, _ = io.ReadAll(r.Body)
		if r.Method != http.MethodPost || r.URL.Path != Path {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(f.code)
		_, _ = w.Write([]byte(f.answer))
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeAuthn) set(code int, answer string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.code, f.answer = code, answer
}

func statusBody(code int, reason, cause string) string {
	b, _ := json.Marshal(map[string]any{
		"kind": "Status", "apiVersion": "v1", "status": "Failure", "code": code,
		"reason": reason, "message": "refused for sentinel-identity-9c4e",
		"details": map[string]any{"causes": []map[string]string{{"reason": cause, "message": "x"}}},
	})
	return string(b)
}

func tokenFile(t *testing.T, tok string) string {
	p := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(p, []byte(tok+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// The token is a fixture, built at run time (no token-shaped literal for the
// secret scanners).
var fixtureToken = strings.Join([]string{"projected", "sa", "token", "fixture"}, "-")

func TestCheckEveryAnswer(t *testing.T) {
	f := newFakeAuthn(t)
	c := New(Config{URL: f.srv.URL + "/", TokenFile: tokenFile(t, fixtureToken)})
	ctx := context.Background()

	cases := []struct {
		name      string
		code      int
		answer    string
		available bool
		reason    string
		class     Class
		cause     string
	}{
		{"available", 200, `{"available":true}`, true, "", "", ""},
		{"reserved", 200, `{"available":false,"reason":"reserved"}`, false, ReasonReserved, "", ""},
		{"invalid", 200, `{"available":false,"reason":"invalid"}`, false, ReasonInvalid, "", ""},
		{"claimed", 200, `{"available":false,"reason":"name_claimed"}`, false, ReasonNameClaimed, "", ""},
		{"held legacy", 200, `{"available":false,"reason":"name_held_legacy"}`, false, ReasonNameHeldLegacy, "", ""},
		{"provisioned", 200, `{"available":false,"reason":"name_provisioned"}`, false, ReasonNameProvisioned, "", ""},
		{"bound", 200, `{"available":false,"reason":"name_bound"}`, false, ReasonNameBound, "", ""},
		{"an unknown reason is unavailable", 200, `{"available":false,"reason":"something_new"}`, false, ReasonUnknown, "", ""},
		{"200 without a verdict fails closed", 200, `{}`, false, "", ClassUnavailable, "UnreadableAnswer"},
		{"200 not JSON fails closed", 200, `<html>`, false, "", ClassUnavailable, "UnreadableAnswer"},
		{"400 MissingUsername", 400, statusBody(400, "BadRequest", "MissingUsername"), false, "", ClassRejected, "MissingUsername"},
		{"400 InvalidRequestBody", 400, statusBody(400, "BadRequest", "InvalidRequestBody"), false, "", ClassRejected, "InvalidRequestBody"},
		{"401 MissingBearer", 401, statusBody(401, "Unauthorized", "MissingBearer"), false, "", ClassMisconfigured, "MissingBearer"},
		{"403 TokenNotAuthenticated", 403, statusBody(403, "Forbidden", "TokenNotAuthenticated"), false, "", ClassMisconfigured, "TokenNotAuthenticated"},
		{"403 AudienceMismatch", 403, statusBody(403, "Forbidden", "AudienceMismatch"), false, "", ClassMisconfigured, "AudienceMismatch"},
		{"403 NotAServiceAccount", 403, statusBody(403, "Forbidden", "NotAServiceAccount"), false, "", ClassMisconfigured, "NotAServiceAccount"},
		{"403 NoMapping", 403, statusBody(403, "Forbidden", "NoMapping"), false, "", ClassMisconfigured, "NoMapping"},
		{"403 AmbiguousMapping", 403, statusBody(403, "Forbidden", "AmbiguousMapping"), false, "", ClassMisconfigured, "AmbiguousMapping"},
		{"403 UsernameCheckNotAllowed", 403, statusBody(403, "Forbidden", "UsernameCheckNotAllowed"), false, "", ClassMisconfigured, "UsernameCheckNotAllowed"},
		{"503 UsernameCheckFailed", 503, statusBody(503, "ServiceUnavailable", "UsernameCheckFailed"), false, "", ClassUnavailable, "UsernameCheckFailed"},
		{"500 without a Status body", 500, `oops`, false, "", ClassUnavailable, "Unknown"},
		{"a cause that is not an identifier", 403, statusBody(403, "Forbidden", "not an identifier; injected"), false, "", ClassMisconfigured, "Unknown"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f.set(tc.code, tc.answer)
			v, w, err := c.Check(ctx, "ada", nil)
			if w.Method != http.MethodPost || w.Status != tc.code {
				t.Fatalf("write %+v, want POST %d", w, tc.code)
			}
			if tc.class == "" {
				if err != nil || v.Available != tc.available || v.Reason != tc.reason {
					t.Fatalf("got %+v %v, want available=%v reason=%q", v, err, tc.available, tc.reason)
				}
				return
			}
			e, ok := AsError(err)
			if !ok || e.Class != tc.class || e.Cause != tc.cause || e.Status != tc.code || v.Available {
				t.Fatalf("got %+v %v, want %s %s", v, err, tc.class, tc.cause)
			}
			if strings.Contains(err.Error(), "sentinel-identity") {
				t.Fatal("authn's message reached the error")
			}
		})
	}

	// What was sent.
	var b map[string]string
	if json.Unmarshal(f.body, &b) != nil || b["username"] != "ada" || len(b) != 1 {
		t.Fatalf("body %s", f.body)
	}
	if f.hdr.Get("Authorization") != "Bearer "+fixtureToken || f.hdr.Get("Content-Type") != "application/json" {
		t.Fatal("bearer or content type not sent as authn expects")
	}
}

func TestCheckFailsClosedWithoutAnAnswer(t *testing.T) {
	f := newFakeAuthn(t)
	t.Run("no token: nothing sent", func(t *testing.T) {
		c := New(Config{URL: f.srv.URL, TokenFile: filepath.Join(t.TempDir(), "absent")})
		_, w, err := c.Check(context.Background(), "ada", nil)
		if e, ok := AsError(err); !ok || e.Class != ClassMisconfigured || e.Cause != "NoToken" || w.Method != "" {
			t.Fatalf("got %v %+v", err, w)
		}
	})
	t.Run("authn down", func(t *testing.T) {
		c := New(Config{URL: "http://127.0.0.1:1", TokenFile: tokenFile(t, fixtureToken)})
		v, w, err := c.Check(context.Background(), "ada", nil)
		if e, ok := AsError(err); !ok || e.Class != ClassUnavailable || e.Cause != "Transport" || v.Available || w.Status != 0 {
			t.Fatalf("got %+v %v %+v", v, err, w)
		}
	})
	t.Run("the token is re-read on every call (rotation)", func(t *testing.T) {
		p := tokenFile(t, "first-"+fixtureToken)
		c := New(Config{URL: f.srv.URL, TokenFile: p})
		_, _, _ = c.Check(context.Background(), "ada", nil)
		_ = os.WriteFile(p, []byte("second-"+fixtureToken), 0o600)
		_, _, _ = c.Check(context.Background(), "ada", nil)
		if f.hdr.Get("Authorization") != "Bearer second-"+fixtureToken {
			t.Fatal("the rotated token was not read")
		}
	})
}

// propagated asserts the call carried the span's trace and the baggage; it
// returns what is wrong, "" when nothing is.
func propagated(hdr http.Header, traceID string) string {
	tp := hdr.Get("Traceparent")
	parts := strings.Split(tp, "-")
	if len(parts) != 4 || parts[1] != traceID {
		return "traceparent " + tp + " does not carry the reconcile's trace " + traceID
	}
	if !strings.Contains(hdr.Get("Baggage"), "session.id=") {
		return "baggage " + hdr.Get("Baggage") + " has no session.id"
	}
	return ""
}

// TestCheckPropagatesTraceAndBaggage: authn's audit row joins the
// controller's through the W3C traceparent and the baggage. The negative
// control (no propagator) must fail the same assertion.
func TestCheckPropagatesTraceAndBaggage(t *testing.T) {
	f := newFakeAuthn(t)
	tp := sdktrace.NewTracerProvider()
	ctx, span := tp.Tracer("test").Start(context.Background(), "reconcile")
	defer span.End()
	m, _ := baggage.NewMember("session.id", "uid-access-request")
	bg, _ := baggage.New(m)
	ctx = baggage.ContextWithBaggage(ctx, bg)
	traceID := span.SpanContext().TraceID().String()

	on := New(Config{URL: f.srv.URL, TokenFile: tokenFile(t, fixtureToken),
		Propagator: propagation.NewCompositeTextMapPropagator(propagation.TraceContext{}, propagation.Baggage{})})
	if _, _, err := on.Check(ctx, "ada", nil); err != nil {
		t.Fatal(err)
	}
	if why := propagated(f.hdr, traceID); why != "" {
		t.Fatal(why)
	}

	off := New(Config{URL: f.srv.URL, TokenFile: tokenFile(t, fixtureToken),
		Propagator: propagation.NewCompositeTextMapPropagator()}) // propagation off
	if _, _, err := off.Check(ctx, "ada", nil); err != nil {
		t.Fatal(err)
	}
	if propagated(f.hdr, traceID) == "" {
		t.Fatal("control: with propagation off the assertion must fail, it passed (the instrument proves nothing)")
	}
}

func TestCheckWithAClaimant(t *testing.T) {
	f := newFakeAuthn(t)
	c := New(Config{URL: f.srv.URL, TokenFile: tokenFile(t, fixtureToken)})
	ctx := context.Background()
	me := &Claimant{Strategy: "oidc", Issuer: "https://kc.example/realms/krateo", Subject: "8e9414f2-0000-4000-8000-000000000001"}

	// The claimant is sent exactly as given, next to the username.
	f.set(200, `{"available":false,"reason":"name_claimed","claimedBy":"you"}`)
	v, _, err := c.Check(ctx, "ada", me)
	if err != nil || v.Reason != ReasonNameClaimed || v.ClaimedBy != ClaimedByYou {
		t.Fatalf("got %+v %v", v, err)
	}
	var b struct {
		Username string            `json:"username"`
		Claimant map[string]string `json:"claimant"`
	}
	if json.Unmarshal(f.body, &b) != nil || b.Username != "ada" || len(b.Claimant) != 3 ||
		b.Claimant["strategy"] != me.Strategy || b.Claimant["issuer"] != me.Issuer || b.Claimant["subject"] != me.Subject {
		t.Fatalf("body %s", f.body)
	}

	cases := []struct{ name, answer, by string }{
		{"another", `{"available":false,"reason":"name_claimed","claimedBy":"another"}`, ClaimedByAnother},
		{"an unknown claimedBy is another", `{"available":false,"reason":"name_claimed","claimedBy":"YOU"}`, ClaimedByAnother},
		{"a missing claimedBy is another", `{"available":false,"reason":"name_claimed"}`, ClaimedByAnother},
		{"claimedBy only answers name_claimed", `{"available":false,"reason":"name_held_legacy","claimedBy":"you"}`, ""},
		{"an available name has no claimant", `{"available":true,"claimedBy":"you"}`, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f.set(200, tc.answer)
			v, _, err := c.Check(ctx, "ada", me)
			if err != nil || v.ClaimedBy != tc.by {
				t.Fatalf("got %+v %v, want claimedBy %q", v, err, tc.by)
			}
		})
	}

	t.Run("without a claimant claimedBy is ignored", func(t *testing.T) {
		f.set(200, `{"available":false,"reason":"name_claimed","claimedBy":"you"}`)
		v, _, err := c.Check(ctx, "ada", nil)
		if err != nil || v.ClaimedBy != "" {
			t.Fatalf("got %+v %v", v, err)
		}
		if strings.Contains(string(f.body), "claimant") {
			t.Fatalf("a nil claimant was sent: %s", f.body)
		}
	})
}
