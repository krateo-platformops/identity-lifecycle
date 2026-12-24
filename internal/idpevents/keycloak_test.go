package idpevents

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
)

// fakeKeycloak is the little of Keycloak's admin API the reader uses.
type fakeKeycloak struct {
	mu       sync.Mutex
	tokens   int
	reject   int // answer 401 to this many admin calls
	users    map[string]string
	events   []byte
	requests []string // "METHOD path?query" of every admin call
	auths    []string
	secrets  []string // the client secret of every token request
}

func (f *fakeKeycloak) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if strings.HasSuffix(r.URL.Path, "/protocol/openid-connect/token") {
		f.tokens++
		_ = r.ParseForm()
		f.secrets = append(f.secrets, r.PostForm.Get("client_secret"))
		_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "token-" + string(rune('0'+f.tokens))})
		return
	}
	f.requests = append(f.requests, r.Method+" "+r.URL.RequestURI())
	f.auths = append(f.auths, r.Header.Get("Authorization"))
	if f.reject > 0 {
		f.reject--
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	switch {
	case r.URL.Path == "/admin/realms/example/events":
		_, _ = w.Write(f.events)
	case strings.HasPrefix(r.URL.Path, "/admin/realms/example/users/"):
		id := strings.TrimPrefix(r.URL.Path, "/admin/realms/example/users/")
		body, ok := f.users[id]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(body))
	default:
		w.WriteHeader(http.StatusForbidden)
	}
}

func newKeycloakSource(t *testing.T, f *fakeKeycloak) *KeycloakSource {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return &KeycloakSource{KC: idp.NewKeycloak(idp.KeycloakOpts{BaseURL: srv.URL, Realm: "example", ClientID: "reader", ClientSecret: "not-a-real-secret"})}
}

func TestTheEventsAreAskedOldestFirstFromAMillisecondWithNoTypeFilter(t *testing.T) {
	raw, err := os.ReadFile("testdata/user-events.json")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeKeycloak{events: raw}
	src := newKeycloakSource(t, f)
	got, err := src.UserEvents(context.Background(), 1796083201000, 500)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 20 || got[0].ID != "00000000-0000-4000-8000-000000000001" || got[0].UserID != "u-alice" || got[0].Details["code_id"] == "" {
		t.Fatalf("decoded %d events, first %+v", len(got), got[0])
	}
	want := "GET /admin/realms/example/events?dateFrom=1796083201000&direction=asc&max=500"
	if len(f.requests) != 1 || f.requests[0] != want {
		t.Fatalf("request %v, want %q", f.requests, want)
	}
	if f.auths[0] != "Bearer token-1" {
		t.Fatalf("authorization %q", f.auths[0])
	}
}

func TestAnAccountIsLookedUpByIdAndAServiceAccountIsRecognisedByItsClient(t *testing.T) {
	f := &fakeKeycloak{users: map[string]string{
		"u-1":   `{"id":"u-1","username":"alice","email":"alice@example.com"}`,
		"u-svc": `{"id":"u-svc","username":"service-account-job","serviceAccountClientId":"job"}`,
		"u-x":   `{"id":"another","username":"mallory"}`,
	}}
	src := newKeycloakSource(t, f)
	ctx := context.Background()
	if a, err := src.Account(ctx, "u-1"); err != nil || a != (Account{Name: "alice"}) {
		t.Fatalf("%+v %v", a, err)
	}
	if a, err := src.Account(ctx, "u-svc"); err != nil || !a.Service {
		t.Fatalf("%+v %v", a, err)
	}
	if _, err := src.Account(ctx, "u-gone"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a 404 is ErrNotFound, got %v", err)
	}
	if _, err := src.Account(ctx, "u-x"); err == nil || errors.Is(err, ErrNotFound) {
		t.Fatalf("an answer about another account is an error, not gone: %v", err)
	}
	if got := f.requests[0]; got != "GET /admin/realms/example/users/u-1" {
		t.Fatalf("%q", got)
	}
}

func TestAnExpiredTokenIsReplacedOnceAndAnythingElseIsAnErrorNamingTheRoles(t *testing.T) {
	f := &fakeKeycloak{events: []byte(`[]`), reject: 1}
	src := newKeycloakSource(t, f)
	if _, err := src.UserEvents(context.Background(), 0, 10); err != nil {
		t.Fatal(err)
	}
	if f.tokens != 2 || f.auths[1] != "Bearer token-2" {
		t.Fatalf("tokens %d, auths %v", f.tokens, f.auths)
	}
	f.reject = 5
	_, err := src.UserEvents(context.Background(), 0, 10)
	var se *StatusError
	if !errors.As(err, &se) || se.Code != 401 || !strings.Contains(err.Error(), "view-events") || !strings.Contains(err.Error(), "view-users") {
		t.Fatalf("got %v", err)
	}
	if strings.Contains(err.Error(), "not-a-real-secret") || strings.Contains(err.Error(), "token-") {
		t.Fatalf("a secret is in the error: %v", err)
	}
	f.reject = 0
	f.events = nil // the path now answers an empty body: not JSON
	if _, err := src.UserEvents(context.Background(), 0, 10); err == nil {
		t.Fatal("an empty answer is not a list of events")
	}
}

func TestAChangedSecretFileIsReadAgainWhenTheNextTokenIsAsked(t *testing.T) {
	f := &fakeKeycloak{events: []byte("[]")}
	src := newKeycloakSource(t, f)
	file := t.TempDir() + "/client-secret"
	if err := os.WriteFile(file, []byte("first-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	src.SecretFile = file
	src.Opts = idp.KeycloakOpts{BaseURL: src.KC.AdminURL()[:strings.Index(src.KC.AdminURL(), "/admin")], Realm: "example", ClientID: "reader", ClientSecret: "not-a-real-secret"}
	if _, err := src.UserEvents(context.Background(), 0, 10); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("second-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	src.mu.Lock()
	src.tokAt = src.tokAt.Add(-2 * tokenLife) // the token is old: a new one is asked for
	src.mu.Unlock()
	if _, err := src.UserEvents(context.Background(), 0, 10); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.secrets) != 2 || f.secrets[0] != "first-secret" || f.secrets[1] != "second-secret" {
		t.Fatalf("secrets used: %v", f.secrets)
	}
}
