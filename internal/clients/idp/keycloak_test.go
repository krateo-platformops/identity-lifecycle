package idp

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

const (
	testRealm    = "test-realm"
	testClientID = "lifecycle-controller"
	testSecret   = "s3cr3t"
	testToken    = "tok-abc-123"
	testUsername = "mario.rossi"
	testUserID   = "8f7c1c9e-0000-4000-8000-caffe0000001"
)

// fakeKeycloak is an httptest-backed stand-in for the Keycloak admin REST
// API: token endpoint, user lookup, disable (PUT enabled=false) and
// back-channel logout. Each route records the request it received and can be
// forced to answer with an arbitrary status code.
type fakeKeycloak struct {
	t *testing.T

	// users returned by the lookup endpoint (Keycloak may return several,
	// e.g. prefix matches when a proxy strips exact=true).
	users []keycloakUser

	// forced status codes; 0 means the default success answer.
	tokenStatus   int
	lookupStatus  int
	disableStatus int
	logoutStatus  int

	tokenCalls   int
	lookupCalls  int
	byIDCalls    int
	disableCalls int
	logoutCalls  int

	lastTokenForm   url.Values
	lastLookupQuery url.Values
	lastLookupAuth  string
	lastDisableID   string
	lastDisableAuth string
	lastDisableBody string
	lastLogoutID    string
	lastLogoutAuth  string
}

func (f *fakeKeycloak) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/realms/"+testRealm+"/protocol/openid-connect/token":
		f.tokenCalls++
		if err := r.ParseForm(); err != nil {
			f.t.Fatalf("token endpoint: cannot parse form: %v", err)
		}
		f.lastTokenForm = r.PostForm
		if f.tokenStatus != 0 {
			w.WriteHeader(f.tokenStatus)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"access_token": testToken})

	case r.Method == http.MethodGet && r.URL.Path == "/admin/realms/"+testRealm+"/users":
		f.lookupCalls++
		f.lastLookupQuery = r.URL.Query()
		f.lastLookupAuth = r.Header.Get("Authorization")
		if f.lookupStatus != 0 {
			w.WriteHeader(f.lookupStatus)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(f.users)

	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/admin/realms/"+testRealm+"/users/") && strings.Count(r.URL.Path, "/") == 5:
		f.byIDCalls++
		if f.lookupStatus != 0 {
			w.WriteHeader(f.lookupStatus)
			return
		}
		for _, u := range f.users {
			if u.ID == strings.TrimPrefix(r.URL.Path, "/admin/realms/"+testRealm+"/users/") {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(u)
				return
			}
		}
		w.WriteHeader(http.StatusNotFound)

	case r.Method == http.MethodGet && r.URL.Path == "/realms/"+testRealm+"/.well-known/openid-configuration":
		w.WriteHeader(http.StatusNotFound)

	case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/admin/realms/"+testRealm+"/users/"):
		f.disableCalls++
		f.lastDisableID = strings.TrimPrefix(r.URL.Path, "/admin/realms/"+testRealm+"/users/")
		f.lastDisableAuth = r.Header.Get("Authorization")
		body, _ := io.ReadAll(r.Body)
		f.lastDisableBody = string(body)
		if f.disableStatus != 0 {
			w.WriteHeader(f.disableStatus)
			return
		}
		w.WriteHeader(http.StatusNoContent)

	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/logout"):
		f.logoutCalls++
		f.lastLogoutID = strings.TrimSuffix(
			strings.TrimPrefix(r.URL.Path, "/admin/realms/"+testRealm+"/users/"), "/logout")
		f.lastLogoutAuth = r.Header.Get("Authorization")
		if f.logoutStatus != 0 {
			w.WriteHeader(f.logoutStatus)
			return
		}
		w.WriteHeader(http.StatusNoContent)

	default:
		f.t.Errorf("unexpected request: %s %s", r.Method, r.URL.String())
		w.WriteHeader(http.StatusNotFound)
	}
}

func newFakeKeycloak(t *testing.T, users ...keycloakUser) (*fakeKeycloak, *Keycloak) {
	t.Helper()
	fk := &fakeKeycloak{t: t, users: users}
	srv := httptest.NewServer(fk)
	t.Cleanup(srv.Close)

	kc := NewKeycloak(KeycloakOpts{
		BaseURL:      srv.URL + "/", // trailing slash must be tolerated
		Realm:        testRealm,
		ClientID:     testClientID,
		ClientSecret: testSecret,
	})
	return fk, kc
}

func TestKeycloakTokenExchange(t *testing.T) {
	fk, kc := newFakeKeycloak(t, keycloakUser{ID: testUserID, Username: testUsername, Enabled: true})

	if _, err := kc.IsDisabled(context.Background(), testUsername); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if fk.tokenCalls != 1 {
		t.Fatalf("expected 1 token exchange, got %d", fk.tokenCalls)
	}
	form := fk.lastTokenForm
	if got := form.Get("grant_type"); got != "client_credentials" {
		t.Fatalf("expected grant_type=client_credentials, got %q", got)
	}
	if got := form.Get("client_id"); got != testClientID {
		t.Fatalf("expected client_id=%q, got %q", testClientID, got)
	}
	if got := form.Get("client_secret"); got != testSecret {
		t.Fatalf("expected client_secret to be sent, got %q", got)
	}
	if got := fk.lastLookupAuth; got != "Bearer "+testToken {
		t.Fatalf("expected the exchanged token as bearer on the lookup, got %q", got)
	}
}

func TestKeycloakTokenExchangeFailure(t *testing.T) {
	t.Run("non-200 status", func(t *testing.T) {
		fk, kc := newFakeKeycloak(t)
		fk.tokenStatus = http.StatusUnauthorized

		if _, err := kc.IsDisabled(context.Background(), testUsername); err == nil {
			t.Fatal("expected an error when the token endpoint answers 401")
		}
		if fk.lookupCalls != 0 {
			t.Fatalf("no admin API call must happen without a token, got %d lookup(s)", fk.lookupCalls)
		}
	})

	t.Run("empty access token", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{}`))
		}))
		t.Cleanup(srv.Close)
		kc := NewKeycloak(KeycloakOpts{BaseURL: srv.URL, Realm: testRealm})

		if _, err := kc.IsDisabled(context.Background(), testUsername); err == nil {
			t.Fatal("expected an error on empty access token")
		}
	})
}

func TestKeycloakLookupIsExact(t *testing.T) {
	// The server answers with a prefix match too: only the exact username
	// must be considered.
	fk, kc := newFakeKeycloak(t,
		keycloakUser{ID: "prefix-id", Username: testUsername + ".jr", Enabled: true},
		keycloakUser{ID: testUserID, Username: testUsername, Enabled: true},
	)

	disabled, err := kc.IsDisabled(context.Background(), testUsername)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if disabled {
		t.Fatal("an enabled exact-match user must not be reported disabled")
	}
	q := fk.lastLookupQuery
	if got := q.Get("username"); got != testUsername {
		t.Fatalf("expected username=%q query param, got %q", testUsername, got)
	}
	if got := q.Get("exact"); got != "true" {
		t.Fatalf("expected exact=true query param, got %q", got)
	}
}

func TestKeycloakIsDisabled(t *testing.T) {
	t.Run("disabled user", func(t *testing.T) {
		_, kc := newFakeKeycloak(t, keycloakUser{ID: testUserID, Username: testUsername, Enabled: false})
		disabled, err := kc.IsDisabled(context.Background(), testUsername)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !disabled {
			t.Fatal("expected disabled=true for a disabled account")
		}
	})

	t.Run("missing user counts as disabled", func(t *testing.T) {
		_, kc := newFakeKeycloak(t) // no users at all
		disabled, err := kc.IsDisabled(context.Background(), testUsername)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !disabled {
			t.Fatal("a non-existing account has nothing to disable: expected true")
		}
	})

	t.Run("lookup error is surfaced", func(t *testing.T) {
		fk, kc := newFakeKeycloak(t)
		fk.lookupStatus = http.StatusForbidden
		if _, err := kc.IsDisabled(context.Background(), testUsername); err == nil {
			t.Fatal("expected an error when the lookup answers 403")
		}
	})
}

func TestKeycloakDisable(t *testing.T) {
	fk, kc := newFakeKeycloak(t, keycloakUser{ID: testUserID, Username: testUsername, Enabled: true})

	if _, err := kc.Disable(context.Background(), testUsername); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if fk.disableCalls != 1 {
		t.Fatalf("expected 1 PUT, got %d", fk.disableCalls)
	}
	if fk.lastDisableID != testUserID {
		t.Fatalf("expected PUT on user id %q, got %q", testUserID, fk.lastDisableID)
	}
	if fk.lastDisableAuth != "Bearer "+testToken {
		t.Fatalf("expected bearer auth on the PUT, got %q", fk.lastDisableAuth)
	}
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if err := json.Unmarshal([]byte(fk.lastDisableBody), &body); err != nil {
		t.Fatalf("PUT body is not valid JSON: %v (%q)", err, fk.lastDisableBody)
	}
	if body.Enabled {
		t.Fatalf("expected enabled=false in the PUT body, got %q", fk.lastDisableBody)
	}
}

func TestKeycloakDisableIsIdempotent(t *testing.T) {
	t.Run("already disabled", func(t *testing.T) {
		fk, kc := newFakeKeycloak(t, keycloakUser{ID: testUserID, Username: testUsername, Enabled: false})
		if _, err := kc.Disable(context.Background(), testUsername); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if fk.disableCalls != 0 {
			t.Fatalf("no PUT expected for an already-disabled account, got %d", fk.disableCalls)
		}
	})

	t.Run("missing user", func(t *testing.T) {
		fk, kc := newFakeKeycloak(t)
		if _, err := kc.Disable(context.Background(), testUsername); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if fk.disableCalls != 0 {
			t.Fatalf("no PUT expected for a non-existing account, got %d", fk.disableCalls)
		}
	})
}

func TestKeycloakDisableErrorStatus(t *testing.T) {
	fk, kc := newFakeKeycloak(t, keycloakUser{ID: testUserID, Username: testUsername, Enabled: true})
	fk.disableStatus = http.StatusConflict

	if _, err := kc.Disable(context.Background(), testUsername); err == nil {
		t.Fatal("expected an error when the PUT answers >= 300")
	}
}

func TestKeycloakLogout(t *testing.T) {
	fk, kc := newFakeKeycloak(t, keycloakUser{ID: testUserID, Username: testUsername, Enabled: false})

	if _, err := kc.Logout(context.Background(), testUsername); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if fk.logoutCalls != 1 {
		t.Fatalf("expected 1 POST /logout, got %d", fk.logoutCalls)
	}
	if fk.lastLogoutID != testUserID {
		t.Fatalf("expected logout of user id %q, got %q", testUserID, fk.lastLogoutID)
	}
	if fk.lastLogoutAuth != "Bearer "+testToken {
		t.Fatalf("expected bearer auth on the POST, got %q", fk.lastLogoutAuth)
	}
}

func TestKeycloakLogoutMissingUserIsNoop(t *testing.T) {
	fk, kc := newFakeKeycloak(t)

	if _, err := kc.Logout(context.Background(), testUsername); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if fk.logoutCalls != 0 {
		t.Fatalf("no POST expected for a non-existing account, got %d", fk.logoutCalls)
	}
}

func TestKeycloakLogoutErrorStatus(t *testing.T) {
	fk, kc := newFakeKeycloak(t, keycloakUser{ID: testUserID, Username: testUsername, Enabled: false})
	fk.logoutStatus = http.StatusBadGateway

	if _, err := kc.Logout(context.Background(), testUsername); err == nil {
		t.Fatal("expected an error when the POST answers >= 300")
	}
}
