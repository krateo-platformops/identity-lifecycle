//go:build integration

// Integration test for the Keycloak Gateway against a live Keycloak admin
// REST API. It is excluded from the default build and only runs under
// `go test -tags integration`. Configuration comes from the environment so
// no credentials are committed:
//
//	KC_BASE_URL       base URL of the Keycloak server (e.g. http://localhost:18080)
//	KC_REALM          realm holding the service-account client and the user
//	KC_CLIENT_ID      service-account client with realm-management manage-users+view-users
//	KC_CLIENT_SECRET  that client's secret (client_credentials grant)
//	KC_TEST_USERNAME  a real user in the realm to disable/log out
//	KC_TEST_PASSWORD  that user's password (used to open a session via the
//	                  client's direct-access grant, so Logout has something to revoke)
//
// The test is self-cleaning: it re-enables the user on completion so it can be
// run repeatedly against the same realm.
package idp_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
)

func envOrSkip(t *testing.T) idp.KeycloakOpts {
	t.Helper()
	base := os.Getenv("KC_BASE_URL")
	realm := os.Getenv("KC_REALM")
	cid := os.Getenv("KC_CLIENT_ID")
	secret := os.Getenv("KC_CLIENT_SECRET")
	if base == "" || realm == "" || cid == "" || secret == "" {
		t.Skip("KC_BASE_URL/KC_REALM/KC_CLIENT_ID/KC_CLIENT_SECRET not set; skipping live Keycloak test")
	}
	return idp.KeycloakOpts{BaseURL: base, Realm: realm, ClientID: cid, ClientSecret: secret}
}

// clientCredentialsToken mirrors what the Gateway does internally; the test
// uses it to read user sessions via the admin API (view-users).
func clientCredentialsToken(t *testing.T, o idp.KeycloakOpts) string {
	t.Helper()
	form := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {o.ClientID},
		"client_secret": {o.ClientSecret},
	}
	return doTokenRequest(t, o, form)
}

// passwordGrant opens a real user session via the client's direct-access
// grant, giving Logout something to revoke.
func passwordGrant(t *testing.T, o idp.KeycloakOpts, username, password string) {
	t.Helper()
	form := url.Values{
		"grant_type":    {"password"},
		"client_id":     {o.ClientID},
		"client_secret": {o.ClientSecret},
		"username":      {username},
		"password":      {password},
		"scope":         {"openid"},
	}
	_ = doTokenRequest(t, o, form)
}

func doTokenRequest(t *testing.T, o idp.KeycloakOpts, form url.Values) string {
	t.Helper()
	uri := strings.TrimSuffix(o.BaseURL, "/") + "/realms/" + url.PathEscape(o.Realm) + "/protocol/openid-connect/token"
	req, err := http.NewRequest(http.MethodPost, uri, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatalf("new token request: %v", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("token request: %v", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("token request: status %s", res.Status)
	}
	var out struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
		t.Fatalf("decode token: %v", err)
	}
	return out.AccessToken
}

func userID(t *testing.T, o idp.KeycloakOpts, tok, username string) string {
	t.Helper()
	uri := strings.TrimSuffix(o.BaseURL, "/") + "/admin/realms/" + url.PathEscape(o.Realm) +
		"/users?username=" + url.QueryEscape(username) + "&exact=true"
	var users []struct {
		ID       string `json:"id"`
		Username string `json:"username"`
	}
	adminGet(t, o, tok, uri, &users)
	for _, u := range users {
		if u.Username == username {
			return u.ID
		}
	}
	t.Fatalf("user %q not found", username)
	return ""
}

func sessionCount(t *testing.T, o idp.KeycloakOpts, tok, uid string) int {
	t.Helper()
	uri := strings.TrimSuffix(o.BaseURL, "/") + "/admin/realms/" + url.PathEscape(o.Realm) +
		"/users/" + url.PathEscape(uid) + "/sessions"
	var sessions []json.RawMessage
	adminGet(t, o, tok, uri, &sessions)
	return len(sessions)
}

func adminGet(t *testing.T, _ idp.KeycloakOpts, tok, uri string, out any) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, uri, nil)
	if err != nil {
		t.Fatalf("new admin request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("admin GET %s: %v", uri, err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("admin GET %s: status %s", uri, res.Status)
	}
	if err := json.NewDecoder(res.Body).Decode(out); err != nil {
		t.Fatalf("decode admin GET %s: %v", uri, err)
	}
}

// reEnable restores enabled=true so the test is rerunnable.
func reEnable(t *testing.T, o idp.KeycloakOpts, tok, uid string) {
	t.Helper()
	uri := strings.TrimSuffix(o.BaseURL, "/") + "/admin/realms/" + url.PathEscape(o.Realm) +
		"/users/" + url.PathEscape(uid)
	req, err := http.NewRequest(http.MethodPut, uri, strings.NewReader(`{"enabled":true}`))
	if err != nil {
		t.Fatalf("new re-enable request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("re-enable: %v", err)
	}
	defer res.Body.Close()
	if res.StatusCode >= 300 {
		t.Fatalf("re-enable: status %s", res.Status)
	}
}

// TestKeycloakGateway_Live drives the real deprovision path end to end:
// a live session is opened, IsDisabled reports the account active, Logout
// revokes the session, Disable flips enabled=false, and IsDisabled confirms it.
func TestKeycloakGateway_Live(t *testing.T) {
	o := envOrSkip(t)
	username := os.Getenv("KC_TEST_USERNAME")
	password := os.Getenv("KC_TEST_PASSWORD")
	if username == "" || password == "" {
		t.Skip("KC_TEST_USERNAME/KC_TEST_PASSWORD not set; skipping live Keycloak test")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	kc := idp.NewKeycloak(o)
	adminTok := clientCredentialsToken(t, o)
	uid := userID(t, o, adminTok, username)

	// Ensure a clean, enabled starting point regardless of a prior run.
	reEnable(t, o, adminTok, uid)

	// 1. Open a real user session so Logout has something to revoke.
	passwordGrant(t, o, username, password)
	if n := sessionCount(t, o, adminTok, uid); n < 1 {
		t.Fatalf("expected >=1 active session after password grant, got %d", n)
	}

	// 2. IsDisabled reports the account active.
	if disabled, err := kc.IsDisabled(ctx, username); err != nil {
		t.Fatalf("IsDisabled (pre): %v", err)
	} else if disabled {
		t.Fatalf("IsDisabled (pre) = true; want false for an enabled account")
	}

	// 3. Logout revokes every session.
	if _, err := kc.Logout(ctx, username); err != nil {
		t.Fatalf("Logout: %v", err)
	}
	if n := sessionCount(t, o, adminTok, uid); n != 0 {
		t.Fatalf("expected 0 sessions after Logout, got %d", n)
	}

	// 4. Disable flips enabled=false.
	if _, err := kc.Disable(ctx, username); err != nil {
		t.Fatalf("Disable: %v", err)
	}

	// 5. IsDisabled now reports the account disabled.
	if disabled, err := kc.IsDisabled(ctx, username); err != nil {
		t.Fatalf("IsDisabled (post): %v", err)
	} else if !disabled {
		t.Fatalf("IsDisabled (post) = false; want true after Disable")
	}

	// 6. Disable is idempotent on an already-disabled account.
	if _, err := kc.Disable(ctx, username); err != nil {
		t.Fatalf("Disable (idempotent): %v", err)
	}

	// Cleanup: restore the account so the test can run again.
	t.Cleanup(func() { reEnable(t, o, clientCredentialsToken(t, o), uid) })
}
