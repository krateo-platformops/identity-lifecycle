package idp

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A Keycloak from 26.8.2 on issues the client its token and then refuses it at the admin
// API. Every call has to say what is missing, and no other failure may.
func TestAdminAPIRefusesToken(t *testing.T) {
	status := http.StatusUnauthorized
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/protocol/openid-connect/token") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"t","expires_in":60}`))
			return
		}
		w.WriteHeader(status)
	}))
	defer srv.Close()
	k := NewKeycloak(KeycloakOpts{BaseURL: srv.URL, Realm: "r", ClientID: "c", ClientSecret: "s"})
	ctx := context.Background()
	calls := map[string]func() error{
		"lookup":    func() error { _, err := k.LookupUserID(ctx, "ada"); return err },
		"attribute": func() error { _, err := k.UsersWithAttribute(ctx, "a", "b"); return err },
		"create":    func() error { _, _, err := k.CreateUser(ctx, NewUser{Username: "ada"}); return err },
		"mail": func() error {
			_, err := k.ExecuteActionsEmail(ctx, "id", ActionsEmail{Actions: []string{ActionVerifyEmail}})
			return err
		},
		"disable":    func() error { _, err := k.Disable(ctx, "ada"); return err },
		"logout":     func() error { _, err := k.Logout(ctx, "ada"); return err },
		"group":      func() error { _, _, err := k.ResolveGroupPath(ctx, "g"); return err },
		"membership": func() error { _, _, err := k.GroupMembers(ctx, "/g"); return err },
		"events":     func() error { _, err := k.Snapshot(ctx); return err },
	}
	for name, call := range calls {
		if err := call(); err == nil || !strings.Contains(err.Error(), "401") || !errors.Is(err, ErrAdminAPIRefusesToken) {
			t.Errorf("%s: does not name the scope: %v", name, err)
		}
	}
	status = http.StatusForbidden // the scope is there, a role is missing
	for name, call := range calls {
		if err := call(); err == nil || !strings.Contains(err.Error(), "403") || errors.Is(err, ErrAdminAPIRefusesToken) {
			t.Errorf("%s: names the scope for a 403: %v", name, err)
		}
	}
}
