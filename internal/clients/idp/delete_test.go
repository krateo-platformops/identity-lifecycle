package idp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestDeleteUser(t *testing.T) {
	status, asked := http.StatusNoContent, ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost { // the token
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"t","expires_in":60}`))
			return
		}
		asked = r.Method + " " + r.URL.Path
		w.WriteHeader(status)
	}))
	defer srv.Close()
	k := NewKeycloak(KeycloakOpts{BaseURL: srv.URL, Realm: "r", ClientID: "c", ClientSecret: "s"})
	for _, c := range []struct {
		status int
		failed bool
	}{{http.StatusNoContent, false}, {http.StatusNotFound, false}, {http.StatusForbidden, true}, {http.StatusInternalServerError, true}} {
		status = c.status
		w, err := k.DeleteUser(context.Background(), "id-1")
		if (err != nil) != c.failed || w.Status != c.status {
			t.Errorf("%d: got status %d, error %v", c.status, w.Status, err)
		}
	}
	if asked != "DELETE /admin/realms/r/users/id-1" {
		t.Errorf("asked %q", asked)
	}
	asked = ""
	if _, err := k.DeleteUser(context.Background(), ""); err == nil || asked != "" {
		t.Errorf("without an id: %v, asked %q", err, asked)
	}
}

func TestAccountEnabledAndFederatedProviders(t *testing.T) {
	body, status, asked := `{"enabled":false}`, http.StatusOK, ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"t","expires_in":60}`))
			return
		}
		asked = r.Method + " " + r.URL.Path
		w.WriteHeader(status)
		if status == http.StatusOK {
			_, _ = w.Write([]byte(body))
		}
	}))
	defer srv.Close()
	k := NewKeycloak(KeycloakOpts{BaseURL: srv.URL, Realm: "r", ClientID: "c", ClientSecret: "s"})
	ctx := context.Background()
	found, enabled, err := k.AccountEnabled(ctx, "id-1")
	if err != nil || !found || enabled || asked != "GET /admin/realms/r/users/id-1" {
		t.Fatalf("found %v enabled %v err %v asked %q", found, enabled, err, asked)
	}
	body = `{"enabled":true}`
	if _, enabled, _ = k.AccountEnabled(ctx, "id-1"); !enabled {
		t.Fatal("enabled not read")
	}
	status = http.StatusNotFound
	if found, _, err = k.AccountEnabled(ctx, "id-1"); err != nil || found {
		t.Fatalf("404: found %v err %v", found, err)
	}
	status = http.StatusInternalServerError
	if _, _, err = k.AccountEnabled(ctx, "id-1"); err == nil {
		t.Fatal("a failed read is not an answer")
	}

	status, body = http.StatusOK, `[{"identityProvider":"corp","userId":"u1","userName":"x"},{"identityProvider":"social"}]`
	got, err := k.FederatedProviders(ctx, "id-1")
	if err != nil || len(got) != 2 || got[0] != "corp" || got[1] != "social" || asked != "GET /admin/realms/r/users/id-1/federated-identity" {
		t.Fatalf("links %v err %v asked %q", got, err, asked)
	}
	status = http.StatusForbidden
	if _, err = k.FederatedProviders(ctx, "id-1"); err == nil {
		t.Fatal("a refused read must be an error, never none")
	}
	status = http.StatusNotFound
	if got, err = k.FederatedProviders(ctx, "id-1"); err != nil || len(got) != 0 {
		t.Fatalf("404: %v %v", got, err)
	}

	status, body = http.StatusOK, `[{"id":"c1","type":"password"},{"id":"c2","type":"otp"}]`
	got, err = k.Credentials(ctx, "id-1")
	if err != nil || len(got) != 2 || got[0] != "password" || got[1] != "otp" || asked != "GET /admin/realms/r/users/id-1/credentials" {
		t.Fatalf("credentials %v err %v asked %q", got, err, asked)
	}
	body = `[]`
	if got, err = k.Credentials(ctx, "id-1"); err != nil || len(got) != 0 {
		t.Fatalf("no credential: %v %v", got, err)
	}
	body = `null`
	if _, err = k.Credentials(ctx, "id-1"); err == nil {
		t.Fatal("an answer without a list must be an error, never none")
	}
	status, body = http.StatusForbidden, `[]`
	if _, err = k.Credentials(ctx, "id-1"); err == nil {
		t.Fatal("a refused read must be an error, never none")
	}
	status = http.StatusNotFound
	if got, err = k.Credentials(ctx, "id-1"); err != nil || len(got) != 0 {
		t.Fatalf("404: %v %v", got, err)
	}
	if _, err = k.Credentials(ctx, ""); err == nil {
		t.Fatal("no id must be an error")
	}
}
