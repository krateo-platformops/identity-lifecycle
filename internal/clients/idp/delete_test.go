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
