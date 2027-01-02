package idp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// An answer that does not say whether the account is enabled is about an enabled one, and a write is not left out because of it.
func TestAnUnknownEnabledCountsAsEnabled(t *testing.T) {
	var writes []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		const user = `{"id":"id-1","username":"alice.smith"}`
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost:
			_, _ = w.Write([]byte(`{"access_token":"t","expires_in":60}`))
		case r.Method == http.MethodPut:
			writes = append(writes, r.URL.Path)
			w.WriteHeader(http.StatusNoContent)
		case strings.HasSuffix(r.URL.Path, "/users"):
			_, _ = w.Write([]byte("[" + user + "]"))
		case strings.HasSuffix(r.URL.Path, "/users/id-1"):
			_, _ = w.Write([]byte(user))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	k := NewKeycloak(KeycloakOpts{BaseURL: srv.URL, Realm: "r", ClientID: "c", ClientSecret: "s"})
	ctx := context.Background()
	if acc, err := k.Account(ctx, "alice.smith"); err != nil || !acc.Found || !acc.Enabled {
		t.Errorf("by username: %+v, err %v", acc, err)
	}
	if st, err := Pinned(k, "id-1").AccountState(ctx, "alice.smith", false); err != nil || st.Disabled || st.Gone {
		t.Errorf("by id: %+v, err %v", st, err)
	}
	if found, enabled, err := k.AccountEnabled(ctx, "id-1"); err != nil || !found || !enabled {
		t.Errorf("before a deletion: found %v, enabled %v, err %v", found, enabled, err)
	}
	if _, err := k.Disable(ctx, "alice.smith"); err != nil {
		t.Error(err)
	}
	if _, err := k.Enable(ctx, "alice.smith"); err != nil {
		t.Error(err)
	}
	if len(writes) != 2 {
		t.Errorf("%d write(s), want one to disable and one to enable", len(writes))
	}
}
