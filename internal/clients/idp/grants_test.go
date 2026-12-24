package idp_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
)

// consentsServer is Keycloak's consents API as measured on 26.6.3.
type consentsServer struct {
	users          map[string]string // username -> id
	grants         []map[string]any
	sessions       []map[string]any
	sessionsStatus int  // forced answer of the sessions endpoint
	enabled        bool // the account is enabled (default: disabled)
	requests       int
	status         int // forced answer of the consents endpoints
	deleted        []string
}

func (c *consentsServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	const admin = "/admin/realms/krateo/users"
	out := func(v any) { _ = json.NewEncoder(w).Encode(v) }
	c.requests++
	if c.sessionsStatus != 0 && r.URL.Path == admin+"/u-1/sessions" {
		w.WriteHeader(c.sessionsStatus)
		return
	}
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/realms/krateo/protocol/openid-connect/token":
		out(map[string]string{"access_token": "t"})
	case r.Method == http.MethodGet && r.URL.Path == admin:
		l := []map[string]any{}
		for n, id := range c.users {
			l = append(l, map[string]any{"id": id, "username": n, "enabled": c.enabled})
		}
		out(l)
	case c.status != 0:
		w.WriteHeader(c.status)
	case r.Method == http.MethodGet && r.URL.Path == admin+"/u-1/consents":
		out(c.grants)
	case r.Method == http.MethodGet && r.URL.Path == admin+"/u-1/sessions":
		out(append([]map[string]any{}, c.sessions...))
	case r.Method == http.MethodDelete && r.URL.EscapedPath() == admin+"/u-1/consents/a%2Fb":
		c.deleted = append(c.deleted, "a/b")
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodDelete && r.URL.Path == admin+"/u-1/consents/agent":
		c.deleted = append(c.deleted, "agent")
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func grantsKeycloak(t *testing.T, c *consentsServer) *idp.Keycloak {
	t.Helper()
	srv := httptest.NewServer(c)
	t.Cleanup(srv.Close)
	return idp.NewKeycloak(idp.KeycloakOpts{BaseURL: srv.URL, Realm: "krateo", ClientID: "c", ClientSecret: "s"})
}

func TestClientGrantsListsConsentsAndOfflineSessions(t *testing.T) {
	kc := grantsKeycloak(t, &consentsServer{users: map[string]string{"alice": "u-1", "alice2": "u-2"}, grants: []map[string]any{
		{"clientId": "krateo-ide", "grantedClientScopes": []string{}, "additionalGrants": []string{"Offline Token"}},
		{"clientId": "agent", "grantedClientScopes": []string{"mcp"}},
	}})
	got, err := kc.ClientGrants(context.Background(), "alice")
	if err != nil || fmt.Sprint(got) != "[agent krateo-ide]" {
		t.Fatalf("want both, sorted, got %v %v", got, err)
	}
}

func TestClientGrantsOfNobody(t *testing.T) {
	kc := grantsKeycloak(t, &consentsServer{users: map[string]string{"alice2": "u-2"}})
	if got, err := kc.ClientGrants(context.Background(), "alice"); err != nil || len(got) != 0 {
		t.Fatalf("want none for an account that does not exist, got %v %v", got, err)
	}
	if w, err := kc.RevokeClientGrant(context.Background(), "alice", "agent"); err != nil || w.Sent() {
		t.Fatalf("want nothing sent for an account that does not exist, got %+v %v", w, err)
	}
}

func TestClientGrantsRefusedIsAnError(t *testing.T) {
	for _, s := range []int{http.StatusForbidden, http.StatusNotFound, http.StatusBadGateway} {
		kc := grantsKeycloak(t, &consentsServer{users: map[string]string{"alice": "u-1"}, status: s})
		if got, err := kc.ClientGrants(context.Background(), "alice"); err == nil {
			t.Fatalf("HTTP %d read as %v", s, got)
		}
	}
}

func TestRevokeClientGrant(t *testing.T) {
	c := &consentsServer{users: map[string]string{"alice": "u-1"}}
	kc := grantsKeycloak(t, c)
	for _, id := range []string{"agent", "a/b"} { // the id is one path segment
		if w, err := kc.RevokeClientGrant(context.Background(), "alice", id); err != nil || w.Status != http.StatusNoContent || w.Method != http.MethodDelete {
			t.Fatalf("%s: %+v %v", id, w, err)
		}
	}
	if fmt.Sprint(c.deleted) != "[agent a/b]" {
		t.Fatalf("deleted %v", c.deleted)
	}
	if w, err := kc.RevokeClientGrant(context.Background(), "alice", "gone"); err != nil || w.Status != http.StatusNotFound {
		t.Fatalf("one already gone is not an error: %+v %v", w, err)
	}
	c.status = http.StatusForbidden
	if w, err := kc.RevokeClientGrant(context.Background(), "alice", "agent"); err == nil || w.Status != http.StatusForbidden {
		t.Fatalf("a refused revocation must be an error: %+v %v", w, err)
	}
}

func TestAccountStateReadsTheSessionsOfADisabledAccountOnly(t *testing.T) {
	c := &consentsServer{users: map[string]string{"alice": "u-1"}}
	kc := grantsKeycloak(t, c)
	ctx := context.Background()
	st, err := kc.AccountState(ctx, "alice", true)
	if err != nil || !st.Disabled || st.Sessions != 0 {
		t.Fatalf("want disabled, no session, got %+v %v", st, err)
	}
	c.sessions = []map[string]any{{"id": "s1", "start": 1}, {"id": "s2", "start": 2}}
	if st, err = kc.AccountState(ctx, "alice", true); err != nil || !st.Disabled || st.Sessions != 2 {
		t.Fatalf("want two sessions, got %+v %v", st, err)
	}
	if st, err = kc.AccountState(ctx, "nobody", true); err != nil || !st.Disabled || st.Sessions != 0 {
		t.Fatalf("an account that does not exist is disabled with no session, got %+v %v", st, err)
	}
}

// One token and one read of the account, and the sessions only for a disabled account when they are asked for: 3 requests, else 2.
func TestAccountStateRequestCounts(t *testing.T) {
	for _, c := range []struct {
		name     string
		enabled  bool
		sessions bool
		want     int
	}{{"disabled, with sessions", false, true, 3}, {"disabled, without sessions", false, false, 2}, {"enabled, with sessions", true, true, 2}} {
		t.Run(c.name, func(t *testing.T) {
			srv := &consentsServer{users: map[string]string{"alice": "u-1"}, enabled: c.enabled}
			kc := grantsKeycloak(t, srv)
			if _, err := kc.AccountState(context.Background(), "alice", c.sessions); err != nil {
				t.Fatal(err)
			}
			if srv.requests != c.want {
				t.Fatalf("%d requests, want %d", srv.requests, c.want)
			}
		})
	}
}

func TestAccountStateSessionsRefusedIsASessionsError(t *testing.T) {
	for _, s := range []int{http.StatusForbidden, http.StatusNotFound, http.StatusBadGateway} {
		c := &consentsServer{users: map[string]string{"alice": "u-1"}, sessionsStatus: s}
		kc := grantsKeycloak(t, c)
		if st, err := kc.AccountState(context.Background(), "alice", true); err != nil || st.SessionsErr == nil || !st.Disabled || st.Sessions != 0 {
			t.Fatalf("HTTP %d read as %+v, %v: want the account read and an error of the sessions", s, st, err)
		}
	}
}
