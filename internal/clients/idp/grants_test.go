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
	users   map[string]string // username -> id
	grants  []map[string]any
	status  int // forced answer of the consents endpoints
	deleted []string
}

func (c *consentsServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	const admin = "/admin/realms/krateo/users"
	out := func(v any) { _ = json.NewEncoder(w).Encode(v) }
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/realms/krateo/protocol/openid-connect/token":
		out(map[string]string{"access_token": "t"})
	case r.Method == http.MethodGet && r.URL.Path == admin:
		l := []map[string]any{}
		for n, id := range c.users {
			l = append(l, map[string]any{"id": id, "username": n, "enabled": false})
		}
		out(l)
	case c.status != 0:
		w.WriteHeader(c.status)
	case r.Method == http.MethodGet && r.URL.Path == admin+"/u-1/consents":
		out(c.grants)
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
