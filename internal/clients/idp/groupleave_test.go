package idp_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
)

// groupsServer is Keycloak's group-membership API of one account, u-1.
type groupsServer struct {
	groups  []map[string]any
	status  int // forced answer of the DELETE
	listErr int // forced answer of the GET
	asked   []string
	deleted []string
}

func (c *groupsServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	const admin = "/admin/realms/krateo/users/"
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/realms/krateo/protocol/openid-connect/token":
		_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "t"})
	case r.Method == http.MethodGet && r.URL.Path == admin+"u-1/groups":
		c.asked = append(c.asked, r.URL.RawQuery)
		if c.listErr != 0 {
			w.WriteHeader(c.listErr)
			return
		}
		var first, max int
		_, _ = fmt.Sscan(r.URL.Query().Get("first"), &first)
		_, _ = fmt.Sscan(r.URL.Query().Get("max"), &max)
		end := min(first+max, len(c.groups))
		page := []map[string]any{}
		if first < len(c.groups) {
			page = c.groups[first:end]
		}
		_ = json.NewEncoder(w).Encode(page)
	case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, admin+"u-1/groups/"):
		if c.status != 0 {
			w.WriteHeader(c.status)
			return
		}
		c.deleted = append(c.deleted, strings.TrimPrefix(r.URL.Path, admin+"u-1/groups/"))
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func groupsKeycloak(t *testing.T, c *groupsServer, page int) *idp.Keycloak {
	t.Helper()
	srv := httptest.NewServer(c)
	t.Cleanup(srv.Close)
	return idp.NewKeycloak(idp.KeycloakOpts{BaseURL: srv.URL, Realm: "krateo", ClientID: "c", ClientSecret: "s", PageSize: page})
}

func TestAccountGroupsReadsEveryPageAndSortsByPath(t *testing.T) {
	var gs []map[string]any
	for i := 0; i < 5; i++ {
		gs = append(gs, map[string]any{"id": fmt.Sprintf("g%d", 5-i), "name": "n", "path": fmt.Sprintf("/team/g%d", 5-i)})
	}
	srv := &groupsServer{groups: gs}
	got, err := groupsKeycloak(t, srv, 2).AccountGroups(context.Background(), "u-1")
	if err != nil || len(got) != 5 {
		t.Fatalf("want 5 groups, got %v %v", got, err)
	}
	if got[0].Path != "/team/g1" || got[4].Path != "/team/g5" || got[0].ID != "g1" {
		t.Fatalf("not sorted by path: %v", got)
	}
	if len(srv.asked) != 3 {
		t.Fatalf("5 groups in pages of 2 are 3 reads (a short last page ends it), got %d: %v", len(srv.asked), srv.asked)
	}
}

func TestAccountGroupsOfAFullLastPageReadsOneMore(t *testing.T) {
	srv := &groupsServer{groups: []map[string]any{{"id": "a", "path": "/a"}, {"id": "b", "path": "/b"}}}
	got, err := groupsKeycloak(t, srv, 2).AccountGroups(context.Background(), "u-1")
	if err != nil || len(got) != 2 || len(srv.asked) != 2 {
		t.Fatalf("a full page is followed by one more read: %v %v reads=%d", got, err, len(srv.asked))
	}
}

func TestAccountGroupsOfNoAccountIsErrUserNotFound(t *testing.T) {
	srv := &groupsServer{listErr: http.StatusNotFound}
	_, err := groupsKeycloak(t, srv, 0).AccountGroups(context.Background(), "u-1")
	if !errors.Is(err, idp.ErrUserNotFound) {
		t.Fatalf("want ErrUserNotFound, got %v", err)
	}
}

func TestAccountGroupsRefusedIsAnError(t *testing.T) {
	srv := &groupsServer{listErr: http.StatusForbidden}
	got, err := groupsKeycloak(t, srv, 0).AccountGroups(context.Background(), "u-1")
	if err == nil || errors.Is(err, idp.ErrUserNotFound) || got != nil {
		t.Fatalf("an answer that is not a clear 404 is an error, never nothing: %v %v", got, err)
	}
}

func TestAccountGroupsWithoutAPathIsAnError(t *testing.T) {
	srv := &groupsServer{groups: []map[string]any{{"id": "a"}}}
	if _, err := groupsKeycloak(t, srv, 0).AccountGroups(context.Background(), "u-1"); err == nil {
		t.Fatal("a group without a path cannot be compared with the settings: an error")
	}
}

func TestAccountGroupsNeedsAnID(t *testing.T) {
	srv := &groupsServer{}
	if _, err := groupsKeycloak(t, srv, 0).AccountGroups(context.Background(), ""); err == nil || len(srv.asked) != 0 {
		t.Fatal("no id: an error and nothing sent (never by name)")
	}
}

func TestLeaveGroupSendsTheDeleteByIDs(t *testing.T) {
	srv := &groupsServer{}
	w, err := groupsKeycloak(t, srv, 0).LeaveGroup(context.Background(), "u-1", "g/1")
	if err != nil || !w.Sent() || w.Status != http.StatusNoContent {
		t.Fatalf("want a 204 write, got %+v %v", w, err)
	}
	if len(srv.deleted) != 1 {
		t.Fatalf("one DELETE expected, got %v", srv.deleted)
	}
}

func TestLeaveGroupThatIsNotThereIsNotAnError(t *testing.T) {
	srv := &groupsServer{status: http.StatusNotFound}
	w, err := groupsKeycloak(t, srv, 0).LeaveGroup(context.Background(), "u-1", "g1")
	if err != nil || w.Status != http.StatusNotFound {
		t.Fatalf("a 404 is the Write, not an error: %+v %v", w, err)
	}
}

func TestLeaveGroupRefusedIsAnErrorWithTheWrite(t *testing.T) {
	srv := &groupsServer{status: http.StatusBadRequest}
	w, err := groupsKeycloak(t, srv, 0).LeaveGroup(context.Background(), "u-1", "g1")
	if err == nil || w.Status != http.StatusBadRequest {
		t.Fatalf("a refusal is an error and the Write says the status: %+v %v", w, err)
	}
}

func TestLeaveGroupNeedsBothIDs(t *testing.T) {
	srv := &groupsServer{}
	kc := groupsKeycloak(t, srv, 0)
	if _, err := kc.LeaveGroup(context.Background(), "", "g1"); err == nil {
		t.Fatal("no account id: an error")
	}
	if _, err := kc.LeaveGroup(context.Background(), "u-1", ""); err == nil {
		t.Fatal("no group id: an error")
	}
	if len(srv.deleted) != 0 {
		t.Fatal("nothing sent")
	}
}
