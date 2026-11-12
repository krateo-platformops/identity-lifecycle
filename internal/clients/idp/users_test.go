package idp_test

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/util/uuid"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp/idptest"
)

func newUserGateway(t *testing.T) (*idptest.Keycloak, *idp.Keycloak) {
	t.Helper()
	fk := idptest.New(t)
	return fk, idp.NewKeycloak(idp.KeycloakOpts{
		BaseURL: fk.URL(), Realm: idptest.Realm, ClientID: idptest.ClientID, ClientSecret: idptest.ClientSecret,
	})
}

func TestCreateUser(t *testing.T) {
	fk, gw := newUserGateway(t)
	ctx := context.Background()
	id, w, err := gw.CreateUser(ctx, idp.NewUser{Username: "ada", Email: "ada@example.com", FirstName: "Ada", LastName: "L"})
	if err != nil || w.Method != http.MethodPost || w.Status != http.StatusCreated {
		t.Fatalf("create: %v %+v", err, w)
	}
	if id == "" || id != fk.UserID("ada") {
		t.Fatalf("the id is the Location's, got %q want %q", id, fk.UserID("ada"))
	}
	if got, err := gw.LookupUserID(ctx, "ada"); err != nil || got != id {
		t.Fatalf("lookup: %q %v", got, err)
	}
	if got, err := gw.LookupUserID(ctx, "nobody"); err != nil || got != "" {
		t.Fatalf("lookup of a missing user: %q %v", got, err)
	}

	_, w, err = gw.CreateUser(ctx, idp.NewUser{Username: "ada", Email: "x@example.com"})
	if !errors.Is(err, idp.ErrUserExists) || w.Status != http.StatusConflict {
		t.Fatalf("a taken name: want ErrUserExists on 409, got %v %+v", err, w)
	}

	fk.NoLocation = true
	if _, w, err := gw.CreateUser(ctx, idp.NewUser{Username: "bob", Email: "bob@example.com"}); err == nil || w.Status != http.StatusCreated {
		t.Fatalf("a 201 without a Location must be an error (the id is unknown), got %v %+v", err, w)
	}

	fk.Force(idptest.CallCreateUser, http.StatusInternalServerError)
	if _, w, err := gw.CreateUser(ctx, idp.NewUser{Username: "carol"}); err == nil || !w.Sent() || w.Status != 500 {
		t.Fatalf("a 500: %v %+v", err, w)
	}
}

func TestExecuteActionsEmail(t *testing.T) {
	fk, gw := newUserGateway(t)
	ctx := context.Background()
	id := fk.AddUser("ada")
	w, err := gw.ExecuteActionsEmail(ctx, id, idp.ActionsEmail{
		Actions: []string{idp.ActionVerifyEmail, idp.ActionUpdatePassword}, Lifespan: 72 * time.Hour,
		ClientID: "portal", RedirectURI: "https://cmp.example.com/",
	})
	if err != nil || w.Method != http.MethodPut || w.Status != http.StatusNoContent {
		t.Fatalf("send: %v %+v", err, w)
	}
	q := fk.LastQuery(idptest.CallActions)
	if q.Get("lifespan") != "259200" || q.Get("client_id") != "portal" || q.Get("redirect_uri") != "https://cmp.example.com/" {
		t.Fatalf("query %v", q)
	}
	if string(fk.LastBody(idptest.CallActions)) != `["VERIFY_EMAIL","UPDATE_PASSWORD"]` {
		t.Fatalf("body %s", fk.LastBody(idptest.CallActions))
	}

	fk.Force(idptest.CallActions, http.StatusInternalServerError)
	if w, err := gw.ExecuteActionsEmail(ctx, id, idp.ActionsEmail{Actions: []string{idp.ActionVerifyEmail}}); err == nil || w.Status != 500 {
		t.Fatalf("only a 204 is done: %v %+v", err, w)
	}
	if w, err := gw.ExecuteActionsEmail(ctx, "", idp.ActionsEmail{Actions: []string{idp.ActionVerifyEmail}}); err == nil || w.Sent() {
		t.Fatalf("no id: nothing sent, got %v %+v", err, w)
	}
}

func TestJoinUserID(t *testing.T) {
	fk, gw := newUserGateway(t)
	ctx := context.Background()
	id := fk.AddUser("ada")
	gid := fk.AddGroup("tenants", "")
	w, err := gw.JoinUserID(ctx, id, "tenants")
	if err != nil || w.Status != http.StatusNoContent || !fk.IsMember(id, gid) {
		t.Fatalf("join: %v %+v", err, w)
	}
	if w, err := gw.JoinUserID(ctx, id, "tenants"); err != nil || w.Sent() {
		t.Fatalf("already a member: nothing sent, got %v %+v", err, w)
	}
	if _, err := gw.JoinUserID(ctx, id, "missing"); !errors.Is(err, idp.ErrGroupNotFound) {
		t.Fatalf("missing group: %v", err)
	}
	// Another user took the name since: the persisted id is joined, not the name.
	fk.RemoveUser("ada")
	other := fk.AddUser("ada")
	if _, err := gw.JoinUserID(ctx, id, "tenants"); err == nil {
		t.Fatal("a vanished id must fail")
	}
	if fk.IsMember(other, gid) {
		t.Fatal("the new holder of the name was joined")
	}
}

// The adoption lookup: GET users?q=<name>:<value>, and only the users whose
// attribute holds exactly that one value, whatever the server answers.
func TestUsersWithAttribute(t *testing.T) {
	// A UID made at run time: a literal one next to the attribute name reads as an API key to
	// the secret scan.
	attr, uid := "krateo-access-request-uid", string(uuid.NewUUID())
	fk, gw := newUserGateway(t)
	ctx := context.Background()
	own := fk.AddUserWithAttributes("ada", map[string][]string{attr: {uid}})
	fk.AddUserWithAttributes("eve", map[string][]string{attr: {uid + "-longer"}})
	fk.AddUserWithAttributes("mal", map[string][]string{attr: {uid, "another"}})
	fk.AddUserWithAttributes("bob", map[string][]string{"other": {uid}})
	fk.LooseAttributeSearch = true // a server whose search is not exact

	users, err := gw.UsersWithAttribute(ctx, attr, uid)
	if err != nil {
		t.Fatal(err)
	}
	if len(users) != 1 || users[0].ID != own || users[0].Username != "ada" {
		t.Fatalf("want only ada, got %+v", users)
	}
	q := fk.LastQuery(idptest.CallLookupUser)
	if q.Get("q") != attr+":"+uid || q.Get("briefRepresentation") != "false" {
		t.Fatalf("query: %v", q)
	}
	for _, bad := range []string{"", "a:b", "a b", `a"b`} {
		if _, err := gw.UsersWithAttribute(ctx, attr, bad); err == nil {
			t.Fatalf("value %q must be refused before the call", bad)
		}
	}
	fk.Force(idptest.CallLookupUser, http.StatusInternalServerError)
	if _, err := gw.UsersWithAttribute(ctx, attr, uid); err == nil {
		t.Fatal("a 500 is an error")
	}
}
