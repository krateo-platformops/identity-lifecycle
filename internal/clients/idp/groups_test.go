package idp_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp/idptest"
)

const (
	alice  = "alice"
	member = "child:acme:member"
)

func newGroupGateway(t *testing.T) (*idptest.Keycloak, *idp.Keycloak) {
	t.Helper()
	fk := idptest.New(t)
	return fk, idp.NewKeycloak(idp.KeycloakOpts{
		BaseURL:      fk.URL() + "/", // trailing slash must be tolerated
		Realm:        idptest.Realm,
		ClientID:     idptest.ClientID,
		ClientSecret: idptest.ClientSecret,
	})
}

func TestResolveGroupPathByExactName(t *testing.T) {
	fk, kc := newGroupGateway(t)
	fk.AddGroup(member, "")
	fk.AddGroup(member+"s", "") // a substring match must not be taken
	fk.IgnoreExact = true       // the server answers substring matches too

	p, found, err := kc.ResolveGroupPath(context.Background(), member)
	if err != nil || !found || p != "/"+member {
		t.Fatalf("want /%s, got %q found=%v err=%v", member, p, found, err)
	}
	q := fk.LastQuery(idptest.CallGroups)
	if q.Get("search") != member || q.Get("exact") != "true" || q.Get("populateHierarchy") != "false" {
		t.Fatalf("group search must be exact and flat, got %v", q)
	}
}

// The name of a subgroup resolves to its path: the lookup a bare name has
// always had.
func TestResolveGroupPathFindsSubgroup(t *testing.T) {
	fk, kc := newGroupGateway(t)
	parent := fk.AddGroup("tenants", "")
	fk.AddGroup(member, parent)
	for _, hier := range []bool{false, true} {
		fk.Hierarchy = hier // an older server answers the hierarchy, not the flat matches
		p, found, err := kc.ResolveGroupPath(context.Background(), member)
		if err != nil || !found || p != "/tenants/"+member {
			t.Fatalf("hierarchy=%v: want /tenants/%s, got %q found=%v err=%v", hier, member, p, found, err)
		}
	}
}

func TestResolveGroupPathRefusesAmbiguousName(t *testing.T) {
	fk, kc := newGroupGateway(t)
	fk.AddGroup(member, fk.AddGroup("a", ""))
	fk.AddGroup(member, fk.AddGroup("b", ""))
	if _, _, err := kc.ResolveGroupPath(context.Background(), member); err == nil {
		t.Fatal("two groups with the same name under different parents must be refused, not guessed")
	}
}

func TestResolveGroupPathMissingIsNotAnError(t *testing.T) {
	_, kc := newGroupGateway(t)
	p, found, err := kc.ResolveGroupPath(context.Background(), member)
	if err != nil || found || p != "" {
		t.Fatalf("a missing group is not an error: %q %v %v", p, found, err)
	}
}

func TestResolveGroupPathErrorsAreSurfaced(t *testing.T) {
	for _, kind := range []string{idptest.CallToken, idptest.CallGroups} {
		t.Run(kind, func(t *testing.T) {
			fk, kc := newGroupGateway(t)
			fk.AddGroup(member, "")
			fk.Force(kind, http.StatusForbidden)
			if _, _, err := kc.ResolveGroupPath(context.Background(), member); err == nil {
				t.Fatalf("a 403 on %s must be an error, not a missing group", kind)
			}
		})
	}
}

func memberGateway(t *testing.T, pageSize int) (*idptest.Keycloak, *idp.Keycloak) {
	t.Helper()
	fk := idptest.New(t)
	return fk, idp.NewKeycloak(idp.KeycloakOpts{
		BaseURL: fk.URL(), Realm: idptest.Realm, ClientID: idptest.ClientID, ClientSecret: idptest.ClientSecret, PageSize: pageSize,
	})
}

// The members of a group are read page by page until a short page, and only
// the direct members of the group at that path.
func TestGroupMembersPaginates(t *testing.T) {
	fk, kc := memberGateway(t, 2)
	tenants := fk.AddGroup("tenants", "")
	other := fk.AddGroup("other", "")
	for _, n := range []string{"u1", "u2", "u3", "u4", "u5"} {
		fk.SetMember(fk.AddUser(n), tenants)
	}
	fk.SetMember(fk.AddUser("elsewhere"), other)

	got, found, err := kc.GroupMembers(context.Background(), "/tenants")
	if err != nil || !found {
		t.Fatalf("found=%v err=%v", found, err)
	}
	if want := []string{"u1", "u2", "u3", "u4", "u5"}; len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if n := fk.Calls(idptest.CallGroupMembers); n != 3 {
		t.Fatalf("5 members at 2 per page are 3 requests, got %d", n)
	}
}

// A page that is exactly full is followed by one more read, which ends it.
func TestGroupMembersFullLastPage(t *testing.T) {
	fk, kc := memberGateway(t, 2)
	g := fk.AddGroup("tenants", "")
	fk.SetMember(fk.AddUser("u1"), g)
	fk.SetMember(fk.AddUser("u2"), g)
	got, _, err := kc.GroupMembers(context.Background(), "/tenants")
	if err != nil || len(got) != 2 || fk.Calls(idptest.CallGroupMembers) != 2 {
		t.Fatalf("got %v err=%v calls=%d", got, err, fk.Calls(idptest.CallGroupMembers))
	}
}

func TestGroupMembersSubgroupPathAndMissing(t *testing.T) {
	fk, kc := memberGateway(t, 0)
	parent := fk.AddGroup("tenants", "")
	child := fk.AddGroup("team", parent)
	fk.SetMember(fk.AddUser("deep"), child)

	got, found, err := kc.GroupMembers(context.Background(), "/tenants/team")
	if err != nil || !found || len(got) != 1 || got[0] != "deep" {
		t.Fatalf("got %v found=%v err=%v", got, found, err)
	}
	if got, found, err = kc.GroupMembers(context.Background(), "/tenants"); err != nil || !found || len(got) != 0 {
		t.Fatalf("the parent has no direct member: got %v found=%v err=%v", got, found, err)
	}
	if _, found, err = kc.GroupMembers(context.Background(), "/nope"); err != nil || found {
		t.Fatalf("a missing group is not found, not an error: found=%v err=%v", found, err)
	}
	fk.Force(idptest.CallGroupMembers, http.StatusForbidden)
	if _, _, err = kc.GroupMembers(context.Background(), "/tenants"); err == nil {
		t.Fatal("a refused read is an error")
	}
	if _, _, err = kc.GroupMembers(context.Background(), "tenants"); err == nil {
		t.Fatal("a bare name is not a path")
	}
}

func TestIsMember(t *testing.T) {
	fk, kc := memberGateway(t, 1) // one group per page: the check pages too
	a := fk.AddGroup("a", "")
	tenants := fk.AddGroup("tenants", "")
	u := fk.AddUser("ada")
	fk.SetMember(u, a)
	fk.SetMember(u, tenants)
	fk.AddUser("bob")
	ctx := context.Background()
	if ok, err := kc.IsMember(ctx, "/tenants", "ada"); err != nil || !ok {
		t.Fatalf("ada is a member (second page): %v %v", ok, err)
	}
	for _, c := range []struct{ path, user string }{{"/tenants", "bob"}, {"/tenants", "nobody"}, {"/other", "ada"}} {
		if ok, err := kc.IsMember(ctx, c.path, c.user); err != nil || ok {
			t.Fatalf("%v is not a member: %v %v", c, ok, err)
		}
	}
	fk.RemoveMember(u, tenants)
	if ok, _ := kc.IsMember(ctx, "/tenants", "ada"); ok {
		t.Fatal("removed")
	}
}
