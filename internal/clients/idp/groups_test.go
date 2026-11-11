package idp_test

import (
	"context"
	"errors"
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

func TestObserveMembershipResolvesByExactName(t *testing.T) {
	fk, kc := newGroupGateway(t)
	uid := fk.AddUser(alice)
	fk.AddUser(alice + ".jr") // a prefix match must not be taken
	gid := fk.AddGroup(member, "")
	fk.AddGroup(member+"s", "") // a substring match must not be taken
	fk.IgnoreExact = true       // the server answers substring matches too

	m, err := kc.ObserveMembership(context.Background(), alice, member)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if m.UserID != uid || m.GroupID != gid || m.Member {
		t.Fatalf("want user %s group %s not member, got %+v", uid, gid, m)
	}

	q := fk.LastQuery(idptest.CallLookupUser)
	if q.Get("username") != alice || q.Get("exact") != "true" {
		t.Fatalf("user lookup must be exact, got %v", q)
	}
	q = fk.LastQuery(idptest.CallGroups)
	if q.Get("search") != member || q.Get("exact") != "true" || q.Get("populateHierarchy") != "false" {
		t.Fatalf("group search must be exact and flat, got %v", q)
	}
	if fk.Calls(idptest.CallToken) != 1 {
		t.Fatalf("one token per observation, got %d", fk.Calls(idptest.CallToken))
	}
}

func TestObserveMembershipFindsSubgroupInHierarchy(t *testing.T) {
	fk, kc := newGroupGateway(t)
	fk.AddUser(alice)
	parent := fk.AddGroup("tenants", "")
	gid := fk.AddGroup(member, parent)
	fk.Hierarchy = true // an older server answers the hierarchy, not the flat matches

	m, err := kc.ObserveMembership(context.Background(), alice, member)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if m.GroupID != gid {
		t.Fatalf("want subgroup %s, got %+v", gid, m)
	}
}

func TestObserveMembershipRefusesAmbiguousGroupName(t *testing.T) {
	fk, kc := newGroupGateway(t)
	fk.AddUser(alice)
	fk.AddGroup(member, fk.AddGroup("a", ""))
	fk.AddGroup(member, fk.AddGroup("b", ""))

	if _, err := kc.ObserveMembership(context.Background(), alice, member); err == nil {
		t.Fatal("two groups with the same name under different parents must be refused, not guessed")
	}
}

func TestObserveMembershipMissingUserOrGroupIsNotAnError(t *testing.T) {
	fk, kc := newGroupGateway(t)

	m, err := kc.ObserveMembership(context.Background(), alice, member)
	if err != nil {
		t.Fatalf("a missing user/group is not an error: %v", err)
	}
	if m.UserID != "" || m.GroupID != "" || m.Member {
		t.Fatalf("want nothing resolved, got %+v", m)
	}
	if fk.Calls(idptest.CallUserGroups) != 0 {
		t.Fatal("no membership lookup without a user and a group")
	}
}

func TestObserveMembershipPagesThroughUserGroups(t *testing.T) {
	fk, kc := newGroupGateway(t)
	uid := fk.AddUser(alice)
	// 150 groups whose names contain the searched one, the target last: it
	// is on the second page of 100.
	for i := 0; i < 150; i++ {
		fk.SetMember(uid, fk.AddGroup(member+"-"+string(rune('a'+i%26))+string(rune('a'+i/26)), ""))
	}
	gid := fk.AddGroup(member, "")
	fk.SetMember(uid, gid)

	m, err := kc.ObserveMembership(context.Background(), alice, member)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !m.Member {
		t.Fatal("membership on the second page must be found")
	}
	if got := fk.Calls(idptest.CallUserGroups); got != 2 {
		t.Fatalf("want 2 pages, got %d", got)
	}
}

func TestObserveMembershipErrorsAreSurfaced(t *testing.T) {
	for _, kind := range []string{idptest.CallToken, idptest.CallLookupUser, idptest.CallGroups, idptest.CallUserGroups} {
		t.Run(kind, func(t *testing.T) {
			fk, kc := newGroupGateway(t)
			fk.SetMember(fk.AddUser(alice), fk.AddGroup(member, ""))
			fk.Force(kind, http.StatusForbidden)
			if _, err := kc.ObserveMembership(context.Background(), alice, member); err == nil {
				t.Fatalf("a 403 on %s must be an error, not a missing user/group/membership", kind)
			}
		})
	}
}

func TestJoin(t *testing.T) {
	fk, kc := newGroupGateway(t)
	uid := fk.AddUser(alice)
	gid := fk.AddGroup(member, "")

	m, _, err := kc.Join(context.Background(), alice, member)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !m.Member || !fk.IsMember(uid, gid) {
		t.Fatalf("want member, got %+v", m)
	}
	if want := "/admin/realms/" + idptest.Realm + "/users/" + uid + "/groups/" + gid; fk.LastPath(idptest.CallJoin) != want {
		t.Fatalf("want PUT %s, got %s", want, fk.LastPath(idptest.CallJoin))
	}

	// Idempotent: already a member, no second PUT.
	if _, _, err := kc.Join(context.Background(), alice, member); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got := fk.Calls(idptest.CallJoin); got != 1 {
		t.Fatalf("want 1 PUT, got %d", got)
	}
}

func TestJoinMissingUserOrGroup(t *testing.T) {
	t.Run("user", func(t *testing.T) {
		fk, kc := newGroupGateway(t)
		fk.AddGroup(member, "")
		if _, _, err := kc.Join(context.Background(), alice, member); !errors.Is(err, idp.ErrUserNotFound) {
			t.Fatalf("want ErrUserNotFound, got %v", err)
		}
		if fk.Calls(idptest.CallJoin) != 0 {
			t.Fatal("no PUT without a user")
		}
	})
	t.Run("group", func(t *testing.T) {
		fk, kc := newGroupGateway(t)
		fk.AddUser(alice)
		if _, _, err := kc.Join(context.Background(), alice, member); !errors.Is(err, idp.ErrGroupNotFound) {
			t.Fatalf("want ErrGroupNotFound, got %v", err)
		}
		if fk.Calls(idptest.CallJoin) != 0 {
			t.Fatal("no PUT without a group")
		}
	})
}

func TestJoinErrorStatus(t *testing.T) {
	fk, kc := newGroupGateway(t)
	fk.AddUser(alice)
	fk.AddGroup(member, "")
	fk.Force(idptest.CallJoin, http.StatusForbidden)

	if _, _, err := kc.Join(context.Background(), alice, member); err == nil {
		t.Fatal("a 403 on the PUT must be an error")
	}
}

func TestLeave(t *testing.T) {
	fk, kc := newGroupGateway(t)
	uid := fk.AddUser(alice)
	gid := fk.AddGroup(member, "")
	fk.SetMember(uid, gid)

	if _, err := kc.Leave(context.Background(), alice, member); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if fk.IsMember(uid, gid) {
		t.Fatal("membership must be removed")
	}
	if want := "/admin/realms/" + idptest.Realm + "/users/" + uid + "/groups/" + gid; fk.LastPath(idptest.CallLeave) != want {
		t.Fatalf("want DELETE %s, got %s", want, fk.LastPath(idptest.CallLeave))
	}
}

func TestLeaveMissingIsDone(t *testing.T) {
	t.Run("user", func(t *testing.T) {
		fk, kc := newGroupGateway(t)
		fk.AddGroup(member, "")
		if _, err := kc.Leave(context.Background(), alice, member); err != nil {
			t.Fatalf("a missing user means no membership: %v", err)
		}
		if fk.Calls(idptest.CallLeave) != 0 {
			t.Fatal("no DELETE without a user")
		}
	})
	t.Run("group", func(t *testing.T) {
		fk, kc := newGroupGateway(t)
		fk.AddUser(alice)
		if _, err := kc.Leave(context.Background(), alice, member); err != nil {
			t.Fatalf("a missing group means no membership: %v", err)
		}
		if fk.Calls(idptest.CallLeave) != 0 {
			t.Fatal("no DELETE without a group")
		}
	})
	t.Run("404 on the DELETE", func(t *testing.T) {
		fk, kc := newGroupGateway(t)
		fk.AddUser(alice)
		fk.AddGroup(member, "")
		fk.Force(idptest.CallLeave, http.StatusNotFound)
		if _, err := kc.Leave(context.Background(), alice, member); err != nil {
			t.Fatalf("a 404 on the DELETE counts as done: %v", err)
		}
	})
	t.Run("other error status", func(t *testing.T) {
		fk, kc := newGroupGateway(t)
		fk.AddUser(alice)
		fk.AddGroup(member, "")
		fk.Force(idptest.CallLeave, http.StatusForbidden)
		if _, err := kc.Leave(context.Background(), alice, member); err == nil {
			t.Fatal("a 403 on the DELETE must be an error")
		}
	})
}
