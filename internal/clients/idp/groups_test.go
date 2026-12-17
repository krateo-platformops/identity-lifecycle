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
