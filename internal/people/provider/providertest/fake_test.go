package providertest

import (
	"context"
	"errors"
	"testing"

	"github.com/krateo-platformops/identity-lifecycle/internal/people/provider"
)

func TestTheFakeKeepsWhatTheProviderDoes(t *testing.T) {
	ctx := context.Background()
	f := &Fake{
		Accounts:        []provider.Account{{ID: "u1", Username: "ada"}, {ID: "s1", Username: "service-account-x"}},
		ServiceAccounts: map[string]bool{"s1": true},
		Groups:          []provider.Group{{ID: "g1", Path: "/a"}, {ID: "g2", Path: "/a/b"}, {ID: "g3", Path: "/a/b/c"}},
		DirectMembers:   map[string][]string{"g1": {"u1", "s1"}},
	}
	if as, err := f.Search(ctx, "", 0, 10); err != nil || len(as) != 1 || as[0].ID != "u1" {
		t.Errorf("search: %v %v", as, err)
	}
	if a, err := f.ByUsername(ctx, "service-account-x"); err != nil || a.ID != "s1" {
		t.Errorf("by username: %v %v", a, err)
	}
	if as, err := f.Members(ctx, "g1", 2); err != nil || len(as) != 2 {
		t.Errorf("members: %v %v", as, err)
	}
	if as, err := f.Members(ctx, "g1", 1); !errors.Is(err, provider.ErrCapped) || as != nil {
		t.Errorf("capped: %v %v", as, err)
	}
	if gs, err := f.Subgroups(ctx, "g1"); err != nil || len(gs) != 1 || gs[0].ID != "g2" {
		t.Errorf("subgroups: %v %v", gs, err)
	}
	f.Fail = map[string]error{"Members": errors.New("x")}
	if as, err := f.Members(ctx, "g1", 5); err == nil || as != nil {
		t.Errorf("a failure: %v %v", as, err)
	}
}
