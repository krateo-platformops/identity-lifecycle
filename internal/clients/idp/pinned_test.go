package idp

import (
	"context"
	"errors"
	"testing"
)

// A pinned gateway acts on one account only: every call compares the id in the lookup it acts on, and sends nothing for another one.
func TestPinned(t *testing.T) {
	ctx := context.Background()
	calls := map[string]func(Gateway) error{
		"IsDisabled":        func(g Gateway) error { _, err := g.IsDisabled(ctx, testUsername); return err },
		"Disable":           func(g Gateway) error { _, err := g.Disable(ctx, testUsername); return err },
		"Enable":            func(g Gateway) error { _, err := g.Enable(ctx, testUsername); return err },
		"Logout":            func(g Gateway) error { _, err := g.Logout(ctx, testUsername); return err },
		"ClientGrants":      func(g Gateway) error { _, err := g.ClientGrants(ctx, testUsername); return err },
		"RevokeClientGrant": func(g Gateway) error { _, err := g.RevokeClientGrant(ctx, testUsername, "agent"); return err },
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			for _, enabled := range []bool{true, false} {
				fk, kc := newFakeKeycloak(t, keycloakUser{ID: testUserID, Username: testUsername, Enabled: enabled})
				if err := call(Pinned(kc, "another-id")); !errors.Is(err, ErrAccountChanged) {
					t.Fatalf("err = %v, want ErrAccountChanged", err)
				}
				if fk.lookupCalls != 1 || fk.disableCalls+fk.logoutCalls != 0 {
					t.Fatalf("%d lookups, %d writes", fk.lookupCalls, fk.disableCalls+fk.logoutCalls)
				}
				if name == "ClientGrants" || name == "RevokeClientGrant" {
					continue // this fake has no consents; the right account is covered by their own tests
				}
				for _, id := range []string{testUserID, ""} {
					if err := call(Pinned(kc, id)); err != nil {
						t.Fatalf("pinned to %q: %v", id, err)
					}
				}
			}
		})
	}

	t.Run("no account at all is no other account", func(t *testing.T) {
		_, kc := newFakeKeycloak(t)
		if w, err := Pinned(kc, "another-id").Disable(ctx, testUsername); err != nil || w.Sent() {
			t.Fatalf("write %+v, err %v", w, err)
		}
	})
	t.Run("Account names the account there is", func(t *testing.T) {
		_, kc := newFakeKeycloak(t, keycloakUser{ID: testUserID, Username: testUsername, Enabled: true})
		if acc, err := Pinned(kc, "another-id").Account(ctx, testUsername); err != nil || acc.ID != testUserID {
			t.Fatalf("%+v, err %v", acc, err)
		}
	})
	t.Run("without a hook nothing is pinned", func(t *testing.T) {
		if _, err := Pinned(NopGateway{}, "id").Disable(ctx, testUsername); err != nil {
			t.Fatal(err)
		}
	})
}
