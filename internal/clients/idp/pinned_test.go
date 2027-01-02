package idp

import (
	"context"
	"errors"
	"net/http"
	"testing"
)

// A pinned gateway acts on one account only, found by its id: renamed or not, and never on another one that has the username now.
func TestPinned(t *testing.T) {
	ctx := context.Background()
	const oldID, newName = "old-id", "renamed"
	other := keycloakUser{ID: testUserID, Username: testUsername, Enabled: true}
	own := func(enabled bool) keycloakUser { return keycloakUser{ID: oldID, Username: newName, Enabled: enabled} }

	t.Run("the renamed account, while the username leads to another one", func(t *testing.T) {
		fk, kc := newFakeKeycloak(t, other, own(true))
		g := Pinned(kc, oldID)
		if acc, err := g.Account(ctx, testUsername); err != nil || !acc.Found || acc.ID != oldID || acc.Username != newName {
			t.Fatalf("%+v, err %v", acc, err)
		}
		if disabled, err := g.IsDisabled(ctx, testUsername); err != nil || disabled {
			t.Fatalf("disabled %v, err %v", disabled, err)
		}
		if w, err := g.Disable(ctx, testUsername); err != nil || w.Status != http.StatusNoContent || fk.lastDisableID != oldID {
			t.Fatalf("disable %+v of %q, err %v", w, fk.lastDisableID, err)
		}
		if w, err := g.Logout(ctx, testUsername); err != nil || w.Status != http.StatusNoContent || fk.lastLogoutID != oldID {
			t.Fatalf("logout %+v of %q, err %v", w, fk.lastLogoutID, err)
		}
		fk.users[1] = own(false)
		if w, err := g.Enable(ctx, testUsername); err != nil || w.Status != http.StatusNoContent || fk.lastDisableID != oldID {
			t.Fatalf("enable %+v of %q, err %v", w, fk.lastDisableID, err)
		}
		if fk.lookupCalls != 0 {
			t.Fatalf("%d lookups by username", fk.lookupCalls)
		}
	})

	t.Run("the account is gone, another one has the username", func(t *testing.T) {
		fk, kc := newFakeKeycloak(t, other)
		g := Pinned(kc, oldID)
		if acc, err := g.Account(ctx, testUsername); err != nil || acc.Found {
			t.Fatalf("%+v, err %v", acc, err)
		}
		if disabled, err := g.IsDisabled(ctx, testUsername); err != nil || !disabled {
			t.Fatalf("disabled %v, err %v", disabled, err)
		}
		if grants, err := g.ClientGrants(ctx, testUsername); err != nil || len(grants) != 0 {
			t.Fatalf("grants %v, err %v", grants, err)
		}
		for name, call := range map[string]func() (Write, error){
			"disable": func() (Write, error) { return g.Disable(ctx, testUsername) },
			"logout":  func() (Write, error) { return g.Logout(ctx, testUsername) },
			"revoke":  func() (Write, error) { return g.RevokeClientGrant(ctx, testUsername, "agent") },
		} {
			if w, err := call(); err != nil || w.Sent() {
				t.Fatalf("%s: %+v, err %v", name, w, err)
			}
		}
		if _, err := g.Enable(ctx, testUsername); !errors.Is(err, ErrUserNotFound) {
			t.Fatalf("enable: err %v, want ErrUserNotFound", err)
		}
		if fk.disableCalls+fk.logoutCalls+fk.lookupCalls != 0 {
			t.Fatalf("%d writes, %d lookups by username", fk.disableCalls+fk.logoutCalls, fk.lookupCalls)
		}
	})

	t.Run("a failed lookup is an error, not a missing account", func(t *testing.T) {
		fk, kc := newFakeKeycloak(t, own(true))
		fk.lookupStatus = http.StatusBadGateway
		if _, err := Pinned(kc, oldID).IsDisabled(ctx, testUsername); err == nil {
			t.Fatal("no error")
		}
		if w, err := Pinned(kc, oldID).Disable(ctx, testUsername); err == nil || w.Sent() {
			t.Fatalf("%+v, err %v", w, err)
		}
	})

	t.Run("no id pins nothing, and neither does a gateway without accounts", func(t *testing.T) {
		fk, kc := newFakeKeycloak(t, other)
		if _, err := Pinned(kc, "").IsDisabled(ctx, testUsername); err != nil || fk.lookupCalls != 1 || fk.byIDCalls != 0 {
			t.Fatalf("%d lookups by username, %d by id, err %v", fk.lookupCalls, fk.byIDCalls, err)
		}
		if _, err := Pinned(NopGateway{}, "id").Disable(ctx, testUsername); err != nil {
			t.Fatal(err)
		}
	})
}

// What one read of an account says of an account that is there, renamed or gone, and of the account of a client.
func TestTheStateSaysWhetherTheAccountExists(t *testing.T) {
	ctx := context.Background()
	fk, kc := newFakeKeycloak(t, keycloakUser{ID: "there", Username: "renamed"}, keycloakUser{ID: "robot", Username: testUsername, Enabled: true, ServiceClient: "c-1"})
	for id, want := range map[string]State{"there": {Disabled: true, Username: "renamed"}, "robot": {Username: testUsername}, "gone": {Disabled: true, Gone: true}} {
		if st, err := Pinned(kc, id).AccountState(ctx, testUsername, false); err != nil || st != want {
			t.Errorf("%s: %+v, err %v, want %+v", id, st, err, want)
		}
	}
	if acc, err := kc.Account(ctx, testUsername); err != nil || !acc.Service || !acc.Enabled || acc.ID != "robot" {
		t.Errorf("the account of a client: %+v, err %v", acc, err)
	}
	fk.lookupStatus = http.StatusBadGateway
	if st, err := Pinned(kc, "gone").AccountState(ctx, testUsername, false); err == nil || st.Gone {
		t.Errorf("a failed read says %+v, err %v", st, err)
	}
}
