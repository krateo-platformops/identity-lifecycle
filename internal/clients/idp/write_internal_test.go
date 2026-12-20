package idp

import (
	"context"
	"errors"
	"net/http"
	"testing"
)

// Every user gateway write reports what it sent, for its audit record: the method
// and the provider's answer when it reached the wire, the zero Write when it
// found its effect already there.
func TestUserWritesReportWhatWasSent(t *testing.T) {
	ctx := context.Background()
	check := func(t *testing.T, got Write, err error, want Write, wantErr bool) {
		t.Helper()
		if (err != nil) != wantErr {
			t.Fatalf("err = %v, want error %v", err, wantErr)
		}
		if got != want {
			t.Fatalf("Write = %+v, want %+v", got, want)
		}
		if got.Sent() != (want.Method != "") {
			t.Fatalf("Sent() = %v", got.Sent())
		}
	}

	t.Run("disable", func(t *testing.T) {
		_, kc := newFakeKeycloak(t, keycloakUser{ID: testUserID, Username: testUsername, Enabled: true})
		w, err := kc.Disable(ctx, testUsername)
		check(t, w, err, Write{Method: http.MethodPut, Status: http.StatusNoContent}, false)
	})
	t.Run("disable, already disabled", func(t *testing.T) {
		_, kc := newFakeKeycloak(t, keycloakUser{ID: testUserID, Username: testUsername, Enabled: false})
		w, err := kc.Disable(ctx, testUsername)
		check(t, w, err, Write{}, false)
	})
	t.Run("disable, refused", func(t *testing.T) {
		fk, kc := newFakeKeycloak(t, keycloakUser{ID: testUserID, Username: testUsername, Enabled: true})
		fk.disableStatus = http.StatusConflict
		w, err := kc.Disable(ctx, testUsername)
		check(t, w, err, Write{Method: http.MethodPut, Status: http.StatusConflict}, true)
	})
	t.Run("disable, no token: nothing sent", func(t *testing.T) {
		fk, kc := newFakeKeycloak(t, keycloakUser{ID: testUserID, Username: testUsername, Enabled: true})
		fk.tokenStatus = http.StatusUnauthorized
		w, err := kc.Disable(ctx, testUsername)
		check(t, w, err, Write{}, true)
	})
	t.Run("enable", func(t *testing.T) {
		_, kc := newFakeKeycloak(t, keycloakUser{ID: testUserID, Username: testUsername, Enabled: false})
		w, err := kc.Enable(ctx, testUsername)
		check(t, w, err, Write{Method: http.MethodPut, Status: http.StatusNoContent}, false)
	})
	t.Run("enable, already enabled", func(t *testing.T) {
		_, kc := newFakeKeycloak(t, keycloakUser{ID: testUserID, Username: testUsername, Enabled: true})
		w, err := kc.Enable(ctx, testUsername)
		check(t, w, err, Write{}, false)
	})
	t.Run("enable, no such user: ErrUserNotFound, nothing sent", func(t *testing.T) {
		_, kc := newFakeKeycloak(t)
		w, err := kc.Enable(ctx, testUsername)
		check(t, w, err, Write{}, true)
		if !errors.Is(err, ErrUserNotFound) {
			t.Fatalf("err = %v, want ErrUserNotFound", err)
		}
	})
	t.Run("enable, refused", func(t *testing.T) {
		fk, kc := newFakeKeycloak(t, keycloakUser{ID: testUserID, Username: testUsername, Enabled: false})
		fk.disableStatus = http.StatusConflict
		w, err := kc.Enable(ctx, testUsername)
		check(t, w, err, Write{Method: http.MethodPut, Status: http.StatusConflict}, true)
	})
	t.Run("logout", func(t *testing.T) {
		_, kc := newFakeKeycloak(t, keycloakUser{ID: testUserID, Username: testUsername, Enabled: false})
		w, err := kc.Logout(ctx, testUsername)
		check(t, w, err, Write{Method: http.MethodPost, Status: http.StatusNoContent}, false)
	})
	// IL1: "no account" is only a lookup that succeeded and found no user.
	// A lookup that fails (here a 500) is an error, never "no sessions".
	t.Run("logout, lookup fails: an error, nothing sent", func(t *testing.T) {
		fk, kc := newFakeKeycloak(t, keycloakUser{ID: testUserID, Username: testUsername, Enabled: false})
		fk.lookupStatus = http.StatusInternalServerError
		w, err := kc.Logout(ctx, testUsername)
		check(t, w, err, Write{}, true)
	})
	t.Run("logout, no such user: no error, nothing sent", func(t *testing.T) {
		_, kc := newFakeKeycloak(t)
		w, err := kc.Logout(ctx, testUsername)
		check(t, w, err, Write{}, false)
	})
	t.Run("logout, refused", func(t *testing.T) {
		fk, kc := newFakeKeycloak(t, keycloakUser{ID: testUserID, Username: testUsername, Enabled: false})
		fk.logoutStatus = http.StatusBadGateway
		w, err := kc.Logout(ctx, testUsername)
		check(t, w, err, Write{Method: http.MethodPost, Status: http.StatusBadGateway}, true)
	})
}

// IL5: a request that cannot be built was never sent, so its Write is zero:
// no method to record.
func TestUnbuildableRequestReportsNothingSent(t *testing.T) {
	_, kc := newFakeKeycloak(t, keycloakUser{ID: testUserID, Username: testUsername, Enabled: true})
	w, err := kc.do(context.Background(), "tok", "BAD METHOD", "http://example.invalid/")
	if err == nil {
		t.Fatal("an invalid method built a request")
	}
	if w.Sent() || w != (Write{}) {
		t.Fatalf("Write = %+v for a request that was never built", w)
	}
}
