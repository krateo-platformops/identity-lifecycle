package idp

import (
	"context"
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
	t.Run("logout", func(t *testing.T) {
		_, kc := newFakeKeycloak(t, keycloakUser{ID: testUserID, Username: testUsername, Enabled: false})
		w, err := kc.Logout(ctx, testUsername)
		check(t, w, err, Write{Method: http.MethodPost, Status: http.StatusNoContent}, false)
	})
	t.Run("logout, refused", func(t *testing.T) {
		fk, kc := newFakeKeycloak(t, keycloakUser{ID: testUserID, Username: testUsername, Enabled: false})
		fk.logoutStatus = http.StatusBadGateway
		w, err := kc.Logout(ctx, testUsername)
		check(t, w, err, Write{Method: http.MethodPost, Status: http.StatusBadGateway}, true)
	})
}
