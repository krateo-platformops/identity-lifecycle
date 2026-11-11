package idp_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp/idptest"
)

// Every group gateway write reports what it sent, for its audit record: the method
// and the provider's answer when it reached the wire, the zero Write when it
// found its effect already there.
func TestWritesReportWhatWasSent(t *testing.T) {
	ctx := context.Background()
	check := func(t *testing.T, got idp.Write, err error, want idp.Write, wantErr bool) {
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

	t.Run("join", func(t *testing.T) {
		fk, kc := newGroupGateway(t)
		fk.AddUser(alice)
		fk.AddGroup(member, "")
		_, w, err := kc.Join(ctx, alice, member)
		check(t, w, err, idp.Write{Method: http.MethodPut, Status: http.StatusNoContent}, false)
	})
	t.Run("join, already a member", func(t *testing.T) {
		fk, kc := newGroupGateway(t)
		fk.SetMember(fk.AddUser(alice), fk.AddGroup(member, ""))
		_, w, err := kc.Join(ctx, alice, member)
		check(t, w, err, idp.Write{}, false)
	})
	t.Run("leave", func(t *testing.T) {
		fk, kc := newGroupGateway(t)
		fk.SetMember(fk.AddUser(alice), fk.AddGroup(member, ""))
		w, err := kc.Leave(ctx, alice, member)
		check(t, w, err, idp.Write{Method: http.MethodDelete, Status: http.StatusNoContent}, false)
	})
	t.Run("leave, 404 is done but reported", func(t *testing.T) {
		fk, kc := newGroupGateway(t)
		fk.AddUser(alice)
		fk.AddGroup(member, "")
		fk.Force(idptest.CallLeave, http.StatusNotFound)
		w, err := kc.Leave(ctx, alice, member)
		check(t, w, err, idp.Write{Method: http.MethodDelete, Status: http.StatusNotFound}, false)
	})
}
