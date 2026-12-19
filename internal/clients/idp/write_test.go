package idp_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
)

// Every group write reports what it sent, for its audit record: the method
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
		uid := fk.AddUser(alice)
		fk.AddGroup(member, "")
		w, err := kc.JoinUserID(ctx, uid, member)
		check(t, w, err, idp.Write{Method: http.MethodPut, Status: http.StatusNoContent}, false)
	})
	t.Run("join, already a member", func(t *testing.T) {
		fk, kc := newGroupGateway(t)
		uid := fk.AddUser(alice)
		fk.SetMember(uid, fk.AddGroup(member, ""))
		w, err := kc.JoinUserID(ctx, uid, member)
		check(t, w, err, idp.Write{}, false)
	})
}
