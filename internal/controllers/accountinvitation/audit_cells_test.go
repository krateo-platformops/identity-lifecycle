package accountinvitation

import (
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/krateo-platformops/identity-lifecycle/apis/accountinvitation/v1alpha1"
	at "github.com/krateo-platformops/identity-lifecycle/internal/auditing/auditingtest"
	"github.com/krateo-platformops/identity-lifecycle/internal/provisioning"
)

// The records of a withdrawal's writes, each as a success, a refusal and a failure, checked with the schema's own check and for what the
// audit library counts as not allowed.

// withdraw mails an invitation, lets change set what answers then, and passes a few times after the deletion was asked for.
func withdraw(t *testing.T, change func(*world)) *at.Harness {
	t.Helper()
	w := newWorld(t, nil)
	w.until("mailed", phase(v1alpha1.PhaseMailSent))
	h := at.New(t, nil)
	w.audit = h.Emitter
	change(w)
	w.delete()
	for range 12 {
		if w.get() == nil {
			break
		}
		res, err := w.pass()
		w.memberships()
		if err != nil {
			res.RequeueAfter = time.Second
		}
		w.now = w.now.Add(res.RequeueAfter)
	}
	return h
}

func TestWithdrawalCellsPassTheAuditSchema(t *testing.T) {
	forbidden := kerrors.NewForbidden(schema.GroupResource{Resource: "groupmemberships"}, "o", errForbidden)
	down := func(kind string, refuses error) func(*world) {
		return func(w *world) { w.down[kind], w.refuses = true, refuses }
	}
	ok, no := audit.OutcomeSuccess, audit.OutcomeFailure
	for name, tc := range map[string]struct {
		change func(*world)
		want   []string
	}{
		"withdrawn": {func(*world) {}, []string{at.Cell(auditActionDisable, ok), at.Cell(auditActionLogout, ok), at.Cell(auditActionDelete, ok),
			at.Cell(provisioning.ActionMembershipWithdraw, ok)}},
		"disable refused":  {down("disable", errForbidden), []string{at.Cell(auditActionDisable, no)}},
		"disable failed":   {down("disable", nil), []string{at.Cell(auditActionDisable, no)}},
		"sign-out refused": {down("logout", errForbidden), []string{at.Cell(auditActionLogout, no)}},
		"sign-out failed":  {down("logout", nil), []string{at.Cell(auditActionLogout, no)}},
		"deletion refused": {down("delete user", errForbidden), []string{at.Cell(auditActionDelete, no)}},
		"deletion failed":  {down("delete user", nil), []string{at.Cell(auditActionDelete, no)}},
		"leave refused":    {down("k8s delete", forbidden), []string{at.Cell(provisioning.ActionMembershipWithdraw, no)}},
		"leave failed":     {down("k8s delete", nil), []string{at.Cell(provisioning.ActionMembershipWithdraw, no)}},
	} {
		t.Run(name, func(t *testing.T) { withdraw(t, tc.change).CheckRecorded(t, tc.want...) })
	}
}

// An account that is not deleted, because the person signed in, gets no record of a deletion: neither when the sign-in came before the
// withdrawal, nor when it came while the account was being disabled.
func TestAHeldBackInvitationDeletionWritesNoRecord(t *testing.T) {
	ok := audit.OutcomeSuccess
	for name, tc := range map[string]struct {
		change  func(*world)
		enabled bool
		want    []string
	}{
		"signed in before": {change: func(w *world) { w.signedIn = true }, enabled: true},
		"signed in meanwhile": {change: func(w *world) { w.onDisable = func() { w.signedIn = true } }, want: []string{
			at.Cell(auditActionDisable, ok), at.Cell(auditActionLogout, ok), at.Cell(provisioning.ActionMembershipWithdraw, ok)}},
	} {
		t.Run(name, func(t *testing.T) {
			var w *world
			h := withdraw(t, func(x *world) { w = x; tc.change(x) })
			if a := w.named("ada"); w.get() != nil || a == nil || a.enabled != tc.enabled {
				t.Fatalf("invitation %v, account %+v: want the invitation gone and the account kept, enabled %v", w.get(), a, tc.enabled)
			}
			if len(tc.want) > 0 {
				h.CheckRecorded(t, tc.want...)
			}
			for _, cell := range h.Cells() {
				if strings.HasPrefix(cell, auditActionDelete+" ") {
					t.Fatalf("a record of a deletion that is held back: %q", h.Cells())
				}
			}
		})
	}
}
