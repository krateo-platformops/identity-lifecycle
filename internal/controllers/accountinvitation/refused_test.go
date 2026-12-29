package accountinvitation

import (
	"strings"
	"testing"
	"time"

	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"

	"github.com/krateo-platformops/identity-lifecycle/apis/accountinvitation/v1alpha1"
	provisioningv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/provisioning/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/authn"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/option"
	"github.com/krateo-platformops/identity-lifecycle/internal/naming"
)

// The invitation of these tests is for "ada".
var listsNamingAda = naming.Refused{Prefixes: []string{"ad"}}

func TestInvitationOfAListedName(t *testing.T) {
	w := newWorld(t, nil)
	w.opts.RefusedNames = listsNamingAda
	w.ends(v1alpha1.PhaseFailed, v1alpha1.ReasonInvalidUsername)
	if len(w.accounts) != 0 || len(w.mails) != 0 || len(w.gms()) != 0 {
		t.Fatalf("%d accounts, %d mails, %d memberships", len(w.accounts), len(w.mails), len(w.gms()))
	}
}

// An invitation still open when the lists are set, because something before the creation
// does not answer, is refused then and holds nothing.
func TestAnOpenInvitationOfAListedName(t *testing.T) {
	for _, down := range []string{"group", "lookup"} {
		t.Run(down, func(t *testing.T) {
			w := newWorld(t, nil)
			w.down[down] = true
			if _, err := w.pass(); err != nil {
				t.Fatal(err)
			}
			if len(w.accounts) != 0 || w.get().Status.Phase != v1alpha1.PhaseCreating {
				t.Fatalf("precondition: %d accounts, phase %q", len(w.accounts), w.get().Status.Phase)
			}
			delete(w.down, down)
			w.opts.RefusedNames = listsNamingAda
			w.until("refused", phase(v1alpha1.PhaseFailed))
			inv := w.get()
			if inv.GetCondition(commonv1.TypeReady).Reason != v1alpha1.ReasonInvalidUsername || len(inv.Finalizers) != 0 || len(w.accounts) != 0 || len(w.mails) != 0 {
				t.Fatalf("%+v, finalizers %v, %d accounts, %d mails", inv.Status, inv.Finalizers, len(w.accounts), len(w.mails))
			}
		})
	}
}

// Its creation was never answered when the lists are set: it is refused and keeps the hold,
// so that an account that appears late is closed when the invitation is withdrawn.
func TestAnUnansweredCreationOfAListedName(t *testing.T) {
	w := newWorld(t, nil)
	w.late = true
	w.ends(v1alpha1.PhaseCreating, v1alpha1.ReasonIdentityProviderUnavailable)
	w.late = false
	w.opts.RefusedNames = listsNamingAda
	w.until("refused", phase(v1alpha1.PhaseFailed))
	inv := w.get()
	if inv.GetCondition(commonv1.TypeReady).Reason != v1alpha1.ReasonInvalidUsername || len(inv.Finalizers) == 0 || len(w.accounts) != 0 || len(w.mails) != 0 {
		t.Fatalf("%+v, finalizers %v, %d accounts, %d mails", inv.Status, inv.Finalizers, len(w.accounts), len(w.mails))
	}
	w.delete()
	w.appear()
	late := w.named("ada")
	if late == nil || !late.enabled {
		t.Fatalf("precondition: the late account is there and open: %+v", late)
	}
	id := late.id
	w.until("gone", gone)
	if a := w.accounts[id]; (a != nil && a.enabled) || len(w.mails) != 0 {
		t.Fatalf("left open: %+v, %d mails", a, len(w.mails))
	}
}

// With an account the name is held: the lists set later change nothing.
func TestAListedNameWithAnInvitationsAccountIsKept(t *testing.T) {
	w := newWorld(t, nil)
	w.until("mailed", func(i *v1alpha1.AccountInvitation) bool { return i.Status.MailSentAt != nil })
	phase, mails, memberships := w.get().Status.Phase, len(w.mails), len(w.gms())
	w.opts.RefusedNames = listsNamingAda
	for range 3 {
		if _, err := w.pass(); err != nil {
			t.Fatal(err)
		}
	}
	if w.get().Status.Phase != phase || len(w.mails) != mails || len(w.gms()) != memberships {
		t.Fatalf("touched: phase %q, %d mails, %d memberships", w.get().Status.Phase, len(w.mails), len(w.gms()))
	}
	for _, a := range w.accounts {
		if !a.enabled || a.logouts != 0 {
			t.Fatalf("the account was touched: %+v", a)
		}
	}
}

// An account of this invitation whose id was not stored is found before the name is judged.
func TestAListedNameWithAnUnstoredAccountIsKept(t *testing.T) {
	w := newWorld(t, func(i *v1alpha1.AccountInvitation) { i.Finalizers = []string{v1alpha1.Finalizer} })
	a := w.add("ada", address, uid)
	w.opts.RefusedNames = listsNamingAda
	w.until("mailed", func(i *v1alpha1.AccountInvitation) bool { return i.Status.MailSentAt != nil })
	if len(w.accounts) != 1 || !a.enabled || w.get().Status.KeycloakUserID != a.id {
		t.Fatalf("%d accounts, enabled %v, id %q", len(w.accounts), a.enabled, w.get().Status.KeycloakUserID)
	}
}

func TestInvitationsTakeTheRequestsLists(t *testing.T) {
	s := settingsOf(&option.AccessRequestOptions{RefusedNames: listsNamingAda}, &option.AccountInvitationOptions{}, 0)
	if s.RefusedNames.UsernameRule("ada") != naming.RuleReserved {
		t.Fatalf("got %+v", s.RefusedNames)
	}
}

// Asked for again: a new account could not have the name, so the account is not touched.
func TestAListedNameIsNotReplaced(t *testing.T) {
	for _, reserved := range []bool{false, true} {
		w, old := sentAgain(t, reserved)
		w.opts.RefusedNames = listsNamingAda
		events := len(w.events)
		if _, err := w.pass(); err != nil {
			t.Fatal(err)
		}
		// Refused before it begins: nothing announces a replacement.
		said := strings.Join(w.events[events:], "\n")
		if !strings.Contains(said, "no new mail was sent") || strings.Contains(said, "the account is replaced by a new one") {
			t.Fatalf("reserved %v: events: %s", reserved, said)
		}
		st, a := w.get().Status, w.named("ada")
		if st.NotReplacedCause != provisioningv1alpha1.CauseNameUnavailable || st.Replacement != nil {
			t.Fatalf("reserved %v: %+v", reserved, st)
		}
		if a == nil || a.id != old.id || !a.enabled || a.logouts != 0 || len(w.mails) != 1 || len(w.gms()) != 2 || (w.reservedFor == a.id) != reserved {
			t.Fatalf("reserved %v: touched: %+v, %d mails, %d memberships", reserved, a, len(w.mails), len(w.gms()))
		}
	}
}

// The lists are set while a replacement is under way: nothing changed yet, it ends; its
// account disabled or deleted, it is finished.
func TestListsSetDuringAReplacement(t *testing.T) {
	t.Run("before the disable", func(t *testing.T) {
		w, old := sentAgain(t, false)
		w.down["disable"] = true
		_, _ = w.pass()
		if p := w.get().Status.Replacement; p == nil || p.DisabledAt != nil {
			t.Fatalf("precondition: recorded, not disabled: %+v", p)
		}
		delete(w.down, "disable")
		w.opts.RefusedNames = listsNamingAda
		w.now = w.now.Add(time.Minute)
		if _, err := w.pass(); err != nil {
			t.Fatal(err)
		}
		st, a := w.get().Status, w.named("ada")
		if st.Replacement != nil || st.NotReplacedCause != provisioningv1alpha1.CauseNameUnavailable || a.id != old.id || !a.enabled {
			t.Fatalf("got %+v, %+v", st, a)
		}
	})
	for name, reached := range map[string]func(*v1alpha1.AccountInvitation) bool{
		"after the disable": func(i *v1alpha1.AccountInvitation) bool {
			p := i.Status.Replacement
			return p != nil && p.DisabledAt != nil && !p.Removed
		},
		"after the delete": func(i *v1alpha1.AccountInvitation) bool {
			return i.Status.Replacement != nil && i.Status.Replacement.Removed && i.Status.KeycloakUserID == ""
		},
	} {
		t.Run(name, func(t *testing.T) {
			w, old := sentAgain(t, false)
			w.until(name, reached)
			w.opts.RefusedNames = listsNamingAda
			w.until("replaced", replaced)
			if a := w.named("ada"); len(w.accounts) != 1 || a.id == old.id || !a.enabled {
				t.Fatalf("%d accounts, %+v", len(w.accounts), a)
			}
		})
	}
}

// authn alone refuses the name, after the old account was deleted: the invitation fails with
// no new account and no mail. It only looks for an account of its own after that.
func TestAuthnRefusesTheNameAfterTheDelete(t *testing.T) {
	w, _ := sentAgain(t, false)
	w.until("removed", func(i *v1alpha1.AccountInvitation) bool {
		return i.Status.Replacement != nil && i.Status.Replacement.Removed && i.Status.KeycloakUserID == ""
	})
	w.unavailable = authn.ReasonReserved
	w.until("failed", phase(v1alpha1.PhaseFailed))
	got := w.get().GetCondition(commonv1.TypeReady)
	if got.Reason != v1alpha1.ReasonInvalidUsername || !strings.Contains(got.Message, "delete the invitation and create it again") {
		t.Fatalf("says %+v", got)
	}
	calls := len(w.calls)
	w.unavailable = ""
	for range 3 {
		w.now = w.now.Add(time.Hour)
		if _, err := w.pass(); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range w.calls[calls:] {
		if c != "search" {
			t.Fatalf("after it failed: %v", w.calls[calls:])
		}
	}
	if len(w.accounts) != 0 || len(w.mails) != 1 || w.get().Status.Phase != v1alpha1.PhaseFailed {
		t.Fatalf("%d accounts, %d mails, %q", len(w.accounts), len(w.mails), w.get().Status.Phase)
	}
}

// The name is free at the check and authn refuses to reserve it: the one new account is
// disabled, and no mail or membership follows.
func TestAuthnRefusesToReserveTheNameOfTheNewAccount(t *testing.T) {
	w, old := sentAgain(t, true)
	w.until("removed", func(i *v1alpha1.AccountInvitation) bool {
		return i.Status.Replacement != nil && i.Status.Replacement.Removed && i.Status.KeycloakUserID == ""
	})
	w.reserving = authn.Invalid
	w.until("failed", phase(v1alpha1.PhaseFailed))
	got := w.get().GetCondition(commonv1.TypeReady)
	if got.Reason != v1alpha1.ReasonInvalidUsername || !strings.Contains(got.Message, "the account is disabled") {
		t.Fatalf("says %+v", got)
	}
	a := w.named("ada")
	if len(w.accounts) != 1 || a == nil || a.id == old.id || a.enabled || len(w.mails) != 1 || len(w.gms()) != 0 {
		t.Fatalf("%d accounts, %+v, %d mails, %d memberships", len(w.accounts), a, len(w.mails), len(w.gms()))
	}
	calls := len(w.calls)
	w.reserving = ""
	for range 3 {
		w.now = w.now.Add(time.Hour)
		if _, err := w.pass(); err != nil {
			t.Fatal(err)
		}
	}
	if len(w.calls) != calls {
		t.Fatalf("after it failed: %v", w.calls[calls:])
	}
}
