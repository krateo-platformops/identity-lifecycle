package accountinvitation

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"

	"github.com/krateo-platformops/identity-lifecycle/apis/accountinvitation/v1alpha1"
	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/authn"
	"github.com/krateo-platformops/identity-lifecycle/internal/provisioning"
)

// invite brings the invitation to an accepted mail; where the controller cannot tell what
// became of one, the administrator asks again.
func (w *world) invite() {
	w.t.Helper()
	asked := 0
	w.until("mailed", func(inv *v1alpha1.AccountInvitation) bool {
		if inv.GetCondition(commonv1.TypeReady).Reason == v1alpha1.ReasonMailOutcomeUnknown && asked == 0 {
			asked++
			w.resend("unanswered")
		}
		return inv.Status.Phase == v1alpha1.PhaseMailSent && inv.Status.Replacement == nil
	})
}

// resend asks for the mail again and confirms the new account.
func (w *world) resend(value string) {
	w.t.Helper()
	w.annotate(v1alpha1.AnnotationResend, value)
	w.annotate(v1alpha1.AnnotationResendConfirmed, value)
}

// sentAgain is an invitation whose mail was accepted an hour ago and is asked for again.
func sentAgain(t *testing.T, reserved bool) (*world, account) {
	t.Helper()
	w := newWorld(t, nil)
	w.opts.NamesReserved = reserved
	w.invite()
	old := *w.named("ada")
	w.now = w.now.Add(time.Hour)
	w.resend("1")
	return w, old
}

func replaced(inv *v1alpha1.AccountInvitation) bool {
	return inv.Status.Phase == v1alpha1.PhaseMailSent && inv.Status.Replacement == nil && inv.Status.LastResend == "1"
}

func TestSendAgainReplacesTheAccount(t *testing.T) {
	for _, reserved := range []bool{false, true} {
		t.Run(fmt.Sprintf("names reserved %v", reserved), func(t *testing.T) {
			w, old := sentAgain(t, reserved)
			w.until("replaced", replaced)
			a := w.named("ada")
			if len(w.accounts) != 1 || a.id == old.id || !a.enabled || a.mailed != 1 || len(w.mails) != 2 {
				t.Fatalf("%d accounts, %+v, %d mails", len(w.accounts), a, len(w.mails))
			}
			if d := w.deletedAt.Sub(w.disabledAt); d < provisioning.SignInSettle {
				t.Fatalf("deleted %s after it was disabled", d)
			}
			st := w.get().Status
			if st.KeycloakUserID != a.id || st.MailAttempt != nil || st.AutomaticReplacements != 0 || (w.reservedFor == a.id) != reserved {
				t.Fatalf("%+v, reserved for %q", st, w.reservedFor)
			}
			for _, gm := range w.gms() {
				if gm.Spec.ExpectedUserID != a.id {
					t.Fatalf("membership of another account: %s", gm.Spec.ExpectedUserID)
				}
			}
			if len(w.gms()) != 2 || len(a.joined) == 0 {
				t.Fatalf("%d memberships, joined %v", len(w.gms()), a.joined)
			}
			// One value, one replacement.
			w.now = w.now.Add(time.Hour)
			w.ends(v1alpha1.PhaseMailSent, commonv1.ReasonAvailable)
			if len(w.mails) != 2 || w.named("ada").id != a.id {
				t.Fatalf("done twice: %d mails", len(w.mails))
			}
		})
	}
}

func TestSendAgainWaits(t *testing.T) {
	w := newWorld(t, nil)
	w.invite()
	a := w.named("ada")
	first := w.mails[0]
	w.now = first.Add(10 * time.Second)
	w.resend("1")
	res, err := w.pass()
	if err != nil || !a.enabled || res.RequeueAfter != 50*time.Second {
		t.Fatalf("within a minute: %+v, again after %s (%v)", a, res.RequeueAfter, err)
	}
	// None while nobody can say whether the person signed in, and none afterwards.
	w.now = first.Add(time.Hour)
	w.down["check"] = true
	w.ends(v1alpha1.PhaseMailSent, commonv1.ReasonAvailable)
	if !a.enabled || len(w.mails) != 1 {
		t.Fatalf("decided without an answer: %+v", a)
	}
	delete(w.down, "check")
	w.signedIn = true
	w.ends(v1alpha1.PhaseSignedIn, commonv1.ReasonAvailable)
	w.ends(v1alpha1.PhaseSignedIn, commonv1.ReasonAvailable)
	if !a.enabled || a.logouts != 0 || len(w.mails) != 1 {
		t.Fatalf("touched after the first sign-in: %+v, %d mails", a, len(w.mails))
	}
}

func lifecycle(w *world) {
	ul := &userlifecyclev1alpha1.UserLifecycle{
		ObjectMeta: metav1.ObjectMeta{Name: "someone"},
		Spec:       userlifecyclev1alpha1.UserLifecycleSpec{Username: "Ada", State: "Active"},
	}
	if err := w.kube.Create(context.Background(), ul); err != nil {
		w.t.Fatal(err)
	}
}

func TestNotReplaced(t *testing.T) {
	for name, c := range map[string]struct {
		change func(*world)
		says   string
		cause  string
	}{
		"disabled by somebody":     {func(w *world) { w.named("ada").enabled = false }, "enable it there and set access.krateo.io/resend and", "Disabled"},
		"linked outside":           {func(w *world) { w.named("ada").links = []string{"upstream"} }, "outside identity provider", "Linked"},
		"without the mark":         {func(w *world) { w.named("ada").uids = nil }, "does not carry the mark", "NotMarked"},
		"renamed":                  {func(w *world) { w.named("ada").username = "ada.new" }, "was renamed", "Renamed"},
		"deleted":                  {func(w *world) { delete(w.accounts, w.named("ada").id) }, "does not exist any more", "Gone"},
		"named by a UserLifecycle": {lifecycle, "UserLifecycle someone names this username", "HasLifecycle"},
		"a group is gone":          {func(w *world) { delete(w.groups, "/team-b") }, "group /team-b does not exist", "GroupNotFound"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, nil)
			w.invite()
			id := w.named("ada").id
			c.change(w)
			var was account
			if a := w.accounts[id]; a != nil {
				was = *a
			}
			w.now = w.now.Add(time.Hour)
			w.resend("1")
			for range 3 {
				inv := w.ends(v1alpha1.PhaseMailSent, v1alpha1.ReasonNotReplaced)
				if got := inv.GetCondition(commonv1.TypeReady).Message; !strings.Contains(got, c.says) {
					t.Fatalf("says %q", got)
				}
				effect := "Replace"
				if c.cause == "Gone" {
					effect = "None"
				}
				if inv.Status.NotReplacedCause != c.cause || inv.Status.ResendEffect != effect {
					t.Fatalf("cause %q, resendEffect %q", inv.Status.NotReplacedCause, inv.Status.ResendEffect)
				}
				if inv.Status.LastResend != "1" || inv.Status.Replacement != nil || inv.Status.KeycloakUserID != id {
					t.Fatalf("%+v", inv.Status)
				}
				w.now = w.now.Add(time.Hour)
			}
			a := w.accounts[id]
			if a != nil && (a.enabled != was.enabled || a.logouts != 0) || len(w.mails) != 1 || len(w.gms()) != 2 {
				t.Fatalf("touched: %+v, %d mails, %d memberships", a, len(w.mails), len(w.gms()))
			}
		})
	}
}

// disabled reports a replacement that has disabled the account and not deleted it.
func disabled(inv *v1alpha1.AccountInvitation) bool {
	p := inv.Status.Replacement
	return p != nil && p.DisabledAt != nil && !p.Removed
}

func TestSignInDuringAReplacement(t *testing.T) {
	kept := func(t *testing.T, w *world, id string) {
		t.Helper()
		w.until("kept", phase(v1alpha1.PhaseSignedIn))
		inv := w.get()
		a := w.accounts[id]
		if a == nil || a.enabled || len(w.mails) != 1 || len(w.accounts) != 1 {
			t.Fatalf("want the account kept and disabled: %+v, %d mails", a, len(w.mails))
		}
		if got := inv.GetCondition(commonv1.TypeReady); got.Reason != v1alpha1.ReasonSignedInDuringReplacement || got.Status != metav1.ConditionFalse ||
			!strings.Contains(got.Message, "enable it at the identity provider") {
			t.Fatalf("says %+v", got)
		}
		w.memberships()
		if len(w.gms()) != 2 || len(inv.Finalizers) != 0 || inv.Status.Replacement != nil {
			t.Fatalf("%d memberships, %v, %+v", len(w.gms()), inv.Finalizers, inv.Status)
		}
		if !inv.Status.AccountDisabled || inv.Status.SignedInAt == nil || inv.Status.ResendEffect != "None" {
			t.Fatalf("%+v", inv.Status)
		}
		// It stands while the account is disabled, is never enabled from here, and goes once it is not.
		w.now = w.now.Add(time.Hour)
		if res, err := w.pass(); err != nil || res.RequeueAfter <= 0 || a.enabled || !w.get().Status.AccountDisabled {
			t.Fatalf("not looked at again: %+v, %v", res, err)
		}
		a.enabled = true
		w.now = w.now.Add(time.Hour)
		res, err := w.pass()
		if got := w.get().GetCondition(commonv1.TypeReady); err != nil || got.Status != metav1.ConditionTrue || w.get().Status.AccountDisabled || res.RequeueAfter != 0 {
			t.Fatalf("enabled again: %+v, %v", got, err)
		}
		reads := w.count("read")
		if _, err := w.pass(); err != nil || w.count("read") != reads {
			t.Fatal("still looked at")
		}
		a.enabled = false
	}
	t.Run("seen right after the account was disabled", func(t *testing.T) {
		w, old := sentAgain(t, false)
		w.onDisable = func() { w.signedIn = true }
		kept(t, w, old.id)
		if w.count("delete user") != 0 || w.count("k8s delete") != 0 {
			t.Fatal("deleted")
		}
	})
	for _, reserved := range []bool{false, true} {
		t.Run(fmt.Sprintf("seen right before the delete, names reserved %v", reserved), func(t *testing.T) {
			w, old := sentAgain(t, reserved)
			w.until("out of the groups", func(inv *v1alpha1.AccountInvitation) bool { return disabled(inv) && len(w.gms()) == 0 })
			w.now = w.now.Add(provisioning.SignInSettle)
			w.signedIn = true
			kept(t, w, old.id)
		})
	}
	t.Run("authn silent once the account is disabled", func(t *testing.T) {
		w, old := sentAgain(t, false)
		w.onDisable = func() { w.down["check"] = true }
		for range 8 {
			_, _ = w.pass()
			w.memberships()
			w.now = w.now.Add(time.Minute)
		}
		if a := w.accounts[old.id]; a == nil || a.enabled || w.count("delete user") != 0 || len(w.gms()) != 2 {
			t.Fatalf("decided without an answer: %+v, %d memberships", a, len(w.gms()))
		}
		delete(w.down, "check")
		w.until("replaced", replaced)
	})
}

func TestSignInSeenBeforeAnythingIsChanged(t *testing.T) {
	w, old := sentAgain(t, false)
	w.before = map[string]func(){"links": func() { w.signedIn = true }}
	w.until("signed in", phase(v1alpha1.PhaseSignedIn))
	if a := w.accounts[old.id]; a == nil || !a.enabled || a.logouts != 0 || len(w.mails) != 1 || w.get().Status.Replacement != nil {
		t.Fatalf("touched: %+v, %d mails", a, len(w.mails))
	}
}

func TestAccountGoneAfterASignInDuringAReplacement(t *testing.T) {
	w, old := sentAgain(t, false)
	w.onDisable = func() { w.signedIn = true }
	w.until("kept", phase(v1alpha1.PhaseSignedIn))
	delete(w.accounts, old.id)
	res, err := w.pass()
	got := w.get().GetCondition(commonv1.TypeReady)
	if err != nil || res.RequeueAfter != 0 || got.Reason != v1alpha1.ReasonSignedInDuringReplacement || got.Status != metav1.ConditionFalse ||
		!strings.Contains(got.Message, "does not exist any more") || w.get().Status.AccountDisabled {
		t.Fatalf("says %+v, %v", got, err)
	}
	reads := w.count("read")
	if _, err := w.pass(); err != nil || w.count("read") != reads {
		t.Fatal("still looked at")
	}
}

// Whatever a step of a replacement waits for, the reason says that the account is replaced,
// until the new account's mail is accepted. written() checks every write; here every step
// is made to wait in turn.
func TestReasonWhileReplacing(t *testing.T) {
	w, old := sentAgain(t, false)
	step := func(what string) {
		t.Helper()
		for range 3 {
			_, _ = w.pass()
			w.now = w.now.Add(time.Hour)
		}
		inv := w.get()
		if got := inv.GetCondition(commonv1.TypeReady); got.Reason != v1alpha1.ReasonReplacingAccount || inv.Status.Replacement == nil {
			t.Fatalf("%s: %s %q, %+v", what, got.Reason, got.Message, inv.Status.Replacement)
		}
	}
	w.onDisable = func() { w.down["check"] = true }
	step("authn silent after the disable")
	delete(w.down, "check")
	w.onDisable = nil
	step("the memberships still there")
	w.down["create"] = true
	w.until("removed", func(inv *v1alpha1.AccountInvitation) bool {
		return inv.Status.Replacement != nil && inv.Status.Replacement.Removed
	})
	step("the account cannot be made")
	delete(w.down, "create")
	w.until("made", func(inv *v1alpha1.AccountInvitation) bool { return inv.Status.KeycloakUserID != "" })
	step("the memberships not in effect")
	w.refuses, w.down["mail"] = errForbidden, true
	for range 4 {
		_, _ = w.pass()
		w.memberships()
		w.now = w.now.Add(time.Hour)
	}
	step("the mail refused")
	if w.accounts[old.id] != nil || len(w.mails) != 1 {
		t.Fatalf("%d mails", len(w.mails))
	}
	delete(w.down, "mail")
	w.until("replaced", replaced)
}

func TestResendEffect(t *testing.T) {
	w := newWorld(t, nil)
	w.refuses, w.down["mail"] = errForbidden, true
	w.until("failing", func(i *v1alpha1.AccountInvitation) bool { return i.Status.Failures > 1 })
	if got := w.get().Status.ResendEffect; got != "None" {
		t.Fatalf("a mail that did not go out is tried again for the same account: %q", got)
	}
	delete(w.down, "mail")
	w.invite()
	if got := w.get().Status.ResendEffect; got != "Replace" {
		t.Fatalf("after the mail: %q", got)
	}
	// An object without the field gets it at the first look.
	inv := w.get()
	inv.Status.ResendEffect = ""
	if err := w.kube.Status().Update(context.Background(), inv); err != nil {
		t.Fatal(err)
	}
	if _, err := w.pass(); err != nil || w.get().Status.ResendEffect != "Replace" {
		t.Fatalf("at the first look: %q, %v", w.get().Status.ResendEffect, err)
	}
	w.signedIn = true
	w.until("signed in", phase(v1alpha1.PhaseSignedIn))
	if got := w.get().Status.ResendEffect; got != "None" {
		t.Fatalf("signed in: %q", got)
	}
}

// A replacement takes a confirmation that carries the value of the request. Without it the
// request is answered, once, and nothing is changed.
func TestUnconfirmed(t *testing.T) {
	for name, confirmed := range map[string]string{"missing": "", "different": "2", "of an earlier request": "0"} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, nil)
			w.invite()
			old := w.named("ada")
			w.now = w.now.Add(time.Hour)
			if confirmed != "" {
				w.annotate(v1alpha1.AnnotationResendConfirmed, confirmed)
			}
			w.annotate(v1alpha1.AnnotationResend, "1")
			stands := func() {
				t.Helper()
				inv := w.ends(v1alpha1.PhaseMailSent, v1alpha1.ReasonNotReplaced)
				st := inv.Status
				if st.LastResend != "1" || st.NotReplacedCause != "NotConfirmed" || st.ResendEffect != "Replace" || st.Replacement != nil {
					t.Fatalf("%+v", st)
				}
				if !old.enabled || old.logouts != 0 || len(w.mails) != 1 || len(w.gms()) != 2 || w.named("ada").id != old.id {
					t.Fatalf("touched: %+v, %d mails", old, len(w.mails))
				}
			}
			stands()
			// A confirmation that comes later does not revive an answered request.
			w.annotate(v1alpha1.AnnotationResendConfirmed, "1")
			w.now = w.now.Add(time.Hour)
			stands()
			w.resend("3")
			w.until("replaced", func(inv *v1alpha1.AccountInvitation) bool {
				return inv.Status.LastResend == "3" && inv.Status.Replacement == nil && inv.Status.Phase == v1alpha1.PhaseMailSent
			})
			if w.named("ada").id == old.id || len(w.mails) != 2 || w.get().Status.NotReplacedCause != "" {
				t.Fatalf("%d mails, %+v", len(w.mails), w.get().Status)
			}
		})
	}
}

// A first sign-in ends the invitation well, whatever stood before.
func TestSignInWithNotReplacedStanding(t *testing.T) {
	w := newWorld(t, nil)
	w.invite()
	w.now = w.now.Add(time.Hour)
	w.annotate(v1alpha1.AnnotationResend, "1")
	w.ends(v1alpha1.PhaseMailSent, v1alpha1.ReasonNotReplaced)
	w.signedIn = true
	w.now = w.now.Add(time.Hour)
	inv := w.ends(v1alpha1.PhaseSignedIn, commonv1.ReasonAvailable)
	if got := inv.GetCondition(commonv1.TypeReady); got.Status != metav1.ConditionTrue || inv.Status.NotReplacedCause != "" || inv.Status.ResendEffect != "None" {
		t.Fatalf("%+v, %+v", got, inv.Status)
	}
}

// Where resendEffect is None, asking for the mail again changes no account and sends no
// second mail.
func TestSendAgainWhereNothingIsReplaced(t *testing.T) {
	t.Run("before the first mail: the first mail answers it", func(t *testing.T) {
		w := newWorld(t, nil)
		w.refuses, w.down["mail"] = errForbidden, true
		w.until("failing", func(i *v1alpha1.AccountInvitation) bool { return i.Status.Failures > 1 })
		id := w.named("ada").id
		w.resend("1")
		delete(w.down, "mail")
		w.until("mailed", phase(v1alpha1.PhaseMailSent))
		w.now = w.now.Add(time.Hour)
		w.ends(v1alpha1.PhaseMailSent, commonv1.ReasonAvailable)
		if w.get().Status.LastResend != "1" || len(w.mails) != 1 || w.named("ada").id != id {
			t.Fatalf("%d mails, %+v", len(w.mails), w.get().Status)
		}
	})
	t.Run("while a replacement runs: the new account's mail answers it", func(t *testing.T) {
		w, _ := sentAgain(t, false)
		w.until("disabled", disabled)
		w.resend("2")
		w.until("replaced", func(i *v1alpha1.AccountInvitation) bool {
			return i.Status.Replacement == nil && i.Status.Phase == v1alpha1.PhaseMailSent
		})
		a := w.named("ada")
		w.now = w.now.Add(time.Hour)
		w.ends(v1alpha1.PhaseMailSent, commonv1.ReasonAvailable)
		if w.get().Status.LastResend != "2" || len(w.mails) != 2 || w.named("ada").id != a.id {
			t.Fatalf("%d mails, %+v", len(w.mails), w.get().Status)
		}
	})
	t.Run("the account is gone: answered, nothing made", func(t *testing.T) {
		w := newWorld(t, nil)
		w.invite()
		delete(w.accounts, w.named("ada").id)
		w.now = w.now.Add(time.Hour)
		for _, v := range []string{"1", "2"} {
			w.resend(v)
			w.ends(v1alpha1.PhaseMailSent, v1alpha1.ReasonNotReplaced)
			if st := w.get().Status; st.LastResend != v || st.ResendEffect != "None" {
				t.Fatalf("%+v", st)
			}
		}
		if len(w.accounts) != 0 || len(w.mails) != 1 {
			t.Fatalf("%d accounts, %d mails", len(w.accounts), len(w.mails))
		}
	})
	t.Run("signed in: left unanswered", func(t *testing.T) {
		w := newWorld(t, nil)
		w.invite()
		a := w.named("ada")
		w.signedIn = true
		w.until("signed in", phase(v1alpha1.PhaseSignedIn))
		w.now = w.now.Add(time.Hour)
		w.resend("1")
		w.ends(v1alpha1.PhaseSignedIn, commonv1.ReasonAvailable)
		if st := w.get().Status; st.LastResend != "" || !a.enabled || len(w.mails) != 1 {
			t.Fatalf("%+v", st)
		}
	})
	t.Run("failed: left unanswered", func(t *testing.T) {
		w := newWorld(t, nil)
		delete(w.groups, "/team-b")
		w.until("failed", phase(v1alpha1.PhaseFailed))
		w.resend("1")
		w.ends(v1alpha1.PhaseFailed, v1alpha1.ReasonGroupNotFound)
		if st := w.get().Status; st.LastResend != "" || st.ResendEffect != "None" || len(w.mails) != 0 || len(w.accounts) != 0 {
			t.Fatalf("%+v", st)
		}
	})
}

// An object finished before the update gets resendEffect at the first look.
func TestFinishedObjectsGetResendEffect(t *testing.T) {
	for _, p := range []string{v1alpha1.PhaseSignedIn, v1alpha1.PhaseFailed} {
		w := newWorld(t, nil)
		if p == v1alpha1.PhaseSignedIn {
			w.invite()
			w.signedIn = true
		} else {
			delete(w.groups, "/team-b")
		}
		w.until("finished", phase(p))
		inv := w.get()
		inv.Status.ResendEffect = ""
		if err := w.kube.Status().Update(context.Background(), inv); err != nil {
			t.Fatal(err)
		}
		if _, err := w.pass(); err != nil || w.get().Status.ResendEffect != "None" {
			t.Fatalf("%s: %q, %v", p, w.get().Status.ResendEffect, err)
		}
	}
}

// A sign-in that shows only between the look after the disable and the delete is seen by the
// last look.
func TestSignInSeenByTheLastLook(t *testing.T) {
	w, old := sentAgain(t, false)
	w.until("out of the groups", func(inv *v1alpha1.AccountInvitation) bool { return disabled(inv) && len(w.gms()) == 0 })
	w.now = w.now.Add(provisioning.SignInSettle)
	looks := 0
	var look func()
	look = func() {
		if looks++; looks == 2 {
			w.signedIn = true
			return
		}
		w.before["check"] = look
	}
	w.before = map[string]func(){"check": look}
	if _, err := w.pass(); err != nil {
		t.Fatal(err)
	}
	if w.accounts[old.id] == nil || w.get().Status.Phase != v1alpha1.PhaseSignedIn {
		t.Fatalf("deleted after %d looks: %+v", looks, w.get().Status)
	}
}

func TestDeleteNotBeforeTheSignInCouldShow(t *testing.T) {
	w, old := sentAgain(t, false)
	w.until("out of the groups", func(inv *v1alpha1.AccountInvitation) bool { return disabled(inv) && len(w.gms()) == 0 })
	w.now = w.disabledAt.Add(provisioning.SignInSettle - time.Second)
	res, err := w.pass()
	if err != nil || w.accounts[old.id] == nil || res.RequeueAfter != time.Second {
		t.Fatalf("too early: %v, again after %s", err, res.RequeueAfter)
	}
}

func TestLifecycleDuringAReplacement(t *testing.T) {
	w, old := sentAgain(t, false)
	w.until("disabled", disabled)
	lifecycle(w)
	w.until("stopped", func(inv *v1alpha1.AccountInvitation) bool {
		return inv.GetCondition(commonv1.TypeReady).Reason == v1alpha1.ReasonNotReplaced
	})
	if !w.get().Status.AccountDisabled {
		t.Fatal("does not say that the account is disabled")
	}
	if got := w.get().GetCondition(commonv1.TypeReady).Message; !strings.Contains(got, "disabled by this replacement") || w.accounts[old.id] == nil {
		t.Fatalf("says %q", got)
	}
}

func TestServerErrorOnTheMail(t *testing.T) {
	broken := func() *world {
		w := newWorld(t, nil)
		w.breaks, w.down["mail"] = true, true
		return w
	}
	t.Run("heals by itself, each time with a new account", func(t *testing.T) {
		w := broken()
		w.until("replaced twice", func(inv *v1alpha1.AccountInvitation) bool { return inv.Status.AutomaticReplacements == 2 })
		delete(w.down, "mail")
		w.until("mailed", func(inv *v1alpha1.AccountInvitation) bool { return inv.Status.Phase == v1alpha1.PhaseMailSent })
		if len(w.accounts) != 1 || w.named("ada").mailed != 1 || w.made < 3 {
			t.Fatalf("%d accounts, %d made", len(w.accounts), w.made)
		}
	})
	t.Run("waits longer each time, and stops after five", func(t *testing.T) {
		w := broken()
		var began []time.Time
		n := int32(0)
		for range 400 {
			res, err := w.pass()
			w.memberships()
			if err != nil {
				t.Fatal(err)
			}
			if st := w.get().Status; st.AutomaticReplacements != n {
				n = st.AutomaticReplacements
				began = append(began, w.now)
			}
			w.now = w.now.Add(res.RequeueAfter)
		}
		inv := w.get()
		if n != provisioning.MaxAutomaticReplacements || w.made != provisioning.MaxAutomaticReplacements+1 || w.count("mail") != w.made {
			t.Fatalf("%d replacements, %d accounts made, %d mail requests", n, w.made, w.count("mail"))
		}
		for i := 1; i < len(began); i++ {
			if d, want := began[i].Sub(began[i-1]), provisioning.ReplaceBackoff(int32(i)); d < want {
				t.Fatalf("replacement %d after %s, want at least %s", i+1, d, want)
			}
		}
		if got := inv.GetCondition(commonv1.TypeReady); got.Reason != v1alpha1.ReasonMailFailed || !strings.Contains(got.Message, "after 5 new accounts") {
			t.Fatalf("says %+v", got)
		}
		delete(w.down, "mail")
		w.resend("1")
		w.until("mailed", func(inv *v1alpha1.AccountInvitation) bool { return inv.Status.Phase == v1alpha1.PhaseMailSent })
		if got := w.get().Status.AutomaticReplacements; got != provisioning.MaxAutomaticReplacements || w.named("ada").mailed != 1 {
			t.Fatalf("%d", got)
		}
	})
}

func TestMailWithoutAnAnswer(t *testing.T) {
	w := newWorld(t, nil)
	w.before = map[string]func(){"mail": func() { w.trip, w.after = len(w.calls), true }}
	w.until("sent without an answer", func(*v1alpha1.AccountInvitation) bool { return len(w.mails) == 1 })
	id := w.named("ada").id
	for range 3 {
		w.now = w.now.Add(time.Hour)
		w.ends(v1alpha1.PhaseCreating, v1alpha1.ReasonMailOutcomeUnknown)
	}
	if w.count("mail") != 1 || w.accounts[id] == nil || !w.accounts[id].enabled {
		t.Fatalf("acted by itself: %d mail requests", w.count("mail"))
	}
	w.resend("1")
	w.until("mailed", replaced)
	if a := w.named("ada"); a.id == id || a.mailed != 1 || len(w.mails) != 2 || len(w.accounts) != 1 {
		t.Fatalf("%+v, %d mails", a, len(w.mails))
	}
}

// A failed mail with no record of the attempt says nothing about what became of it.
func TestFailedMailWithoutARecord(t *testing.T) {
	w := newWorld(t, nil)
	w.refuses, w.down["mail"] = errForbidden, true
	w.until("failed", func(inv *v1alpha1.AccountInvitation) bool {
		return inv.GetCondition(commonv1.TypeReady).Reason == v1alpha1.ReasonMailFailed
	})
	inv := w.get()
	inv.Status.MailAttempt = nil
	if err := w.kube.Status().Update(context.Background(), inv); err != nil {
		t.Fatal(err)
	}
	delete(w.down, "mail")
	w.now = w.now.Add(time.Hour)
	w.ends(v1alpha1.PhaseCreating, v1alpha1.ReasonMailOutcomeUnknown)
	if len(w.mails) != 0 || w.count("mail") != 1 {
		t.Fatalf("%d mail requests", w.count("mail"))
	}
}

func TestNameTakenDuringAReplacement(t *testing.T) {
	w, old := sentAgain(t, false)
	w.until("disabled", disabled)
	w.before = map[string]func(){"create": func() { w.add("ada", "other@example.com") }}
	w.until("failed", phase(v1alpha1.PhaseFailed))
	got := w.get().GetCondition(commonv1.TypeReady)
	if got.Reason != v1alpha1.ReasonUsernameTaken || !strings.Contains(got.Message, "has no account any more: delete the invitation") {
		t.Fatalf("says %+v", got)
	}
	if w.accounts[old.id] != nil || len(w.mails) != 1 {
		t.Fatalf("%d mails", len(w.mails))
	}
	w.delete()
	w.until("gone", gone)
	if a := w.named("ada"); a == nil || !a.enabled || len(w.gms()) != 0 {
		t.Fatalf("the stranger's account was touched: %+v", a)
	}
}

func TestDeletedDuringAReplacement(t *testing.T) {
	w, _ := sentAgain(t, true)
	w.until("disabled", disabled)
	w.delete()
	w.until("gone", gone)
	if len(w.accounts) != 0 || len(w.gms()) != 0 || w.reservedFor != "" {
		t.Fatalf("left: %d accounts, %d memberships, reserved for %q", len(w.accounts), len(w.gms()), w.reservedFor)
	}
}

// Every request of a replacement fails once, before or after its effect: there is never a
// second mail for one account, and it ends with one account that has its mail.
func TestReplacementStoppedAtEveryStep(t *testing.T) {
	for _, reserved := range []bool{false, true} {
		calm, _ := sentAgain(t, reserved)
		from := len(calm.calls)
		calm.until("replaced", replaced)
		to := len(calm.calls)
		if to < from+15 {
			t.Fatalf("%d requests: %v", to-from, calm.calls[from:])
		}
		for _, after := range []bool{false, true} {
			for n := from + 1; n <= to; n++ {
				t.Run(fmt.Sprintf("%s %d, after its effect: %v, names reserved: %v", calm.calls[n-1], n-from, after, reserved), func(t *testing.T) {
					w, old := sentAgain(t, reserved)
					w.trip, w.after = n, after
					asked := false
					w.until("replaced", func(inv *v1alpha1.AccountInvitation) bool {
						// Where the controller cannot tell what became of a mail, ask again.
						if inv.GetCondition(commonv1.TypeReady).Reason == v1alpha1.ReasonMailOutcomeUnknown && !asked {
							asked = true
							w.resend("unanswered")
						}
						return inv.Status.Phase == v1alpha1.PhaseMailSent && inv.Status.Replacement == nil && inv.Status.KeycloakUserID != old.id
					})
					a := w.named("ada")
					if len(w.accounts) != 1 || a == nil || a.id == old.id || !a.enabled || a.mailed != 1 || len(w.gms()) != 2 || (w.reservedFor == a.id) != reserved {
						t.Fatalf("%d accounts, %+v, %d memberships, reserved for %q, %+v", len(w.accounts), a, len(w.gms()), w.reservedFor, w.get().Status)
					}
				})
			}
		}
	}
}

// somebodyElse makes authn answer that the name is claimed, and not by this account.
func somebodyElse(w *world) { w.unavailable = authn.ReasonNameClaimed }

func notKnown(t *testing.T, w *world) {
	t.Helper()
	got := w.get().GetCondition(commonv1.TypeReady)
	if got.Message != provisioning.NotKnownMessage {
		t.Fatalf("says %+v", got)
	}
}

// Nothing is disabled or deleted unless authn's answer shows that the person has not
// signed in.
func TestNotKnownWhetherSignedIn(t *testing.T) {
	untouched := func(t *testing.T, w *world, old account) {
		t.Helper()
		a := w.accounts[old.id]
		if a == nil || !a.enabled || a.logouts != 0 || len(w.mails) != 1 || len(w.gms()) != 2 {
			t.Fatalf("touched: %+v, %d mails, %d memberships", a, len(w.mails), len(w.gms()))
		}
	}
	for _, reserved := range []bool{false, true} {
		t.Run(fmt.Sprintf("another identity holds the name, names reserved %v", reserved), func(t *testing.T) {
			w, old := sentAgain(t, reserved)
			somebodyElse(w)
			w.reservedFor = ""
			w.until("stopped", stopped)
			untouched(t, w, old)
			if st := w.get().Status; st.NotReplacedCause != "NameUnavailable" || st.Replacement != nil || st.LastResend != "1" || st.AccountDisabled {
				t.Fatalf("%+v", st)
			}
			w.unavailable = ""
			w.now = w.now.Add(time.Hour)
			w.resend("2")
			w.until("mailed", func(i *v1alpha1.AccountInvitation) bool {
				return i.Status.LastResend == "2" && i.Status.Replacement == nil && i.Status.Phase == v1alpha1.PhaseMailSent
			})
		})
		t.Run(fmt.Sprintf("claimed, and authn does not say by whom, names reserved %v", reserved), func(t *testing.T) {
			w, old := sentAgain(t, reserved)
			somebodyElse(w)
			w.reservedFor, w.unsaid = "", true
			for range 3 {
				w.ends(v1alpha1.PhaseMailSent, commonv1.ReasonAvailable)
				w.now = w.now.Add(time.Hour)
			}
			notKnown(t, w)
			untouched(t, w, old)
			if st := w.get().Status; st.Replacement != nil || st.LastResend == "1" {
				t.Fatalf("%+v", st)
			}
			w.unavailable = ""
			w.until("replaced", replaced)
		})
	}
	t.Run("authn does not answer", func(t *testing.T) {
		w, old := sentAgain(t, false)
		w.down["check"] = true
		w.ends(v1alpha1.PhaseMailSent, commonv1.ReasonAvailable)
		notKnown(t, w)
		untouched(t, w, old)
	})
	t.Run("after the account is disabled", func(t *testing.T) {
		w, old := sentAgain(t, false)
		w.onDisable = func() { somebodyElse(w) }
		for range 6 {
			if _, err := w.pass(); err != nil {
				t.Fatal(err)
			}
			w.now = w.now.Add(time.Hour)
		}
		if st := w.get().Status; w.accounts[old.id] == nil || len(w.gms()) != 2 || st.NotReplacedCause != "NameUnavailable" || !st.AccountDisabled {
			t.Fatalf("%d memberships, %+v", len(w.gms()), st)
		}
	})
	t.Run("right before the delete", func(t *testing.T) {
		w, old := sentAgain(t, false)
		w.until("out of the groups", func(inv *v1alpha1.AccountInvitation) bool { return disabled(inv) && len(w.gms()) == 0 })
		w.now = w.now.Add(provisioning.SignInSettle)
		looks := 0
		var look func()
		look = func() {
			// The last look before the delete; an authn that does not say by whom.
			if looks++; looks == 2 {
				somebodyElse(w)
				w.unsaid = true
				return
			}
			w.before["check"] = look
		}
		w.before = map[string]func(){"check": look}
		_, _ = w.pass()
		if w.accounts[old.id] == nil {
			t.Fatalf("deleted after %d looks: %+v", looks, w.get().Status)
		}
		// Not known is not an answer about the name: the replacement goes on waiting.
		if st := w.get().Status; st.NotReplacedCause != "" || st.Replacement == nil {
			t.Fatalf("stopped on an answer that shows nothing: %+v", st)
		}
	})
}

// reason is the notReplacedCause once the replacement has stopped.
func stopped(inv *v1alpha1.AccountInvitation) bool {
	return inv.GetCondition(commonv1.TypeReady).Reason == v1alpha1.ReasonNotReplaced
}

// Nothing is deleted unless a new account could have the name.
func TestNameUnavailable(t *testing.T) {
	said := func(t *testing.T, w *world, part string) *v1alpha1.AccountInvitation {
		t.Helper()
		inv := w.get()
		got := inv.GetCondition(commonv1.TypeReady)
		if got.Reason != v1alpha1.ReasonNotReplaced || inv.Status.NotReplacedCause != "NameUnavailable" || !strings.Contains(got.Message, part) {
			t.Fatalf("says %+v, cause %q", got, inv.Status.NotReplacedCause)
		}
		return inv
	}
	for name, c := range map[string]struct {
		reason, part string
		reserved     bool
	}{
		"bound":                        {authn.ReasonNameBound, "RoleBinding or ClusterRoleBinding", false},
		"provisioned":                  {authn.ReasonNameProvisioned, "is provisioned", false},
		"bound, the name not reserved": {authn.ReasonNameBound, "RoleBinding or ClusterRoleBinding", true},
	} {
		t.Run(name+" before anything is changed", func(t *testing.T) {
			w, old := sentAgain(t, c.reserved)
			w.reservedFor, w.unavailable = "", c.reason
			w.until("stopped", stopped)
			inv := said(t, w, c.part)
			if a := w.accounts[old.id]; a == nil || !a.enabled || a.logouts != 0 || len(w.gms()) != 2 || inv.Status.AccountDisabled || strings.Contains(inv.GetCondition(commonv1.TypeReady).Message, "enable") {
				t.Fatalf("touched: %+v, %+v", a, inv.Status)
			}
			w.unavailable = ""
			w.now = w.now.Add(time.Hour)
			w.resend("2")
			w.until("mailed", func(i *v1alpha1.AccountInvitation) bool {
				return i.Status.Phase == v1alpha1.PhaseMailSent && i.Status.LastResend == "2" && i.Status.Replacement == nil
			})
			if w.accounts[old.id] != nil || len(w.mails) != 2 {
				t.Fatalf("%d mails", len(w.mails))
			}
		})
	}
	t.Run("a reason not known", func(t *testing.T) {
		w, old := sentAgain(t, false)
		w.unavailable = "name_something_new"
		w.until("stopped", stopped)
		said(t, w, `reason "name_something_new"`)
		if a := w.accounts[old.id]; a == nil || !a.enabled {
			t.Fatal("touched")
		}
	})
	t.Run("no answer", func(t *testing.T) {
		w, old := sentAgain(t, false)
		w.nameDown = true
		w.ends(v1alpha1.PhaseMailSent, commonv1.ReasonAvailable)
		if got := w.get().GetCondition(commonv1.TypeReady).Message; got != provisioning.NameNotKnownMessage {
			t.Fatalf("says %q", got)
		}
		if a := w.accounts[old.id]; a == nil || !a.enabled {
			t.Fatal("touched")
		}
		w.nameDown = false
		w.until("replaced", replaced)
	})
	t.Run("no answer right before the delete", func(t *testing.T) {
		w, old := sentAgain(t, false)
		w.until("disabled", disabled)
		w.nameDown = true
		for range 4 {
			w.now = w.now.Add(time.Hour)
			if _, err := w.pass(); err != nil {
				t.Fatal(err)
			}
		}
		if got := w.get().GetCondition(commonv1.TypeReady).Message; w.accounts[old.id] == nil || !strings.Contains(got, provisioning.NameNotKnownMessage) {
			t.Fatalf("says %q", got)
		}
		w.nameDown = false
		w.until("replaced", replaced)
	})
	for name, reserved := range map[string]bool{"reserved": true, "not reserved": false} {
		t.Run("bound after the account is disabled, "+name, func(t *testing.T) {
			w, old := sentAgain(t, reserved)
			w.onDisable = func() { w.unavailable = authn.ReasonNameBound }
			w.until("stopped", stopped)
			inv := said(t, w, "enable the account")
			a := w.accounts[old.id]
			if a == nil || a.enabled || !inv.Status.AccountDisabled || inv.Status.Replacement != nil || inv.Status.UsernameReservedAt != nil && reserved || w.reservedFor != "" || len(w.mails) != 1 {
				t.Fatalf("%+v, reserved for %q, %+v", a, w.reservedFor, inv.Status)
			}
			if got := strings.Contains(inv.GetCondition(commonv1.TypeReady).Message, "not reserved"); got != reserved {
				t.Fatalf("says %q", inv.GetCondition(commonv1.TypeReady).Message)
			}
			// Enabling alone: the field goes, the message still says what is missing, and no reservation is made.
			w.onDisable, w.unavailable = nil, ""
			a.enabled = true
			w.now = w.now.Add(time.Hour)
			inv = w.ends(v1alpha1.PhaseMailSent, v1alpha1.ReasonNotReplaced)
			if inv.Status.AccountDisabled || inv.Status.UsernameReservedAt != nil && reserved || w.reservedFor != "" || inv.Status.NotReplacedCause != "NameUnavailable" {
				t.Fatalf("%+v, reserved for %q", inv.Status, w.reservedFor)
			}
			if got := inv.GetCondition(commonv1.TypeReady).Message; strings.Contains(got, "its name is not reserved until the new account has it") != reserved {
				t.Fatalf("says %q", got)
			}
			// Enabled: the memberships are asked for again, so a sign-in finds the groups.
			if len(w.gms()) != 2 {
				t.Fatalf("%d memberships", len(w.gms()))
			}
			// Asked again: a new account, with a reservation where names are reserved.
			w.resend("2")
			w.until("mailed", func(i *v1alpha1.AccountInvitation) bool {
				return i.Status.LastResend == "2" && i.Status.Replacement == nil && i.Status.Phase == v1alpha1.PhaseMailSent
			})
			now := w.named("ada")
			if now.id == old.id || w.accounts[old.id] != nil || (w.reservedFor == now.id) != reserved || (w.get().Status.UsernameReservedAt != nil) != reserved {
				t.Fatalf("reserved for %q, %+v", w.reservedFor, w.get().Status)
			}
		})
	}
	t.Run("the released reservation still shows for a moment", func(t *testing.T) {
		w, _ := sentAgain(t, true)
		w.stale = 2
		w.until("replaced", replaced)
	})
	t.Run("the name stays claimed after the release", func(t *testing.T) {
		w, old := sentAgain(t, true)
		w.stale = 1000
		w.until("stopped", stopped)
		said(t, w, "another identity holds the name")
		if w.accounts[old.id] == nil || w.nameChecks < 4 {
			t.Fatalf("%d checks", w.nameChecks)
		}
	})
}

// status.accountDisabled says that a replacement disabled the account and it has not been
// seen enabled since.
func TestAccountDisabledAfterAReplacementStopped(t *testing.T) {
	t.Run("by a UserLifecycle, then the account is gone", func(t *testing.T) {
		w, old := sentAgain(t, false)
		w.until("disabled", disabled)
		lifecycle(w)
		w.until("stopped", stopped)
		if !w.get().Status.AccountDisabled {
			t.Fatalf("%+v", w.get().Status)
		}
		delete(w.accounts, old.id)
		if _, err := w.pass(); err != nil || w.get().Status.AccountDisabled {
			t.Fatalf("%+v, %v", w.get().Status, err)
		}
	})
	t.Run("somebody else disabled it", func(t *testing.T) {
		w := newWorld(t, nil)
		w.invite()
		w.named("ada").enabled = false
		w.now = w.now.Add(time.Hour)
		w.resend("1")
		w.until("stopped", stopped)
		if st := w.get().Status; st.NotReplacedCause != "Disabled" || st.AccountDisabled {
			t.Fatalf("%+v", st)
		}
	})
}

// A count of attempts at the mail step, without a record of one, is what a controller leaves
// that stopped between storing the attempt and the answer to it.
func TestAttemptCountedWithoutARecord(t *testing.T) {
	w := newWorld(t, nil)
	w.refuses, w.down["mail"] = errForbidden, true
	w.until("failing", func(i *v1alpha1.AccountInvitation) bool { return i.Status.Failures > 1 })
	inv := w.get()
	inv.Status.MailAttempt = nil
	inv.SetConditions(commonv1.Condition{Type: commonv1.TypeReady, Status: metav1.ConditionFalse, Reason: commonv1.ReasonCreating, LastTransitionTime: metav1.NewTime(w.now)})
	if err := w.kube.Status().Update(context.Background(), inv); err != nil {
		t.Fatal(err)
	}
	delete(w.down, "mail")
	asked := w.count("mail")
	w.now = w.now.Add(time.Hour)
	w.ends(v1alpha1.PhaseCreating, v1alpha1.ReasonMailOutcomeUnknown)
	if w.count("mail") != asked {
		t.Fatal("mailed again")
	}
}

func TestAccountGoneAndNamedDuringAReplacement(t *testing.T) {
	w, old := sentAgain(t, false)
	w.until("disabled", disabled)
	delete(w.accounts, old.id)
	lifecycle(w)
	w.until("stopped", func(inv *v1alpha1.AccountInvitation) bool {
		return inv.GetCondition(commonv1.TypeReady).Reason == v1alpha1.ReasonNotReplaced
	})
	inv := w.get()
	got := inv.GetCondition(commonv1.TypeReady).Message
	if !strings.Contains(got, "does not exist any more") || strings.Contains(got, "stays so") || inv.Status.NotReplacedCause != "Gone" || inv.Status.ResendEffect != "None" {
		t.Fatalf("says %q, %q %q", got, inv.Status.NotReplacedCause, inv.Status.ResendEffect)
	}
}

// A step before the mail that failed leaves no count behind: the mail goes out.
func TestFailedStepsAreNoMailAttempts(t *testing.T) {
	w := newWorld(t, nil)
	w.opts.NamesReserved = true
	w.down["reserve"] = true
	w.until("failing", func(i *v1alpha1.AccountInvitation) bool { return i.Status.Failures > 1 })
	delete(w.down, "reserve")
	w.invite()
	if len(w.mails) != 1 {
		t.Fatalf("%d mails", len(w.mails))
	}
}

// With everything answering, the new mail is out within a minute of being asked for, and
// every step asks for the next one itself.
func TestReplacementDoesNotWaitForThePoll(t *testing.T) {
	w, _ := sentAgain(t, false)
	start, longest := w.now, time.Duration(0)
	for range 100 {
		res, err := w.pass()
		w.memberships()
		if err != nil {
			t.Fatal(err)
		}
		if inv := w.get(); replaced(inv) {
			if took := w.now.Sub(start); took > time.Minute || longest > provisioning.SignInSettle {
				t.Fatalf("took %s, longest wait %s", took, longest)
			}
			return
		}
		longest = max(longest, res.RequeueAfter)
		w.now = w.now.Add(max(res.RequeueAfter, time.Second))
	}
	t.Fatal("not replaced")
}

// Enabled by hand and signed in without anybody asking again: the groups are there.
func TestEnabledByHandAndSignedIn(t *testing.T) {
	w, old := sentAgain(t, false)
	w.onDisable = func() { w.unavailable = authn.ReasonNameBound }
	w.until("stopped", stopped)
	if len(w.gms()) != 0 {
		t.Fatalf("%d memberships left", len(w.gms()))
	}
	w.onDisable, w.unavailable = nil, ""
	w.accounts[old.id].enabled, w.accounts[old.id].joined = true, nil
	w.signedIn = true
	w.until("signed in", phase(v1alpha1.PhaseSignedIn))
	w.memberships()
	if len(w.gms()) != 2 || len(w.accounts[old.id].joined) < 2 {
		t.Fatalf("%d memberships, joined %v", len(w.gms()), w.accounts[old.id].joined)
	}
}

// The account is disabled and the time of that was never stored: an obstacle found then
// still leaves the invitation saying that it is disabled.
func TestObstacleBeforeTheDisablingIsStored(t *testing.T) {
	w, old := sentAgain(t, false)
	w.down["logout"] = true
	if _, err := w.pass(); err == nil {
		t.Fatal("the logout did not fail")
	}
	if p := w.get().Status.Replacement; p == nil || p.DisabledAt != nil || w.accounts[old.id].enabled {
		t.Fatalf("%+v", w.get().Status)
	}
	delete(w.down, "logout")
	ul := &userlifecyclev1alpha1.UserLifecycle{
		ObjectMeta: metav1.ObjectMeta{Name: "someone"},
		Spec:       userlifecyclev1alpha1.UserLifecycleSpec{Username: "ada", State: "Active"},
	}
	if err := w.kube.Create(context.Background(), ul); err != nil {
		t.Fatal(err)
	}
	w.until("stopped", stopped)
	inv := w.get()
	if !inv.Status.AccountDisabled || !strings.Contains(inv.GetCondition(commonv1.TypeReady).Message, "disabled by this replacement") {
		t.Fatalf("%+v", inv.Status)
	}
	// Enabled by hand while a UserLifecycle names the user, its memberships gone: nobody is
	// put back into a group.
	for _, gm := range w.gms() {
		if err := w.kube.Delete(context.Background(), gm); err != nil {
			t.Fatal(err)
		}
	}
	w.memberships()
	w.accounts[old.id].enabled = true
	w.now = w.now.Add(time.Hour)
	if _, err := w.pass(); err != nil {
		t.Fatal(err)
	}
	got := w.get().GetCondition(commonv1.TypeReady).Message
	if w.get().Status.AccountDisabled || len(w.gms()) != 0 || !strings.Contains(got, "not asked for again: a UserLifecycle names this user") || strings.Contains(got, "stays so") {
		t.Fatalf("%d memberships, %+v: %q", len(w.gms()), w.get().Status, got)
	}
}

// No mail was accepted yet, the automatic replacement stops late: nothing is made again for
// the disabled account, and what is said of it stands.
func TestNotReplacedBeforeAnyMail(t *testing.T) {
	for _, reserved := range []bool{false, true} {
		t.Run(fmt.Sprintf("names reserved %v", reserved), func(t *testing.T) {
			w := newWorld(t, nil)
			w.opts.NamesReserved = reserved
			w.breaks, w.down["mail"] = true, true
			w.onDisable = func() { w.unavailable = authn.ReasonNameBound }
			w.until("stopped", stopped)
			w.onDisable, w.unavailable = nil, ""
			reserves := w.count("reserve")
			for range 3 {
				w.now = w.now.Add(time.Hour)
				if _, err := w.pass(); err != nil {
					t.Fatal(err)
				}
				w.memberships()
			}
			inv := w.get()
			if inv.Status.NotReplacedCause != "NameUnavailable" || inv.GetCondition(commonv1.TypeReady).Reason != v1alpha1.ReasonNotReplaced ||
				!inv.Status.AccountDisabled || len(w.gms()) != 0 || w.count("reserve") != reserves || w.reservedFor != "" {
				t.Fatalf("%d memberships, %d reserves after %d, %+v: %+v", len(w.gms()), w.count("reserve"), reserves, inv.Status, inv.GetCondition(commonv1.TypeReady))
			}
		})
	}
}

// The name is released, and somebody else has it before the account is deleted. With the
// status written after the release, and with a process that stopped before writing it.
func TestReleasedNameTakenBySomebodyElse(t *testing.T) {
	for _, written := range []bool{true, false} {
		t.Run(fmt.Sprintf("release written %v", written), func(t *testing.T) { releasedAndTaken(t, written) })
	}
}

func releasedAndTaken(t *testing.T, written bool) {
	w, old := sentAgain(t, true)
	w.before = map[string]func(){"release": func() { w.nameDown = true }}
	for range 6 {
		res, err := w.pass()
		w.memberships()
		if err != nil {
			t.Fatal(err)
		}
		w.now = w.now.Add(max(res.RequeueAfter, time.Second))
	}
	if w.reservedFor != "" || w.accounts[old.id] == nil || w.get().Status.UsernameReservedAt != nil {
		t.Fatalf("not released and waiting: %+v", w.get().Status)
	}
	if !written {
		inv := w.get()
		inv.Status.UsernameReservedAt = &metav1.Time{Time: w.now}
		if err := w.kube.Status().Update(context.Background(), inv); err != nil {
			t.Fatal(err)
		}
	}
	w.nameDown = false
	somebodyElse(w)
	w.until("stopped", stopped)
	inv := w.get()
	if inv.Status.NotReplacedCause != "NameUnavailable" || !inv.Status.AccountDisabled || w.accounts[old.id] == nil ||
		!strings.Contains(inv.GetCondition(commonv1.TypeReady).Message, "another identity holds the name") {
		t.Fatalf("%+v: %+v", inv.Status, inv.GetCondition(commonv1.TypeReady))
	}
}

// The account is deleted by hand during a replacement, after the person had signed in, where
// names are not reserved: only the question about the sign-in shows it. While its memberships
// are on their way out, the next look is soon.
func TestAccountGoneAfterASignIn(t *testing.T) {
	w := newWorld(t, nil)
	w.holdGroups = true
	w.invite()
	old := *w.named("ada")
	w.now = w.now.Add(time.Hour)
	w.resend("1")
	if _, err := w.pass(); err != nil {
		t.Fatal(err)
	}
	if !disabled(w.get()) || len(w.gms()) == 0 {
		t.Fatalf("not waiting for the memberships: %+v", w.get().Status)
	}
	delete(w.accounts, old.id)
	w.signedIn = true
	res, err := w.pass()
	if err != nil {
		t.Fatal(err)
	}
	if res.RequeueAfter > replacePoll {
		t.Fatalf("next look after %s", res.RequeueAfter)
	}
	w.memberships()
	w.until("stopped", stopped)
	if st := w.get().Status; st.NotReplacedCause != "Gone" || len(w.accounts) != 0 {
		t.Fatalf("%d accounts, %+v", len(w.accounts), st)
	}
}

// The name was reserved for the invitation while names were reserved; asked again after that was switched off, the text claims no
// other holder.
func TestSendAgainAfterReservingWasSwitchedOff(t *testing.T) {
	w := newWorld(t, nil)
	w.opts.NamesReserved = true
	w.invite()
	old := *w.named("ada")
	w.opts.NamesReserved = false
	w.reservedFor = old.id
	w.now = w.now.Add(time.Hour)
	w.resend("1")
	w.until("stopped", stopped)
	if a := w.accounts[old.id]; a == nil || !a.enabled {
		t.Fatalf("the account was touched: %+v", a)
	}
	inv := w.get()
	msg := inv.GetCondition(commonv1.TypeReady).Message
	if inv.Status.NotReplacedCause != "NameUnavailable" || !strings.Contains(msg, "reserved for this invitation while reserving names was switched on") ||
		strings.Contains(msg, "another identity holds") {
		t.Fatalf("%+v: %q", inv.Status, msg)
	}
}
