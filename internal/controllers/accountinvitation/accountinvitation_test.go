package accountinvitation

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/krateo-platformops/identity-lifecycle/apis/accountinvitation/v1alpha1"
	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/authn"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
)

// The whole way: account, groups, mail, first sign-in, and a deletion that changes nothing.
func TestInvite(t *testing.T) {
	w := newWorld(t, nil)
	w.until("mailed", phase(v1alpha1.PhaseMailSent))
	a := w.named("ada")
	if a == nil || a.email != address || len(a.uids) != 1 || a.uids[0] != uid {
		t.Fatalf("the account: %+v", a)
	}
	inv := w.get()
	if inv.Status.KeycloakUserID != a.id || inv.Status.InvitedBy != "grace" || len(w.mails) != 1 || len(w.gms()) != 2 {
		t.Fatalf("got %+v, %d mails, %d memberships", inv.Status, len(w.mails), len(w.gms()))
	}
	for range 3 {
		if _, err := w.pass(); err != nil {
			t.Fatal(err)
		}
	}
	if len(w.mails) != 1 {
		t.Fatalf("%d mails while waiting for the sign-in", len(w.mails))
	}

	w.signedIn = true
	inv = w.ends(v1alpha1.PhaseSignedIn, commonv1.ReasonAvailable)
	if len(inv.Finalizers) != 0 || inv.Status.SignedInAt == nil {
		t.Fatalf("after the first sign-in: %+v %+v", inv.Finalizers, inv.Status)
	}
	for _, gm := range w.gms() {
		if len(gm.OwnerReferences) != 0 {
			t.Fatal("a membership hangs on the invitation")
		}
	}
	before := len(w.calls)
	w.delete()
	if _, err := w.pass(); err != nil || w.get() != nil {
		t.Fatalf("a finished invitation is not simply gone: %v", err)
	}
	if len(w.calls) != before || !a.enabled || a.logouts != 0 || len(w.gms()) != 2 {
		t.Fatalf("deleting a finished invitation did something: %v", w.calls[before:])
	}
}

// Without the stamp of a person nobody is asked anything.
func TestNotAttributed(t *testing.T) {
	for name, stamp := range map[string]string{"no stamp": "", "a ServiceAccount": "system:serviceaccount:a:b"} {
		w := newWorld(t, func(i *v1alpha1.AccountInvitation) { i.Annotations[v1alpha1.AnnotationInvitedBy] = stamp })
		w.ends(v1alpha1.PhaseFailed, v1alpha1.ReasonNotAttributed)
		if len(w.calls) != 1 || w.calls[0] != "k8s status" {
			t.Errorf("%s: want one status write and nothing else, got %v", name, w.calls)
		}
	}
}

func TestRefusals(t *testing.T) {
	for _, c := range []struct {
		name   string
		world  func(*world)
		invite func(*v1alpha1.AccountInvitation)
		want   commonv1.ConditionReason
	}{
		{"somebody else has the username", func(w *world) { w.add("ada", "other@example.com") }, nil, v1alpha1.ReasonUsernameTaken},
		{"somebody else's, with another invitation's UID", func(w *world) { w.add("ada", "other@example.com", "uid-other") }, nil, v1alpha1.ReasonUsernameTaken},
		{"the address is used", func(w *world) { w.add("eve", address) }, nil, v1alpha1.ReasonEmailAlreadyUsed},
		{"authn holds the name", func(w *world) { w.unavailable = authn.ReasonNameBound }, nil, v1alpha1.ReasonUsernameTaken},
		{"authn reserves the name", func(w *world) { w.unavailable = authn.ReasonReserved }, nil, v1alpha1.ReasonInvalidUsername},
		{"a group does not exist", func(w *world) { delete(w.groups, "/team-b") }, nil, v1alpha1.ReasonGroupNotFound},
		{"a group that is not allowed", nil, func(i *v1alpha1.AccountInvitation) { i.Spec.Groups = []string{"/team-c"} }, v1alpha1.ReasonGroupNotAllowed},
		{"a protected group below an allowed one", nil, func(i *v1alpha1.AccountInvitation) { i.Spec.Groups = []string{"/team-a/admins"} }, v1alpha1.ReasonGroupNotAllowed},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t, c.invite)
			if c.world != nil {
				c.world(w)
			}
			had := len(w.accounts)
			inv := w.ends(v1alpha1.PhaseFailed, c.want)
			if len(w.accounts) != had || len(w.mails) != 0 || len(w.gms()) != 0 {
				t.Fatalf("%d accounts, %d mails, %d memberships", len(w.accounts), len(w.mails), len(w.gms()))
			}
			for _, a := range w.accounts {
				if !a.enabled || a.logouts != 0 {
					t.Fatalf("a stranger's account was touched: %+v", a)
				}
			}
			// It stays so by itself, and can be replaced at once.
			calls := len(w.calls)
			if _, err := w.pass(); err != nil || len(w.calls) != calls {
				t.Fatalf("a failed invitation goes on: %v %v", w.calls[calls:], err)
			}
			if len(inv.Finalizers) != 0 {
				t.Fatal("a finalizer is left")
			}
			w.delete()
			if w.get() != nil {
				t.Fatal("not gone at once")
			}
		})
	}
}

// What does not answer is asked again at a stored time, by nobody before it, and doubling.
func TestRetries(t *testing.T) {
	for _, c := range []struct {
		name, down string
		want       commonv1.ConditionReason
	}{
		{"groups", "group", v1alpha1.ReasonIdentityProviderUnavailable},
		{"username", "lookup", v1alpha1.ReasonIdentityProviderUnavailable},
		{"create", "create", v1alpha1.ReasonIdentityProviderUnavailable},
		{"authn", "check", v1alpha1.ReasonNameCheckUnavailable},
		{"mail", "mail", v1alpha1.ReasonMailFailed},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t, nil)
			w.down[c.down] = true
			if c.down == "mail" {
				w.refuses = errForbidden // refused: the same account may be mailed again
			}
			w.until("failing", func(i *v1alpha1.AccountInvitation) bool {
				return i.GetCondition(commonv1.TypeReady).Reason == c.want
			})
			since := w.get().GetCondition(commonv1.TypeReady).LastTransitionTime
			start, tried := w.now, w.count(c.down)
			for n, delay := range []time.Duration{30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 15 * time.Minute, 15 * time.Minute} {
				next := w.get().Status.NextAttemptAt
				if next == nil {
					t.Fatalf("attempt %d: no next attempt", n+1)
				}
				if n == 0 { // until moved the clock to it already
					start = next.Add(-delay)
				}
				if got := next.Sub(start); got != delay {
					t.Fatalf("attempt %d: the next one after %s, want %s", n+1, got, delay)
				}
				w.now = next.Add(-time.Second)
				w.annotate("wakes", fmt.Sprint(n))
				if _, err := w.pass(); err != nil || w.count(c.down) != tried {
					t.Fatalf("attempt %d: tried before its time (%v)", n+1, err)
				}
				w.now = next.Time
				start = w.now
				w.ends(v1alpha1.PhaseCreating, c.want)
				if tried++; w.count(c.down) != tried {
					t.Fatalf("attempt %d: %d requests, want %d", n+1, w.count(c.down), tried)
				}
			}
			if at := w.get().GetCondition(commonv1.TypeReady).LastTransitionTime; !at.Equal(&since) {
				t.Errorf("LastTransitionTime moved without a change of status: %s, %s", since, at)
			}
			delete(w.down, c.down)
			w.refuses = nil
			w.until("mailed", phase(v1alpha1.PhaseMailSent))
			if len(w.mails) != 1 || len(w.accounts) != 1 || w.get().Status.Failures != 0 {
				t.Fatalf("after recovery: %d mails, %d accounts, %+v", len(w.mails), len(w.accounts), w.get().Status)
			}
		})
	}
}

// A group that goes away after the account was created: waited for, not failed.
func TestGroupVanishes(t *testing.T) {
	w := newWorld(t, nil)
	w.until("created", func(i *v1alpha1.AccountInvitation) bool { return i.Status.KeycloakUserID != "" })
	delete(w.groups, "/team-b")
	w.memberships()
	w.now = w.now.Add(time.Minute)
	if inv := w.ends(v1alpha1.PhaseCreating, v1alpha1.ReasonGroupNotFound); inv.Status.NextAttemptAt == nil || len(w.mails) != 0 {
		t.Fatalf("got %+v, %d mails", inv.Status, len(w.mails))
	}
	w.groups["/team-b"] = true
	w.until("mailed", phase(v1alpha1.PhaseMailSent))
}

// The settings change while the invitation is on its way: the account does not stay open.
func TestGroupNoLongerAllowed(t *testing.T) {
	w := newWorld(t, nil)
	w.until("created", func(i *v1alpha1.AccountInvitation) bool { return i.Status.KeycloakUserID != "" })
	w.opts.Rules.Allowed = []string{"/team-a"}
	w.now = w.now.Add(time.Minute)
	w.down["disable"] = true
	w.ends(v1alpha1.PhaseCreating, v1alpha1.ReasonIdentityProviderUnavailable)
	delete(w.down, "disable")
	w.now = w.now.Add(time.Minute)
	inv := w.ends(v1alpha1.PhaseFailed, v1alpha1.ReasonGroupNotAllowed)
	if a := w.named("ada"); a.enabled || a.logouts != 1 || len(w.mails) != 0 || len(inv.Finalizers) != 1 {
		t.Fatalf("got %+v, %d mails, %v", a, len(w.mails), inv.Finalizers)
	}
	w.delete()
	w.until("withdrawn", gone)
	if len(w.gms()) != 0 {
		t.Fatal("memberships are left")
	}
}

// The settings change while the person has the mail but has not signed in: the rules hold
// until the first sign-in.
func TestGroupNarrowedAfterTheMail(t *testing.T) {
	mailed := func(t *testing.T) (*world, *account) {
		w := newWorld(t, nil)
		w.until("mailed", phase(v1alpha1.PhaseMailSent))
		w.now = w.now.Add(time.Hour)
		return w, w.named("ada")
	}
	narrow := map[string]func(*world){
		"not allowed any more": func(w *world) { w.opts.Rules.Allowed = []string{"/team-a"} },
		"protected now":        func(w *world) { w.opts.Rules.Protected = []string{"team-b"} },
	}
	for name, change := range narrow {
		for _, resend := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, asked for the mail again %v", name, resend), func(t *testing.T) {
				w, a := mailed(t)
				change(w)
				if resend {
					w.resend("1")
				}
				inv := w.ends(v1alpha1.PhaseFailed, v1alpha1.ReasonGroupNotAllowed)
				if a.enabled || a.logouts != 1 || len(w.mails) != 1 || len(inv.Finalizers) != 1 {
					t.Fatalf("got %+v, %d mails, %v", a, len(w.mails), inv.Finalizers)
				}
				if got := inv.GetCondition(commonv1.TypeReady).Message; got != "group /team-b is not allowed any more; the account is disabled" {
					t.Fatalf("says %q", got)
				}
				w.delete()
				w.until("withdrawn", gone)
				if len(w.accounts) != 0 || len(w.gms()) != 0 {
					t.Fatalf("left: %d accounts, %d memberships", len(w.accounts), len(w.gms()))
				}
			})
		}
	}
	narrowed := narrow["not allowed any more"]
	t.Run("signed in and only then narrowed", func(t *testing.T) {
		w, a := mailed(t)
		w.signedIn = true
		narrowed(w) // the controller has not seen the sign-in yet
		w.ends(v1alpha1.PhaseSignedIn, commonv1.ReasonAvailable)
		w.ends(v1alpha1.PhaseSignedIn, commonv1.ReasonAvailable)
		if !a.enabled || a.logouts != 0 || len(w.gms()) != 2 {
			t.Fatalf("touched: %+v, %d memberships", a, len(w.gms()))
		}
	})
	t.Run("renamed and at work under the new name", func(t *testing.T) {
		w, a := mailed(t)
		a.username = "ada.new"
		w.signedIn, w.signedInAs = true, "ada.new"
		narrowed(w)
		w.ends(v1alpha1.PhaseSignedIn, commonv1.ReasonAvailable)
		if !a.enabled || a.logouts != 0 {
			t.Fatalf("touched: %+v", a)
		}
	})
	t.Run("renamed, and a stranger has the name", func(t *testing.T) {
		w, a := mailed(t)
		a.username = "ada.new"
		stranger := w.add("ada", "other@example.com")
		narrowed(w)
		w.ends(v1alpha1.PhaseFailed, v1alpha1.ReasonGroupNotAllowed)
		if a.enabled || !stranger.enabled || stranger.logouts != 0 {
			t.Fatalf("ours %+v, the stranger's %+v", a, stranger)
		}
	})
	t.Run("authn is silent", func(t *testing.T) {
		w, a := mailed(t)
		narrowed(w)
		w.resend("1")
		w.down["check"] = true
		w.ends(v1alpha1.PhaseMailSent, commonv1.ReasonAvailable)
		if !a.enabled || a.logouts != 0 || len(w.mails) != 1 {
			t.Fatalf("decided without an answer: %+v, %d mails", a, len(w.mails))
		}
		delete(w.down, "check")
		w.ends(v1alpha1.PhaseFailed, v1alpha1.ReasonGroupNotAllowed)
	})
	// authn answers for the invitation's name, and no more when it is asked for the present one.
	t.Run("authn falls silent between the two questions", func(t *testing.T) {
		w, a := mailed(t)
		a.username = "ada.new"
		w.signedIn, w.signedInAs = true, "ada.new"
		narrowed(w)
		w.before = map[string]func(){"search": func() { w.down["check"] = true }}
		w.ends(v1alpha1.PhaseMailSent, commonv1.ReasonAvailable)
		if !a.enabled || a.logouts != 0 {
			t.Fatalf("somebody at work was locked out: %+v", a)
		}
		delete(w.down, "check")
		w.ends(v1alpha1.PhaseSignedIn, commonv1.ReasonAvailable)
	})
	t.Run("authn is silent and the account is gone", func(t *testing.T) {
		w, a := mailed(t)
		delete(w.accounts, a.id)
		narrowed(w)
		w.down["check"] = true
		w.ends(v1alpha1.PhaseMailSent, commonv1.ReasonAvailable)
		delete(w.down, "check")
		inv := w.ends(v1alpha1.PhaseFailed, v1alpha1.ReasonGroupNotAllowed)
		if got := inv.GetCondition(commonv1.TypeReady).Message; got != "group /team-b is not allowed any more; the account no longer exists" {
			t.Fatalf("says %q", got)
		}
		w.delete()
		w.until("withdrawn", gone)
		if len(w.gms()) != 0 {
			t.Fatalf("left: %d memberships", len(w.gms()))
		}
	})
	t.Run("the identity provider is silent", func(t *testing.T) {
		for _, kind := range []string{"search", "disable", "logout"} {
			w, a := mailed(t)
			narrowed(w)
			w.resend("1")
			w.down[kind] = true
			for range 2 {
				if _, err := w.pass(); err == nil {
					t.Fatalf("%s: want it tried again", kind)
				}
			}
			got := w.get().GetCondition(commonv1.TypeReady)
			if w.get().Status.Phase != v1alpha1.PhaseMailSent || got.Reason != v1alpha1.ReasonIdentityProviderUnavailable || len(w.mails) != 1 {
				t.Fatalf("%s: %s/%s, %d mails", kind, w.get().Status.Phase, got.Reason, len(w.mails))
			}
			delete(w.down, kind)
			w.ends(v1alpha1.PhaseFailed, v1alpha1.ReasonGroupNotAllowed)
			if a.enabled || a.logouts != 1 {
				t.Fatalf("%s: left open: %+v", kind, a)
			}
		}
	})
}

// The identity provider sent the mail, but its answer was lost: the status knows of no mail,
// and the person has the link all the same.
func TestGroupNarrowedAfterALostMailAnswer(t *testing.T) {
	lost := func(t *testing.T, signedIn bool) (*world, *account) {
		w := newWorld(t, nil)
		w.before = map[string]func(){"mail": func() { w.trip, w.after = len(w.calls), true }}
		w.until("sent without an answer", func(*v1alpha1.AccountInvitation) bool { return len(w.mails) == 1 })
		st := w.get().Status
		if st.Phase != v1alpha1.PhaseCreating || st.MailSentAt != nil || st.MailAttempt == nil || st.MailAttempt.Outcome != "" {
			t.Fatalf("the answer was not lost: %+v", st)
		}
		w.signedIn = signedIn
		w.opts.Rules.Allowed = []string{"/team-a"}
		w.now = w.now.Add(time.Minute)
		return w, w.named("ada")
	}
	untouched := func(t *testing.T, w *world, a *account) {
		t.Helper()
		if !a.enabled || a.logouts != 0 || len(w.mails) != 1 {
			t.Fatalf("touched: %+v, %d mails", a, len(w.mails))
		}
	}
	for _, name := range []string{"ada", "ada.new"} {
		t.Run("signed in as "+name, func(t *testing.T) {
			w, a := lost(t, true)
			a.username, w.signedInAs = name, name
			inv := w.ends(v1alpha1.PhaseSignedIn, commonv1.ReasonAvailable)
			untouched(t, w, a)
			if len(inv.Finalizers) != 0 || inv.Status.SignedInAt == nil || inv.Status.Failures != 0 || inv.Status.NextAttemptAt != nil || len(w.gms()) != 2 {
				t.Fatalf("not finished: %v, %+v, %d memberships", inv.Finalizers, inv.Status, len(w.gms()))
			}
		})
	}
	t.Run("signed in, and authn is silent", func(t *testing.T) {
		w, a := lost(t, true)
		w.down["check"] = true
		inv := w.ends(v1alpha1.PhaseCreating, v1alpha1.ReasonNameCheckUnavailable)
		untouched(t, w, a)
		if n := inv.Status.NextAttemptAt; n == nil || !n.After(w.now) {
			t.Fatalf("no next attempt: %v", n)
		}
		delete(w.down, "check")
		w.now = inv.Status.NextAttemptAt.Time
		w.ends(v1alpha1.PhaseSignedIn, commonv1.ReasonAvailable)
		untouched(t, w, a)
	})
	t.Run("not signed in", func(t *testing.T) {
		w, a := lost(t, false)
		w.ends(v1alpha1.PhaseFailed, v1alpha1.ReasonGroupNotAllowed)
		if a.enabled || a.logouts != 1 || len(w.mails) != 1 {
			t.Fatalf("left open: %+v, %d mails", a, len(w.mails))
		}
	})
}

// Memberships go by the username. The account can lose it before the person has joined: who
// has the name then joins nothing, and the person is not said to be on the way.
func TestNameLostBeforeJoining(t *testing.T) {
	// created stops right after the account was made and before any group was joined.
	created := func(t *testing.T) (*world, *account) {
		w := newWorld(t, nil)
		if _, err := w.pass(); err != nil {
			t.Fatal(err)
		}
		a := w.named("ada")
		if len(w.gms()) != 2 || len(a.joined) != 0 || len(w.mails) != 0 {
			t.Fatalf("not right after the account: %d memberships, %+v", len(w.gms()), a)
		}
		for _, gm := range w.gms() {
			if gm.Spec.ExpectedUserID != a.id || gm.Spec.ExpectedUserID != w.get().Status.KeycloakUserID {
				t.Fatalf("%s is for %q, the account is %q", gm.Name, gm.Spec.ExpectedUserID, a.id)
			}
		}
		return w, a
	}
	looks := func(w *world) {
		w.memberships()
		w.now = w.now.Add(membershipPoll)
	}
	strangers := func(t *testing.T, s *account) {
		t.Helper()
		if !s.enabled || s.logouts != 0 || len(s.joined) != 0 || s.username != "ada" {
			t.Fatalf("a stranger's account was touched: %+v", s)
		}
	}
	t.Run("nobody has the name", func(t *testing.T) {
		w, a := created(t)
		a.username = "ada.new"
		for range 3 {
			looks(w)
			inv := w.ends(v1alpha1.PhaseCreating, commonv1.ReasonCreating)
			if got := inv.GetCondition(commonv1.TypeReady).Message; !strings.HasPrefix(got, "waiting for group ") || len(w.mails) != 0 || len(a.joined) != 0 {
				t.Fatalf("says %q, %d mails, %+v", got, len(w.mails), a)
			}
		}
		a.username = "ada"
		w.until("mailed", phase(v1alpha1.PhaseMailSent))
	})
	mismatch := func(t *testing.T) (*world, *account, *account) {
		w, a := created(t)
		a.username = "ada.new"
		s := w.add("ada", "other@example.com")
		for range 3 {
			looks(w)
			inv := w.ends(v1alpha1.PhaseCreating, v1alpha1.ReasonUserIDMismatch)
			got := inv.GetCondition(commonv1.TypeReady).Message
			if want := `the account found for the username "ada" is not the one this invitation is for; the person was not added to group `; !strings.HasPrefix(got, want) {
				t.Fatalf("says %q", got)
			}
			if strings.Contains(got, s.id) || strings.Contains(got, s.email) || strings.Contains(got, a.id) {
				t.Fatalf("names an account: %q", got)
			}
			if n := inv.Status.NextAttemptAt; n == nil || !n.After(w.now) || len(w.mails) != 0 || !a.enabled {
				t.Fatalf("next attempt %v, %d mails, %+v", n, len(w.mails), a)
			}
			strangers(t, s)
		}
		return w, a, s
	}
	t.Run("a stranger has the name, and gives it back", func(t *testing.T) {
		w, a, s := mismatch(t)
		s.username, a.username = "bob", "ada"
		w.until("mailed", phase(v1alpha1.PhaseMailSent))
		if len(a.joined) == 0 || len(s.joined) != 0 || len(w.mails) != 1 {
			t.Fatalf("ours %+v, the stranger's %+v, %d mails", a, s, len(w.mails))
		}
	})
	t.Run("a stranger has the name, and the invitation is withdrawn", func(t *testing.T) {
		w, a, s := mismatch(t)
		w.delete()
		w.until("withdrawn", gone)
		strangers(t, s)
		if len(w.gms()) != 0 || w.accounts[s.id] == nil || w.accounts[a.id] == nil || a.enabled {
			t.Fatalf("%d memberships left, ours %+v", len(w.gms()), a)
		}
	})
	t.Run("the account is gone, a stranger has the name, and the invitation is withdrawn", func(t *testing.T) {
		w, a := created(t)
		delete(w.accounts, a.id)
		s := w.add("ada", "other@example.com")
		s.id = "id-of-a-stranger"
		w.accounts = map[string]*account{s.id: s}
		looks(w)
		w.ends(v1alpha1.PhaseCreating, v1alpha1.ReasonUserIDMismatch)
		w.delete()
		w.until("withdrawn", gone)
		strangers(t, s)
		if len(w.gms()) != 0 || w.accounts[s.id] == nil {
			t.Fatalf("%d memberships left", len(w.gms()))
		}
	})
}

// The person left, and somebody with the same username is invited: a membership that is
// still there is for the account of then. It is not taken over, and it is named.
func TestMembershipOfAnEarlierAccount(t *testing.T) {
	w := newWorld(t, nil)
	if _, err := w.pass(); err != nil {
		t.Fatal(err)
	}
	old := w.gms()[0]
	if err := w.kube.Delete(context.Background(), old); err != nil {
		t.Fatal(err)
	}
	earlier := old.DeepCopy()
	earlier.ObjectMeta = metav1.ObjectMeta{Namespace: old.Namespace, Name: old.Name}
	earlier.Spec.ExpectedUserID = "id-of-then"
	if err := w.kube.Create(context.Background(), earlier); err != nil {
		t.Fatal(err)
	}
	w.memberships()
	w.now = w.now.Add(membershipPoll)
	inv := w.ends(v1alpha1.PhaseCreating, commonv1.ReasonCreating)
	if got := inv.GetCondition(commonv1.TypeReady).Message; !strings.HasPrefix(got, "GroupMembership "+old.Name+" exists with another membership;") || !strings.Contains(got, "a cluster administrator deletes it") || len(w.mails) != 0 {
		t.Fatalf("says %q, %d mails", got, len(w.mails))
	}
	if err := w.kube.Delete(context.Background(), earlier); err != nil {
		t.Fatal(err)
	}
	w.until("mailed", phase(v1alpha1.PhaseMailSent))
}

// Without the id in the status no membership may be created: it could never be added.
func TestNoMembershipWithoutTheAccountsID(t *testing.T) {
	w := newWorld(t, nil)
	if done, _, err := w.reconciler().join(context.Background(), w.get()); err == nil || done || len(w.gms()) != 0 {
		t.Fatalf("done %v, err %v, %d memberships", done, err, len(w.gms()))
	}
}

// replace deletes the invitation and, when next is true, writes a corrected one in its
// place, as an administrator does after a typo in the address.
func (w *world) replace(next bool) {
	ctx, old := context.Background(), w.get()
	if len(old.Finalizers) != 0 { // by hand
		old.Finalizers = nil
		if err := w.kube.Update(ctx, old); err != nil {
			w.t.Fatal(err)
		}
	}
	if err := w.kube.Delete(ctx, old); err != nil {
		w.t.Fatal(err)
	}
	if !next {
		return
	}
	inv := &v1alpha1.AccountInvitation{ObjectMeta: metav1.ObjectMeta{Name: old.Name, Namespace: old.Namespace, UID: "uid-of-the-next", Annotations: old.Annotations}, Spec: old.Spec}
	inv.Spec.Email = corrected
	if err := w.kube.Create(ctx, inv); err != nil {
		w.t.Fatal(err)
	}
}

const corrected = "corrected@example.com"

// While there is no account nothing holds the object: it can be deleted, and another one
// written under its name, in the middle of a pass. That pass creates no account then, and
// writes nothing to the next one.
func TestDeletedOrReplacedDuringAPass(t *testing.T) {
	untouched := func(t *testing.T, w *world, replaced bool) {
		t.Helper()
		inv := w.get()
		if (inv != nil) != replaced {
			t.Fatalf("got %+v", inv)
		}
		if replaced && (inv.UID != "uid-of-the-next" || inv.Status.Phase != "" || inv.Status.KeycloakUserID != "" || len(inv.Status.Conditions) != 0 || len(inv.Finalizers) != 0) {
			t.Fatalf("the next invitation got what belongs to the last one: %+v, %v", inv.Status, inv.Finalizers)
		}
	}
	for _, replaced := range []bool{false, true} {
		for _, at := range []string{"group", "lookup", "check"} {
			t.Run(fmt.Sprintf("before the account is created, at %s, replaced %v", at, replaced), func(t *testing.T) {
				w := newWorld(t, nil)
				w.before = map[string]func(){at: func() { w.replace(replaced) }}
				if _, err := w.pass(); err != nil {
					t.Errorf("the pass says %v", err)
				}
				untouched(t, w, replaced)
				if len(w.accounts) != 0 {
					t.Fatalf("an account nobody is responsible for: %+v", w.named("ada"))
				}
				if !replaced {
					return
				}
				w.until("mailed", phase(v1alpha1.PhaseMailSent))
				a := w.named("ada")
				if len(w.accounts) != 1 || a.email != corrected || a.id != w.get().Status.KeycloakUserID || a.uids[0] != "uid-of-the-next" || len(w.mails) != 1 || len(w.gms()) != 2 {
					t.Fatalf("%d accounts, %+v, %d mails, %d memberships", len(w.accounts), a, len(w.mails), len(w.gms()))
				}
				for _, gm := range w.gms() {
					if gm.Spec.ExpectedUserID != a.id {
						t.Fatalf("%s is for %q", gm.Name, gm.Spec.ExpectedUserID)
					}
				}
			})
		}
		t.Run(fmt.Sprintf("while a failure is stored, replaced %v", replaced), func(t *testing.T) {
			w := newWorld(t, nil)
			w.unavailable = authn.ReasonReserved
			w.before = map[string]func(){"check": func() { w.replace(replaced) }}
			_, err := w.reconciler().Reconcile(context.Background(), reconcile.Request{NamespacedName: types.NamespacedName{Namespace: ns, Name: "ada"}})
			t.Logf("the pass says: %v", err)
			untouched(t, w, replaced)
		})
	}
}

// From the finalizer on, a deletion waits: the account is created and then ended by the
// withdrawal, whoever asked for it in between.
func TestDeletedWhileTheAccountIsCreated(t *testing.T) {
	w := newWorld(t, nil)
	var a *account
	w.before = map[string]func(){"create": func() {
		if inv := w.get(); len(inv.Finalizers) != 1 {
			t.Fatalf("nothing holds the invitation: %v", inv.Finalizers)
		}
		w.delete()
	}}
	if _, err := w.pass(); err != nil {
		t.Fatal(err)
	}
	if a = w.named("ada"); a == nil || w.get() == nil || w.get().DeletionTimestamp.IsZero() || w.get().Status.KeycloakUserID != a.id {
		t.Fatalf("account %+v, invitation %+v", a, w.get())
	}
	w.until("withdrawn", gone)
	if len(w.accounts) != 0 || a.enabled || a.logouts == 0 || len(w.gms()) != 0 || len(w.mails) != 0 {
		t.Fatalf("left: %+v, %d memberships, %d mails", a, len(w.gms()), len(w.mails))
	}
}

// Somebody takes the finalizer off by hand and deletes the invitation at that very moment.
// Nobody can close the account then. It is said, nothing goes on without end, and an
// invitation written in its place never gets that account.
func TestAccountLeftBehindIsSaid(t *testing.T) {
	for _, replaced := range []bool{false, true} {
		t.Run(fmt.Sprintf("replaced %v", replaced), func(t *testing.T) {
			w := newWorld(t, nil)
			w.before = map[string]func(){"create": func() { w.replace(replaced) }}
			_, err := w.reconciler().Reconcile(context.Background(), reconcile.Request{NamespacedName: types.NamespacedName{Namespace: ns, Name: "ada"}})
			a := w.named("ada")
			if a == nil || a.email != address || err == nil || !strings.Contains(err.Error(), a.id) {
				t.Fatalf("account %+v, the pass says %v", a, err)
			}
			if said := strings.Join(w.events, "\n"); !strings.Contains(said, "AccountLeftBehind") || strings.Contains(said, a.id) {
				t.Fatalf("events: %s", said)
			}
			if !replaced {
				if res, err := w.pass(); err != nil || res != (reconcile.Result{}) || len(w.accounts) != 1 {
					t.Fatalf("it goes on: %+v, %v", res, err)
				}
				return
			}
			if inv := w.get(); inv.Status.KeycloakUserID != "" || inv.Status.Phase != "" {
				t.Fatalf("the next invitation got the account of the last one: %+v", inv.Status)
			}
			inv := w.ends(v1alpha1.PhaseFailed, v1alpha1.ReasonUsernameTaken)
			if inv.Status.KeycloakUserID != "" || len(w.accounts) != 1 || len(w.mails) != 0 || len(w.gms()) != 0 {
				t.Fatalf("%+v, %d accounts, %d mails, %d memberships", inv.Status, len(w.accounts), len(w.mails), len(w.gms()))
			}
		})
	}
}

// A Keycloak that refuses the client's token says so where an administrator looks, and
// says nothing else of the cause.
func TestMissingScopeIsNamed(t *testing.T) {
	names := func(t *testing.T, w *world) {
		t.Helper()
		if got := w.get().GetCondition(commonv1.TypeReady).Message; !strings.Contains(got, "kc-admin-api") || strings.Contains(got, "user ada") {
			t.Fatalf("says %q", got)
		}
	}
	w := newWorld(t, nil)
	w.refuses, w.down["group"] = idp.ErrAdminAPIRefusesToken, true
	w.ends(v1alpha1.PhaseCreating, v1alpha1.ReasonIdentityProviderUnavailable)
	names(t, w)

	w = newWorld(t, nil)
	w.until("mailed", phase(v1alpha1.PhaseMailSent))
	w.refuses, w.down["search"] = idp.ErrAdminAPIRefusesToken, true
	w.delete()
	if _, err := w.pass(); err == nil {
		t.Fatal("want it tried again")
	}
	names(t, w)
}

// The account is being deleted by a UserLifecycle that has recorded it: the invitation ends with its memberships, and neither the account nor
// the username's holder is asked about or touched. Anything short of that (another account, nothing recorded) is a withdrawal as ever.
func TestTheInvitationEndsWithItsAccount(t *testing.T) {
	for name, c := range map[string]struct {
		other, unrecorded, blocked bool
		foundGone                  bool // the account was gone already: no deletion is recorded, and deletedAt is when that was found
		ends                       bool // with its account, without a withdrawal
		released                   int
	}{
		"the username is blocked":      {blocked: true, ends: true},
		"no block":                     {ends: true, released: 1},
		"the account was gone already": {unrecorded: true, foundGone: true, blocked: true, ends: true},
		"another account":              {other: true, released: 1},
		"the deletion is not recorded": {unrecorded: true, released: 1},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, nil)
			w.opts.NamesReserved = true
			w.until("mailed", phase(v1alpha1.PhaseMailSent))
			a := w.named("ada")
			ul := &userlifecyclev1alpha1.UserLifecycle{ObjectMeta: metav1.ObjectMeta{Name: "someone"}, Spec: userlifecyclev1alpha1.UserLifecycleSpec{Username: "Ada", State: "Deactivated"}}
			ul.Status.AccountID = a.id
			if c.other {
				ul.Status.AccountID = "another"
			}
			ul.Status.AccountDeletion = &userlifecyclev1alpha1.AccountDeletionStatus{State: userlifecyclev1alpha1.AccountDeletionDeleting}
			if at := metav1.NewTime(w.now); !c.unrecorded {
				ul.Status.AccountDeletion.IntentRecordedAt = &at
			} else if c.foundGone {
				ul.Status.AccountDeletion.State, ul.Status.AccountDeletion.DeletedAt = userlifecyclev1alpha1.AccountDeletionDeleted, &at
			}
			if c.blocked {
				ul.Status.UsernameBlock = &userlifecyclev1alpha1.UsernameBlockStatus{AccountID: a.id}
				w.down["check"], w.down["release"] = true, true // authn no longer answers for the account
			}
			if err := w.kube.Create(context.Background(), ul); err != nil {
				t.Fatal(err)
			}
			if c.ends {
				a.enabled = false // the UserLifecycle did it
			}
			before := len(w.calls)
			w.delete()
			w.until("gone", gone)
			if len(w.gms()) != 0 || w.count("release") != c.released {
				t.Fatalf("%d membership(s) left, %d release(s)", len(w.gms()), w.count("release"))
			}
			if left := w.accounts[a.id] != nil; left != c.ends {
				t.Fatalf("the account is there: %v, want %v", left, c.ends)
			}
			for _, call := range w.calls[before:] {
				if c.ends && (call == "search" || call == "lookup" || call == "disable" || call == "logout" || call == "delete user" || call == "check") {
					t.Errorf("%s was sent", call)
				}
			}
		})
	}
}

func TestWithdraw(t *testing.T) {
	mailed := func(t *testing.T) *world {
		w := newWorld(t, nil)
		w.until("mailed", phase(v1alpha1.PhaseMailSent))
		return w
	}
	closed := func(t *testing.T, w *world, a *account) {
		t.Helper()
		if a.enabled || a.logouts == 0 || len(w.gms()) != 0 || w.accounts[a.id] != nil {
			t.Fatalf("not withdrawn: %+v, %d memberships, still there %v", a, len(w.gms()), w.accounts[a.id] != nil)
		}
	}
	t.Run("before the first sign-in", func(t *testing.T) {
		w := mailed(t)
		a := w.named("ada")
		w.delete()
		w.until("withdrawn", gone)
		closed(t, w, a)
	})
	t.Run("the person signed in since the last look", func(t *testing.T) {
		w := mailed(t)
		a := w.named("ada")
		w.signedIn = true
		w.delete()
		w.until("gone", gone)
		if !a.enabled || a.logouts != 0 || len(w.gms()) != 2 {
			t.Fatalf("touched: %+v, %d memberships", a, len(w.gms()))
		}
	})
	t.Run("nobody can say whether the person signed in", func(t *testing.T) {
		w := mailed(t)
		a := w.named("ada")
		w.down["check"] = true
		w.delete()
		if _, err := w.pass(); err == nil || !a.enabled || w.get() == nil {
			t.Fatalf("decided without an answer: %v, %+v", err, a)
		}
		delete(w.down, "check")
		w.until("withdrawn", gone)
		closed(t, w, a)
	})
	// authn holds the name somebody signed in under, and that is the one the account has
	// now, not the invitation's.
	t.Run("the account was renamed and the person works with it", func(t *testing.T) {
		for _, reserved := range []bool{false, true} {
			w := newWorld(t, nil)
			w.opts.NamesReserved = reserved
			w.until("mailed", phase(v1alpha1.PhaseMailSent))
			a := w.named("ada")
			a.username = "ada.new"
			w.signedIn, w.signedInAs = true, "ada.new"
			w.delete()
			w.until("gone", gone)
			if !a.enabled || a.logouts != 0 || w.accounts[a.id] == nil || len(w.gms()) != 2 {
				t.Fatalf("names reserved %v, touched: %+v, %d memberships", reserved, a, len(w.gms()))
			}
		}
	})
	t.Run("the person signed in and the account was renamed afterwards", func(t *testing.T) {
		w := mailed(t)
		a := w.named("ada")
		w.signedIn, w.signedInAs = true, "ada"
		a.username = "ada.new"
		w.delete()
		w.until("gone", gone)
		if !a.enabled || a.logouts != 0 || w.accounts[a.id] == nil {
			t.Fatalf("touched: %+v", a)
		}
	})
	t.Run("the account was renamed and the person signs in while it is withdrawn", func(t *testing.T) {
		w := mailed(t)
		a := w.named("ada")
		a.username = "ada.new"
		w.onDisable = func() { w.signedIn, w.signedInAs = true, "ada.new" }
		w.delete()
		w.until("gone", gone)
		if a.enabled || w.accounts[a.id] == nil || !strings.Contains(strings.Join(w.events, "\n"), "signed in while") {
			t.Fatalf("want it disabled, kept, and said why: %+v", a)
		}
	})
	t.Run("the account was renamed and nobody signed in", func(t *testing.T) {
		w := mailed(t)
		a := w.named("ada")
		a.username = "ada2"
		stranger := w.add("ada", "other@example.com")
		w.delete()
		w.until("withdrawn", gone)
		if a.enabled || a.logouts == 0 || len(w.gms()) != 0 || w.accounts[a.id] == nil {
			t.Fatalf("want it disabled and kept: %+v, %d memberships", a, len(w.gms()))
		}
		if said := strings.Join(w.events, "\n"); !strings.Contains(said, "not deleted, because the account was renamed") {
			t.Fatalf("does not say why: %s", said)
		}
		if !stranger.enabled || stranger.logouts != 0 {
			t.Fatalf("the stranger was touched: %+v", stranger)
		}
	})
	t.Run("only the case of the name differs", func(t *testing.T) {
		w := mailed(t)
		a := w.named("ada")
		a.username = "Ada"
		w.delete()
		w.until("withdrawn", gone)
		closed(t, w, a)
	})
	// Known by its id alone: disabled, but nothing is deleted without the mark.
	t.Run("the realm does not keep the attribute", func(t *testing.T) {
		w := mailed(t)
		a := w.named("ada")
		a.uids = nil
		w.delete()
		w.until("withdrawn", gone)
		if a.enabled || a.logouts == 0 || len(w.gms()) != 0 || w.accounts[a.id] == nil || w.count("delete user") != 0 {
			t.Fatalf("want it disabled and kept: %+v, %d memberships", a, len(w.gms()))
		}
		if said := strings.Join(w.events, "\n"); !strings.Contains(said, "not deleted") {
			t.Fatalf("does not say so: %s", said)
		}
	})
	t.Run("signed in between the disabling and the last question", func(t *testing.T) {
		for _, reserved := range []bool{false, true} {
			w := newWorld(t, nil)
			w.opts.NamesReserved = reserved
			w.until("mailed", phase(v1alpha1.PhaseMailSent))
			a := w.named("ada")
			w.onDisable = func() { w.signedIn = true }
			w.delete()
			w.until("withdrawn", gone)
			if a.enabled || w.accounts[a.id] == nil || w.count("delete user") != 0 {
				t.Fatalf("names reserved %v: want it disabled and kept: %+v", reserved, a)
			}
		}
	})
	// authn said no, and a moment later the name is in use: the release is the surest sign.
	t.Run("signed in between the last question and the release", func(t *testing.T) {
		w := newWorld(t, nil)
		w.opts.NamesReserved = true
		w.until("mailed", phase(v1alpha1.PhaseMailSent))
		a := w.named("ada")
		w.before = map[string]func(){"release": func() { w.signedIn = true }}
		w.delete()
		w.until("withdrawn", gone)
		if a.enabled || w.accounts[a.id] == nil || w.count("delete user") != 0 || w.reservedFor != a.id {
			t.Fatalf("want it disabled and kept, with its name: %+v, reserved for %q", a, w.reservedFor)
		}
	})
	t.Run("nobody can answer the last question", func(t *testing.T) {
		w := mailed(t)
		a := w.named("ada")
		w.onDisable = func() { w.down["check"] = true }
		w.delete()
		for range 3 {
			if _, err := w.pass(); err == nil || w.accounts[a.id] == nil || w.get() == nil {
				t.Fatalf("decided without an answer: %v", err)
			}
		}
		delete(w.down, "check")
		w.until("withdrawn", gone)
		closed(t, w, a)
		if w.count("disable") != 1 {
			t.Fatalf("disabled %d times", w.count("disable"))
		}
	})
	t.Run("waits until the memberships are gone", func(t *testing.T) {
		w := newWorld(t, nil)
		w.holdGroups = true
		w.until("mailed", phase(v1alpha1.PhaseMailSent))
		a := w.named("ada")
		w.delete()
		for range 3 {
			if _, err := w.pass(); err != nil || w.accounts[a.id] == nil || w.get() == nil {
				t.Fatalf("did not wait: %v", err)
			}
		}
		if got := w.get(); got.Status.Phase != v1alpha1.PhaseWithdrawn || !strings.Contains(got.GetCondition(commonv1.TypeReady).Message, "waiting for the group memberships") {
			t.Fatalf("got %+v", got.Status)
		}
		w.memberships()
		w.until("withdrawn", gone)
		closed(t, w, a)
	})
	// Another invitation's account, and one without any mark, beside our own.
	t.Run("only the invitation's own account is deleted", func(t *testing.T) {
		w := mailed(t)
		a := w.named("ada")
		other, plain := w.add("eve", "eve@example.com", "uid-of-another-invitation"), w.add("bob", "bob@example.com")
		w.delete()
		w.until("withdrawn", gone)
		closed(t, w, a)
		for _, s := range []*account{other, plain} {
			if !s.enabled || s.logouts != 0 || w.accounts[s.id] == nil {
				t.Fatalf("a stranger's account was touched: %+v", s)
			}
		}
	})
	t.Run("the account is gone and a stranger has the name", func(t *testing.T) {
		w := mailed(t)
		delete(w.accounts, w.get().Status.KeycloakUserID)
		stranger := &account{id: "id-9", username: "ada", enabled: true}
		w.accounts[stranger.id] = stranger
		w.delete()
		w.until("withdrawn", gone)
		if !stranger.enabled || stranger.logouts != 0 {
			t.Fatalf("the stranger was touched: %+v", stranger)
		}
	})
	t.Run("while a retry waits", func(t *testing.T) {
		w := newWorld(t, nil)
		w.refuses, w.down["mail"] = errForbidden, true
		w.until("failing", func(i *v1alpha1.AccountInvitation) bool { return i.Status.Failures > 3 })
		a := w.named("ada")
		w.delete()
		at := w.now
		if _, err := w.pass(); err != nil || w.get() != nil || w.now != at {
			t.Fatalf("the withdrawal waits for the retry: %v", err)
		}
		closed(t, w, a)
	})
	// How a mistake is corrected: withdraw, and invite the same person again.
	t.Run("then again, with the address corrected", func(t *testing.T) {
		w := mailed(t)
		w.delete()
		w.until("withdrawn", gone)
		again := newWorld(t, func(i *v1alpha1.AccountInvitation) { i.UID, i.Spec.Email = "uid-again", "ada@corrected.example.com" })
		again.accounts = w.accounts
		again.until("mailed", phase(v1alpha1.PhaseMailSent))
		if a := again.named("ada"); !a.enabled || a.email != "ada@corrected.example.com" || len(again.accounts) != 1 {
			t.Fatalf("got %+v, %d accounts", a, len(again.accounts))
		}
	})
}

// The controller stops at every single request it makes, before the request has its
// effect or after it, and starts again knowing only what is stored. The end is the same.
func TestStoppedAtEveryStep(t *testing.T) {
	invite := func(w *world) { w.invite() }
	for _, reserved := range []bool{false, true} {
		calm := newWorld(t, nil)
		calm.opts.NamesReserved = reserved
		invite(calm)
		steps := len(calm.calls)
		calm.delete()
		calm.until("withdrawn", gone)
		all := len(calm.calls)
		if steps < 10 || all < steps+6 || (calm.count("reserve") == 1) != reserved || (calm.count("release") == 1) != reserved {
			t.Fatalf("%d and %d requests, names reserved %v: %v", steps, all, reserved, calm.calls)
		}
		for _, after := range []bool{false, true} {
			for n := 1; n <= all; n++ {
				t.Run(fmt.Sprintf("%s %d, after its effect: %v, names reserved: %v", calm.calls[n-1], n, after, reserved), func(t *testing.T) {
					w := newWorld(t, nil)
					w.opts.NamesReserved, w.trip, w.after = reserved, n, after
					invite(w)
					a := w.named("ada")
					if len(w.accounts) != 1 || len(w.gms()) != 2 || (w.reservedFor == a.id) != reserved {
						t.Fatalf("%d accounts, %d memberships, reserved for %q", len(w.accounts), len(w.gms()), w.reservedFor)
					}
					// Two mails only where nobody can know whether the first one went out, and
					// then to two accounts (the world refuses a second one for one account).
					if len(w.mails) > 2 {
						t.Fatalf("%d mails", len(w.mails))
					}
					if len(w.mails) == 2 && w.mails[1].Sub(w.mails[0]) < 30*time.Second {
						t.Fatalf("the second mail after %s", w.mails[1].Sub(w.mails[0]))
					}
					w.delete()
					w.until("withdrawn", gone)
					if a.enabled || a.logouts == 0 || len(w.gms()) != 0 || len(w.accounts) != 0 || w.reservedFor != "" {
						t.Fatalf("not withdrawn: %+v, %d memberships, reserved for %q", a, len(w.gms()), w.reservedFor)
					}
				})
			}
		}
	}
}

// Deleted while the account is being created: whatever came of it is closed.
func TestDeletedAtEveryStep(t *testing.T) {
	for _, reserved := range []bool{false, true} {
		calm := newWorld(t, nil)
		calm.opts.NamesReserved = reserved
		calm.until("mailed", phase(v1alpha1.PhaseMailSent))
		for n := 1; n <= len(calm.calls); n++ {
			for _, after := range []bool{false, true} {
				w := newWorld(t, nil)
				w.opts.NamesReserved, w.trip, w.after = reserved, n, after
				for len(w.calls) < n {
					_, _ = w.pass()
					w.memberships()
					w.now = w.now.Add(time.Minute)
				}
				w.delete()
				w.until("gone", gone)
				if a := w.named("ada"); a != nil && (a.enabled || a.logouts == 0) || len(w.gms()) != 0 || w.reservedFor != "" {
					t.Errorf("%s %d, after %v: left open: %+v, %d memberships, reserved for %q", calm.calls[n-1], n, after, a, len(w.gms()), w.reservedFor)
				}
			}
		}
	}
}

// Stopped at every step, and by the time it starts again an answer has changed that is
// asked for before the account is created. An account that exists is never forgotten: it
// is the invitation's, by its id and the finalizer, or it is disabled.
func TestAnswersChangeWhileStopped(t *testing.T) {
	calm := newWorld(t, nil)
	calm.opts.NamesReserved = true
	calm.until("mailed", phase(v1alpha1.PhaseMailSent))
	for name, change := range map[string]func(*world){
		"a group is gone":              func(w *world) { delete(w.groups, "/team-b") },
		"a group is not allowed":       func(w *world) { w.opts.Rules.Allowed = []string{"/team-a"} },
		"the name is claimed at authn": func(w *world) { w.unavailable, w.reserving = authn.ReasonNameClaimed, authn.Taken },
	} {
		for _, reserved := range []bool{false, true} {
			for n := 1; n <= len(calm.calls); n++ {
				for _, after := range []bool{false, true} {
					t.Run(fmt.Sprintf("%s, names reserved %v, %d, after its effect %v", name, reserved, n, after), func(t *testing.T) {
						w := newWorld(t, nil)
						w.opts.NamesReserved, w.trip, w.after = reserved, n, after
						for len(w.calls) < n && len(w.mails) == 0 {
							_, _ = w.pass()
							w.memberships()
							w.now = w.now.Add(time.Minute)
						}
						change(w)
						for range 4 {
							_, _ = w.pass()
							w.memberships()
							w.now = w.now.Add(DefaultBackoffMax)
						}
						inv, a := w.get(), w.named("ada")
						if a != nil && (inv.Status.KeycloakUserID != a.id || len(inv.Finalizers) != 1) {
							t.Fatalf("the account %+v is forgotten: %v %+v", a, inv.Finalizers, inv.Status)
						}
						w.delete()
						w.until("gone", gone)
						if a != nil && a.enabled || len(w.gms()) != 0 {
							t.Fatalf("left open: %+v, %d memberships", a, len(w.gms()))
						}
					})
				}
			}
		}
	}
}

// The identity provider finishes creating the account only after the controller gave up
// waiting, and the invitation is deleted in between. It is looked for once more.
func TestAccountAppearsLate(t *testing.T) {
	start := func(t *testing.T) *world {
		w := newWorld(t, nil)
		w.late = true
		w.ends(v1alpha1.PhaseCreating, v1alpha1.ReasonIdentityProviderUnavailable)
		w.delete()
		return w
	}
	look := func(w *world) time.Duration {
		t.Helper()
		res, err := w.pass()
		if err != nil {
			t.Fatal(err)
		}
		return res.RequeueAfter
	}
	t.Run("after the first look", func(t *testing.T) {
		w := start(t)
		if d := look(w); d != 2*time.Minute || w.get() == nil {
			t.Fatalf("again after %s", d)
		}
		if got := w.get().GetCondition(commonv1.TypeReady).Message; got != "checking that no account was created" {
			t.Fatalf("says %q", got)
		}
		w.appear()
		a := w.named("ada")
		w.until("withdrawn", gone)
		if a.enabled || a.logouts == 0 || len(w.accounts) != 0 {
			t.Fatalf("left open: %+v", a)
		}
	})
	// It appears at the worst moments of the next attempt: it is ours, not a stranger's.
	for _, kind := range []string{"lookup", "create"} {
		t.Run("right before the next "+kind, func(t *testing.T) {
			w := newWorld(t, nil)
			w.late = true
			w.ends(v1alpha1.PhaseCreating, v1alpha1.ReasonIdentityProviderUnavailable)
			w.late, w.before = false, map[string]func(){kind: w.appear}
			w.now = w.now.Add(time.Minute)
			w.until("mailed", phase(v1alpha1.PhaseMailSent))
			if len(w.accounts) != 1 || w.get().Status.KeycloakUserID != w.named("ada").id {
				t.Fatalf("%d accounts, %+v", len(w.accounts), w.get().Status)
			}
		})
	}
	// The next attempt fails for another reason, and only then the account appears.
	t.Run("after the invitation failed", func(t *testing.T) {
		w := newWorld(t, nil)
		w.late = true
		w.ends(v1alpha1.PhaseCreating, v1alpha1.ReasonIdentityProviderUnavailable)
		delete(w.groups, "/team-b")
		w.now = w.now.Add(time.Minute)
		w.ends(v1alpha1.PhaseFailed, v1alpha1.ReasonGroupNotFound)
		if d := look(w); d != lateAccountWait {
			t.Fatalf("looked for again after %s", d)
		}
		w.appear()
		w.now = w.now.Add(lateAccountWait)
		look(w)
		if a, inv := w.named("ada"), w.get(); a.enabled || inv.Status.KeycloakUserID != a.id || inv.GetCondition(commonv1.TypeReady).Reason != v1alpha1.ReasonGroupNotFound {
			t.Fatalf("left open: %+v, %+v", a, inv.Status)
		}
		if d := look(w); d != 0 {
			t.Fatalf("still looked for, after %s", d)
		}
		w.delete()
		w.until("withdrawn", gone)
	})
	t.Run("whatever wakes it does not shorten the wait", func(t *testing.T) {
		w := start(t)
		look(w)
		w.now = w.now.Add(90 * time.Second)
		if d := look(w); d != 30*time.Second || w.get() == nil {
			t.Fatalf("again after %s", d)
		}
	})
	t.Run("never", func(t *testing.T) {
		w := start(t)
		look(w)
		w.now = w.now.Add(2 * time.Minute)
		look(w)
		if w.get() != nil || len(w.accounts) != 0 {
			t.Fatal("still held")
		}
		if said := strings.Join(w.events, "\n"); !strings.Contains(said, "no account was found") || strings.Contains(said, "disabled") || strings.Contains(said, "deleted") {
			t.Fatalf("says of an account that never was: %s", said)
		}
	})
}

// The account was renamed and somebody else took the name: only our own is disabled.
func TestOnlyTheOwnAccountIsDisabled(t *testing.T) {
	for name, refuse := range map[string]func(*world){
		"a group is not allowed any more": func(w *world) { w.opts.Rules.Allowed = nil },
		"the reservation is refused":      func(w *world) { w.reserving = authn.Taken },
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, nil)
			w.opts.NamesReserved = true
			w.down["reserve"] = true
			w.until("created", func(i *v1alpha1.AccountInvitation) bool { return i.Status.KeycloakUserID != "" })
			delete(w.down, "reserve")
			a := w.named("ada")
			a.username = "ada2"
			stranger := w.add("ada", "other@example.com")
			refuse(w)
			w.now = w.now.Add(time.Minute)
			w.until("failed", phase(v1alpha1.PhaseFailed))
			if a.enabled || !stranger.enabled || stranger.logouts != 0 {
				t.Fatalf("ours %+v, the stranger's %+v", a, stranger)
			}
		})
	}
}

// A release an operator has to make possible says what is missing.
func TestReleaseNotAllowed(t *testing.T) {
	w := newWorld(t, nil)
	w.opts.NamesReserved = true
	w.until("mailed", phase(v1alpha1.PhaseMailSent))
	w.releasing = authn.NotAllowed
	w.delete()
	for range 2 {
		if _, err := w.pass(); err == nil {
			t.Fatal("want it tried again")
		}
		if got := w.get().GetCondition(commonv1.TypeReady); got.Reason != commonv1.ReasonDeleting || !strings.Contains(got.Message, "spec.usernameReserve.allowed") {
			t.Fatalf("says %q", got.Message)
		}
	}
	w.releasing = ""
	w.until("withdrawn", gone)
}

// With names reserved, a reservation is not a sign-in, and an authn that does not tell
// the two apart decides nothing.
func TestReservedIsNotSignedIn(t *testing.T) {
	reserved := func(t *testing.T) *world {
		w := newWorld(t, nil)
		w.opts.NamesReserved = true
		w.until("mailed", phase(v1alpha1.PhaseMailSent))
		return w
	}
	t.Run("only reserved", func(t *testing.T) {
		w := reserved(t)
		w.ends(v1alpha1.PhaseMailSent, commonv1.ReasonAvailable)
		w.signedIn = true
		w.ends(v1alpha1.PhaseSignedIn, commonv1.ReasonAvailable)
	})
	t.Run("an authn that does not say", func(t *testing.T) {
		w := reserved(t)
		a := w.named("ada")
		w.silent = true
		w.now = w.now.Add(time.Hour)
		w.resend("1")
		w.ends(v1alpha1.PhaseMailSent, commonv1.ReasonAvailable)
		if len(w.mails) != 1 {
			t.Fatal("sent again without knowing whether the person signed in")
		}
		w.delete()
		if _, err := w.pass(); err == nil || !a.enabled || w.get() == nil {
			t.Fatalf("withdrawn without knowing: %v %+v", err, a)
		}
		w.silent = false
		w.until("withdrawn", gone)
		if a.enabled {
			t.Fatal("still enabled")
		}
	})
	t.Run("signs in while the invitation is withdrawn", func(t *testing.T) {
		w := reserved(t)
		a := w.named("ada")
		w.delete()
		w.onDisable = func() { w.signedIn = true }
		w.until("withdrawn", gone)
		if a.enabled || w.reservedFor != a.id {
			t.Fatalf("want it disabled and the name kept: %+v, %q", a, w.reservedFor)
		}
	})
}

// The name goes to somebody else after the check: the account does not stay open.
func TestReservationRefused(t *testing.T) {
	for outcome, want := range map[authn.Outcome]commonv1.ConditionReason{authn.Taken: v1alpha1.ReasonUsernameTaken, authn.Invalid: v1alpha1.ReasonInvalidUsername} {
		w := newWorld(t, nil)
		w.opts.NamesReserved, w.reserving = true, outcome
		inv := w.ends(v1alpha1.PhaseFailed, want)
		if a := w.named("ada"); a == nil || a.enabled || len(inv.Finalizers) != 1 || len(w.mails) != 0 || len(w.gms()) != 0 {
			t.Errorf("%s: %+v, %v, %d mails, %d memberships", outcome, a, inv.Finalizers, len(w.mails), len(w.gms()))
		}
	}
	// An operator has to act: the longest wait at once, and it goes on by itself.
	for _, outcome := range []authn.Outcome{authn.NotAllowed, authn.Misconfigured} {
		w := newWorld(t, nil)
		w.opts.NamesReserved, w.reserving = true, outcome
		inv := w.ends(v1alpha1.PhaseCreating, v1alpha1.ReasonNameReservationRefused)
		if got := inv.Status.NextAttemptAt.Sub(w.now); got != DefaultBackoffMax || !w.named("ada").enabled {
			t.Errorf("%s: again after %s", outcome, got)
		}
		w.reserving = ""
		w.until("mailed", phase(v1alpha1.PhaseMailSent))
	}
}

func TestGroupRules(t *testing.T) {
	r := GroupRules{Allowed: []string{"/team-a", "/platform"}, Protected: []string{"/team-a/leads", "admins", "eu/root", "/", ""}}
	for group, want := range map[string]bool{
		"/team-a": true, "/team-a/x": true, "/team-ab": false, "/Team-A": false, "/team-b": false, "/": false,
		"/team-a/leads": false, "/team-a/LEADS/x": false, "/team-a/leadsmen": true,
		"/platform/admins": false, "/platform/x/Admins/y": false, "/platform/adminsx": true,
		"/platform/eu/root": false, "/platform/eu/roots": true, "/platform/eu": true,
		"/platform/x~/admins": false, "/platform/admins~/x": false, "/team-a~/x": false, "/team-a/x~/y": true,
	} {
		if got := r.Admits(group); got != want {
			t.Errorf("%s: got %v, want %v", group, got, want)
		}
	}
}
