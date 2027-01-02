package accountinvitation

import (
	"context"
	"slices"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/krateo-platformops/identity-lifecycle/apis/accountinvitation/v1alpha1"
	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
)

// An invitation past its period, whose account a UserLifecycle is deleting: the username is blocked at authn, which has no answer about it
// any more. Whoever comes second finds the invitation gone, or going, and says nothing of it. The account is left to the UserLifecycle.
func TestThePeriodMeetsTheDeletionOfTheAccount(t *testing.T) {
	const alone, lost = "intent, result success", "intent, result failure"
	for name, c := range map[string]struct {
		meet func(w *world, s *trail, sweep func() error)
		said string
	}{
		"the period comes first": {func(w *world, s *trail, sweep func() error) {
			must(w.t, sweep)
			if s.records[0].Message != bodyRetentionAlone {
				w.t.Errorf("recorded %q", s.records[0].Message)
			}
		}, alone},
		"the account's deletion comes first": {func(w *world, _ *trail, _ func() error) { w.delete() }, ""},
		"while the period's record is made": {func(w *world, s *trail, sweep func() error) {
			s.onIntent = w.delete
			if sweep() == nil {
				w.t.Error("no error for a deletion that was not made")
			}
		}, lost},
		"right before the period's deletion": {func(w *world, _ *trail, sweep func() error) {
			w.before = map[string]func(){"k8s delete": w.delete}
			if sweep() == nil {
				w.t.Error("no error for a deletion that was not made")
			}
		}, lost},
		"gone while the period's record is made": {func(w *world, s *trail, sweep func() error) {
			s.onIntent = func() { w.delete(); w.until("gone", gone) }
			must(w.t, sweep)
		}, lost},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, nil)
			w.opts.NamesReserved = true
			w.until("mailed", phase(v1alpha1.PhaseMailSent))
			s, sweep := w.withPeriod()
			w.past(sweep)
			a, now := w.named("ada"), metav1.NewTime(w.now)
			a.enabled = false // the UserLifecycle did it
			ul := &userlifecyclev1alpha1.UserLifecycle{ObjectMeta: metav1.ObjectMeta{Name: "someone"}, Spec: userlifecyclev1alpha1.UserLifecycleSpec{Username: "Ada", State: "Deactivated"}}
			ul.Status.AccountID = a.id
			ul.Status.AccountDeletion = &userlifecyclev1alpha1.AccountDeletionStatus{State: userlifecyclev1alpha1.AccountDeletionDeleting, IntentRecordedAt: &now}
			ul.Status.UsernameBlock = &userlifecyclev1alpha1.UsernameBlockStatus{AccountID: a.id}
			if err := w.kube.Create(context.Background(), ul); err != nil {
				t.Fatal(err)
			}
			w.down["check"], w.down["release"] = true, true
			before, events := len(w.calls), len(w.events)

			c.meet(w, s, sweep)
			w.now = now.Time // the fake API server's deletionTimestamp is the real time; the period stays over
			must(t, sweep)
			w.until("gone", gone)
			must(t, sweep)

			if s.said() != c.said {
				t.Errorf("recorded %q, want %q", s.said(), c.said)
			}
			if w.accounts[a.id] == nil || a.enabled {
				t.Errorf("the account is not as the UserLifecycle left it: %+v", a)
			}
			for _, call := range w.calls[before:] {
				if slices.Contains([]string{"disable", "logout", "delete user", "release"}, call) {
					t.Errorf("%s was sent", call)
				}
			}
			for _, e := range w.events[events:] {
				if strings.Contains(e, string(reasonRetentionBlocked)) {
					t.Errorf("an event says that the invitation is kept: %s", e)
				}
			}
		})
	}
}

// Before the deletion of the account is recorded, the block alone leaves authn without an answer: the invitation goes after its period, alone.
func TestThePeriodOfABlockedUsername(t *testing.T) {
	w := mailed(t)
	s, sweep := w.withPeriod()
	w.past(sweep)
	a := w.named("ada")
	ul := &userlifecyclev1alpha1.UserLifecycle{ObjectMeta: metav1.ObjectMeta{Name: "someone"}, Spec: userlifecyclev1alpha1.UserLifecycleSpec{Username: "Ada", State: "Deactivated"}}
	if err := w.kube.Create(context.Background(), ul); err != nil {
		t.Fatal(err)
	}
	w.down["check"] = true
	must(t, sweep)
	w.until("gone", gone)
	if s.said() != "intent, result success" || s.records[0].Message != bodyRetentionAlone || w.accounts[a.id] == nil {
		t.Fatalf("recorded %q, account %+v", s.said(), w.accounts[a.id])
	}
}
