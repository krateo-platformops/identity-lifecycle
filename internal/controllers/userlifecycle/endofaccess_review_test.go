package userlifecycle

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
)

// A binding that is there because the disabling does not work has not come back: no event, no text, no trigger.
func TestABindingThatIsStillThereHasNotComeBack(t *testing.T) {
	x := newEndFx(t, fullEnd(), func(cr *userlifecyclev1alpha1.UserLifecycle) {
		cr.Status.AccountDisabledAt, cr.Status.AccountDisabledSeenAt, cr.Status.SessionsLoggedOutAt = nil, nil, nil
	})
	g := x.gateway(t)
	g.disabled, g.disableErr = false, errors.New("the identity provider is down")
	x.makeBinding(t, "owned")
	x.pass(t)
	for i := 0; i < 6; i++ {
		x.clk.Advance(time.Minute)
		x.pass(t)
	}
	if n := x.ev.count(reasonGrantsCameBack); n != 0 {
		t.Fatalf("%d events that grants came back: nothing was deleted, so nothing came back", n)
	}
	cr, _ := x.get(t)
	if _, ok := x.ns(t, "owned").Annotations[trigger]; ok {
		t.Fatal("the policies were told to look again, although nothing was deleted")
	}
	if c := cr.GetCondition(userlifecyclev1alpha1.TypeGrantsRemoved); strings.Contains(c.Message, "come back") {
		t.Fatalf("message %q", c.Message)
	}
}

// With the mark off, grants that come back after the window never finish by themselves: Limited at every pass, never Working in turns.
func TestComingBackWithTheMarkOffIsLimitedAtEveryPass(t *testing.T) {
	ul := fullEnd()
	ul.AccessMark.Enabled = false
	x := newEndFx(t, ul)
	x.passes(t, 2)
	var since metav1.Time
	for i := 0; i < 8; i++ {
		x.clk.Advance(time.Minute)
		x.makeBinding(t, "owned") // what the policy does, every minute
		x.pass(t)
		x.pass(t)
		x.wantCond(t, "False", "Limited")
		cr, _ := x.get(t)
		c := cr.GetCondition(userlifecyclev1alpha1.TypeGrantsRemoved)
		if i == 0 {
			since = c.LastTransitionTime
		} else if !c.LastTransitionTime.Equal(&since) {
			t.Fatalf("pass %d: lastTransitionTime moved from %v to %v", i, since, c.LastTransitionTime)
		}
	}
}

// A conflict of the namespace itself is a mark that could not be set: the deletions go on.
func TestAConflictOfTheNamespaceDoesNotStopTheDeletions(t *testing.T) {
	x := newEndFx(t, fullEnd())
	x.makeBinding(t, "owned")
	x.conflictNS = true
	x.pass(t)
	x.wantCond(t, "False", "MarkMissing")
	if x.hasBinding(t, "owned", "generated") {
		t.Fatal("the binding was not deleted")
	}
}

// An object that was deleted and made again under the same name is not the object the pass started from.
func TestAnObjectMadeAgainIsNotWrittenTo(t *testing.T) {
	x := newEndFx(t, fullEnd(), func(cr *userlifecyclev1alpha1.UserLifecycle) {
		cr.Status.AccountDisabledAt, cr.Status.AccountDisabledSeenAt, cr.Status.SessionsLoggedOutAt = nil, nil, nil
	})
	g := x.gateway(t)
	g.disabled = false
	x.makeBinding(t, "owned")
	old, _ := x.get(t)
	stale := old.DeepCopy()
	cur, _ := x.get(t)
	cur.Finalizers = nil
	if err := x.e.kube.Update(context.Background(), cur); err != nil {
		t.Fatal(err)
	}
	if err := x.e.kube.Delete(context.Background(), cur); err != nil {
		t.Fatal(err)
	}
	again := &userlifecyclev1alpha1.UserLifecycle{ObjectMeta: metav1.ObjectMeta{Name: stale.Name, UID: types.UID("another-uid")}, Spec: stale.Spec}
	if err := x.e.kube.Create(context.Background(), again); err != nil {
		t.Fatal(err)
	}
	if err := x.e.Update(context.Background(), stale); !apierrors.IsConflict(err) {
		t.Fatalf("Update from the object of an earlier life: %v, want a conflict", err)
	}
	got, _ := x.get(t)
	if got.Status.AccountDisabledAt != nil || got.Status.LastGrantDeletedAt != nil {
		t.Fatalf("the new object was written to: %+v", got.Status)
	}
	if !x.hasBinding(t, "owned", "generated") {
		t.Fatal("grants were deleted by a pass of an object that is gone")
	}
}

// The id of the account is stored together with the fact that it was disabled.
func TestTheAccountIdIsStoredWithTheDisabling(t *testing.T) {
	x := newEndFx(t, fullEnd(), func(cr *userlifecyclev1alpha1.UserLifecycle) {
		cr.Status.AccountDisabledAt, cr.Status.AccountDisabledSeenAt, cr.Status.SessionsLoggedOutAt = nil, nil, nil
	})
	g := x.gateway(t)
	g.disabled = false
	cr, _ := x.get(t)
	cr.Status.AccountID = "id-77"
	if err := x.e.Update(context.Background(), stored(t, x.e.kube, cr)); err != nil {
		t.Fatal(err)
	}
	got, _ := x.get(t)
	if got.Status.AccountID != "id-77" || got.Status.AccountDisabledAt == nil {
		t.Fatalf("accountID %q, disabledAt %v", got.Status.AccountID, got.Status.AccountDisabledAt)
	}
}
