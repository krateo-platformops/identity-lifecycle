package userlifecycle

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	at "github.com/krateo-platformops/identity-lifecycle/internal/auditing/auditingtest"
)

func (x *endFx) clusterBindingExists(t *testing.T, name string) bool {
	t.Helper()
	err := x.e.kube.Get(context.Background(), client.ObjectKey{Name: name}, &rbacv1.ClusterRoleBinding{})
	if err != nil && !isNotFound(err) {
		t.Fatal(err)
	}
	return err == nil
}

func isNotFound(err error) bool { return err != nil && strings.Contains(err.Error(), "not found") }

// The stored object has an account, ours has none: nothing proves it is the same one.
func TestTheDisablingIsNotWrittenWhenOnlyTheStoredObjectHasAnAccount(t *testing.T) {
	d := newDisablingFx(t)
	d.stale.Status.AccountID = ""
	d.change(t, func(cr *userlifecyclev1alpha1.UserLifecycle) { cr.Status.AccountID = "id-2" })
	err := d.commit(t)
	var s *staleObjectError
	if err == nil || errors.As(err, &s) {
		t.Fatalf("error %v, want an error about the account", err)
	}
	if got, _ := d.get(t); got.Status.AccountDisabledAt != nil {
		t.Fatal("it was written")
	}
}

// The disabling is recorded on the newer object, and the error says so.
func TestTheErrorOfARecordedDisablingSaysSo(t *testing.T) {
	d := newDisablingFx(t)
	d.change(t, func(cr *userlifecyclev1alpha1.UserLifecycle) { cr.Labels = map[string]string{"edited": "yes"} })
	err := d.commit(t)
	wantStale(t, err)
	if !strings.Contains(err.Error(), "recorded on the newer object") || strings.Contains(err.Error(), "cannot record") {
		t.Fatalf("error %q", err)
	}
}

// A binding whose deletion is refused is still there, and has not come back: Working with the error, no event, no text, no trigger,
// also after the window with the mark off. Every other grant is deleted in the same pass, and the error says that a grant was not deleted.
func TestARefusedDeletionIsNotAComeBack(t *testing.T) {
	for name, markOn := range map[string]bool{"mark on": true, "mark off": false} {
		t.Run(name, func(t *testing.T) {
			ul := fullEnd()
			ul.AccessMark.Enabled = markOn
			x := newEndFx(t, ul, func(cr *userlifecyclev1alpha1.UserLifecycle) {
				cr.Finalizers = []string{"finalizer.managedresource.krateo.io"}
			})
			x.refuse = map[string]bool{"grant-b": true}
			_, err := x.r.Reconcile(context.Background(), reconcile.Request{NamespacedName: x.key})
			if err == nil || !strings.Contains(err.Error(), "cannot delete a grant of the person") {
				t.Fatalf("error %v, want one that says a grant was not deleted", err)
			}
			if x.hasBinding(t, at.SandboxNamespace, "grant-sandbox") || x.clusterBindingExists(t, "cluster-grant") {
				t.Fatal("the grants after the refused one were not deleted in the same pass")
			}
			if !x.hasBinding(t, "tenant-b", "grant-b") {
				t.Fatal("the refused binding is gone")
			}
			for i := 0; i < backWarnAfter+2; i++ {
				x.clk.Advance(20 * time.Minute) // also after the window
				x.pass(t)
				x.wantCond(t, "False", "Working")
				cr, _ := x.get(t)
				if c := cr.GetCondition(userlifecyclev1alpha1.TypeGrantsRemoved); strings.Contains(c.Message, "something makes them again") {
					t.Fatalf("pass %d: %q", i, c.Message)
				}
			}
			if n := x.ev.count(reasonGrantsCameBack); n != 0 {
				t.Fatalf("%d events that grants came back: nothing came back", n)
			}
			if _, ok := x.ns(t, "owned").Annotations[trigger]; ok {
				t.Fatal("the policies were told to look again")
			}
		})
	}
}

// A binding made again after the deletion counts as come back, also when the clock of the API server is behind ours.
func TestABindingMadeAgainComesBackWithAServerClockBehind(t *testing.T) {
	x := newEndFx(t, fullEnd())
	x.serverBehind = 20 * time.Second
	x.makeBinding(t, "owned")
	x.pass(t)
	x.clk.Advance(11 * time.Second)
	x.pass(t)
	x.wantCond(t, "True", "NothingLeft")
	for i := 1; i <= backWarnAfter; i++ {
		x.clk.Advance(2 * time.Minute)
		x.makeBinding(t, "owned")
		x.pass(t)
		x.wantCond(t, "False", "Working")
	}
	if n := x.ev.count(reasonGrantsCameBack); n != 1 {
		t.Fatalf("%d events, want one", n)
	}
	if _, ok := x.ns(t, "owned").Annotations[trigger]; !ok {
		t.Fatal("the policies were not told to look again")
	}
	cr, _ := x.get(t)
	if c := cr.GetCondition(userlifecyclev1alpha1.TypeGrantsRemoved); !strings.Contains(c.Message, "something makes them again") {
		t.Fatalf("message %q", c.Message)
	}
}

// A refused ClusterRoleBinding does not keep the grants that come after it from being tried.
func TestARefusedClusterBindingDoesNotStopTheRest(t *testing.T) {
	x := newEndFx(t, fullEnd(), func(cr *userlifecyclev1alpha1.UserLifecycle) {
		cr.Finalizers = []string{"finalizer.managedresource.krateo.io"}
	})
	x.refuse = map[string]bool{"cluster-grant": true}
	_, err := x.r.Reconcile(context.Background(), reconcile.Request{NamespacedName: x.key})
	if err == nil || !strings.Contains(err.Error(), "cannot delete a grant of the person") {
		t.Fatalf("error %v", err)
	}
	if x.hasBinding(t, at.SandboxNamespace, "grant-sandbox") || x.hasBinding(t, "tenant-b", "grant-b") {
		t.Fatal("the role bindings were not deleted")
	}
}

// The end time counts from the sign-out too: there is none before the sign-out is recorded.
func TestAccessEndsByWaitsForTheSignOut(t *testing.T) {
	ul := fullEnd()
	ul.SessionLifetimeSeconds, ul.SessionEndMarginSeconds = 3600, 900
	x := newEndFx(t, ul, func(cr *userlifecyclev1alpha1.UserLifecycle) { cr.Status.SessionsLoggedOutAt = nil })
	g := x.gateway(t)
	g.logoutErr = errors.New("the identity provider is down")
	x.pass(t)
	for i := 0; i < 2; i++ {
		x.clk.Advance(time.Minute)
		x.pass(t)
		if cr, _ := x.get(t); cr.Status.AccessEndsBy != nil {
			t.Fatalf("pass %d: accessEndsBy %v before the sign-out", i, cr.Status.AccessEndsBy)
		}
	}
	g.logoutErr = nil
	x.clk.Advance(time.Minute)
	x.passes(t, 2)
	cr, _ := x.get(t)
	if cr.Status.SessionsLoggedOutAt == nil || cr.Status.AccessEndsBy == nil {
		t.Fatalf("logged out %v, accessEndsBy %v", cr.Status.SessionsLoggedOutAt, cr.Status.AccessEndsBy)
	}
	if want := cr.Status.SessionsLoggedOutAt.Add(4500 * time.Second); !cr.Status.AccessEndsBy.Time.Equal(want) {
		t.Fatalf("accessEndsBy %v, want %v", cr.Status.AccessEndsBy, metav1.NewTime(want))
	}
}

// The earliest time the removal can be confirmed is the end of the sign-in window, and it goes with the deactivation.
func TestGrantsRemovedNotBefore(t *testing.T) {
	x := newEndFx(t, fullEnd())
	x.passes(t, 2)
	cr, _ := x.get(t)
	end, ok := windowEnd(cr)
	if !ok || cr.Status.GrantsRemovedNotBefore == nil || !cr.Status.GrantsRemovedNotBefore.Time.Equal(end.Truncate(time.Second)) {
		t.Fatalf("notBefore %v, window ends %v", cr.Status.GrantsRemovedNotBefore, end)
	}
	clearEnd(cr)
	if cr.Status.GrantsRemovedNotBefore != nil {
		t.Fatal("kept after the end of the deactivation")
	}
}
