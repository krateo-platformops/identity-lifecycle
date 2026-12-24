package userlifecycle

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
)

// A read of the open sessions that fails does not hold up the deletion of grants: the pass goes on, GrantsRemoved is not True, and the pass
// ends with the error (the same words every time; what the server said is in the log).

const sessionsServerText = "503 the sessions endpoint is overloaded"

func (x *endFx) reconcileErr(t *testing.T) error {
	t.Helper()
	_, err := x.r.Reconcile(context.Background(), reconcile.Request{NamespacedName: x.key})
	return err
}

func TestAFailedSessionsReadStillDeletesGrantsAndIsNotAnEnd(t *testing.T) {
	x, g := finished(t)
	g.listErr = errors.New(sessionsServerText)
	x.makeBinding(t, "owned") // a grant that came back
	before, _ := x.get(t)
	x.clk.Advance(time.Minute)
	err := x.reconcileErr(t)
	if err == nil || !strings.Contains(err.Error(), "open sessions of the account could not be read") || strings.Contains(err.Error(), sessionsServerText) {
		t.Fatalf("the pass ended with %v, want the fixed error without the server's text", err)
	}
	if x.bindingsOfPerson(t) != 0 {
		t.Fatal("the grant that came back was not deleted while the sessions could not be read")
	}
	if s, r := x.cond(t); s == "True" {
		t.Fatalf("GrantsRemoved is True/%s", r)
	}
	after, _ := x.get(t)
	if !before.Status.SessionsLoggedOutAt.Equal(after.Status.SessionsLoggedOutAt) || g.logouts != 0 {
		t.Fatalf("the recorded sign-out changed: %v then %v (%d sign-outs)", before.Status.SessionsLoggedOutAt, after.Status.SessionsLoggedOutAt, g.logouts)
	}
	g.listErr = nil
	x.clk.Advance(time.Minute)
	x.passes(t, 3)
	x.clk.Advance(signInWindow + time.Minute)
	x.passes(t, 2)
	x.wantCond(t, "True", "NothingLeft")
}

func TestAFailedSessionsReadWithTheEndOfAccessOffStillDeletesAndTouchesNoCondition(t *testing.T) {
	// With the search setting off, a binding without the label is looked for in the namespaces the lifecycle names.
	x := newEndFx(t, nil, func(cr *userlifecyclev1alpha1.UserLifecycle) { cr.Spec.TargetNamespaces = []string{"owned"} })
	g := &sessionGateway{scriptGateway: x.gateway(t), listErr: errors.New(sessionsServerText)}
	x.e.gw = g
	x.makeBinding(t, "owned")
	err := x.reconcileErr(t)
	if err == nil || !strings.Contains(err.Error(), "open sessions of the account could not be read") {
		t.Fatalf("the pass ended with %v", err)
	}
	// This one, not all of the person: the others of the fixture are in namespaces this lifecycle does not name.
	if err := x.e.kube.Get(context.Background(), client.ObjectKey{Namespace: "owned", Name: "generated"}, &rbacv1.RoleBinding{}); !apierrors.IsNotFound(err) {
		t.Fatalf("the grant was not deleted: %v", err)
	}
	cr, _ := x.get(t)
	for _, c := range cr.Status.Conditions {
		if c.Type == userlifecyclev1alpha1.TypeGrantsRemoved {
			t.Fatalf("GrantsRemoved was written with the end of access off: %+v", c)
		}
	}
}

func TestAFailedReadOfTheAccountDeletesNothing(t *testing.T) {
	x, g := finished(t)
	g.accountErr = errors.New("the identity provider is down")
	x.makeBinding(t, "owned")
	x.clk.Advance(time.Minute)
	if err := x.reconcileErr(t); err == nil {
		t.Fatal("no error")
	}
	if x.bindingsOfPerson(t) != 1 {
		t.Fatal("a grant was deleted without knowing the account")
	}
	x.wantCond(t, "False", "Working")
}

func TestAFailingSessionsReadThreePassesLeavesTheStatusAlone(t *testing.T) {
	x, g := finished(t)
	g.listErr = errors.New(sessionsServerText)
	x.clk.Advance(time.Minute)
	_ = x.reconcileErr(t) // the first one says Working
	x.calls = nil
	before := x.statusJSON(t)
	for i := 0; i < 3; i++ {
		if err := x.reconcileErr(t); err == nil {
			t.Fatal("no error")
		}
		if got := x.statusJSON(t); got != before {
			t.Fatalf("pass %d changed the status:\nbefore %s\nafter  %s", i+1, before, got)
		}
	}
	if x.index("status patch") >= 0 {
		t.Fatalf("a status patch was sent: %v", x.calls)
	}
	x.wantCond(t, "False", "Working")
}
