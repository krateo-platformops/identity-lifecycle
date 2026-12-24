package userlifecycle

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	at "github.com/krateo-platformops/identity-lifecycle/internal/auditing/auditingtest"
)

const withFinalizer = "finalizer.managedresource.krateo.io"

func hasFinalizer(cr *userlifecyclev1alpha1.UserLifecycle) { cr.Finalizers = []string{withFinalizer} }

// A binding made shortly before the first deletion and refused every time is retried at growing intervals, and each pass commits a new
// time of deletion: it has not come back at any of them.
func TestABindingThatIsAlwaysRefusedNeverCountsAsComeBack(t *testing.T) {
	x := newEndFx(t, fullEnd(), hasFinalizer)
	x.makeBinding(t, "owned")
	x.refuse = map[string]bool{"generated": true}
	_, _ = x.r.Reconcile(context.Background(), reconcile.Request{NamespacedName: x.key})
	for _, d := range []time.Duration{1, 2, 4, 8, 16, 32, 64, 128} {
		x.clk.Advance(d * time.Second)
		x.pass(t)
		if n := x.ev.count(reasonGrantsCameBack); n != 0 {
			t.Fatalf("%d events that grants came back", n)
		}
		if m := x.message(t); strings.Contains(m, "something makes them again") {
			t.Fatalf("message %q", m)
		}
	}
}

// A binding that comes back (another object) and is then refused is counted once, not at every pass.
func TestABindingThatComesBackAndIsThenRefusedIsCountedOnce(t *testing.T) {
	x := newEndFx(t, fullEnd(), hasFinalizer)
	x.makeBinding(t, "owned")
	x.pass(t)
	x.clk.Advance(11 * time.Second)
	x.pass(t)
	x.wantCond(t, "True", "NothingLeft")
	x.refuse = map[string]bool{"generated": true}
	x.clk.Advance(2 * time.Minute)
	x.makeBinding(t, "owned")
	x.pass(t)
	cr, _ := x.get(t)
	if n := x.e.back.n[cr.UID]; n != 1 {
		t.Fatalf("counted %d, want once", n)
	}
	for i := 0; i < backWarnAfter+3; i++ {
		x.clk.Advance(2 * time.Minute)
		x.pass(t)
	}
	if n := x.ev.count(reasonGrantsCameBack); n != 0 {
		t.Fatalf("%d events that grants came back", n)
	}
	if n := x.e.back.n[cr.UID]; n != 0 {
		t.Fatalf("the counter is %d: not in a row", n)
	}
}

// Fifty refused bindings: all are tried, the message names the first ones and counts the rest, and the API error is still found.
func TestManyRefusedDeletionsGiveABoundedMessage(t *testing.T) {
	x := newEndFx(t, fullEnd(), hasFinalizer)
	x.refuse = map[string]bool{}
	for i := 0; i < 50; i++ {
		name := fmt.Sprintf("bulk-%02d", i)
		rb := userBinding(name, at.Affected)
		rb.UID = types.UID("uid-" + name)
		x.bind(t, rb, "owned")
		x.refuse[name] = true
	}
	_, err := x.r.Reconcile(context.Background(), reconcile.Request{NamespacedName: x.key})
	if err == nil {
		t.Fatal("no error")
	}
	tried := 0
	for _, c := range x.calls {
		if strings.HasPrefix(c, "delete bulk-") {
			tried++
		}
	}
	if tried != 50 {
		t.Fatalf("%d of 50 deletions were tried", tried)
	}
	var st apierrors.APIStatus
	if !errors.As(err, &st) || !apierrors.IsForbidden(err) {
		t.Fatalf("the API error is not found in %v", err)
	}
	m := x.message(t)
	if len(m) > 4000 || !strings.Contains(m, "and 45 more") || !strings.Contains(m, "bulk-00") {
		t.Fatalf("%d characters: %q", len(m), m)
	}
	if len(err.Error()) > 4000 {
		t.Fatalf("the error has %d characters", len(err.Error()))
	}
}

// Conflicts come last, so that the first API error in the tree is not a conflict while another kind is there.
func TestCollectedErrorsPutConflictsLast(t *testing.T) {
	gr := schema.GroupResource{Resource: "rolebindings"}
	err := collect([]error{apierrors.NewConflict(gr, "a", errors.New("changed")), apierrors.NewForbidden(gr, "b", errors.New("refused"))})
	if apierrors.IsConflict(err) || !apierrors.IsForbidden(err) {
		t.Fatalf("conflict %v, forbidden %v", apierrors.IsConflict(err), apierrors.IsForbidden(err))
	}
}
