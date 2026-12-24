package userlifecycle

import (
	"context"
	"testing"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	"github.com/krateo-platformops/provider-runtime/pkg/reconciler/reconcilertest"
)

// provider-runtime v1.8.0's Ready contract: every Observe that succeeds sets Ready. One check per
// outcome of Observe. Its two errors (listing grants, querying the identity provider) come before
// any Ready write, so neither is wrapped with reconciler.ReadyAssessed.

func observeReady(t *testing.T, e *external, cr *userlifecyclev1alpha1.UserLifecycle) commonv1.Condition {
	t.Helper()
	if _, err := reconcilertest.AssertObserveSetsReady(t, context.Background(), e, cr); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	return cr.GetCondition(commonv1.TypeReady)
}

func TestReadyWhenTheUserIsActive(t *testing.T) {
	e := newFixture(t, &fakeGateway{})
	c := observeReady(t, e, newUserLifecycle(userlifecyclev1alpha1.StateActive))
	if c.Reason != commonv1.ReasonAvailable {
		t.Fatalf("want Ready %s, got %s", commonv1.ReasonAvailable, c.Reason)
	}
}

func TestReadyWhileDeprovisioning(t *testing.T) {
	e := newFixture(t, &fakeGateway{})
	cr := newUserLifecycle(userlifecyclev1alpha1.StateDeactivated)
	cr.Spec.TargetNamespaces = []string{"tenant-a", "tenant-b"}
	c := observeReady(t, e, cr)
	if c.Reason != commonv1.ReasonUnavailable || c.Message == "" {
		t.Fatalf("want Ready %s saying why, got %s %q", commonv1.ReasonUnavailable, c.Reason, c.Message)
	}
}

func TestReadyWhenFullyDeprovisioned(t *testing.T) {
	gw := &fakeGateway{}
	e := newFixture(t, gw)
	cr := newUserLifecycle(userlifecyclev1alpha1.StateDeactivated)
	cr.Spec.TargetNamespaces = []string{"tenant-a", "tenant-b"}
	if err := e.Update(context.Background(), stored(t, e.kube, cr)); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	c := observeReady(t, e, cr)
	if c.Reason != commonv1.ReasonAvailable {
		t.Fatalf("want Ready %s, got %s %q", commonv1.ReasonAvailable, c.Reason, c.Message)
	}
	if cr.Status.Phase != userlifecyclev1alpha1.PhaseDeprovisioned {
		t.Fatalf("want phase %s, got %s", userlifecyclev1alpha1.PhaseDeprovisioned, cr.Status.Phase)
	}
}
