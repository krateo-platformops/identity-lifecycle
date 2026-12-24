package agentclientrequest

import (
	"context"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	v1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/agentclientrequest/v1alpha1"
)

// revokedMeanwhile revokes an enabled request while f happens right before the
// KOG CR is patched. It returns the error of the pass.
func revokedMeanwhile(t *testing.T, f func(*harness, *v1alpha1.AgentClientRequest)) (*harness, *v1alpha1.AgentClientRequest, error) {
	t.Helper()
	e, r := enabledRequest(t)
	cur := withRV(e, r)
	decide(cur, v1alpha1.DecisionRevoked, "bob")
	if err := e.kube.Update(context.Background(), cur); err != nil {
		t.Fatal(err)
	}
	e.r.kube = interceptor.NewClient(e.kube.(client.WithWatch), interceptor.Funcs{
		Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, p client.Patch, opts ...client.PatchOption) error {
			if g := f; g != nil {
				f = nil
				g(e, r)
			}
			return c.Patch(ctx, obj, p, opts...)
		},
	})
	_, err := e.r.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(r)})
	return e, r, err
}

// A decision is carried out on the KOG CR that was read, never on the next one
// of its name; the next pass reads that one.
func TestADecisionIsNotCarriedOutOnTheNextKOGCRUnread(t *testing.T) {
	e, r, err := revokedMeanwhile(t, func(e *harness, r *v1alpha1.AgentClientRequest) {
		old := e.kogOf(r)
		next := old.DeepCopy()
		next.SetUID("kog-2")
		next.SetResourceVersion("")
		if err := e.kube.Delete(context.Background(), old); err != nil {
			t.Fatal(err)
		}
		if err := e.kube.Create(context.Background(), next); err != nil {
			t.Fatal(err)
		}
	})
	if err == nil {
		t.Error("a refused patch is an error, so that the next pass reads again")
	}
	if u := e.kogOf(r); u.GetUID() != "kog-2" || !kogEnabled(u) {
		t.Fatalf("the next CR of the name was written to unread: %s enabled %t", u.GetUID(), kogEnabled(u))
	}
	e.reconcile(r)
	if kogEnabled(e.kogOf(r)) {
		t.Error("the next pass reads the CR that is there now, and disables it")
	}
}

// A status written since the CR was read does not hold a revocation up.
func TestARevocationDoesNotWaitForAnotherWriter(t *testing.T) {
	var before string
	e, r, err := revokedMeanwhile(t, func(e *harness, r *v1alpha1.AgentClientRequest) {
		u := e.kogOf(r)
		before = u.GetResourceVersion()
		if err := unstructured.SetNestedField(u.Object, "written since", "status", "name"); err != nil {
			t.Fatal(err)
		}
		if err := e.kube.Update(context.Background(), u); err != nil {
			t.Fatal(err)
		}
		if e.kogOf(r).GetResourceVersion() == before {
			t.Fatal("setup: the CR did not change")
		}
	})
	if err != nil || before == "" {
		t.Fatalf("the revocation must go through at once: %v", err)
	}
	if u := e.kogOf(r); kogEnabled(u) {
		t.Error("the client is still enabled")
	}
}
