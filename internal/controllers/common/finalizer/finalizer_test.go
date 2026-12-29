package finalizer

import (
	"context"
	"slices"
	"testing"

	"github.com/krateo-platformops/provider-runtime/pkg/reconciler"
	"github.com/krateo-platformops/provider-runtime/pkg/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
)

func rig(t *testing.T, finalizers ...string) (client.Client, *groupmembershipv1alpha1.GroupMembership, resource.Finalizer) {
	t.Helper()
	s := runtime.NewScheme()
	if err := groupmembershipv1alpha1.SchemeBuilder.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	cr := &groupmembershipv1alpha1.GroupMembership{ObjectMeta: metav1.ObjectMeta{Name: "gm", Namespace: "ns", Finalizers: finalizers}}
	c := fake.NewClientBuilder().WithScheme(s).WithObjects(cr).Build()
	return c, cr, New(c)
}

func stored(t *testing.T, c client.Client) []string {
	t.Helper()
	got := &groupmembershipv1alpha1.GroupMembership{}
	if err := c.Get(context.Background(), client.ObjectKey{Namespace: "ns", Name: "gm"}, got); err != nil {
		t.Fatal(err)
	}
	return got.GetFinalizers()
}

func TestANewObjectGetsOnlyTheEarlierName(t *testing.T) {
	c, cr, f := rig(t)
	if err := f.AddFinalizer(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	if got := stored(t, c); !slices.Equal(got, []string{reconciler.FinalizerName}) {
		t.Fatalf("finalizers %v, want only %q", got, reconciler.FinalizerName)
	}
}

func TestAnObjectWithTheNewerNameIsLeftAlone(t *testing.T) {
	c, cr, f := rig(t, reconciler.QualifiedFinalizerName)
	if err := f.AddFinalizer(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	if got := stored(t, c); !slices.Equal(got, []string{reconciler.QualifiedFinalizerName}) {
		t.Fatalf("finalizers %v, want the newer name unchanged and nothing added or swapped", got)
	}
}

func TestAnObjectWithTheEarlierNameKeepsItAndIsNotSwapped(t *testing.T) {
	c, cr, f := rig(t, reconciler.FinalizerName)
	if err := f.AddFinalizer(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	if got := stored(t, c); !slices.Equal(got, []string{reconciler.FinalizerName}) {
		t.Fatalf("finalizers %v, want the earlier name unchanged", got)
	}
}

func TestAnObjectWithBothNamesIsFreedAtDeletion(t *testing.T) {
	c, cr, f := rig(t, reconciler.FinalizerName, reconciler.QualifiedFinalizerName, "example.com/other")
	if err := f.RemoveFinalizer(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	if got := stored(t, c); !slices.Equal(got, []string{"example.com/other"}) {
		t.Fatalf("finalizers %v, want both names removed and the other controller's kept", got)
	}
}
