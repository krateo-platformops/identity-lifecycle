package userlifecycle

import (
	"context"
	"testing"

	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"
	rbacv1 "k8s.io/api/rbac/v1"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynfake "k8s.io/client-go/dynamic/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func groupMembership(name, namespace, username string) *unstructured.Unstructured {
	gvk := groupmembershipv1alpha1.GroupMembershipGroupVersionKind
	return &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": gvk.GroupVersion().String(),
		"kind":       gvk.Kind,
		"metadata": map[string]interface{}{
			"name":      name,
			"namespace": namespace,
			"labels":    map[string]interface{}{userlifecyclev1alpha1.UserLabel: username},
		},
		"spec": map[string]interface{}{"username": username, "group": "child:" + namespace + ":member"},
	}}
}

// TestDeactivationDeletesLabelledGroupMemberships: a GroupMembership labelled
// identity.krateo.io/user=<username> is an identity resource like any other.
// Listed in spec.identityResources, deactivating the user deletes it (its own
// finalizer then removes the membership at the identity provider), and leaves
// another user's GroupMembership alone.
func TestDeactivationDeletesLabelledGroupMemberships(t *testing.T) {
	gvr := groupmembershipv1alpha1.GroupMembershipGroupVersionResource

	scheme := runtime.NewScheme()
	if err := rbacv1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
		map[schema.GroupVersionResource]string{gvr: groupmembershipv1alpha1.GroupMembershipKind + "List"},
		groupMembership("alice-acme", "tenant-acme", "alice"),
		groupMembership("alice-beta", "tenant-beta", "alice"),
		groupMembership("bob-acme", "tenant-acme", "bob"),
	)
	e := &external{
		kube: fake.NewClientBuilder().WithScheme(scheme).Build(),
		dyn:  dyn,
		gw:   idp.NopGateway{},
		log:  logging.NewNopLogger(),
		rec:  plumbingevent.NewNopRecorder(),
	}
	cr := &userlifecyclev1alpha1.UserLifecycle{
		ObjectMeta: metav1.ObjectMeta{Name: "alice"},
		Spec: userlifecyclev1alpha1.UserLifecycleSpec{
			Username:         "alice",
			State:            userlifecyclev1alpha1.StateDeactivated,
			TargetNamespaces: []string{"tenant-acme"},
			IdentityResources: []userlifecyclev1alpha1.IdentityResourceRef{
				{Group: gvr.Group, Version: gvr.Version, Resource: gvr.Resource}, // every namespace
			},
		},
	}

	if _, err := e.Observe(context.Background(), cr); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got := *cr.Status.RemainingGrants; got != 2 {
		t.Fatalf("want alice's 2 GroupMemberships selected by label, got %d", got)
	}

	if err := e.Update(context.Background(), cr); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, key := range [][2]string{{"tenant-acme", "alice-acme"}, {"tenant-beta", "alice-beta"}} {
		_, err := dyn.Resource(gvr).Namespace(key[0]).Get(context.Background(), key[1], metav1.GetOptions{})
		if !kerrors.IsNotFound(err) {
			t.Fatalf("GroupMembership %s/%s of the deactivated user must be deleted, got %v", key[0], key[1], err)
		}
	}
	if _, err := dyn.Resource(gvr).Namespace("tenant-acme").Get(context.Background(), "bob-acme", metav1.GetOptions{}); err != nil {
		t.Fatalf("another user's GroupMembership must survive: %v", err)
	}

	obs, err := e.Observe(context.Background(), cr)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !obs.ResourceUpToDate || cr.Status.Phase != userlifecyclev1alpha1.PhaseDeprovisioned {
		t.Fatalf("want Deprovisioned, got %s (%+v)", cr.Status.Phase, obs)
	}
}
