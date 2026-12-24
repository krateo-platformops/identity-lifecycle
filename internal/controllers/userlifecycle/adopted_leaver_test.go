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
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynfake "k8s.io/client-go/dynamic/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

// A GroupMembership that appears after the user was deactivated, and even
// after the lifecycle reached Deprovisioned (the adoption of a member the
// leaver never knew of), is found by the next pass: Observe lists the grants on
// every pass while the user is Deactivated, the lifecycle leaves Deprovisioned
// for Deprovisioning, and Update deletes it. No change of the leaver is needed.
func TestGroupMembershipAppearingAfterDeprovisionIsRemoved(t *testing.T) {
	gvr := groupmembershipv1alpha1.GroupMembershipGroupVersionResource
	scheme := runtime.NewScheme()
	if err := rbacv1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
		map[schema.GroupVersionResource]string{gvr: groupmembershipv1alpha1.GroupMembershipKind + "List"},
		groupMembership("bob-one", "tenant-one", "bob"), // another user's, the control
	)
	e := &external{
		kube: fake.NewClientBuilder().WithScheme(withUL(scheme)).WithStatusSubresource(&userlifecyclev1alpha1.UserLifecycle{}).Build(),
		dyn:  dyn,
		gw:   idp.NopGateway{},
		log:  logging.NewNopLogger(),
		rec:  plumbingevent.NewNopRecorder(),
	}
	cr := &userlifecyclev1alpha1.UserLifecycle{
		ObjectMeta: metav1.ObjectMeta{Name: "alice"},
		Spec: userlifecyclev1alpha1.UserLifecycleSpec{
			Username: "alice",
			State:    userlifecyclev1alpha1.StateDeactivated,
			IdentityResources: []userlifecyclev1alpha1.IdentityResourceRef{
				{Group: gvr.Group, Version: gvr.Version, Resource: gvr.Resource},
			},
		},
	}
	ctx := context.Background()

	obs, err := e.Observe(ctx, cr)
	if err != nil || !obs.ResourceUpToDate || cr.Status.Phase != userlifecyclev1alpha1.PhaseDeprovisioned {
		t.Fatalf("precondition: alice has nothing to remove and is Deprovisioned, got %s (%+v) %v", cr.Status.Phase, obs, err)
	}

	// The adoption creates alice's GroupMembership, labelled for the leaver.
	adopted := groupMembership("adopted-alice-0123456789", "tenant-one", "alice")
	if _, err := dyn.Resource(gvr).Namespace("tenant-one").Create(ctx, adopted, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}

	obs, err = e.Observe(ctx, cr)
	if err != nil {
		t.Fatal(err)
	}
	if obs.ResourceUpToDate || cr.Status.Phase != userlifecyclev1alpha1.PhaseDeprovisioning || *cr.Status.RemainingGrants != 1 {
		t.Fatalf("the late GroupMembership is found: want Deprovisioning with 1 grant, got %s remaining %d (%+v)", cr.Status.Phase, *cr.Status.RemainingGrants, obs)
	}
	if err := e.Update(ctx, stored(t, e.kube, cr)); err != nil {
		t.Fatal(err)
	}
	if _, err := dyn.Resource(gvr).Namespace("tenant-one").Get(ctx, "adopted-alice-0123456789", metav1.GetOptions{}); !kerrors.IsNotFound(err) {
		t.Fatalf("the late GroupMembership is deleted, got %v", err)
	}
	if _, err := dyn.Resource(gvr).Namespace("tenant-one").Get(ctx, "bob-one", metav1.GetOptions{}); err != nil {
		t.Fatalf("control: another user's GroupMembership survives: %v", err)
	}
	if _, err = e.Observe(ctx, cr); err != nil || cr.Status.Phase != userlifecyclev1alpha1.PhaseDeprovisioned {
		t.Fatalf("Deprovisioned again, got %s %v", cr.Status.Phase, err)
	}
}
