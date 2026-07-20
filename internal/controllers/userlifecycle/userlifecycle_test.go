package userlifecycle

import (
	"context"
	"testing"

	userlifecyclev1alpha1 "github.com/braghettos/krateo-identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/braghettos/krateo-identity-lifecycle/internal/clients/idp"
	plumbingevent "github.com/krateoplatformops/plumbing/kubeutil/event"
	"github.com/krateoplatformops/provider-runtime/pkg/logging"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynfake "k8s.io/client-go/dynamic/fake"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func clientKey(namespace, name string) client.ObjectKey {
	return client.ObjectKey{Namespace: namespace, Name: name}
}

const testUser = "mario.rossi"

var identityGVR = schema.GroupVersionResource{
	Group:    "keystone.ogen.krateo.io",
	Version:  "v1alpha1",
	Resource: "identitymappings",
}

// fakeGateway records the identity-provider hook invocations.
type fakeGateway struct {
	disabled     bool
	disableCalls int
	logoutCalls  int
}

func (f *fakeGateway) IsDisabled(_ context.Context, _ string) (bool, error) { return f.disabled, nil }
func (f *fakeGateway) Disable(_ context.Context, _ string) error {
	f.disableCalls++
	f.disabled = true
	return nil
}
func (f *fakeGateway) Logout(_ context.Context, _ string) error {
	f.logoutCalls++
	return nil
}

func newFixture(t *testing.T, gw idp.Gateway) *external {
	t.Helper()

	scheme := runtime.NewScheme()
	if err := rbacv1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}

	rbBySubject := &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "grant-by-subject", Namespace: "tenant-a"},
		Subjects:   []rbacv1.Subject{{Kind: rbacv1.UserKind, Name: testUser}},
		RoleRef:    rbacv1.RoleRef{Kind: "ClusterRole", Name: "viewer"},
	}
	rbByLabel := &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "grant-by-label",
			Namespace: "tenant-b",
			Labels:    map[string]string{userlifecyclev1alpha1.UserLabel: testUser},
		},
		Subjects: []rbacv1.Subject{{Kind: rbacv1.GroupKind, Name: "some-group"}},
		RoleRef:  rbacv1.RoleRef{Kind: "ClusterRole", Name: "editor"},
	}
	rbOtherUser := &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "grant-other-user", Namespace: "tenant-a"},
		Subjects:   []rbacv1.Subject{{Kind: rbacv1.UserKind, Name: "someone.else"}},
		RoleRef:    rbacv1.RoleRef{Kind: "ClusterRole", Name: "viewer"},
	}
	crb := &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "cluster-grant"},
		Subjects:   []rbacv1.Subject{{Kind: rbacv1.UserKind, Name: testUser}},
		RoleRef:    rbacv1.RoleRef{Kind: "ClusterRole", Name: "org-admin"},
	}

	kube := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(rbBySubject, rbByLabel, rbOtherUser, crb).
		Build()

	identity := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": identityGVR.Group + "/" + identityGVR.Version,
			"kind":       "IdentityMapping",
			"metadata": map[string]interface{}{
				"name":      "native-identity",
				"namespace": "tenant-a",
				"labels": map[string]interface{}{
					userlifecyclev1alpha1.UserLabel: testUser,
				},
			},
		},
	}

	dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
		map[schema.GroupVersionResource]string{identityGVR: "IdentityMappingList"},
		identity)

	return &external{
		kube: kube,
		dyn:  dyn,
		gw:   gw,
		log:  logging.NewNopLogger(),
		rec:  plumbingevent.NewNopRecorder(),
	}
}

func newUserLifecycle(state string) *userlifecyclev1alpha1.UserLifecycle {
	return &userlifecyclev1alpha1.UserLifecycle{
		ObjectMeta: metav1.ObjectMeta{Name: testUser},
		Spec: userlifecyclev1alpha1.UserLifecycleSpec{
			Username: testUser,
			State:    state,
			IdentityResources: []userlifecyclev1alpha1.IdentityResourceRef{
				{Group: identityGVR.Group, Version: identityGVR.Version, Resource: identityGVR.Resource},
			},
		},
	}
}

func TestObserveActiveUserIsUpToDate(t *testing.T) {
	e := newFixture(t, idp.NopGateway{})
	cr := newUserLifecycle(userlifecyclev1alpha1.StateActive)

	obs, err := e.Observe(context.Background(), cr)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !obs.ResourceExists || !obs.ResourceUpToDate {
		t.Fatalf("active user must be up-to-date, got %+v", obs)
	}
	if cr.Status.Phase != userlifecyclev1alpha1.PhaseActive {
		t.Fatalf("expected phase %q, got %q", userlifecyclev1alpha1.PhaseActive, cr.Status.Phase)
	}
}

func TestDeactivationDeprovisionsGrants(t *testing.T) {
	gw := &fakeGateway{disabled: false}
	e := newFixture(t, gw)
	cr := newUserLifecycle(userlifecyclev1alpha1.StateDeactivated)

	// First observation: grants are still there, sessions not revoked yet.
	obs, err := e.Observe(context.Background(), cr)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if obs.ResourceUpToDate {
		t.Fatal("deactivated user with live grants must not be up-to-date")
	}
	if got := *cr.Status.RemainingGrants; got != 4 {
		t.Fatalf("expected 4 remaining grants (2 rolebindings + 1 clusterrolebinding + 1 identity), got %d", got)
	}
	if cr.Status.Phase != userlifecyclev1alpha1.PhaseDeprovisioning {
		t.Fatalf("expected phase %q, got %q", userlifecyclev1alpha1.PhaseDeprovisioning, cr.Status.Phase)
	}

	// Update pass: disable + back-channel logout + delete every grant.
	if err := e.Update(context.Background(), cr); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if gw.disableCalls != 1 {
		t.Fatalf("expected 1 identity provider disable call, got %d", gw.disableCalls)
	}
	if gw.logoutCalls != 1 {
		t.Fatalf("expected 1 back-channel logout call, got %d", gw.logoutCalls)
	}

	// Second observation: nothing bound to the user anymore.
	obs, err = e.Observe(context.Background(), cr)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !obs.ResourceUpToDate {
		t.Fatalf("expected user fully de-provisioned, got %+v (diff: %s)", obs, obs.Diff)
	}
	if got := *cr.Status.RemainingGrants; got != 0 {
		t.Fatalf("expected 0 remaining grants, got %d", got)
	}
	if cr.Status.Phase != userlifecyclev1alpha1.PhaseDeprovisioned {
		t.Fatalf("expected phase %q, got %q", userlifecyclev1alpha1.PhaseDeprovisioned, cr.Status.Phase)
	}
	if cr.Status.DeprovisionedAt == nil {
		t.Fatal("expected deprovisionedAt to be set")
	}

	// The unrelated grant must survive.
	remaining := &rbacv1.RoleBinding{}
	if err := e.kube.Get(context.Background(),
		clientKey("tenant-a", "grant-other-user"), remaining); err != nil {
		t.Fatalf("grant of another user must not be deleted: %v", err)
	}
}

func TestDeleteLeavesGrantsUntouched(t *testing.T) {
	e := newFixture(t, idp.NopGateway{})
	cr := newUserLifecycle(userlifecyclev1alpha1.StateDeactivated)

	if err := e.Delete(context.Background(), cr); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	rb := &rbacv1.RoleBinding{}
	if err := e.kube.Get(context.Background(), clientKey("tenant-a", "grant-by-subject"), rb); err != nil {
		t.Fatalf("deleting the lifecycle CR must not touch grants: %v", err)
	}
}
