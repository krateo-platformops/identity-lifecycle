package userlifecycle

import (
	"context"
	"strings"
	"testing"

	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
)

func hook() *userlifecyclev1alpha1.IdentityProviderHook {
	return &userlifecyclev1alpha1.IdentityProviderHook{BaseURL: "https://sso.example.com", Realm: "krateo", ClientID: "lifecycle"}
}

func grantsChecked(t *testing.T, cr *userlifecyclev1alpha1.UserLifecycle) commonv1.Condition {
	t.Helper()
	c := cr.GetCondition(userlifecyclev1alpha1.TypeGrantsChecked)
	if c.Status == metav1.ConditionUnknown {
		t.Fatalf("no GrantsChecked condition in %+v", cr.Status.Conditions)
	}
	return c
}

// With no target namespaces the RoleBindings are listed by the label only: GrantsChecked is False, and a de-provisioned user
// is not said to be "fully de-provisioned". The phase is the one it always was.
func TestGrantsCheckedFalseWithoutTargetNamespaces(t *testing.T) {
	e := newFixture(t, &fakeGateway{})
	cr := newUserLifecycle(userlifecyclev1alpha1.StateDeactivated)
	cr.Spec.IdentityProvider = hook()
	ctx := context.Background()
	if _, err := e.Observe(ctx, cr); err != nil {
		t.Fatal(err)
	}
	if c := grantsChecked(t, cr); c.Status != metav1.ConditionFalse || c.Reason != userlifecyclev1alpha1.ReasonNoTargetNamespaces ||
		!strings.Contains(c.Message, "spec.targetNamespaces is empty") || !strings.Contains(c.Message, userlifecyclev1alpha1.UserLabel) {
		t.Fatalf("GrantsChecked = %+v", c)
	}
	if err := e.Update(ctx, stored(t, e.kube, cr)); err != nil {
		t.Fatal(err)
	}
	obs, err := e.Observe(ctx, cr)
	if err != nil || !obs.ResourceUpToDate {
		t.Fatalf("observe after the update: %+v, %v", obs, err)
	}
	if cr.Status.Phase != userlifecyclev1alpha1.PhaseDeprovisioned {
		t.Fatalf("phase %q, want Deprovisioned (unchanged)", cr.Status.Phase)
	}
	ready := cr.GetCondition(commonv1.TypeReady)
	if ready.Status != metav1.ConditionTrue || ready.Reason != commonv1.Available().Reason {
		t.Fatalf("Ready status and reason must stay: %+v", ready)
	}
	if !strings.HasPrefix(ready.Message, "account disabled and sessions revoked; ") || !strings.Contains(ready.Message, "are not checked") ||
		strings.Contains(ready.Message, "fully de-provisioned") {
		t.Fatalf("Ready message = %q", ready.Message)
	}
}

// With target namespaces listed it is True with its own reason, and Ready says only those namespaces were looked at.
func TestGrantsCheckedTrueWithTargetNamespaces(t *testing.T) {
	e := newFixture(t, &fakeGateway{})
	cr := newUserLifecycle(userlifecyclev1alpha1.StateDeactivated)
	cr.Spec.IdentityProvider = hook()
	cr.Spec.TargetNamespaces = []string{"tenant-a", "tenant-b"}
	ctx := context.Background()
	if _, err := e.Observe(ctx, cr); err != nil {
		t.Fatal(err)
	}
	if c := grantsChecked(t, cr); c.Status != metav1.ConditionTrue || c.Reason != userlifecyclev1alpha1.ReasonTargetNamespaces ||
		!strings.Contains(c.Message, "2 target namespace") || !strings.Contains(c.Message, "RoleBindings in other namespaces are not checked") {
		t.Fatalf("GrantsChecked = %+v", c)
	}
	if err := e.Update(ctx, stored(t, e.kube, cr)); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Observe(ctx, cr); err != nil {
		t.Fatal(err)
	}
	want := "account disabled and sessions revoked; no grants left in the 2 target namespace(s), RoleBindings in other namespaces are not checked"
	if m := cr.GetCondition(commonv1.TypeReady).Message; m != want {
		t.Fatalf("Ready message = %q, want %q", m, want)
	}
}

// A RoleBinding that names the user in a namespace that is not listed is neither found nor deleted, and Ready says so.
func TestARoleBindingInAnUnlistedNamespaceIsLeftAndSaid(t *testing.T) {
	e := newFixture(t, &fakeGateway{})
	cr := newUserLifecycle(userlifecyclev1alpha1.StateDeactivated)
	cr.Spec.IdentityProvider = hook()
	cr.Spec.TargetNamespaces = []string{"tenant-b"} // the by-subject binding is in tenant-a
	ctx := context.Background()
	if _, err := e.Observe(ctx, cr); err != nil {
		t.Fatal(err)
	}
	if err := e.Update(ctx, stored(t, e.kube, cr)); err != nil {
		t.Fatal(err)
	}
	obs, err := e.Observe(ctx, cr)
	if err != nil || !obs.ResourceUpToDate {
		t.Fatalf("observe after the update: %+v, %v", obs, err)
	}
	rb := &rbacv1.RoleBinding{}
	if err := e.kube.Get(ctx, client.ObjectKey{Namespace: "tenant-a", Name: "grant-by-subject"}, rb); err != nil {
		t.Fatalf("the RoleBinding in the unlisted namespace must still be there: %v", err)
	}
	if m := cr.GetCondition(commonv1.TypeReady).Message; !strings.Contains(m, "RoleBindings in other namespaces are not checked") || strings.Contains(m, "fully de-provisioned") {
		t.Fatalf("Ready message = %q", m)
	}
}

// A username that is not a valid label value lists every RoleBinding and matches by subject: True, with no target namespaces.
func TestGrantsCheckedTrueWhenTheUsernameIsNotALabel(t *testing.T) {
	e := newFixture(t, idp.NopGateway{})
	cr := newUserLifecycle(userlifecyclev1alpha1.StateDeactivated)
	cr.Spec.Username = "_not-a-label"
	if _, err := e.Observe(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	if c := grantsChecked(t, cr); c.Status != metav1.ConditionTrue || !strings.Contains(c.Message, "every RoleBinding") {
		t.Fatalf("GrantsChecked = %+v", c)
	}
	if m := cr.GetCondition(commonv1.TypeReady).Message; !strings.HasPrefix(m, "user fully de-provisioned") || strings.Contains(m, "are not checked") {
		t.Fatalf("Ready message = %q", m)
	}
}

// With no identityProvider hook no session is revoked, and the message does not say so; the existing addition stays.
func TestGrantsCheckedFalseWithoutAnIdentityProviderHook(t *testing.T) {
	e := newFixture(t, idp.NopGateway{})
	cr := newUserLifecycle(userlifecyclev1alpha1.StateDeactivated)
	cr.Spec.Username = "nobody"
	if _, err := e.Observe(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	if c := grantsChecked(t, cr); c.Status != metav1.ConditionFalse {
		t.Fatalf("GrantsChecked = %+v", c)
	}
	m := cr.GetCondition(commonv1.TypeReady).Message
	if !strings.HasPrefix(m, "account disabled (session revocation skipped: no identityProvider hook configured); ") ||
		strings.Contains(m, "sessions revoked") || !strings.Contains(m, "are not checked") {
		t.Fatalf("Ready message = %q", m)
	}
}

// Back to Active: the condition is removed.
func TestGrantsCheckedIsRemovedWhenActiveAgain(t *testing.T) {
	e := newFixture(t, idp.NopGateway{})
	cr := newUserLifecycle(userlifecyclev1alpha1.StateDeactivated)
	if _, err := e.Observe(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	cr.Spec.State = userlifecyclev1alpha1.StateActive
	if _, err := e.Observe(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	if c := cr.GetCondition(userlifecyclev1alpha1.TypeGrantsChecked); c.Status != metav1.ConditionUnknown {
		t.Fatalf("GrantsChecked is still there: %+v", c)
	}
}
