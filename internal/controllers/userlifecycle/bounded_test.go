package userlifecycle

import (
	"context"
	"reflect"
	"strings"
	"testing"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/plumbing/usernames"
	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	dynfake "k8s.io/client-go/dynamic/fake"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// The label constant must be a legal maxLen for Bounded, which panics otherwise.
func TestBoundedLabelMaxLenIsWithinBoundedLimits(t *testing.T) {
	if n := userlifecyclev1alpha1.BoundedLabelMaxLen; n < usernames.BoundedMinLen || n > 63 {
		t.Fatalf("BoundedLabelMaxLen %d is outside [%d, 63]", n, usernames.BoundedMinLen)
	}
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("Bounded panics with the constant: %v", r)
		}
	}()
	for _, u := range []string{"", "a", "mario@x.com", strings.Repeat("Z", 300)} {
		_ = labelForms(u)
	}
}

func TestLabelForms(t *testing.T) {
	long := strings.Repeat("a", 64)
	for _, tc := range []struct {
		name, user string
		want       []string
	}{
		{"a DNS label: one form", "mario-rossi", []string{"mario-rossi"}},
		{"a dot is a valid label value but not a DNS label: both forms", "mario.rossi", []string{"mario.rossi", usernames.Bounded("mario.rossi", 56)}},
		{"double dash: plain and hashed", "mario--rossi", []string{"mario--rossi", usernames.Bounded("mario--rossi", 56)}},
		{"at sign: hashed only", "mario@example.com", []string{usernames.Bounded("mario@example.com", 56)}},
		{"64 characters: hashed only", long, []string{usernames.Bounded(long, 56)}},
		{"uppercase is a valid label value, not a valid bounded one: plain only", "Mario.Rossi", []string{"Mario.Rossi"}},
		{"leading underscore: neither", "_mario", nil},
		{"64 uppercase characters: neither", strings.Repeat("A", 64), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := labelForms(tc.user)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("labelForms(%q) = %v, want %v", tc.user, got, tc.want)
			}
			if len(tc.want) == 2 {
				sel, err := userSelector(got)
				if err != nil {
					t.Fatal(err)
				}
				lo, hi := got[0], got[1] // the selector prints its values sorted
				if lo > hi {
					lo, hi = hi, lo
				}
				if want := userlifecyclev1alpha1.UserLabel + " in (" + lo + "," + hi + ")"; sel.String() != want {
					t.Fatalf("selector %q, want %q", sel.String(), want)
				}
			}
		})
	}
	// The cases that are hashed must really be, or the table proves nothing.
	if b := usernames.Bounded("mario@example.com", 56); !strings.Contains(b, "--") {
		t.Fatalf("expected a hashed form, got %q", b)
	}
}

const hashedUser = "mario.rossi@example.com"

func hashedRB(name, annotation string, set bool) *rbacv1.RoleBinding {
	rb := &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name: name, Namespace: "apps", UID: types.UID("uid-rb-" + name),
			Labels: map[string]string{userlifecyclev1alpha1.UserLabel: usernames.Bounded(hashedUser, 56)},
		},
		RoleRef: rbacv1.RoleRef{Kind: "ClusterRole", Name: "viewer"},
	}
	if set {
		rb.Annotations = map[string]string{userlifecyclev1alpha1.UsernameAnnotation: annotation}
	}
	return rb
}

func exists(t *testing.T, f *fgFixture, name string) bool {
	t.Helper()
	err := f.kube.Get(context.Background(), clientKey("apps", name), &rbacv1.RoleBinding{})
	return err == nil
}

func TestHashedLabelIsDeletedOnlyWithTheMatchingAnnotation(t *testing.T) {
	plain := &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "plain", Namespace: "apps", UID: "uid-plain",
			Labels: map[string]string{userlifecyclev1alpha1.UserLabel: usernames.Bounded(hashedUser, 56)}},
	}
	_ = plain
	crb := &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "cluster-hashed", UID: "uid-crb",
			Labels:      map[string]string{userlifecyclev1alpha1.UserLabel: usernames.Bounded(hashedUser, 56)},
			Annotations: map[string]string{userlifecyclev1alpha1.UsernameAnnotation: "someone.else@example.com"}},
		RoleRef: rbacv1.RoleRef{Kind: "ClusterRole", Name: "viewer"},
	}
	f := newFGFixture(t,
		hashedRB("vouched", hashedUser, true),
		hashedRB("mismatched", "someone.else@example.com", true),
		hashedRB("unannotated", "", false),
		crb)
	ctx := context.Background()
	cr := deactivatedUser()
	cr.Spec.Username = hashedUser

	obs, err := f.e.Observe(ctx, cr)
	if err != nil {
		t.Fatal(err)
	}
	if obs.ResourceUpToDate {
		t.Fatal("the vouched binding is still there")
	}
	if got := *cr.Status.RemainingGrants; got != 1 {
		t.Fatalf("remainingGrants = %d, want 1 (only the vouched binding)", got)
	}
	if got := *cr.Status.SkippedForeignMatches; got != 3 {
		t.Fatalf("skippedForeignMatches = %d, want 3", got)
	}
	if cr.GetCondition(commonv1.TypeReady).Reason == ConditionReasonUsernameNotLabelSafe {
		t.Fatal("the bounded form is valid: the username is label-safe")
	}
	for _, n := range []string{"apps/mismatched", "apps/unannotated", "ClusterRoleBinding cluster-hashed"} {
		if !strings.Contains(cr.GetCondition(commonv1.TypeReady).Message, n) {
			t.Errorf("the Ready message must name %s: %s", n, cr.GetCondition(commonv1.TypeReady).Message)
		}
	}

	if err := f.e.Update(ctx, stored(t, f.e.kube, cr)); err != nil {
		t.Fatal(err)
	}
	if len(f.policies) != 1 {
		t.Fatalf("expected exactly one Delete (the vouched binding), got %d", len(f.policies))
	}
	for _, n := range []string{"mismatched", "unannotated"} {
		if !exists(t, f, n) {
			t.Fatalf("%s must not be deleted", n)
		}
	}
	if err := f.kube.Get(ctx, client.ObjectKey{Name: "cluster-hashed"}, &rbacv1.ClusterRoleBinding{}); err != nil {
		t.Fatalf("the foreign ClusterRoleBinding must not be deleted: %v", err)
	}

	// One Warning per object, however many passes.
	for i := 0; i < 3; i++ {
		if _, err := f.e.Observe(ctx, cr); err != nil {
			t.Fatal(err)
		}
	}
	if n := f.events.count(reasonForeignMatch); n != 3 {
		t.Fatalf("expected one Warning per skipped object (3), got %d", n)
	}

	// The skipped ones never hold the user: once the vouched binding is gone, Deprovisioned.
	f.release(t, &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "vouched", Namespace: "apps"}})
	obs, err = f.e.Observe(ctx, cr)
	if err != nil {
		t.Fatal(err)
	}
	if !obs.ResourceUpToDate || cr.Status.Phase != userlifecyclev1alpha1.PhaseDeprovisioned {
		t.Fatalf("expected Deprovisioned, got %q", cr.Status.Phase)
	}
	if *cr.Status.SkippedForeignMatches != 3 {
		t.Fatalf("the skipped objects stay reported, got %d", *cr.Status.SkippedForeignMatches)
	}
}

// Objects stamped before the bounded form existed carry the plain username and
// no annotation: they are deleted as they always were.
func TestPlainLabelNeedsNoAnnotation(t *testing.T) {
	rb := labelledRB("grant") // labelled with testUser, no annotation
	f := newFGFixture(t, rb)
	cr := deactivatedUser()
	if err := f.e.Update(context.Background(), stored(t, f.e.kube, cr)); err != nil {
		t.Fatal(err)
	}
	if len(f.policies) != 1 {
		t.Fatalf("a plain-labelled binding without annotation must be deleted, got %d Delete(s)", len(f.policies))
	}
}

// A user whose plain name is also a valid label (it has "--"): both forms are
// selected; the plain one needs no annotation, the hashed one does.
func TestBothFormsSelected(t *testing.T) {
	const u = "mario--rossi"
	mk := func(name, label string, ann map[string]string) *rbacv1.RoleBinding {
		return &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "apps", UID: types.UID("uid-b-" + name),
			Labels: map[string]string{userlifecyclev1alpha1.UserLabel: label}, Annotations: ann}}
	}
	h := usernames.Bounded(u, 56)
	f := newFGFixture(t,
		mk("by-plain", u, nil),
		mk("by-hashed-vouched", h, map[string]string{userlifecyclev1alpha1.UsernameAnnotation: u}),
		mk("by-hashed-bare", h, nil))
	cr := deactivatedUser()
	cr.Spec.Username = u
	if _, err := f.e.Observe(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	if *cr.Status.RemainingGrants != 2 || *cr.Status.SkippedForeignMatches != 1 {
		t.Fatalf("remaining %d skipped %d, want 2 and 1", *cr.Status.RemainingGrants, *cr.Status.SkippedForeignMatches)
	}
}

func TestIdentityResourceGuard(t *testing.T) {
	const u = hashedUser
	h := usernames.Bounded(u, 56)
	mk := func(name string, ann map[string]interface{}) *unstructured.Unstructured {
		meta := map[string]interface{}{
			"name": name, "namespace": "tenant-a", "uid": "uid-" + name,
			"labels": map[string]interface{}{userlifecyclev1alpha1.UserLabel: h},
		}
		if ann != nil {
			meta["annotations"] = ann
		}
		return &unstructured.Unstructured{Object: map[string]interface{}{
			"apiVersion": identityGVR.Group + "/" + identityGVR.Version, "kind": "IdentityMapping", "metadata": meta}}
	}
	f := newFGFixture(t)
	f.e.dyn = dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
		map[schema.GroupVersionResource]string{identityGVR: "IdentityMappingList", gmGVR: "GroupMembershipList"},
		mk("vouched", map[string]interface{}{userlifecyclev1alpha1.UsernameAnnotation: u}),
		mk("bare", nil))
	cr := newUserLifecycle(userlifecyclev1alpha1.StateDeactivated)
	cr.Spec.Username = u
	if _, err := f.e.Observe(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	if *cr.Status.RemainingGrants != 1 || *cr.Status.SkippedForeignMatches != 1 {
		t.Fatalf("remaining %d skipped %d, want 1 and 1", *cr.Status.RemainingGrants, *cr.Status.SkippedForeignMatches)
	}
	if err := f.e.Update(context.Background(), stored(t, f.e.kube, cr)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.e.dyn.Resource(identityGVR).Namespace("tenant-a").Get(context.Background(), "bare", metav1.GetOptions{}); err != nil {
		t.Fatalf("the unvouched identity resource must survive: %v", err)
	}
	if _, err := f.e.dyn.Resource(identityGVR).Namespace("tenant-a").Get(context.Background(), "vouched", metav1.GetOptions{}); err == nil {
		t.Fatal("the vouched identity resource must be deleted")
	}
}

// With neither form valid the condition names both attempts.
func TestNeitherFormValidNamesBothAttempts(t *testing.T) {
	f := newFGFixture(t)
	cr := deactivatedUser()
	cr.Spec.Username = "_mario"
	if _, err := f.e.Observe(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	r := cr.GetCondition(commonv1.TypeReady)
	if r.Reason != ConditionReasonUsernameNotLabelSafe || !strings.Contains(r.Message, `"_mario"`) || !strings.Contains(r.Message, usernames.Bounded("_mario", 56)) {
		t.Fatalf("expected UsernameNotLabelSafe naming the plain and the bounded form, got %+v", r)
	}
}
