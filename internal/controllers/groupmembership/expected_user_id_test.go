package groupmembership

import (
	"context"
	"strings"
	"testing"

	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/provisioning"
)

const wantID = "11111111-2222-3333-4444-555555555555"

// The id is passed on only when set: an unset field leaves the object exactly as before.
func TestExpectedUserIDIsPassedOnOnlyWhenSet(t *testing.T) {
	cr := newGroupMembership("http://unused")
	if _, found, _ := unstructured.NestedString(buildKOG(cr, testOpts(), testGroup).Object, "spec", "expectedUserId"); found {
		t.Fatal("an unset field must not appear in the object")
	}
	cr.Spec.ExpectedUserID = wantID
	if got := expectedUserIDOf(buildKOG(cr, testOpts(), testGroup)); got != wantID {
		t.Fatalf("got %q", got)
	}
}

// A mismatch says so, without either id.
func TestMismatchMessageHasNoID(t *testing.T) {
	cr := newGroupMembership("http://unused")
	cr.Spec.ExpectedUserID = wantID
	kog := ownedKOG(cr, testGroup)
	_ = unstructured.SetNestedMap(kog.Object, map[string]any{"member": false, "userId": "", "reason": "user id mismatch in realm r: alice"}, "status")
	_, _, e := newExternal(t, kog)
	_ = observe(t, e, cr)
	c := cr.GetCondition("Ready")
	if c.Reason != groupmembershipv1alpha1.ReasonUserIDMismatch || strings.Contains(c.Message, wantID) {
		t.Fatalf("%s: %s", c.Reason, c.Message)
	}
	if cr.Status.Member == nil || *cr.Status.Member {
		t.Fatalf("member %v", cr.Status.Member)
	}
}

// A provider whose CRD has no spec.expectedUserId prunes the field: that is an error and nothing is created, never a
// membership joined by name alone.
func TestProviderWithoutTheFieldIsAnErrorNotAThingDropped(t *testing.T) {
	cr := newGroupMembership("http://unused")
	cr.Spec.ExpectedUserID = wantID
	prune := interceptor.Funcs{Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
		if u, ok := obj.(*unstructured.Unstructured); ok {
			unstructured.RemoveNestedField(u.Object, "spec", "expectedUserId") // what the API server's pruning does
		}
		return c.Create(ctx, obj, opts...)
	}}
	_, kube, e := newExternal(t)
	e.kube = interceptor.NewClient(kube.(client.WithWatch), prune)
	_ = observe(t, e, cr)
	err := e.Create(context.Background(), cr)
	if err == nil || !strings.Contains(err.Error(), "spec.expectedUserId") {
		t.Fatalf("want an error naming spec.expectedUserId, got %v", err)
	}
	list := newKOG(testOpts())
	list.SetName(cr.Name)
	list.SetNamespace(cr.Namespace)
	if kerr := kube.Get(context.Background(), client.ObjectKeyFromObject(list), list); kerr == nil {
		t.Fatal("nothing may be created when the provider cannot keep the guard")
	}
}

// With the provider that has it, the object is created with the id.
func TestProviderWithTheFieldCreatesTheObjectWithTheID(t *testing.T) {
	cr := newGroupMembership("http://unused")
	cr.Spec.ExpectedUserID = wantID
	_, kube, e := newExternal(t)
	_ = observe(t, e, cr)
	if err := e.Create(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	if got := expectedUserIDOf(getKOG(t, kube, cr)); got != wantID {
		t.Fatalf("got %q", got)
	}
}

// An object made before the id was asked for (immutable there) is an error to read, not a silent pass.
func TestExistingObjectWithoutTheIDIsAnError(t *testing.T) {
	cr := newGroupMembership("http://unused")
	kog := ownedKOG(cr, testGroup) // made without the id
	cr.Spec.ExpectedUserID = wantID
	_, _, e := newExternal(t, kog)
	if _, err := e.Observe(context.Background(), cr); err == nil || !strings.Contains(err.Error(), "expectedUserId") {
		t.Fatalf("want an error naming expectedUserId, got %v", err)
	}
}

// Deleting always works: an object that does not carry the id is observed without an error while the membership is being deleted,
// and Delete removes it (the finalizer must go, a leaver waits for it).
func TestDeletingWithAnObjectWithoutTheIDWorks(t *testing.T) {
	cr := newGroupMembership("http://unused")
	kog := ownedKOG(cr, testGroup)                                                       // made without the id
	_ = unstructured.SetNestedMap(kog.Object, map[string]any{"member": false}, "status") // the KOG has reported once
	cr.Spec.ExpectedUserID = wantID
	now := metav1.Now()
	cr.DeletionTimestamp = &now
	_, kube, e := newExternal(t, kog)
	obs, err := e.Observe(context.Background(), cr)
	if err != nil || !obs.ResourceExists {
		t.Fatalf("Observe while deleting: %+v, %v", obs, err)
	}
	if err := e.Delete(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	if err := kube.Get(context.Background(), client.ObjectKeyFromObject(kog), newKOG(e.opts)); !kerrors.IsNotFound(err) {
		t.Fatalf("the provider object is still there: %v", err)
	}
}

// An existing object without the id (the last release made it) is the same membership; with another id, or when the wanted
// one has none, it is a conflict.
func TestSameMembershipAndTheExpectedID(t *testing.T) {
	none := newGroupMembership("http://unused").Spec
	withID, otherID := none, none
	withID.ExpectedUserID, otherID.ExpectedUserID = wantID, "another-id"
	for _, c := range []struct {
		name       string
		have, want groupmembershipv1alpha1.GroupMembershipSpec
		same       bool
	}{
		{"neither has an id", none, none, true},
		{"existing without an id, an id wanted: the last release's object is the same", none, withID, true},
		{"the same id", withID, withID, true},
		{"existing with another id", otherID, withID, false},
		{"existing with an id, none wanted", withID, none, false},
	} {
		if got := provisioning.SameMembership(c.have, c.want); got != c.same {
			t.Errorf("%s: got %v, want %v", c.name, got, c.same)
		}
	}
	// A different user is still another membership, whatever the ids.
	other := withID
	other.Username = "someone-else"
	if provisioning.SameMembership(none, other) {
		t.Error("another user is another membership")
	}
}
