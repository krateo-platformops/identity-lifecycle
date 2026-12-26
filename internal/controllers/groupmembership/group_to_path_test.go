package groupmembership

import (
	"context"
	"strings"
	"testing"

	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"sigs.k8s.io/controller-runtime/pkg/client"

	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp/idptest"
)

// A membership whose group is given by a bare name can be changed to the path its status already holds (the API server's rule is tested with the CRD).
// The controller must see nothing in it: the provider's object carries the path already, is still its own, is not made or deleted again, no join or
// leave is recorded, the membership stays Available, and the same membership is found by the same ways.

func withBareName(cr *groupmembershipv1alpha1.GroupMembership) *groupmembershipv1alpha1.GroupMembership {
	cr.Spec.Group = "dev"
	cr.Spec.IdentityProvider.BaseURL = "https://sso.example.invalid"
	cr.Spec.IdentityProvider.ClientID = "client"
	return cr
}

func withPath(cr *groupmembershipv1alpha1.GroupMembership) *groupmembershipv1alpha1.GroupMembership {
	cr.Spec.Group = testGroup
	cr.Spec.IdentityProvider.BaseURL, cr.Spec.IdentityProvider.ClientID, cr.Spec.IdentityProvider.ClientSecretRef = "", "", nil
	return cr
}

func TestChangingABareGroupNameToItsPathChangesNothingForTheController(t *testing.T) {
	f := newAuditFixture(t, nil, nil)
	cr := withBareName(f.cr)
	kog := memberKOG(f, true) // its spec.group is the path the name resolved to, as the controller made it
	f2 := newAuditFixture(t, nil, nil, kog)
	f2.cr = cr
	f2.settle(t)

	before := func() (uid, rv string, owners int) {
		k := getKOG(t, f2.kube, cr)
		return string(k.GetUID()), k.GetResourceVersion(), len(k.GetOwnerReferences())
	}
	observeOnce := func(label string) {
		t.Helper()
		obs, err := f2.e.Observe(context.Background(), cr)
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		if !obs.ResourceExists || !obs.ResourceUpToDate {
			t.Fatalf("%s: the observation must say it exists and is up to date (nothing is made, updated or deleted): %+v", label, obs)
		}
		if c := cr.GetCondition(commonv1.TypeReady); c.Status != metav1.ConditionTrue || c.Reason != commonv1.ReasonAvailable {
			t.Fatalf("%s: Ready %s/%s %q", label, c.Status, c.Reason, c.Message)
		}
		if cr.Status.GroupPath != testGroup {
			t.Fatalf("%s: status.groupPath = %q", label, cr.Status.GroupPath)
		}
		if !ours(getKOG(t, f2.kube, cr), cr) {
			t.Fatalf("%s: the provider's object is no longer recognised as this membership's own", label)
		}
	}
	observeOnce("by name")
	uid0, rv0, owners0 := before()
	st0 := cr.Status.DeepCopy()

	cr = withPath(cr) // what the API server accepts: the same membership, now with the path of its own status
	f2.cr = cr
	observeOnce("by path")
	if uid, rv, owners := before(); uid != uid0 || rv != rv0 || owners != owners0 {
		t.Fatalf("the provider's object was touched: uid %q->%q, resourceVersion %q->%q, owners %d->%d", uid0, uid, rv0, rv, owners0, owners)
	}
	if cr.Status.Phase != st0.Phase || cr.Status.UserID != st0.UserID || cr.Status.GroupID != st0.GroupID || cr.Status.GroupPath != st0.GroupPath {
		t.Fatalf("the status moved: %+v -> %+v", st0, cr.Status)
	}
	// no join, no leave, nothing counted as a write
	for _, r := range f2.records() {
		t.Errorf("a record was written by the change: %v", r.Body().AsString())
	}
	// the audit record of a later leave names the same group as before
	if got := membershipGroup(cr, getKOG(t, f2.kube, cr)); got != testGroup {
		t.Fatalf("the group of a record after the change: %q", got)
	}
}

// Two objects that name one membership, one by the bare name and one by the path, are seen as one by the duplicate check, before and after the change.
func TestTwoObjectsForOneMembershipStaySeenAsOneAcrossTheChange(t *testing.T) {
	twin := other("twin", func(o *groupmembershipv1alpha1.GroupMembership) { o.Spec.Group = testGroup })
	r := newLeaveRun(t, true, nil, twin)
	r.cr.Spec.AccountID, r.cr.Spec.Username, r.cr.Spec.ExpectedUserID = personID, "", ""
	r.cr.Status.GroupPath, r.cr.Status.UserID = testGroup, personID
	for _, step := range []struct {
		label string
		set   func(*groupmembershipv1alpha1.GroupMembership) *groupmembershipv1alpha1.GroupMembership
	}{{"this one by name", withBareName}, {"this one by path", withPath}} {
		step.set(r.cr)
		got, err := r.e.coveredBy(context.Background(), r.cr, getKOG(t, r.kube, r.cr))
		if err != nil || got == nil || got.Name != "twin" {
			t.Fatalf("%s, the twin by path: not seen as the same membership: %v, %v", step.label, got, err)
		}
	}
	// the other way round: the twin by name, this one by path (and, after the change, the twin by path too)
	byName := other("byname", func(o *groupmembershipv1alpha1.GroupMembership) { withBareName(o) })
	r2 := newLeaveRun(t, true, nil, byName)
	r2.cr.Spec.AccountID, r2.cr.Spec.Username, r2.cr.Spec.ExpectedUserID = personID, "", ""
	r2.cr.Status.GroupPath, r2.cr.Status.UserID = testGroup, personID
	withPath(r2.cr)
	if got, err := r2.e.coveredBy(context.Background(), r2.cr, getKOG(t, r2.kube, r2.cr)); err != nil || got == nil || got.Name != "byname" {
		t.Fatalf("the twin by name is not seen as the same membership: %v, %v", got, err)
	}
}

// The way back, from the path to its last part: the provider's object holds the path, so nothing is resolved, no Secret is read, nobody joins or leaves.
func TestChangingThePathBackToItsLastPartChangesNothingForTheController(t *testing.T) {
	kog := memberKOG(newAuditFixture(t, nil, nil), true)
	f := newAuditFixture(t, nil, nil, kog)
	cr := withBareName(f.cr)
	cr.Spec.Group = "dev" // the last part of testGroup
	f.settle(t)
	obs, err := f.e.Observe(context.Background(), cr)
	if err != nil || !obs.ResourceExists || !obs.ResourceUpToDate {
		t.Fatalf("observe by the bare name with the object there: %+v %v", obs, err)
	}
	if c := cr.GetCondition(commonv1.TypeReady); c.Status != metav1.ConditionTrue {
		t.Fatalf("Ready %s %q", c.Status, c.Message)
	}
	if cr.Status.GroupPath != testGroup {
		t.Fatalf("status.groupPath = %q", cr.Status.GroupPath)
	}
	if got := membershipGroup(cr, getKOG(t, f.kube, cr)); got != testGroup {
		t.Fatalf("the group of a record: %q", got)
	}
	if n := len(f.records()); n != 0 {
		t.Fatalf("%d records were written", n)
	}
}

// If exactly then the provider's object is missing, the bare name is resolved as it always was: one group is used, two groups with the name under
// different parents are refused, none is waited for. A group is never guessed, and no object is made in the two last cases.
func TestABareNameWhoseObjectIsMissingIsResolvedAsAlwaysAndNeverGuessed(t *testing.T) {
	t.Run("two groups with the name: refused, nothing made", func(t *testing.T) {
		fk, kube, e := newExternal(t)
		fk.AddGroup(bareName, fk.AddGroup("a", ""))
		fk.AddGroup(bareName, fk.AddGroup("b", ""))
		cr := newGroupMembership(fk.URL())
		cr.Spec.Group = bareName
		cr.Status.GroupPath = "/a/" + bareName // what the status held while the membership was by path
		_, err := e.Observe(context.Background(), cr)
		if err == nil || !strings.Contains(err.Error(), "ambiguous") {
			t.Fatalf("want the ambiguity refused, got %v", err)
		}
		if gerr := kube.Get(context.Background(), client.ObjectKeyFromObject(cr), newKOG(testOpts())); gerr == nil {
			t.Fatal("an object was made for an ambiguous name")
		}
	})
	t.Run("the group is gone: waited for, nothing made", func(t *testing.T) {
		fk, kube, e := newExternal(t)
		cr := newGroupMembership(fk.URL())
		cr.Spec.Group = bareName
		cr.Status.GroupPath = "/a/" + bareName
		obs := observe(t, e, cr)
		if !obs.ResourceExists || !obs.ResourceUpToDate || cr.Status.Phase != groupmembershipv1alpha1.PhaseWaitingForGroup {
			t.Fatalf("want waiting for the group: %+v phase %q", obs, cr.Status.Phase)
		}
		if gerr := kube.Get(context.Background(), client.ObjectKeyFromObject(cr), newKOG(testOpts())); gerr == nil {
			t.Fatal("an object was made while no group has the name")
		}
	})
}

// Two groups have the name under different parents. While the provider's object is there (it holds one of the paths) nothing changes; if it is
// missing, the ambiguous name is refused and never guessed.
func TestTwoGroupsWithTheSameNameChangeNothingWhileTheObjectIsThere(t *testing.T) {
	cr := newGroupMembership("http://unused")
	cr.Spec.Group = "dev" // the way back: the object holds /org-a/dev
	cr.Status.GroupPath = testGroup
	kog := ownedKOG(cr, testGroup)
	_ = unstructured.SetNestedMap(kog.Object, map[string]any{"member": true, "userId": personID}, "status")
	fk, kube, e := newExternal(t, kog)
	fk.AddGroup("dev", fk.AddGroup("org-a", ""))
	fk.AddGroup("dev", fk.AddGroup("org-b", ""))
	cr.Spec.IdentityProvider.BaseURL = fk.URL()
	obs, err := e.Observe(context.Background(), cr)
	if err != nil || !obs.ResourceExists || !obs.ResourceUpToDate {
		t.Fatalf("with the object there: %+v %v", obs, err)
	}
	if cr.Status.GroupPath != testGroup {
		t.Fatalf("status.groupPath moved to %q", cr.Status.GroupPath)
	}
	if n := fk.Calls(idptest.CallGroups); n != 0 {
		t.Fatalf("the groups were searched %d times although the object is there", n)
	}
	// the object is missing now: refused, nothing made
	if err := kube.Delete(context.Background(), getKOG(t, kube, cr)); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Observe(context.Background(), cr); err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("want the ambiguous name refused, got %v", err)
	}
	if gerr := kube.Get(context.Background(), client.ObjectKeyFromObject(cr), newKOG(testOpts())); gerr == nil {
		t.Fatal("an object was made for an ambiguous name")
	}
}
