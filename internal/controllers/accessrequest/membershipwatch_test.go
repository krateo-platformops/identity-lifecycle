package accessrequest

import (
	"context"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/event"

	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
)

func gmIn(ns string, ann map[string]string) *groupmembershipv1alpha1.GroupMembership {
	return &groupmembershipv1alpha1.GroupMembership{ObjectMeta: metav1.ObjectMeta{Name: "x-join", Namespace: ns, Annotations: ann}}
}

// The map function sends a request's own join membership to that request, and
// nothing else anywhere.
func TestMembershipRequestMapsOnlyAnnotatedMembershipsInTheNamespace(t *testing.T) {
	m := membershipRequest("reqs")
	ctx := context.Background()

	got := m(ctx, gmIn("reqs", map[string]string{AnnotationAccessRequest: "ar-1"}))
	if len(got) != 1 || got[0].Name != "ar-1" || got[0].Namespace != "reqs" {
		t.Fatalf("want reqs/ar-1, got %v", got)
	}
	for name, gm := range map[string]*groupmembershipv1alpha1.GroupMembership{
		"no annotation":            gmIn("reqs", nil),
		"an adoption's membership": gmIn("reqs", map[string]string{AnnotationAdopted: "/tenants"}),
		"an empty annotation":      gmIn("reqs", map[string]string{AnnotationAccessRequest: ""}),
		"another namespace":        gmIn("other", map[string]string{AnnotationAccessRequest: "ar-1"}),
	} {
		if got := m(ctx, gm); len(got) != 0 {
			t.Errorf("%s must map to nothing, got %v", name, got)
		}
	}
}

// Only a change of what the request reads (phase, member) wakes it.
func TestMembershipReportedFiresOnPhaseOrMemberChangeOnly(t *testing.T) {
	p := membershipReported()
	yes := true
	mk := func(phase string, member *bool) *groupmembershipv1alpha1.GroupMembership {
		g := gmIn("reqs", nil)
		g.Status.Phase, g.Status.Member = phase, member
		return g
	}
	upd := func(o, n *groupmembershipv1alpha1.GroupMembership) bool {
		return p.Update(event.UpdateEvent{ObjectOld: o, ObjectNew: n})
	}
	if !upd(mk("Pending", nil), mk("Member", &yes)) {
		t.Error("Pending -> Member must wake the request")
	}
	if !upd(mk("Pending", nil), mk("WaitingForGroup", nil)) {
		t.Error("a phase change must wake the request")
	}
	// controls: no relevant change
	same := mk("Member", &yes)
	other := mk("Member", &yes)
	other.Labels = map[string]string{"a": "b"}
	other.Finalizers = []string{"f"}
	if upd(same, other) {
		t.Error("a change of labels or finalizers must not wake the request")
	}
	if p.Create(event.CreateEvent{Object: same}) || p.Delete(event.DeleteEvent{Object: same}) || p.Generic(event.GenericEvent{Object: same}) {
		t.Error("create, delete and generic events must not wake the request")
	}
}
