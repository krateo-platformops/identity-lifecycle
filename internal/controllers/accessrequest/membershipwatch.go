package accessrequest

import (
	"context"

	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
)

// The request waits on its join GroupMembership (join.go) and only looks at it
// when the request is reconciled. The GroupMembership has NO ownerReference to
// the request (the user must stay in the group when the request is deleted), so
// an Owns() watch cannot wake the request: the membership is watched, and mapped
// back to the request it was made for by the AnnotationAccessRequest annotation.
// Without this the request noticed a membership that had just become Member only
// at its next poll, and the set-password email was sent that late.

// MembershipCacheByObject restricts the cache of GroupMemberships to the requests'
// namespace, for a manager whose GroupMembership controller is off (the one that
// needs them cluster-wide).
func MembershipCacheByObject(namespace string) map[client.Object]cache.ByObject {
	return map[client.Object]cache.ByObject{
		&groupmembershipv1alpha1.GroupMembership{}: {Namespaces: map[string]cache.Config{namespace: {}}},
	}
}

// membershipRequest maps a GroupMembership to the AccessRequest it was created
// for: the one named by AnnotationAccessRequest, in the membership's namespace.
// A membership without the annotation (an adoption's, another creator's) or
// outside the requests' namespace maps to nothing.
func membershipRequest(namespace string) handler.MapFunc {
	return func(_ context.Context, obj client.Object) []reconcile.Request {
		if obj.GetNamespace() != namespace {
			return nil
		}
		name := obj.GetAnnotations()[AnnotationAccessRequest]
		if name == "" {
			return nil
		}
		return []reconcile.Request{{NamespacedName: types.NamespacedName{Namespace: namespace, Name: name}}}
	}
}

// membershipReported fires only when what a request reads from its membership
// changes: the phase or the member flag. Creations,
// deletions and every other update (finalizers, the other conditions) are not
// the request's business.
func membershipReported() predicate.Predicate {
	return predicate.Funcs{
		CreateFunc:  func(event.CreateEvent) bool { return false },
		DeleteFunc:  func(event.DeleteEvent) bool { return false },
		GenericFunc: func(event.GenericEvent) bool { return false },
		UpdateFunc: func(e event.UpdateEvent) bool {
			o, ok1 := e.ObjectOld.(*groupmembershipv1alpha1.GroupMembership)
			n, ok2 := e.ObjectNew.(*groupmembershipv1alpha1.GroupMembership)
			if !ok1 || !ok2 {
				return false
			}
			return o.Status.Phase != n.Status.Phase || !equality.Semantic.DeepEqual(o.Status.Member, n.Status.Member)
		},
	}
}
