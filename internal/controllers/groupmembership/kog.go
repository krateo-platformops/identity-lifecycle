package groupmembership

import (
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"

	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/option"
)

// The KeycloakUserGroupMembership kind of keycloak-config-kog >= 0.23.0 is the
// only writer of a membership to the identity provider. This controller creates
// one per GroupMembership, in the same namespace and with the same name, owns
// it (ownerReference with controller=true: deleting the GroupMembership
// garbage-collects it, and the controller deletes it explicitly first, to
// leave the group before the finalizer is released), and reads its status.
//
// What the controller never does with it: patch or update it (username, group
// and realm are immutable there), or set krateo.io/deletion-policy=orphan
// (which would make the delete leave the membership in place).

func kogGVK(o *option.GroupMembershipOptions) schema.GroupVersionKind {
	return schema.GroupVersionKind{Group: o.KOGGroup, Version: o.KOGVersion, Kind: o.KOGKind}
}

// kogResource is the plural the kind's CRD registers under: the lowercase kind
// and an "s", as oasgen-provider names it (and as the chart's RBAC does).
func kogResource(o *option.GroupMembershipOptions) string {
	return strings.ToLower(o.KOGKind) + "s"
}

func newKOG(o *option.GroupMembershipOptions) *unstructured.Unstructured {
	u := &unstructured.Unstructured{}
	u.SetGroupVersionKind(kogGVK(o))
	return u
}

// buildKOG is the object created for cr: the membership of its user in the
// group at path, in the realm of its identity provider.
func buildKOG(cr *groupmembershipv1alpha1.GroupMembership, o *option.GroupMembershipOptions, path string) *unstructured.Unstructured {
	u := newKOG(o)
	u.SetName(cr.Name)
	u.SetNamespace(cr.Namespace)
	ctrl := true
	u.SetOwnerReferences([]metav1.OwnerReference{{
		APIVersion: groupmembershipv1alpha1.GroupMembershipGroupVersionKind.GroupVersion().String(),
		Kind:       groupmembershipv1alpha1.GroupMembershipKind,
		Name:       cr.Name, UID: cr.UID, Controller: &ctrl,
	}})
	_ = unstructured.SetNestedMap(u.Object, map[string]any{
		"configurationRef": map[string]any{"name": o.KOGConfigurationName, "namespace": o.KOGConfigurationNamespace},
		"realm":            cr.Spec.IdentityProvider.Realm,
		"username":         cr.Spec.Username,
		"group":            path,
	}, "spec")
	if cr.Spec.ExpectedUserID != "" {
		_ = unstructured.SetNestedField(u.Object, cr.Spec.ExpectedUserID, "spec", "expectedUserId")
	}
	return u
}

// ours: the object was created for this GroupMembership.
func ours(u *unstructured.Unstructured, cr *groupmembershipv1alpha1.GroupMembership) bool {
	for _, r := range u.GetOwnerReferences() {
		if r.UID == cr.UID && r.Kind == groupmembershipv1alpha1.GroupMembershipKind {
			return true
		}
	}
	return false
}

// kogStatus is what the KOG reports. member is nil until its first observation.
type kogStatus struct {
	member  *bool
	reason  string
	userID  string
	groupID string
}

func readStatus(u *unstructured.Unstructured) kogStatus {
	var s kogStatus
	if b, ok, _ := unstructured.NestedBool(u.Object, "status", "member"); ok {
		s.member = &b
	}
	s.reason, _, _ = unstructured.NestedString(u.Object, "status", "reason")
	s.userID, _, _ = unstructured.NestedString(u.Object, "status", "userId")
	s.groupID, _, _ = unstructured.NestedString(u.Object, "status", "groupId")
	return s
}

// The reasons the KOG composes (status.reason): "user not found in realm
// <realm>: <username>", "user id mismatch in realm <realm>: <username>",
// "group not found in realm <realm>: <path>", or "".
const (
	reasonUserPrefix     = "user not found"
	reasonMismatchPrefix = "user id mismatch"
	reasonGroupPrefix    = "group not found"
)

// expectedUserIDOf is spec.expectedUserId of the KOG object ("" when absent).
func expectedUserIDOf(u *unstructured.Unstructured) string {
	s, _, _ := unstructured.NestedString(u.Object, "spec", "expectedUserId")
	return s
}
