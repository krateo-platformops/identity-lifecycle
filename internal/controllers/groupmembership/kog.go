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
// What the controller never does with it: update it, or patch anything but the
// one annotation below (username, accountId, group and realm are immutable
// there). The one patch is krateo.io/deletion-policy=orphan, set only right
// before the delete of the object while another GroupMembership that is not
// being deleted declares the same membership (see orphan.go): the object goes
// and the membership stays. The annotation is brought to the decision of the
// pass on every attempt, so it is never left on an object that is deleted
// for the person to leave.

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
		"group":            path,
	}, "spec")
	// Exactly one of the two names the person (the CRD of the GroupMembership says so).
	if cr.Spec.AccountID != "" {
		_ = unstructured.SetNestedField(u.Object, cr.Spec.AccountID, "spec", "accountId")
	} else {
		_ = unstructured.SetNestedField(u.Object, cr.Spec.Username, "spec", "username")
	}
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
	// name is what the account is called now, when the provider reports it.
	name string
}

func readStatus(u *unstructured.Unstructured) kogStatus {
	var s kogStatus
	if b, ok, _ := unstructured.NestedBool(u.Object, "status", "member"); ok {
		s.member = &b
	}
	s.reason, _, _ = unstructured.NestedString(u.Object, "status", "reason")
	s.userID, _, _ = unstructured.NestedString(u.Object, "status", "userId")
	s.groupID, _, _ = unstructured.NestedString(u.Object, "status", "groupId")
	s.name, _, _ = unstructured.NestedString(u.Object, kogStatusNamePath...)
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

// notInEffect: the KOG says there is no membership to end: status.member is false AND status.reason says that the person or the
// group was not found, or that the account under the name is another one. A false with no reason, or with any other, is not an answer:
// it can be the report from before the join.
func (s kogStatus) notInEffect() bool {
	if s.member == nil || *s.member {
		return false
	}
	return strings.HasPrefix(s.reason, reasonUserPrefix) || strings.HasPrefix(s.reason, reasonMismatchPrefix) ||
		strings.HasPrefix(s.reason, reasonGroupPrefix)
}

// expectedUserIDOf is spec.expectedUserId of the KOG object ("" when absent).
func expectedUserIDOf(u *unstructured.Unstructured) string {
	s, _, _ := unstructured.NestedString(u.Object, "spec", "expectedUserId")
	return s
}

// kogStatusNamePath is where the provider reports the name the account has now.
var kogStatusNamePath = []string{"status", "username"}

// accountIDOf is spec.accountId of the KOG object ("" when absent).
func accountIDOf(u *unstructured.Unstructured) string {
	s, _, _ := unstructured.NestedString(u.Object, "spec", "accountId")
	return s
}
