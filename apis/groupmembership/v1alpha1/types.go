package v1alpha1

import (
	prv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	"github.com/krateo-platformops/provider-runtime/pkg/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
)

// Membership phases (observed).
const (
	// PhaseMember: the user is a direct member of the group.
	PhaseMember = "Member"

	// PhasePending: the user and the group both exist and the user is not a
	// member yet; the controller adds the membership.
	PhasePending = "Pending"

	// PhaseWaitingForUser: no user with this exact username exists in the
	// realm yet (e.g. a user brokered from an external identity provider
	// appears only after the first login). Not an error: every poll retries.
	PhaseWaitingForUser = "WaitingForUser"

	// PhaseWaitingForGroup: no group with this exact name exists in the
	// realm yet (it may be created by another component). Not an error:
	// every poll retries.
	PhaseWaitingForGroup = "WaitingForGroup"
)

// Reasons of the Ready condition, next to the provider-runtime ones
// (Available, Creating, Deleting, ...). Ready is False with one of these
// while the controller waits for the user or the group to exist.
const (
	ReasonUserNotFound  prv1.ConditionReason = "UserNotFound"
	ReasonGroupNotFound prv1.ConditionReason = "GroupNotFound"
	ReasonNotMember     prv1.ConditionReason = "NotMember"
)

// A GroupMembershipSpec defines a membership of a user in a group of the
// identity provider (Keycloak).
type GroupMembershipSpec struct {
	// Username: the identity-provider username, matched exactly. The user
	// may not exist yet: the controller waits for it (phase WaitingForUser).
	// +immutable
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="username is immutable"
	Username string `json:"username"`

	// Group: the name of the identity-provider group, matched exactly and
	// resolved to its id on every observation. The group may not exist yet:
	// the controller waits for it (phase WaitingForGroup).
	// +immutable
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="group is immutable"
	Group string `json:"group"`

	// IdentityProvider: connection and credentials of the identity-provider
	// admin API, the same shape as UserLifecycle spec.identityProvider. The
	// client needs realm-management `view-users` and `manage-users`, the
	// roles the UserLifecycle hook already uses.
	IdentityProvider userlifecyclev1alpha1.IdentityProviderHook `json:"identityProvider"`
}

// A GroupMembershipStatus represents the observed membership.
type GroupMembershipStatus struct {
	prv1.ConditionedStatus `json:",inline"`

	// Phase: observed phase (Member, Pending, WaitingForUser, WaitingForGroup).
	Phase string `json:"phase,omitempty"`

	// UserID: the identity-provider id the username resolved to, if the user exists.
	UserID string `json:"userId,omitempty"`

	// GroupID: the identity-provider id the group name resolved to, if the group exists.
	GroupID string `json:"groupId,omitempty"`

	// Member: whether the user is a direct member of the group.
	Member *bool `json:"member,omitempty"`
}

// +kubebuilder:object:root=true

// A GroupMembership makes a user a member of a group of the identity provider
// (Keycloak), and removes the membership when it is deleted (joiner). A user
// that does not exist yet is waited for, not reported as an error. Label it
// `identity.krateo.io/user=<username>` and list `groupmemberships` in a
// UserLifecycle's spec.identityResources: deactivating the user then deletes
// the GroupMembership, which removes the membership (leaver).
// +kubebuilder:printcolumn:name="USERNAME",type="string",JSONPath=".spec.username"
// +kubebuilder:printcolumn:name="GROUP",type="string",JSONPath=".spec.group"
// +kubebuilder:printcolumn:name="PHASE",type="string",JSONPath=".status.phase"
// +kubebuilder:printcolumn:name="MEMBER",type="boolean",JSONPath=".status.member"
// +kubebuilder:printcolumn:name="READY",type="string",JSONPath=".status.conditions[?(@.type=='Ready')].status"
// +kubebuilder:printcolumn:name="SYNCED",type="string",JSONPath=".status.conditions[?(@.type=='Synced')].status"
// +kubebuilder:printcolumn:name="AGE",type="date",JSONPath=".metadata.creationTimestamp"
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Namespaced,categories={identity,krateo}
// +kubebuilder:metadata:annotations="helm.sh/resource-policy=keep"
type GroupMembership struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   GroupMembershipSpec   `json:"spec"`
	Status GroupMembershipStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// GroupMembershipList contains a list of GroupMembership.
type GroupMembershipList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []GroupMembership `json:"items"`
}

// GetCondition of this GroupMembership.
func (mg *GroupMembership) GetCondition(ct prv1.ConditionType) prv1.Condition {
	return mg.Status.GetCondition(ct)
}

// SetConditions of this GroupMembership.
func (mg *GroupMembership) SetConditions(c ...prv1.Condition) {
	mg.Status.SetConditions(c...)
}

// GetItems of this GroupMembershipList.
func (l *GroupMembershipList) GetItems() []resource.Managed {
	items := make([]resource.Managed, len(l.Items))
	for i := range l.Items {
		items[i] = &l.Items[i]
	}
	return items
}
