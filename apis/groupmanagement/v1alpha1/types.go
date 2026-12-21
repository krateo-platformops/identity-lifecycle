package v1alpha1

import (
	"time"

	prv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	"github.com/krateo-platformops/provider-runtime/pkg/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// The requested state of an object. Absent asks for it to be removed: a Kubernetes delete cannot carry who
// asked for it, so a person never deletes these objects, they set the state.
const (
	StatePresent = "Present"
	StateAbsent  = "Absent"
)

// Class of a group (UserGroup status.class).
const (
	// ClassPrivileged: a group nobody manages here (it grants the platform itself).
	ClassPrivileged = "Privileged"
	// ClassPlatform: a group of the installation that only platform administrators manage.
	ClassPlatform = "Platform"
	// ClassManaged: a group made through a UserGroup.
	ClassManaged = "Managed"
)

// Origin of a group (UserGroup status.origin).
const (
	// OriginInstallation: the group exists in the realm but was not made through a UserGroup. Its UserGroup is a
	// mirror made and removed by the controller alone; it never causes a write to the identity provider.
	OriginInstallation = "Installation"
	// OriginPortal: the group was made through a UserGroup.
	OriginPortal = "Portal"
)

// Phases of status.deletion.
const (
	DeletionChecking = "Checking"
	DeletionBlocked  = "Blocked"
	// DeletionReadyToConfirm: a removal of a group that was blocked and is not any more, or that the controller
	// first saw more than ConfirmWindow after it was made. Nothing happens until a person asks again (Present, then Absent).
	DeletionReadyToConfirm = "ReadyToConfirm"
	DeletionRemoving       = "Removing"
)

// ConfirmWindow is how old a removal request of a group may be, when the controller first sees it, to be
// carried out. A group only: removing a person or a rule takes access away and is always carried out, however late.
const ConfirmWindow = 10 * time.Minute

// What may be done to a group (UserGroup status.allows).
const (
	AllowDescribe = "describe"
	AllowMembers  = "members"
	AllowRules    = "rules"
	AllowDelete   = "delete"
)

// What blocks a deletion (status.deletion.reasons[].reason).
const (
	ReasonRoleBinding        = "RoleBinding"
	ReasonClusterRoleBinding = "ClusterRoleBinding"
	ReasonSubgroup           = "Subgroup"
	// ReasonRule: a mapping rule of ours, or a mapper made by hand, still names the group; removing it would make
	// every sign-in through that provider fail. For ours kind is GroupMappingRule with its name and namespace; for
	// a hand-made one kind and namespace are empty and name is the provider's name.
	ReasonRule = "Rule"
)

// WayInRule is the one type of status.waysIn[].
const WayInRule = "Rule"

// Reasons of the Ready condition, next to the provider-runtime ones (Available, Creating, ...). Ready is True
// with Available; False with one of these (or Creating) otherwise.
const (
	ReasonWaitingForUser    prv1.ConditionReason = "WaitingForUser"
	ReasonParentNotFound    prv1.ConditionReason = "ParentNotFound"
	ReasonGroupNotFound     prv1.ConditionReason = "GroupNotFound"
	ReasonProviderNotFound  prv1.ConditionReason = "ProviderNotFound"
	ReasonRefusedByProvider prv1.ConditionReason = "RefusedByProvider"
	ReasonDeletionBlocked   prv1.ConditionReason = "DeletionBlocked"
	ReasonRemoving          prv1.ConditionReason = "Removing"
)

// Annotations and labels. The stamps are written by the admission policy, never by a person, and the policy
// refuses an object that carries a stamp it did not write.
const (
	// AnnotationCreatedBy: the person who created the object (the requesting user, stamped at create).
	AnnotationCreatedBy = "identity.krateo.io/created-by"
	// AnnotationStateBy and AnnotationStateValue: the person who last changed spec.state, and the state they set.
	// The controller acts on a removal only when the value is the current state, so a stamp left by an earlier
	// change attributes nothing.
	AnnotationStateBy    = "identity.krateo.io/state-by"
	AnnotationStateValue = "identity.krateo.io/state-value"
	// AnnotationStateAt: the time of the admission request that changed spec.state, in nanoseconds (time.now() of the
	// admission policy). It is also what identifies the request exactly, since Kyverno's request object has no uid: a
	// request is new only when this value is one the controller has not evaluated (status.deletion.evaluated), so an
	// edit of the description starts nothing, and the controller reads the age of the request from it.
	AnnotationStateAt = "identity.krateo.io/state-at"
	// AnnotationDescription: on the raw object, a copy of spec.description, so that a UserGroup re-created from
	// the raw object has it back.
	AnnotationDescription = "identity.krateo.io/description"

	// LabelOrigin is set by the controller, on the UserGroups it mirrors, to "installation"; nobody else may set it.
	LabelOrigin = "identity.krateo.io/origin"
	// OriginLabelInstallation is the value of LabelOrigin of a mirror.
	OriginLabelInstallation = "installation"

	// AnnotationHandedOverFrom: the value of the tenant label of the namespace an object was moved out of when that
	// namespace was deleted; the object goes to the namespace that gets the same label.
	AnnotationHandedOverFrom = "identity.krateo.io/handed-over-from"

	// Finalizer of a UserGroup or GroupMappingRule made by a person: a direct delete by a trusted account still
	// removes what the object wrote before it goes.
	Finalizer = "identity.krateo.io/group-management"
)

// A UserGroupSpec is the group an administrator asks for.
type UserGroupSpec struct {
	// Parent: the full path of the parent group, e.g. /tenants/a. Empty: a top-level group (platform
	// administrators only). Create only.
	// +kubebuilder:default:=""
	// +optional
	// +kubebuilder:validation:MaxLength=1024
	// +kubebuilder:validation:Pattern=`^(/([^/.][^/]*|\.[^/.][^/]*|\.\.[^/]+))*$`
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="field_cannot_change: spec.parent cannot change after creation; a move is a new group"
	Parent string `json:"parent"`

	// Name: the last part of the path. For a person it is lowercase letters, digits and hyphens, at most 63,
	// starting and ending with a letter or digit (the admission policy enforces that; groups of the installation
	// may have other names). Create only: a rename is a new group.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=255
	// +kubebuilder:validation:Pattern=`^([^/.][^/]*|\.[^/.][^/]*|\.\.[^/]+)$`
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="field_cannot_change: spec.name cannot change after creation; a rename is a new group"
	Name string `json:"name"`

	// Description: free text.
	// +kubebuilder:validation:MaxLength=1024
	// +optional
	Description string `json:"description,omitempty"`

	// State: Present (default) or Absent (the removal of the group is requested).
	// +kubebuilder:default:=Present
	// +kubebuilder:validation:Enum=Present;Absent
	// +optional
	State string `json:"state,omitempty"`
}

// Members are the numbers of the real members of the group, read from the identity provider: always numbers,
// never the people. Total is a minimum when AtLeast is true (counting stopped at a limit).
type Members struct {
	Total int32 `json:"total"`
	// AddedHere: members who have a GroupMembership naming this group.
	AddedHere int32 `json:"addedHere"`
	// ThroughRules: other members who signed in through an identity provider that has a way in to this group.
	ThroughRules int32 `json:"throughRules"`
	// Other: every other member.
	Other int32 `json:"other"`
	// AtLeast: true when counting stopped at the limit and Total is a minimum.
	AtLeast   bool        `json:"atLeast"`
	CheckedAt metav1.Time `json:"checkedAt"`
}

// A WayIn is a rule of the identity provider that puts people into the group: made here (Name is the rule's
// object name) or by hand (Name empty).
type WayIn struct {
	// +kubebuilder:validation:Enum=Rule
	Type string `json:"type"`
	// +kubebuilder:validation:MaxLength=253
	Name string `json:"name"`
	// Provider: the identity provider's name as configured (its alias).
	// +kubebuilder:validation:MaxLength=255
	Provider string `json:"provider"`
	// Attribute and Value: what the person must carry. Both empty when every sign-in through the provider joins.
	// +kubebuilder:validation:MaxLength=255
	Attribute string `json:"attribute"`
	// +kubebuilder:validation:MaxLength=1024
	Value string `json:"value"`
}

// A BoundObject is a role binding that names the group's path as a subject.
type BoundObject struct {
	// +kubebuilder:validation:Enum=RoleBinding;ClusterRoleBinding
	Kind string `json:"kind"`
	// +kubebuilder:validation:MaxLength=253
	Name string `json:"name"`
	// Namespace is empty for a ClusterRoleBinding.
	// +kubebuilder:validation:MaxLength=253
	Namespace string `json:"namespace"`
}

// A DeletionReason is one thing that blocks a removal. No sentences: the page words them.
type DeletionReason struct {
	// +kubebuilder:validation:Enum=RoleBinding;ClusterRoleBinding;Subgroup;Rule
	Reason string `json:"reason"`
	// Kind is RoleBinding, ClusterRoleBinding, UserGroup (a subgroup) or GroupMappingRule; empty for a mapper made by hand.
	// +kubebuilder:validation:MaxLength=63
	Kind string `json:"kind"`
	// +kubebuilder:validation:MaxLength=1024
	Name string `json:"name"`
	// +kubebuilder:validation:MaxLength=253
	Namespace string `json:"namespace"`
}

// Deletion is the progress of a requested removal (spec.state Absent).
type Deletion struct {
	// +kubebuilder:validation:Enum=Checking;Blocked;ReadyToConfirm;Removing
	Phase string `json:"phase"`
	// RequestedBy: the person who set spec.state to Absent, from the stamp the admission policy wrote.
	// +kubebuilder:validation:MaxLength=253
	// +optional
	RequestedBy string `json:"requestedBy,omitempty"`
	// RequestedAt: when the controller first saw the request.
	// +optional
	RequestedAt *metav1.Time `json:"requestedAt,omitempty"`
	// Evaluated: the AnnotationStateAt stamp of the request that was evaluated.
	// A request is evaluated once; only a new stamp, from a new change of spec.state, starts a new evaluation.
	// +kubebuilder:validation:MaxLength=512
	// +optional
	Evaluated string `json:"evaluated,omitempty"`
	// Reasons: what blocks the removal (phase Blocked). At most 256 are listed.
	// +kubebuilder:validation:MaxItems=256
	// +optional
	Reasons []DeletionReason `json:"reasons,omitempty"`
}

// A UserGroupStatus is the observed group.
type UserGroupStatus struct {
	prv1.ConditionedStatus `json:",inline"`

	// Path: the full path, the string every access rule must match exactly.
	// +kubebuilder:validation:MaxLength=1024
	Path string `json:"path,omitempty"`
	// Class: Privileged, Platform or Managed (made in the portal).
	// +kubebuilder:validation:Enum=Privileged;Platform;Managed
	Class string `json:"class,omitempty"`
	// Origin: Installation or Portal.
	// +kubebuilder:validation:Enum=Installation;Portal
	Origin string `json:"origin,omitempty"`
	// Allows: what may be done to this group by someone with the rights in this namespace. Privileged: none.
	// Platform: members, rules. Managed: describe, members, rules, delete.
	// +kubebuilder:validation:MaxItems=4
	// +kubebuilder:validation:items:Enum=describe;members;rules;delete
	// +listType=set
	Allows []string `json:"allows,omitempty"`
	// Members: the numbers of members.
	Members *Members `json:"members,omitempty"`
	// WaysIn: every rule found in the identity provider, also those made by hand. At most 256 are listed.
	// +kubebuilder:validation:MaxItems=256
	WaysIn []WayIn `json:"waysIn,omitempty"`
	// BoundTo: the role bindings that name the path. Empty means "no access yet". At most 256 are listed.
	// +kubebuilder:validation:MaxItems=256
	BoundTo []BoundObject `json:"boundTo,omitempty"`
	// Deletion: the progress of the removal, while spec.state is Absent.
	Deletion *Deletion `json:"deletion,omitempty"`
}

// +kubebuilder:object:root=true

// A UserGroup is a group of the identity provider. A group made here is created, kept and, on spec.state Absent,
// removed by the controller; a group the installation made appears as a read-only UserGroup (status.origin
// Installation) so that there is one list to read.
// +kubebuilder:printcolumn:name="PATH",type="string",JSONPath=".status.path"
// +kubebuilder:printcolumn:name="CLASS",type="string",JSONPath=".status.class"
// +kubebuilder:printcolumn:name="ORIGIN",type="string",JSONPath=".status.origin"
// +kubebuilder:printcolumn:name="MEMBERS",type="integer",JSONPath=".status.members.total"
// +kubebuilder:printcolumn:name="STATE",type="string",JSONPath=".spec.state"
// +kubebuilder:printcolumn:name="READY",type="string",JSONPath=".status.conditions[?(@.type=='Ready')].status"
// +kubebuilder:printcolumn:name="AGE",type="date",JSONPath=".metadata.creationTimestamp"
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Namespaced,categories={identity,krateo}
// +kubebuilder:metadata:annotations="helm.sh/resource-policy=keep"
type UserGroup struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   UserGroupSpec   `json:"spec"`
	Status UserGroupStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// UserGroupList contains a list of UserGroup.
type UserGroupList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []UserGroup `json:"items"`
}

// GetCondition of this UserGroup.
func (mg *UserGroup) GetCondition(ct prv1.ConditionType) prv1.Condition {
	return mg.Status.GetCondition(ct)
}

// SetConditions of this UserGroup.
func (mg *UserGroup) SetConditions(c ...prv1.Condition) { mg.Status.SetConditions(c...) }

// GetItems of this UserGroupList.
func (l *UserGroupList) GetItems() []resource.Managed {
	items := make([]resource.Managed, len(l.Items))
	for i := range l.Items {
		items[i] = &l.Items[i]
	}
	return items
}

// A GroupMappingRuleSpec is a rule that puts the people who sign in through an identity provider with an
// attribute of a value into a group, at every sign-in. Everything but state is create only: to change a rule,
// remove it and create another.
type GroupMappingRuleSpec struct {
	// Group: the full path of the group.
	// +kubebuilder:validation:MinLength=2
	// +kubebuilder:validation:MaxLength=1024
	// +kubebuilder:validation:Pattern=`^(/([^/.][^/]*|\.[^/.][^/]*|\.\.[^/]+))+$`
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="field_cannot_change: spec.group cannot change after creation; remove the rule and create another"
	Group string `json:"group"`

	// IdentityProvider: the provider's name as configured (its alias).
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=255
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9][A-Za-z0-9._-]*$`
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="field_cannot_change: spec.identityProvider cannot change after creation; remove the rule and create another"
	IdentityProvider string `json:"identityProvider"`

	// Attribute: the claim or attribute the provider sends.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=255
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="field_cannot_change: spec.attribute cannot change after creation; remove the rule and create another"
	Attribute string `json:"attribute"`

	// Value: matched exactly, never as a pattern.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=512
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="field_cannot_change: spec.value cannot change after creation; remove the rule and create another"
	Value string `json:"value"`

	// IncludeParents: false (default): the person joins only this group. true: also every group above it.
	// +kubebuilder:default:=false
	// +optional
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="field_cannot_change: spec.includeParents cannot change after creation; remove the rule and create another"
	IncludeParents bool `json:"includeParents"`

	// State: Present (default) or Absent (the removal of the rule is requested).
	// +kubebuilder:default:=Present
	// +kubebuilder:validation:Enum=Present;Absent
	// +optional
	State string `json:"state,omitempty"`
}

// A GroupMappingRuleStatus is the observed rule.
type GroupMappingRuleStatus struct {
	prv1.ConditionedStatus `json:",inline"`

	// AppliesTo: the paths of the groups a person who matches ends up in (the group, and with
	// spec.includeParents every group above it).
	// +kubebuilder:validation:MaxItems=32
	// +kubebuilder:validation:items:MaxLength=1024
	AppliesTo []string `json:"appliesTo,omitempty"`
	// Deletion: the progress of the removal, while spec.state is Absent.
	Deletion *Deletion `json:"deletion,omitempty"`
}

// +kubebuilder:object:root=true

// A GroupMappingRule puts the people who sign in through an identity provider, carrying an attribute of an exact
// value, into a group. It is applied at every sign-in: a person who loses the attribute loses the group at the next
// sign-in, unless another way in remains.
// +kubebuilder:printcolumn:name="GROUP",type="string",JSONPath=".spec.group"
// +kubebuilder:printcolumn:name="PROVIDER",type="string",JSONPath=".spec.identityProvider"
// +kubebuilder:printcolumn:name="ATTRIBUTE",type="string",JSONPath=".spec.attribute"
// +kubebuilder:printcolumn:name="STATE",type="string",JSONPath=".spec.state"
// +kubebuilder:printcolumn:name="READY",type="string",JSONPath=".status.conditions[?(@.type=='Ready')].status"
// +kubebuilder:printcolumn:name="AGE",type="date",JSONPath=".metadata.creationTimestamp"
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Namespaced,categories={identity,krateo}
// +kubebuilder:metadata:annotations="helm.sh/resource-policy=keep"
type GroupMappingRule struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   GroupMappingRuleSpec   `json:"spec"`
	Status GroupMappingRuleStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// GroupMappingRuleList contains a list of GroupMappingRule.
type GroupMappingRuleList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []GroupMappingRule `json:"items"`
}

// GetCondition of this GroupMappingRule.
func (mg *GroupMappingRule) GetCondition(ct prv1.ConditionType) prv1.Condition {
	return mg.Status.GetCondition(ct)
}

// SetConditions of this GroupMappingRule.
func (mg *GroupMappingRule) SetConditions(c ...prv1.Condition) { mg.Status.SetConditions(c...) }

// GetItems of this GroupMappingRuleList.
func (l *GroupMappingRuleList) GetItems() []resource.Managed {
	items := make([]resource.Managed, len(l.Items))
	for i := range l.Items {
		items[i] = &l.Items[i]
	}
	return items
}

// Reasons of the Ready condition of a GroupScope.
const (
	ReasonTenantGroupMissing prv1.ConditionReason = "TenantGroupMissing"
	ReasonNoIdentityProvider prv1.ConditionReason = "NoIdentityProvider"
)

// ScopeName is the one name of a GroupScope.
const ScopeName = "default"

// An IdentityProviderOffer is an identity provider a rule may use from the namespace.
type IdentityProviderOffer struct {
	// Name: the provider's name as configured (its alias).
	// +kubebuilder:validation:MaxLength=255
	Name string `json:"name"`
	// DisplayName: from the provider's configuration, else its name.
	// +kubebuilder:validation:MaxLength=255
	DisplayName string `json:"displayName"`
}

// A GroupScopeStatus is what may be offered in the namespace.
type GroupScopeStatus struct {
	prv1.ConditionedStatus `json:",inline"`

	// Parents: the full paths under which a group may be created from this namespace. For a tenant exactly one,
	// also when that group does not exist yet.
	// +kubebuilder:validation:MaxItems=8
	// +kubebuilder:validation:items:MaxLength=1024
	Parents []string `json:"parents"`
	// TopLevel: true where a group may also be created at the top (the platform's namespace).
	TopLevel bool `json:"topLevel"`
	// IdentityProviders: the providers a rule may use from this namespace. Empty: offer no rules.
	// +kubebuilder:validation:MaxItems=64
	IdentityProviders []IdentityProviderOffer `json:"identityProviders"`
}

// +kubebuilder:object:root=true

// A GroupScope answers "what may I offer here?". It is read-only, written by the controller alone: one object
// named "default" in the platform's namespace and in each tenant's namespace that carries the tenant label. No
// object: managing groups is not available in the namespace.
// +kubebuilder:printcolumn:name="TOPLEVEL",type="boolean",JSONPath=".status.topLevel"
// +kubebuilder:printcolumn:name="READY",type="string",JSONPath=".status.conditions[?(@.type=='Ready')].status"
// +kubebuilder:printcolumn:name="AGE",type="date",JSONPath=".metadata.creationTimestamp"
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Namespaced,categories={identity,krateo}
// +kubebuilder:metadata:annotations="helm.sh/resource-policy=keep"
// +kubebuilder:validation:XValidation:rule="self.metadata.name == 'default'",message="a GroupScope is named default"
type GroupScope struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Status GroupScopeStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// GroupScopeList contains a list of GroupScope.
type GroupScopeList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []GroupScope `json:"items"`
}

// GetCondition of this GroupScope.
func (mg *GroupScope) GetCondition(ct prv1.ConditionType) prv1.Condition {
	return mg.Status.GetCondition(ct)
}

// SetConditions of this GroupScope.
func (mg *GroupScope) SetConditions(c ...prv1.Condition) { mg.Status.SetConditions(c...) }

// GetItems of this GroupScopeList.
func (l *GroupScopeList) GetItems() []resource.Managed {
	items := make([]resource.Managed, len(l.Items))
	for i := range l.Items {
		items[i] = &l.Items[i]
	}
	return items
}
