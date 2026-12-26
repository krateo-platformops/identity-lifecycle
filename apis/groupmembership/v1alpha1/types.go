package v1alpha1

import (
	prv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	"github.com/krateo-platformops/provider-runtime/pkg/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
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

	// PhaseNotAdmitted: the API server refused to create the
	// KeycloakUserGroupMembership (Forbidden or Invalid on the create: an
	// admission policy that does not admit the kind in this namespace, missing RBAC, or validation). The
	// refusal is in the Ready condition, verbatim. It is retried with backoff
	// and clears when the object is admitted.
	PhaseNotAdmitted = "NotAdmitted"
)

// TypeAdmitted is the condition type that says whether the API server admits
// the KeycloakUserGroupMembership. It exists only after a refusal, and then
// reads False (NotAdmitted) until the object is created, when it reads True.
const TypeAdmitted prv1.ConditionType = "Admitted"

// Reasons of the Ready condition, next to the provider-runtime ones
// (Available, Creating, Deleting, ...). Ready is False with one of these
// while the controller waits for the user or the group to exist.
const (
	ReasonUserNotFound  prv1.ConditionReason = "UserNotFound"
	ReasonGroupNotFound prv1.ConditionReason = "GroupNotFound"
	ReasonNotMember     prv1.ConditionReason = "NotMember"
	// ReasonUserIDMismatch: an account holds the username, but not the id in
	// spec.expectedUserId. Nothing is joined; the phase is WaitingForUser (the
	// right account has not appeared under the name).
	ReasonUserIDMismatch prv1.ConditionReason = "UserIDMismatch"
	// ReasonNotAdmitted: the API server refused the create of the
	// KeycloakUserGroupMembership; the message carries its answer verbatim.
	// It is the reason of the Admitted condition (False), a type the
	// provider-runtime never writes, so it survives the runtime's own
	// Ready=Creating on the failed create. ReasonAdmitted (True) replaces it
	// once the object is created or found.
	ReasonNotAdmitted prv1.ConditionReason = "NotAdmitted"
	ReasonAdmitted    prv1.ConditionReason = "Admitted"
	// ReasonAccountIDMissing: the membership has neither spec.username nor spec.accountId. The person stays what the
	// provider says (the phase and Member are kept) and nothing is changed there; the message says how to put the id back.
	ReasonAccountIDMissing prv1.ConditionReason = "AccountIDMissing"
	// ReasonExpectedUserIDMissing: a membership by name has no spec.expectedUserId while the provider's object carries it. The person
	// stays; the id cannot be put back, and the message names the way out (a second membership with the id, then delete this one).
	ReasonExpectedUserIDMissing prv1.ConditionReason = "ExpectedUserIDMissing"
)

// GroupMembershipIdentityProvider names the realm of the membership and, for a
// group given by bare name, the identity-provider admin API that resolves it.
type GroupMembershipIdentityProvider struct {
	// Type: the identity provider type. Only `keycloak` is supported.
	// +kubebuilder:validation:Enum=keycloak
	// +kubebuilder:default:=keycloak
	// +optional
	Type string `json:"type,omitempty"`

	// Realm: the realm the user and the group belong to. It is the realm of the
	// KeycloakUserGroupMembership the controller creates. Immutable: a
	// membership cannot move between realms.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="realm is immutable"
	Realm string `json:"realm"`

	// BaseURL, ClientID, ClientSecretRef and Insecure: connection and
	// credentials of the identity-provider admin API, the same shape as
	// UserLifecycle spec.identityProvider. DEPRECATED for a group given as a
	// path: the keycloak KOG writes the membership with its own credentials, so
	// the controller reads nothing and these are ignored. They are required
	// only while spec.group is a bare name, which the controller resolves to a
	// group path with one read-only lookup (realm-management `view-users`
	// and `query-groups`).
	// +optional
	BaseURL string `json:"baseURL,omitempty"`
	// +optional
	ClientID string `json:"clientID,omitempty"`
	// +optional
	ClientSecretRef *prv1.SecretKeySelector `json:"clientSecretRef,omitempty"`
	// Insecure: skip TLS verification of that lookup (default: false).
	// +optional
	Insecure bool `json:"insecure,omitempty"`
}

// A GroupMembershipSpec defines a membership of a user in a group of the
// identity provider (Keycloak).
// +kubebuilder:validation:XValidation:rule="self.group.startsWith('/') || (has(self.identityProvider.baseURL) && has(self.identityProvider.clientID) && has(self.identityProvider.clientSecretRef))",message="a group given by bare name needs identityProvider.baseURL, clientID and clientSecretRef to be resolved to its path; give the group as a path (/parent/child) to omit them"
// +kubebuilder:validation:XValidation:rule="has(self.username) != has(self.accountId)",message="give exactly one of username and accountId"
// +kubebuilder:validation:XValidation:rule="!has(self.expectedUserId) || has(self.username)",message="expectedUserId is allowed only together with username: an accountId already names the account"
// +kubebuilder:validation:XValidation:rule="has(self.expectedUserId) == has(oldSelf.expectedUserId)",message="expectedUserId can neither be added to nor removed from an existing membership"
// +kubebuilder:validation:XValidation:rule="has(self.username) == has(oldSelf.username)",message="username can neither be added to nor removed from an existing membership"
type GroupMembershipSpec struct {
	// Username: the identity-provider username, matched exactly. The user
	// may not exist yet: the controller waits for it (phase WaitingForUser).
	// Exactly one of username and accountId.
	// +immutable
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="username is immutable"
	Username string `json:"username,omitempty"`

	// AccountID: the id of the account at the identity provider. The person is
	// found by this id, whatever the account is called, also after a rename;
	// no lookup by name happens. An id nobody has is waited for like a user
	// that does not exist yet (phase WaitingForUser). Exactly one of username
	// and accountId. Passed on to the KeycloakUserGroupMembership, whose CRD
	// must have spec.accountId (an older provider is reported as an error, the
	// membership is never created by name instead). Immutable, and it can
	// neither be added to nor removed from an existing membership, with one
	// exception: a membership that has neither username nor accountId takes
	// back the id in its own status.userId (and no other).
	// +immutable
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=255
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="accountId is immutable"
	AccountID string `json:"accountId,omitempty"`

	// Group: the group, as its full path in the realm ("/org-a/dev": a name is
	// unique only among the groups of one parent, a path is unique). The group
	// may not exist yet: the controller waits for it (phase WaitingForGroup).
	//
	// A value without a leading "/" is a legacy bare name, kept for the objects
	// that predate paths: the controller resolves it, once, to the path of the
	// one group that has that exact name, top-level or not (two groups with
	// the name is refused, as it always was), and waits while none has it. It
	// then keeps that path. Prefer the path.
	//
	// Immutable, except for its form: a bare name can be changed to the path in
	// this membership's own status.groupPath, and that path back to its last part
	// (and to no other value).
	// +immutable
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=1024
	Group string `json:"group"`

	// IdentityProvider: the realm, and (deprecated, only for a bare-name group)
	// the admin API connection.
	IdentityProvider GroupMembershipIdentityProvider `json:"identityProvider"`

	// ExpectedUserID: the identity-provider id of the account this membership is
	// for. Optional. The user is found by username, and a username can later
	// belong to somebody else (the account was deleted and the name taken
	// again): with this set, an account under the username with ANY OTHER id is
	// never joined and never touched, and the membership says UserIDMismatch.
	// Passed on to the KeycloakUserGroupMembership (keycloak-provider-kog 0.29.0
	// or later; an older provider is reported as an error, never ignored).
	// Immutable once set, and it cannot be added to an existing membership.
	// +immutable
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=255
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="expectedUserId is immutable"
	ExpectedUserID string `json:"expectedUserId,omitempty"`
}

// A GroupMembershipStatus represents the observed membership.
type GroupMembershipStatus struct {
	prv1.ConditionedStatus `json:",inline"`

	// Phase: observed phase (Member, Pending, WaitingForUser, WaitingForGroup, NotAdmitted).
	Phase string `json:"phase,omitempty"`

	// GroupPath: the path of the group the membership is for: spec.group when
	// it is a path, else the path the bare name resolved to.
	// +kubebuilder:validation:MaxLength=1024
	GroupPath string `json:"groupPath,omitempty"`

	// UserID: the identity-provider id the username resolved to (or, with
	// spec.accountId, the id found), if the user exists.
	// +kubebuilder:validation:MaxLength=255
	UserID string `json:"userId,omitempty"`

	// UserIDObservedAt: when this controller last read status.userId from the provider's object (refreshed at
	// most every couple of minutes, and when the id changes). It says how fresh the id is: an id observed before an account
	// was disabled may be the old one of a name that was made again.
	// +optional
	UserIDObservedAt *metav1.Time `json:"userIdObservedAt,omitempty"`

	// Username: what the account is called now, as the provider reports it. It
	// is spec.username for a membership by name; for one by accountId it
	// follows a rename, and is empty until the provider has reported it.
	Username string `json:"username,omitempty"`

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
// +kubebuilder:printcolumn:name="USERNAME",type="string",JSONPath=".status.username"
// +kubebuilder:printcolumn:name="ACCOUNT-ID",type="string",JSONPath=".spec.accountId",priority=1
// +kubebuilder:printcolumn:name="GROUP",type="string",JSONPath=".spec.group"
// +kubebuilder:printcolumn:name="PHASE",type="string",JSONPath=".status.phase"
// +kubebuilder:printcolumn:name="MEMBER",type="boolean",JSONPath=".status.member"
// +kubebuilder:printcolumn:name="READY",type="string",JSONPath=".status.conditions[?(@.type=='Ready')].status"
// +kubebuilder:printcolumn:name="SYNCED",type="string",JSONPath=".status.conditions[?(@.type=='Synced')].status"
// +kubebuilder:printcolumn:name="AGE",type="date",JSONPath=".metadata.creationTimestamp"
// +kubebuilder:validation:XValidation:rule="has(self.spec.accountId) == has(oldSelf.spec.accountId) || (has(self.spec.accountId) && !has(oldSelf.spec.accountId) && !has(oldSelf.spec.username) && has(oldSelf.status) && has(oldSelf.status.userId) && self.spec.accountId == oldSelf.status.userId)",message="accountId can neither be added to nor removed from an existing membership; the one exception is a membership that has neither username nor accountId, which takes back the id in its status.userId"
// +kubebuilder:validation:XValidation:rule="self.spec.group == oldSelf.spec.group || (has(oldSelf.status) && has(oldSelf.status.groupPath) && ((!oldSelf.spec.group.startsWith('/') && self.spec.group.startsWith('/') && self.spec.group == oldSelf.status.groupPath) || (oldSelf.spec.group.startsWith('/') && !self.spec.group.contains('/') && oldSelf.spec.group == oldSelf.status.groupPath && oldSelf.spec.group.endsWith('/' + self.spec.group))))",message="group is immutable; only its form can change: from the bare name to the path in status.groupPath of this membership, or from that path back to its last part"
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

// DeclaredUsername is what the membership calls its person: spec.username, or,
// for a membership by accountId, the name the provider last reported
// (status.username). Empty while that is not known: it is never made up.
func (mg *GroupMembership) DeclaredUsername() string {
	if mg.Spec.Username != "" {
		return mg.Spec.Username
	}
	return mg.Status.Username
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
