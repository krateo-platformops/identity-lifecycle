package v1alpha1

import (
	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	prv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	"github.com/krateo-platformops/provider-runtime/pkg/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// User lifecycle states.
const (
	// StateActive means the user is active: no de-provisioning is performed.
	StateActive = "Active"

	// StateDeactivated means the user has left (or moved out): the
	// controller revokes every grant bound to the user within the
	// reconcile window.
	StateDeactivated = "Deactivated"
)

// Lifecycle phases (observed).
const (
	PhaseActive         = "Active"
	PhaseDeprovisioning = "Deprovisioning"
	PhaseDeprovisioned  = "Deprovisioned"
)

// Session revocation outcomes (observed). They make the layer-1 identity
// provider step explicit in the status: `Skipped` is reported when no
// identityProvider hook is configured, so that de-provisioning without
// session revocation is visible instead of silently reading as revoked.
const (
	// SessionsRevocationRevoked: the identity provider reported the user
	// disabled and the back-channel logout was fired.
	SessionsRevocationRevoked = "Revoked"

	// SessionsRevocationPending: an identityProvider hook is configured but
	// the account is not disabled yet.
	SessionsRevocationPending = "Pending"

	// SessionsRevocationSkipped: no identityProvider hook is configured;
	// session revocation is expected to happen out-of-band and NO session
	// was revoked by this controller.
	SessionsRevocationSkipped = "Skipped"
)

// UserLabel is the well-known label adapters put on identity custom
// resources (and optionally on RoleBindings/ClusterRoleBindings) to bind
// them to a platform user. The controller selects downstream resources to
// delete by this label.
const UserLabel = "identity.krateo.io/user"

// UsernameAnnotation is the annotation adapters always put, with the exact
// username, on every object they label. It is required to delete an object
// whose label carries the hashed (usernames.Bounded) form of the username: the
// hash is 48 bits, so a match on the label alone is not proof of the person.
const UsernameAnnotation = "identity.krateo.io/username"

// BoundedLabelMaxLen is the maxLen the label value is bounded to (plumbing's
// usernames.Bounded). It is a constant inside Bounded's limits.
const BoundedLabelMaxLen = 56

// An IdentityResourceRef identifies a kind of downstream identity custom
// resource (typically owned by a service adapter/KOG provider) that must be
// deleted when the user is deactivated. Instances are matched by the
// `identity.krateo.io/user=<username>` label.
type IdentityResourceRef struct {
	// Group: API group of the identity resource.
	Group string `json:"group"`

	// Version: API version of the identity resource.
	Version string `json:"version"`

	// Resource: plural resource name of the identity resource (e.g. `identitymappings`).
	Resource string `json:"resource"`

	// Namespace: restrict the lookup to a single namespace. If empty, all
	// namespaces (or the cluster scope) are searched.
	// +optional
	Namespace string `json:"namespace,omitempty"`
}

// An IdentityProviderHook configures the optional identity-provider hook
// points invoked on deactivation: disable the user account and trigger an
// OIDC back-channel logout so active sessions die immediately.
type IdentityProviderHook struct {
	// Type: the identity provider type. Only `keycloak` is supported.
	// +kubebuilder:validation:Enum=keycloak
	// +kubebuilder:default:=keycloak
	// +optional
	Type string `json:"type,omitempty"`

	// BaseURL: base URL of the identity provider (e.g. `https://sso.example.com`).
	BaseURL string `json:"baseURL"`

	// Realm: the realm the user belongs to.
	Realm string `json:"realm"`

	// ClientID: id of the service-account-enabled client used to call the
	// provider admin API (client_credentials grant).
	ClientID string `json:"clientID"`

	// ClientSecretRef: reference to the secret key holding the client secret.
	ClientSecretRef *commonv1.SecretKeySelector `json:"clientSecretRef"`

	// Insecure: skip TLS verification (useful with hand made SSL certs, default: false).
	// +optional
	Insecure bool `json:"insecure,omitempty"`
}

// A UserLifecycleSpec defines the desired lifecycle state of a platform user.
// +kubebuilder:validation:XValidation:rule="self.state == 'Deactivated' || !has(self.accountDeletionRequested) || !self.accountDeletionRequested",message="withdraw the deletion first; accountDeletionRequested can be true only while state is Deactivated"
// +kubebuilder:validation:XValidation:rule="self.state == 'Deactivated' || !has(self.deletedAccountID)",message="deletedAccountID can be set only while state is Deactivated"
// +kubebuilder:validation:XValidation:rule="!has(oldSelf.deletedAccountID) || (has(self.deletedAccountID) && self.deletedAccountID == oldSelf.deletedAccountID)",message="deletedAccountID cannot be changed or taken out once it is set; delete the UserLifecycle and make another one"
type UserLifecycleSpec struct {
	// Username: the user's username at the identity provider. The username on the platform (the RBAC `User` subject name and the
	// `identity.krateo.io/user` label value) is the same, or the one authn made of it: see status.platformUsernames.
	// +immutable
	Username string `json:"username"`

	// State: desired lifecycle state of the user.
	// +kubebuilder:validation:Enum=Active;Deactivated
	// +kubebuilder:default:=Active
	State string `json:"state"`

	// TargetNamespaces: namespaces scanned for RoleBindings bound to the
	// user, matched by RBAC `User` subject or by the
	// `identity.krateo.io/user` label. If empty, the scan is cluster-wide
	// but filtered server-side by the `identity.krateo.io/user=<username>`
	// label (like identity custom resources), so subject-only RoleBindings
	// are matched only within explicitly listed target namespaces.
	// +optional
	TargetNamespaces []string `json:"targetNamespaces,omitempty"`

	// IdentityResources: kinds of downstream identity custom resources to
	// delete on deactivation. Each service adapter de-provisions the native
	// identity when its CR is deleted.
	// +optional
	IdentityResources []IdentityResourceRef `json:"identityResources,omitempty"`

	// IdentityProvider: optional hook points to disable the user account
	// and fire an OIDC back-channel logout on deactivation.
	// +optional
	IdentityProvider *IdentityProviderHook `json:"identityProvider,omitempty"`

	// AccountDeletionPaused stops the deletion of the account for this person (userLifecycle.accountDeletion.afterAccessEnded): the date
	// stays in the status, nothing is deleted while it is true, and it can be set at any time before the deletion is recorded.
	// +optional
	AccountDeletionPaused bool `json:"accountDeletionPaused,omitempty"`

	// AccountDeletionRequested asks for the deletion of this person's account once access has ended, whether or not a general period is
	// set (userLifecycle.accountDeletion.afterAccessEnded). It can be true only while state is Deactivated, and can be taken back until the
	// deletion is recorded. An account that is not deleted for another reason stays, with the reason in status.accountDeletion.
	// +optional
	AccountDeletionRequested bool `json:"accountDeletionRequested,omitempty"`

	// DeletedAccountID is the id of an account of this username that the identity provider does not have any more: authn then retires the
	// username, as after a deletion by this controller (userLifecycle.platformUsername.retire). Nothing is done while an account with this id
	// exists, while another account has the username, or while authn holds no proof that the username is this id's; status.usernameRetirement
	// says so. It is set only while state is Deactivated, and stays as it is once it is set.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=255
	// +optional
	DeletedAccountID string `json:"deletedAccountID,omitempty"`
}

// States of status.accountDeletion.
const (
	// AccountDeletionWaiting: the account is deleted at dueAt.
	AccountDeletionWaiting = "Waiting"
	// AccountDeletionBlocked: nothing is deleted; reason and message say why. It is looked at again at every pass.
	AccountDeletionBlocked = "Blocked"
	// AccountDeletionPaused: spec.accountDeletionPaused is true.
	AccountDeletionPaused = "Paused"
	// AccountDeletionDeleting: the deletion is recorded and the call is made now. What is waited for before it is Blocked.
	AccountDeletionDeleting = "Deleting"
	// AccountDeletionDeleted: the account is gone at the identity provider. Nothing is read or written for it again.
	AccountDeletionDeleted = "Deleted"
)

// Reasons of a deletion that is not made. A reason that names a cause is said in the message too.
const (
	ReasonDeletionNoAuditPlane       = "AuditPlaneOff"
	ReasonDeletionNotOurs            = "AccountNotDisabledByThisLifecycle"
	ReasonDeletionAccountEnabled     = "AccountEnabled"
	ReasonDeletionNamesUnsettled     = "NamesNotSettled"
	ReasonDeletionDeclaredUser       = "DeclaredUser"
	ReasonDeletionDeclaredUnreadable = "DeclaredUsersUnreadable"
	ReasonDeletionInvitation         = "InvitationWouldCreateAccount"
	ReasonDeletionRequest            = "AccessRequestWouldCreateAccount"
	// ReasonDeletionRequestEnding: the access request that made the account is cleaned up and deleted first.
	ReasonDeletionRequestEnding    = "AccessRequestEnding"
	ReasonDeletionUnreadable       = "ObjectsUnreadable"
	ReasonDeletionAuditUnconfirmed = "AuditRecordNotConfirmed"
	ReasonDeletionFailed           = "DeleteFailed"
	ReasonDeletionNoGateway        = "NoIdentityProvider"
	ReasonDeletionLinked           = "LinkedToIdentityProvider"
	ReasonDeletionLinksUnreadable  = "LinksUnreadable"
	ReasonDeletionAccessNotEnded   = "AccessNotEnded"
	// ReasonDeletionNotListed: the entry that says the deletion begins is not confirmed in the account list.
	ReasonDeletionNotListed = "AccountListNotConfirmed"
	// ReasonNameReusedAfterDeletion: an account with the username exists again after the one this lifecycle deleted.
	ReasonNameReusedAfterDeletion = "NameReusedAfterDeletion"
)

// AccountDeletionStatus is where the deletion of the account stands (userLifecycle.accountDeletion.afterAccessEnded).
type AccountDeletionStatus struct {
	// State: Waiting, Blocked, Paused, Deleting or Deleted.
	// +kubebuilder:validation:Enum=Waiting;Blocked;Paused;Deleting;Deleted
	State string `json:"state"`

	// DueAt is when the account is deleted: the later of the end of access plus the period and ShownAt plus 24 hours. With a request the
	// earlier of its date and that of the period counts.
	// +optional
	DueAt *metav1.Time `json:"dueAt,omitempty"`

	// ShownAt is when DueAt was first shown here. Nothing is deleted earlier than 24 hours after it; a date that moves EARLIER (a shorter
	// setting) is shown again from the time of the change, and the 24 hours start over.
	// +optional
	ShownAt *metav1.Time `json:"shownAt,omitempty"`

	// RequestedAt is when spec.accountDeletionRequested was first seen on this person after access had ended: the time
	// userLifecycle.accountDeletion.afterRequested counts from.
	// +optional
	RequestedAt *metav1.Time `json:"requestedAt,omitempty"`

	// CountsFrom says which of the two dates DueAt is: AccessEnded, the general period after access ended, or Requested, the period after
	// spec.accountDeletionRequested. Only with userLifecycle.accountDeletion.afterRequested.
	// +optional
	// +kubebuilder:validation:Enum=AccessEnded;Requested
	CountsFrom string `json:"countsFrom,omitempty"`

	// Reason and Message say why nothing is deleted (state Blocked) or what went wrong.
	// +optional
	Reason string `json:"reason,omitempty"`
	// +optional
	Message string `json:"message,omitempty"`

	// IntentRecordedAt: the audit trail accepted the record that says the account is about to be deleted; the call is made after it.
	// +optional
	IntentRecordedAt *metav1.Time `json:"intentRecordedAt,omitempty"`

	// RequestID joins the intent record and the result record of the deletion.
	// +optional
	RequestID string `json:"requestId,omitempty"`

	// DeletedAt is when the identity provider answered that the account is gone; with spec.deletedAccountID, when it was found gone.
	// +optional
	DeletedAt *metav1.Time `json:"deletedAt,omitempty"`
}

// Values of status.accountDeletion.countsFrom.
const (
	DeletionCountsFromAccessEnded = "AccessEnded"
	DeletionCountsFromRequested   = "Requested"
)

// States of a username in status.usernameBlock.
const (
	// UsernameBlocking: the block is asked for; authn has not confirmed it yet.
	UsernameBlocking = "Blocking"
	// UsernameBlocked: nobody can sign in with the username.
	UsernameBlocked = "Blocked"
	// UsernameUnblocking: the person is Active again and the block is being lifted.
	UsernameUnblocking = "Unblocking"
	// UsernameRetired: authn keeps only the name, and nobody gets it.
	UsernameRetired = "Retired"
)

// States of status.usernameRetirement.
const (
	// RetirementWaiting: authn retires the usernames from notBefore on.
	RetirementWaiting = "Waiting"
	// RetirementBlocked: it does not go on; reason and message say why. It is looked at again at every pass.
	RetirementBlocked = "Blocked"
	// RetirementRetired: every username is retired, and the objects about the account are being removed.
	RetirementRetired = "Retired"
)

// Reasons of a block that is not complete and of a retirement that does not go on.
const (
	ReasonUsernameNamesUnclear    = "UsernamesUnclear"
	ReasonUsernameNotBlockedYet   = "UsernameNotBlocked"
	ReasonUsernameBlockedBefore   = "UsernameBlockedBefore"
	ReasonUsernameNotUnblocked    = "UsernameNotUnblocked"
	ReasonUsernameRetired         = "UsernameRetired"
	ReasonUsernameNotRetired      = "UsernameNotRetired"
	ReasonRetirementAccountExists = "AccountExistsAgain"
	ReasonRetirementOwnerObjects  = "WaitingForOwner"
	ReasonRetirementDeclared      = "DeclaredElsewhere"
	ReasonRetirementObjectsLeft   = "ObjectsLeft"
	ReasonRetirementUnreadable    = "ObjectsUnreadable"
	ReasonRetirementAuditNotTaken = "AuditRecordNotConfirmed"
)

// Reasons why nothing is retired for the account that spec.deletedAccountID names.
const (
	// ReasonNamedAccountExists: the identity provider has the account.
	ReasonNamedAccountExists = "AccountExists"
	// ReasonNamedOtherAccount: this UserLifecycle is about another account already (status.accountID).
	ReasonNamedOtherAccount = "OtherAccount"
	// ReasonRetirementNotAvailable: the settings (retire, or the policy on who writes the field), or a UserLifecycle without identityProvider, do not allow it.
	ReasonRetirementNotAvailable = "RetirementNotAvailable"
	// ReasonUsernameTaken: an account with another id has the username by now.
	ReasonUsernameTaken = "AnotherAccountHasUsername"
	// ReasonUsernameOfAnother: authn says that the username is another identity's.
	ReasonUsernameOfAnother = "UsernameOfAnotherIdentity"
	// ReasonUsernameNotProven: authn holds no proof that the username is this account's.
	ReasonUsernameNotProven = "UsernameNotProven"
)

// UsernameBlockStatus says which usernames of the person are blocked at authn (userLifecycle.platformUsername.block). A username is noted
// here before authn is asked to block it, and taken out once authn has lifted the block, when the user is Active again.
type UsernameBlockStatus struct {
	// AccountID and Issuer: the identity the usernames belong to; authn refuses the call for a username of another one.
	// +kubebuilder:validation:MaxLength=255
	AccountID string `json:"accountID"`
	// +kubebuilder:validation:MaxLength=2048
	Issuer string `json:"issuer"`

	// Names: the usernames, at most 64.
	// +kubebuilder:validation:MaxItems=64
	// +listType=map
	// +listMapKey=username
	// +optional
	Names []BlockedUsername `json:"names,omitempty"`

	// CompletedAt: when every username the person has was last known and blocked. Missing while one is not.
	// +optional
	CompletedAt *metav1.Time `json:"completedAt,omitempty"`

	// Reason and Message say what is missing.
	// +kubebuilder:validation:MaxLength=128
	// +optional
	Reason string `json:"reason,omitempty"`
	// +kubebuilder:validation:MaxLength=4096
	// +optional
	Message string `json:"message,omitempty"`
}

// BlockedUsername is one username of the person at authn.
type BlockedUsername struct {
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	Username string `json:"username"`

	// State: Blocking, Blocked, Unblocking or Retired.
	// +kubebuilder:validation:Enum=Blocking;Blocked;Unblocking;Retired
	State string `json:"state"`

	// BlockedBefore: authn had the username blocked already, or did not say: the block is not lifted when the person is Active again.
	// +optional
	BlockedBefore bool `json:"blockedBefore,omitempty"`

	// AccountID and Issuer: the identity this username is blocked for, when it is not the one of usernameBlock.accountID but an earlier
	// account of the person (status.earlierAccounts).
	// +kubebuilder:validation:MaxLength=255
	// +optional
	AccountID string `json:"accountID,omitempty"`
	// +kubebuilder:validation:MaxLength=2048
	// +optional
	Issuer string `json:"issuer,omitempty"`
}

// UsernameRetirementStatus is where the retirement of the person's usernames stands, after the account was deleted
// (userLifecycle.platformUsername.retire). At the end the UserLifecycle itself is deleted.
type UsernameRetirementStatus struct {
	// State: Waiting, Blocked or Retired.
	// +kubebuilder:validation:Enum=Waiting;Blocked;Retired
	State string `json:"state"`

	// NotBefore: with Waiting, when authn is asked again.
	// +optional
	NotBefore *metav1.Time `json:"notBefore,omitempty"`

	// RetiredAt: when authn had retired every username of the person.
	// +optional
	RetiredAt *metav1.Time `json:"retiredAt,omitempty"`

	// Reason and Message say what it waits for.
	// +kubebuilder:validation:MaxLength=128
	// +optional
	Reason string `json:"reason,omitempty"`
	// +kubebuilder:validation:MaxLength=4096
	// +optional
	Message string `json:"message,omitempty"`
}

// Condition types next to Ready and Synced.
const (
	// TypeAccountEnabled: whether the identity-provider account this
	// UserLifecycle disabled is enabled again. True (reason Enabled) after a
	// return to Active re-enabled it (or found it enabled); False with reason
	// UserNotFound when the account is gone, so there was nothing to enable.
	// Absent until a return to Active needed it, or until a new UserLifecycle in state Active finds the account disabled (False,
	// reason AccountDisabled), gone (False, UserNotFound) or cannot read it (Unknown, AccountNotRead).
	TypeAccountEnabled commonv1.ConditionType = "AccountEnabled"

	ReasonAccountEnabled  commonv1.ConditionReason = "Enabled"
	ReasonAccountNotFound commonv1.ConditionReason = "UserNotFound"

	// ReasonAccountDisabled: a UserLifecycle in state Active from its start, on an account that is disabled and stays so (False).
	ReasonAccountDisabled commonv1.ConditionReason = "AccountDisabled"
	// ReasonAccountNotRead: that account could not be read (Unknown); it is read again at the next pass.
	ReasonAccountNotRead commonv1.ConditionReason = "AccountNotRead"

	// ReasonNoDisableRecord: back to Active without status.accountDisabledAt, so the account is
	// left as it is (False): the lifecycle was deactivated before the record existed, or the account
	// was already disabled by someone else.
	ReasonNoDisableRecord commonv1.ConditionReason = "NoDisableRecord"

	// TypeUsernameOfAnotherAccount: the identity provider has an account of spec.username that is not the one this deactivation is about.
	// It is True while that is so, and absent otherwise, also when the user is Active again. Its message says what follows for whoever uses
	// that account, and which change of spec.state releases it. A look that failed changes nothing.
	//   - True, reason AccountEnabled: that account is enabled.
	//   - True, reason AccountDisabled: it is disabled, and not by this UserLifecycle.
	TypeUsernameOfAnotherAccount commonv1.ConditionType = "UsernameOfAnotherAccount"

	ReasonOtherAccountEnabled  commonv1.ConditionReason = "AccountEnabled"
	ReasonOtherAccountDisabled commonv1.ConditionReason = "AccountDisabled"

	// TypeGrantsChecked: how far the RoleBindings that name the user were looked for. Set on every
	// observation of a Deactivated user, removed when it is Active again.
	//   - True, reason TargetNamespaces: spec.targetNamespaces is listed, and the RoleBindings that name
	//     the user or carry the user label were looked for in those namespaces only; one in another
	//     namespace is neither found nor deleted.
	//   - True, reason Checked: spec.targetNamespaces is empty and the username is not a valid label
	//     value, so every RoleBinding in the cluster was listed and matched by subject.
	//   - True, reason SearchedEverywhere: the controller's search is set to everywhere: every RoleBinding and ClusterRoleBinding in the
	//     cluster was listed and matched by subject or by label.
	//   - False, reason NoTargetNamespaces: spec.targetNamespaces is empty, so only the RoleBindings
	//     that carry the user label were looked for, cluster-wide; one that names the user without the
	//     label is neither found nor deleted.
	// ClusterRoleBindings are always looked for, by subject and by label.
	TypeGrantsChecked commonv1.ConditionType = "GrantsChecked"

	// TypeNamesChecked: whether it is certain which usernames on the platform are this person's. The platform's username can differ
	// from the identity provider's ("Alice.Smith" becomes "alicesmith"). Set on every observation of a Deactivated user, removed when
	// it is Active again. Its lastTransitionTime moves only with its status.
	//   - True, reason Confirmed: authn confirmed them for exactly this account (status.platformUsernames).
	//   - False, reason NotAsked: authn is not asked (no identityProvider, or access requests are off); grants are looked for under
	//     spec.username only, and the de-provisioning can complete, as it always could.
	//   - False with any other reason: the de-provisioning does NOT complete. UserNotFound: the provider has no account of this
	//     username, so none was disabled. NameHeldByAnother: the platform's username belongs to another identity. OwnerUnknown: grants
	//     carry a username nobody has signed in with. AccountChanged: the username now belongs to another account than the one in
	//     status.accountID, or there was no account when this deactivation looked first (status.accountNotFound) and there is one now;
	//     make a new UserLifecycle if that one is meant. IdentityNotChecked: no answer. What cannot be told apart is never deleted.
	TypeNamesChecked commonv1.ConditionType = "NamesChecked"

	ReasonNamesConfirmed     commonv1.ConditionReason = "Confirmed"
	ReasonNamesNotAsked      commonv1.ConditionReason = "NotAsked"
	ReasonNameHeldByAnother  commonv1.ConditionReason = "NameHeldByAnother"
	ReasonAccountChanged     commonv1.ConditionReason = "AccountChanged"
	ReasonOwnerUnknown       commonv1.ConditionReason = "OwnerUnknown"
	ReasonIdentityNotChecked commonv1.ConditionReason = "IdentityNotChecked"

	ReasonGrantsChecked      commonv1.ConditionReason = "Checked"
	ReasonTargetNamespaces   commonv1.ConditionReason = "TargetNamespaces"
	ReasonNoTargetNamespaces commonv1.ConditionReason = "NoTargetNamespaces"
	ReasonSearchedEverywhere commonv1.ConditionReason = "SearchedEverywhere"

	// TypeGrantsRemoved: whether the grants that name the person are gone. It is about bindings that name the person, not about
	// rights through groups. Set on every observation of a Deactivated user while an end-of-access setting is on (the controller's
	// accessMark, search or sharedBindings), removed when the user is Active again. Its lastTransitionTime moves only with its status,
	// whatever the reason is by now, so it says how long the end has been unfinished.
	//   - True, reason NothingLeft: every namespace was searched by subject, nothing names the person any more, the namespaces
	//     that belong to the person carry the access mark, and the search was repeated after the last deletion.
	//   - False, reason Working: still deleting, or waiting for the second look.
	//   - False, reason SharedBindings: only bindings are left that name others too; they are named in the message and listed in
	//     status.left.
	//   - False, reason MarkMissing: a namespace of the person could not be marked, so bindings made by policies would come back.
	//   - False, reason NamespaceOwnerUnproven: a namespace's owner annotation carries spec.username, or its form on the platform,
	//     which is not proven to be this person's there, and the namespace has no access mark. The controller does not mark it: an
	//     administrator marks it, or corrects or removes its annotation.
	//   - False, reason Limited: the search or the marking is switched off in the controller's settings; what was not done is said
	//     in the message. It never becomes True.
	//   - False, with a reason of NamesChecked (NameHeldByAnother, IdentityNotChecked, UserNotFound, OwnerUnknown, AccountChanged): it
	//     is not certain which usernames are this person's, so nothing is reported as done.
	//   - False, reason NameNotMapped: authn is not asked which username the person has on the platform, and spec.username is not
	//     in the form authn gives (lower case, letters and digits), so grants under another name may exist.
	// status.observedGeneration says for which generation of the object it was computed.
	TypeGrantsRemoved commonv1.ConditionType = "GrantsRemoved"

	ReasonNothingLeft    commonv1.ConditionReason = "NothingLeft"
	ReasonWorking        commonv1.ConditionReason = "Working"
	ReasonSharedBindings commonv1.ConditionReason = "SharedBindings"
	ReasonMarkMissing    commonv1.ConditionReason = "MarkMissing"
	// ReasonNamespaceOwnerUnproven: see GrantsRemoved.
	ReasonNamespaceOwnerUnproven commonv1.ConditionReason = "NamespaceOwnerUnproven"
	ReasonLimited                commonv1.ConditionReason = "Limited"
	ReasonNameNotMapped          commonv1.ConditionReason = "NameNotMapped"
	// ReasonMembershipUndecided: a GroupMembership holds an observed account id that is not this person's and may be old
	// (the account behind a name made again): it is not deleted until the provider reports again.
	ReasonMembershipUndecided commonv1.ConditionReason = "MembershipUndecided"
	// ReasonMembershipOwned: a GroupMembership of the person carries the owner label (userLifecycle.membershipOwnerLabel): it is not
	// deleted, and waited for until what it belongs to takes it away.
	ReasonMembershipOwned commonv1.ConditionReason = "MembershipOwned"
	// ReasonUsernameNotBlocked: a username of the person is not blocked at authn yet (status.usernameBlock).
	ReasonUsernameNotBlocked commonv1.ConditionReason = "UsernameNotBlocked"

	// TypeProviderGroupsRemoved: whether the person is out of the groups they were a direct member of at the identity provider. Written
	// only with the provider-groups step on, for a Deactivated person; removed when the user is Active again.
	//   - True, reason NothingLeft: the account's groups were read in this pass, and the person is in none that is not kept by the settings.
	//   - False, reason Working: groups were taken out in this pass or their removal is in progress; they are read again at the next pass.
	//   - False, reason DeclaredElsewhere: an object (a KeycloakUserGroupMembership or a GroupMembership) still declares the membership,
	//     so the person is not taken out (the object would put them back); the groups are named in the message.
	//   - False, reason Refused: the identity provider refused to take the person out of a group; the groups are named in the message.
	//   - False, reason AccountUnknown: the controller has not noted the id of the account, so nothing is read or taken out (never by name).
	//   - False, reason Unsupported: no identity provider is named for the person, or it cannot list or change a person's groups.
	//     This one does not keep the person from being Deprovisioned: the end of access says that no group was looked at.
	// A group kept by the settings does not keep it from being True; the message names it.
	TypeProviderGroupsRemoved commonv1.ConditionType = "ProviderGroupsRemoved"

	ReasonDeclaredElsewhere commonv1.ConditionReason = "DeclaredElsewhere"
	ReasonRefused           commonv1.ConditionReason = "Refused"
	ReasonAccountUnknown    commonv1.ConditionReason = "AccountUnknown"
	ReasonUnsupported       commonv1.ConditionReason = "Unsupported"
)

// ReasonIdentityProviderNotListed: the controller uses only the listed identity provider addresses
// (identityProvider.allowedAddresses), and what spec.identityProvider asks for is not listed. Nothing is carried out for the object.
// The reason of Ready (also on a GroupMembership and an AgentRegistrationCleanup) and, on a Deactivated UserLifecycle, of
// GrantsRemoved and ProviderGroupsRemoved.
const ReasonIdentityProviderNotListed commonv1.ConditionReason = "IdentityProviderAddressNotAllowed"

// ReasonSecretNamespaceNotAllowed: Ready of a GroupMembership or an AgentRegistrationCleanup whose client Secret is in another
// namespace than its own, while the controller uses only its own (identityProvider.ownNamespaceSecretOnly).
const ReasonSecretNamespaceNotAllowed commonv1.ConditionReason = "SecretNamespaceNotAllowed"

// Why a grant is listed in status.left.
const (
	// LeftShared: a binding that names other subjects too: never edited by the controller, taken out by an administrator.
	LeftShared = "Shared"
	// LeftNotDeleted: a grant that is still there: its deletion is not done yet (or waits on the objects it owns).
	LeftNotDeleted = "NotDeleted"
)

// MaxLeft is how many grants status.left lists; status.leftTotal says how many there are.
const MaxLeft = 20

// A Left is one grant that is still there.
type Left struct {
	// APIVersion of the grant, e.g. rbac.authorization.k8s.io/v1.
	APIVersion string `json:"apiVersion"`

	// Kind of the grant: RoleBinding, ClusterRoleBinding or the kind of an identity resource.
	Kind string `json:"kind"`

	// Namespace of the grant; empty for a cluster-scoped one.
	// +optional
	Namespace string `json:"namespace,omitempty"`

	// Name of the grant.
	Name string `json:"name"`

	// Reason it is still there: Shared or NotDeleted.
	// +kubebuilder:validation:Enum=Shared;NotDeleted
	Reason string `json:"reason"`
}

// The states of status.removedGroups and the reasons beside them.
const (
	RemovedGroupsKept    = "Kept"
	RemovedGroupsNotKept = "NotKept"
	RemovedGroupsExpired = "Expired"

	RemovedGroupsReadFailed         = "ReadFailed"
	RemovedGroupsStoreFailed        = "StoreFailed"
	RemovedGroupsAlreadyDeactivated = "AlreadyDeactivated"
)

// RemovedGroupsStatus lists the groups a deactivated person was taken out of, or may be.
type RemovedGroupsStatus struct {
	// State is Kept (there is a list; with no items there is nothing to give back), NotKept (deactivated without a list; items of
	// an earlier deactivation may be present) or Expired (the time the entries are kept is over).
	// +kubebuilder:validation:Enum=Kept;NotKept;Expired
	State string `json:"state"`
	// Reason says why there is no list: ReadFailed, StoreFailed or AlreadyDeactivated.
	// +kubebuilder:validation:Enum=ReadFailed;StoreFailed;AlreadyDeactivated
	// +optional
	Reason string `json:"reason,omitempty"`
	// AccountID is the account the groups were noted for.
	// +kubebuilder:validation:MaxLength=255
	// +optional
	AccountID string `json:"accountID,omitempty"`
	// DeactivatedAt is the time the account was disabled, for the deactivation the list was last decided for.
	// +optional
	DeactivatedAt *metav1.Time `json:"deactivatedAt,omitempty"`
	// Omitted counts the groups that did not fit.
	// +kubebuilder:validation:Minimum=0
	// +optional
	Omitted int `json:"omitted,omitempty"`
	// Items are the groups.
	// +kubebuilder:validation:MaxItems=100
	// +listType=atomic
	// +optional
	Items []RemovedGroup `json:"items,omitempty"`
}

// RemovedGroup is one group of status.removedGroups.
type RemovedGroup struct {
	// ID is the identity provider's id of the group.
	// +kubebuilder:validation:MaxLength=255
	ID string `json:"id"`
	// Path is the full path of the group when it was noted.
	// +kubebuilder:validation:MaxLength=1024
	Path string `json:"path"`
	// DeclaredBy is the object that declared the membership when it was noted ("Kind namespace/name").
	// +kubebuilder:validation:MaxLength=300
	// +optional
	DeclaredBy string `json:"declaredBy,omitempty"`
	// NotedAt is when the group was noted; the entry is kept for userLifecycle.providerGroups.removedKept from then.
	NotedAt metav1.Time `json:"notedAt"`
	// RemovedAt is when the controller first saw that the person is not in the group. Absent: they have not left it.
	// +optional
	RemovedAt *metav1.Time `json:"removedAt,omitempty"`
}

// EarlierAccount is an account that a deactivation was about before the username belonged
// to another one.
type EarlierAccount struct {
	// AccountID is the id of the account at the identity provider. It did not exist any more
	// when the other account had the username.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=255
	AccountID string `json:"accountID"`
	// ReplacedAt is when the deactivation went on with the account that had the username by
	// then.
	ReplacedAt metav1.Time `json:"replacedAt"`
}

// AccountNotFoundStatus is what a deactivation asked for when the identity provider answered that there is no such account.
type AccountNotFoundStatus struct {
	// Username is the username that was looked up (spec.username).
	Username string `json:"username"`
	// Realm is the realm it was looked up in (spec.identityProvider.realm).
	Realm string `json:"realm"`
	// At is when this was noted.
	At metav1.Time `json:"at"`
}

// AccountListStatus is what was noted for the account list (userLifecycle.accountList): the newest entry, and the entries the object
// storage has not confirmed yet.
type AccountListStatus struct {
	// Last is the newest entry that was noted for this person. It is a record of what happened then: deletion-begun stays when the deletion
	// is held back or taken back afterwards. What holds for the deletion now is in status.accountDeletion.
	// +optional
	Last *AccountListEntry `json:"last,omitempty"`

	// Pending are the entries that are not confirmed yet, the oldest first. They are sent again until they are.
	// +kubebuilder:validation:MaxItems=32
	// +listType=atomic
	// +optional
	Pending []AccountListEntry `json:"pending,omitempty"`

	// Reason and Message say why the last try to write a pending entry failed.
	// +kubebuilder:validation:MaxLength=128
	// +optional
	Reason string `json:"reason,omitempty"`
	// +kubebuilder:validation:MaxLength=1024
	// +optional
	Message string `json:"message,omitempty"`
}

// AccountListEntry is one entry of the account list. It carries no name and no address.
type AccountListEntry struct {
	// +kubebuilder:validation:MaxLength=255
	AccountID string `json:"accountID"`
	// +kubebuilder:validation:MaxLength=255
	Realm string `json:"realm"`

	// Kind: blocked, unblocked, deletion-begun or deleted.
	// +kubebuilder:validation:Enum=blocked;unblocked;deletion-begun;deleted
	Kind string `json:"kind"`

	// At is when it happened; always later than the entry before it.
	At metav1.MicroTime `json:"at"`

	// NotedAt is when the entry was noted here.
	NotedAt metav1.Time `json:"notedAt"`

	// WrittenAt is when the object storage confirmed the entry. Missing: not yet.
	// +optional
	WrittenAt *metav1.Time `json:"writtenAt,omitempty"`
}

// A UserLifecycleStatus represents the observed lifecycle state of a user.
type UserLifecycleStatus struct {
	// RemovedGroups is what the controller noted of the groups of the identity provider the person was a direct member of when they
	// were deactivated, before they were taken out (userLifecycle.providerGroups). Absent: nothing is known.
	// +optional
	RemovedGroups *RemovedGroupsStatus `json:"removedGroups,omitempty"`
	// GroupRemovalBegun is false from the start of a deactivation until the list of status.removedGroups is decided, and true from
	// then on: it is stored before the first removal of a membership, and no list is made after it. Absent with the person Active
	// (or false, while the address is not listed) or with userLifecycle.providerGroups off.
	// +optional
	GroupRemovalBegun *bool `json:"groupRemovalBegun,omitempty"`

	commonv1.ConditionedStatus `json:",inline"`

	// Phase: observed lifecycle phase (Active, Deprovisioning, Deprovisioned).
	Phase string `json:"phase,omitempty"`

	// RemainingGrants: number of grants (RoleBindings, ClusterRoleBindings,
	// identity custom resources) still bound to the user.
	RemainingGrants *int `json:"remainingGrants,omitempty"`

	// PendingDependentDeletions: how many of the remaining RoleBindings and
	// ClusterRoleBindings are being deleted with foreground propagation and
	// still wait on the objects that name them as owner (ownerReferences with
	// blockOwnerDeletion: true). Such a binding stays, with a deletionTimestamp,
	// until Kubernetes garbage collection has deleted those dependents; the
	// controller does not delete it again and never removes its finalizers.
	// Zero when no binding is waiting. The Ready condition then carries the
	// reason WaitingForDependents and names the bindings.
	// +optional
	PendingDependentDeletions *int `json:"pendingDependentDeletions,omitempty"`

	// SkippedForeignMatches: objects (RoleBindings, ClusterRoleBindings,
	// identity custom resources) whose identity.krateo.io/user label carries
	// the hashed form of this username but whose identity.krateo.io/username
	// annotation is missing or names someone else. They are never deleted and
	// are not counted in remainingGrants; each is reported once by a Warning
	// event. Zero when there are none.
	// +optional
	SkippedForeignMatches *int `json:"skippedForeignMatches,omitempty"`

	// RemainingClientGrants: clients of the identity provider that still hold
	// the user's consent or an offline session (agents, IDEs). Each is revoked
	// on deactivation; the user is not Deprovisioned while any is left.
	// +optional
	RemainingClientGrants *int `json:"remainingClientGrants,omitempty"`

	// RemainingProviderGroups: groups of the identity provider the person is still a direct member of and that are still to be
	// left: still declared by an object, refused by the provider, or not tried yet. Those kept by the settings and those whose
	// removal is in progress are not counted. Written only with the provider-groups step on, when the groups could be read.
	// +optional
	RemainingProviderGroups *int `json:"remainingProviderGroups,omitempty"`

	// PlatformUsernames: the usernames this person has on the platform, as authn confirmed them. Read it only together with
	// platformUsernamesDeterminedAt: without that time the names are not known, which is not the same as none.
	// +optional
	PlatformUsernames []string `json:"platformUsernames,omitempty"`

	// NotedUsernames: the usernames noted for the person during a deactivation; kept until the person is active again. A name is
	// added when authn confirms it at a pass, and none is taken out before then.
	// +kubebuilder:validation:MaxItems=64
	// +kubebuilder:validation:items:MaxLength=253
	// +listType=atomic
	// +optional
	NotedUsernames []string `json:"notedUsernames,omitempty"`

	// IdentityResourceUsernames: usernames under which only identity resources (spec.identityResources) are looked for, never role
	// bindings. Read it together with platformUsernamesDeterminedAt.
	// +optional
	IdentityResourceUsernames []string `json:"identityResourceUsernames,omitempty"`

	// PlatformUsernamesDeterminedAt: when authn last confirmed platformUsernames. With this time and no list, nobody has signed in
	// to the platform with this account.
	// +optional
	PlatformUsernamesDeterminedAt *metav1.Time `json:"platformUsernamesDeterminedAt,omitempty"`

	// PlatformUsernamesComplete: false when there may be more, such as a username from before a rename at the identity provider.
	// +optional
	PlatformUsernamesComplete *bool `json:"platformUsernamesComplete,omitempty"`

	// SessionsRevoked: true once the identity provider reported the user
	// disabled and the back-channel logout was fired. Kept true when no
	// identityProvider hook is configured (backward compatible); check
	// `sessionsRevocation` to tell `Revoked` apart from `Skipped`.
	SessionsRevoked *bool `json:"sessionsRevoked,omitempty"`

	// SessionsRevocation: how the identity-provider session revocation step
	// was handled: `Revoked` (account disabled, back-channel logout fired),
	// `Pending` (hook configured, account not disabled yet) or `Skipped`
	// (no identityProvider hook configured: no session was revoked by this
	// controller, revocation is expected to happen out-of-band).
	SessionsRevocation string `json:"sessionsRevocation,omitempty"`

	// DeprovisionedAt: when de-provisioning completed; removed when the user is Active again.
	DeprovisionedAt *metav1.Time `json:"deprovisionedAt,omitempty"`

	// DeactivatedAt: when the deactivation took effect: the first pass that acted on state Deactivated, or the time the account was
	// disabled when that is known (an object deactivated by an earlier release). Kept over passes, restarts and changes of reason; it
	// does not wait for GrantsRemoved, so an end of access that cannot be finished does not keep it from being used. Removed when the
	// user is Active again.
	// +optional
	DeactivatedAt *metav1.Time `json:"deactivatedAt,omitempty"`

	// LastGrantDeletedAt is the time of the last deletion of a grant of this person. It is committed to the API server before the
	// deletion is sent, so that the second look counts from it also after a restart; a crash in between only makes the wait longer.
	// +optional
	LastGrantDeletedAt *metav1.Time `json:"lastGrantDeletedAt,omitempty"`

	// LastMarkSetAt is the time of the last access mark set on a namespace of this person. It is committed to the API server before the
	// mark is set, so that the second look counts from it also after a restart; a crash in between only makes the wait longer.
	// +optional
	LastMarkSetAt *metav1.Time `json:"lastMarkSetAt,omitempty"`

	// GrantsRemovedNotBefore is the earliest time at which the removal of the grants can be confirmed: the end of the window for a
	// sign-in that was in progress when the account was disabled. Until then GrantsRemoved is not True. Set only while the end of
	// access is on and the account is disabled; it says nothing about how much later the removal is confirmed.
	// +optional
	GrantsRemovedNotBefore *metav1.Time `json:"grantsRemovedNotBefore,omitempty"`

	// GrantsRemovedObservedGeneration: the generation of the object the GrantsRemoved condition and left were last computed for. A GrantsRemoved
	// that is True counts for the object as it is only when this equals metadata.generation. Set only together with GrantsRemoved.
	// +optional
	GrantsRemovedObservedGeneration int64 `json:"grantsRemovedObservedGeneration,omitempty"`

	// Left: up to 20 grants that are still there, each with the reason; leftTotal says how many there are. Set only with
	// GrantsRemoved.
	// +kubebuilder:validation:MaxItems=20
	// +listType=atomic
	// +optional
	Left []Left `json:"left,omitempty"`

	// LeftTotal: how many grants are still there (the length of left is cut at 20). Zero is written, so that "none" and "not
	// computed" differ.
	// +optional
	LeftTotal *int `json:"leftTotal,omitempty"`

	// AccessEndsBy is the time by which the person's access through sessions that were already open has ended: the latest of the times
	// the account was disabled (accountDisabledAt, accountDisabledSeenAt) and its sessions were logged out (sessionsLoggedOutAt), plus
	// the lifetime of a session (userLifecycle.sessionLifetimeSeconds) and the margin for a sign-in that was in progress
	// (userLifecycle.sessionEndMarginSeconds). Missing while the account is not disabled, after a new disabling until the sign-out is
	// recorded, without an identity-provider hook, and when the lifetime is not set (zero): nobody can then name a time. It does NOT
	// cover a connection that is already open at that time (kubectl exec, logs -f), emergency access, which has its own end per grant,
	// nor people who do not sign in through the identity provider.
	// +optional
	AccessEndsBy *metav1.Time `json:"accessEndsBy,omitempty"`

	// AccountDeletion is where the deletion of the account stands, with its date. Only with userLifecycle.accountDeletion.afterAccessEnded.
	// +optional
	AccountDeletion *AccountDeletionStatus `json:"accountDeletion,omitempty"`

	// UsernameBlock: the usernames of the person that are blocked at authn. Only with userLifecycle.platformUsername.block.
	// +optional
	UsernameBlock *UsernameBlockStatus `json:"usernameBlock,omitempty"`

	// UsernameRetirement is where the retirement of the usernames stands. Only with userLifecycle.platformUsername.retire, and only after
	// the account was deleted.
	// +optional
	UsernameRetirement *UsernameRetirementStatus `json:"usernameRetirement,omitempty"`

	// AccountList: the entries about this person's account in the account list. Only with userLifecycle.accountList.
	// +optional
	AccountList *AccountListStatus `json:"accountList,omitempty"`

	// AccountDisabledSeenAt is the first pass that found the account disabled when this lifecycle did not disable it itself (somebody else
	// did). It is kept, and does not move on later passes: it is one of the times AccessEndsBy and the
	// window of a sign-in count from.
	// +optional
	AccountDisabledSeenAt *metav1.Time `json:"accountDisabledSeenAt,omitempty"`

	// AccountID: the id of the account at the identity provider that this deactivation is about, noted when it was first found. The
	// account is found by it from then on: renamed, it is still disabled. The username can later belong to another account: that one is
	// not disabled, enabled or de-provisioned by this UserLifecycle, unless this account does not exist any more and
	// userLifecycle.accountMadeAgain is deactivate: this is then the id of the new account. Removed when the user is Active again.
	// +optional
	AccountID string `json:"accountID,omitempty"`

	// AccountUsername: the username of the account of accountID at the identity provider when it was last read. Another one than
	// spec.username says that the account was renamed. Removed when the user is Active again.
	// +kubebuilder:validation:MaxLength=255
	// +optional
	AccountUsername string `json:"accountUsername,omitempty"`

	// EarlierAccounts: the accounts this UserLifecycle was about before the one of accountID, the oldest first: each did not exist any
	// more when another account had the username (userLifecycle.accountMadeAgain), also when a return to Active released that one. When there
	// are 20, the second oldest goes first.
	// +kubebuilder:validation:MaxItems=20
	// +listType=atomic
	// +optional
	EarlierAccounts []EarlierAccount `json:"earlierAccounts,omitempty"`

	// AccountNotFound: the identity provider answered that it has no account of this username, and none was noted in accountID before.
	// An account that has the username later is not the one this deactivation is about: it is not disabled, enabled or de-provisioned
	// by this UserLifecycle (NamesChecked is False, reason AccountChanged), unless userLifecycle.accountMadeAgain is deactivate. A failed look at the provider notes nothing. It counts for
	// the username and the realm it names: when the spec names others, they are looked up anew. Removed when the user is Active again.
	// +optional
	AccountNotFound *AccountNotFoundStatus `json:"accountNotFound,omitempty"`

	// AccountDisabledAt: when THIS UserLifecycle disabled the account at the
	// identity provider (the write was sent and answered). It is the only
	// thing that lets a return to Active re-enable the account: an account the
	// controller did not disable (already disabled by someone else, or never
	// disabled) is never enabled by it. It is stored at once, right after the disabling, together with accountID. Cleared once the
	// account is enabled again (or found already enabled, or gone).
	// +optional
	AccountDisabledAt *metav1.Time `json:"accountDisabledAt,omitempty"`

	// SessionsLoggedOutAt: when the back-channel logout of the user's
	// sessions completed at the identity provider (or it reported no account,
	// so no session). Set only by the controller, after the logout call
	// succeeded; it is one of the times AccessEndsBy and the window of a sign-in count from, and GrantsRemoved is not True without
	// it when an identity-provider hook is set. sessionsRevocation is Revoked only once it is set, never
	// inferred from the account being disabled. Cleared when the user is
	// active again.
	// +optional
	SessionsLoggedOutAt *metav1.Time `json:"sessionsLoggedOutAt,omitempty"`
}

// +kubebuilder:object:root=true

// A UserLifecycle reconciles the lifecycle (JML) of a platform user: on
// deactivation the controller disables the account at the identity provider,
// fires an OIDC back-channel logout and deletes every RoleBinding,
// ClusterRoleBinding and downstream identity custom resource bound to the
// user, so that each service adapter de-provisions the native identity
// within the reconcile window.
// +kubebuilder:printcolumn:name="USERNAME",type="string",JSONPath=".spec.username"
// +kubebuilder:printcolumn:name="STATE",type="string",JSONPath=".spec.state"
// +kubebuilder:printcolumn:name="PHASE",type="string",JSONPath=".status.phase"
// +kubebuilder:printcolumn:name="REMAINING",type="integer",JSONPath=".status.remainingGrants"
// +kubebuilder:printcolumn:name="READY",type="string",JSONPath=".status.conditions[?(@.type=='Ready')].status"
// +kubebuilder:printcolumn:name="SYNCED",type="string",JSONPath=".status.conditions[?(@.type=='Synced')].status"
// +kubebuilder:printcolumn:name="AGE",type="date",JSONPath=".metadata.creationTimestamp"
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Cluster,categories={identity,krateo}
// +kubebuilder:metadata:annotations="helm.sh/resource-policy=keep"
type UserLifecycle struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   UserLifecycleSpec   `json:"spec"`
	Status UserLifecycleStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// UserLifecycleList contains a list of UserLifecycle.
type UserLifecycleList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []UserLifecycle `json:"items"`
}

// GetCondition of this UserLifecycle.
func (mg *UserLifecycle) GetCondition(ct prv1.ConditionType) prv1.Condition {
	return mg.Status.GetCondition(ct)
}

// SetConditions of this UserLifecycle.
func (mg *UserLifecycle) SetConditions(c ...prv1.Condition) {
	mg.Status.SetConditions(c...)
}

// GetItems of this UserLifecycleList.
func (l *UserLifecycleList) GetItems() []resource.Managed {
	items := make([]resource.Managed, len(l.Items))
	for i := range l.Items {
		items[i] = &l.Items[i]
	}
	return items
}
