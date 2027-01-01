package v1alpha1

import (
	provisioningv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/provisioning/v1alpha1"
	prv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	"github.com/krateo-platformops/provider-runtime/pkg/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Phases (status.phase), observed.
const (
	// PhaseCreating: the account, its group memberships or the mail are not complete yet.
	// Also while a step is tried again by itself, with status.nextAttemptAt
	// (ReasonMailFailed, ReasonNameCheckUnavailable, ReasonNameReservationRefused,
	// ReasonIdentityProviderUnavailable, ReasonGroupNotFound, ReasonUserIDMismatch).
	PhaseCreating = "Creating"
	// PhaseMailSent: the identity provider accepted the mail. Accepted is not delivered.
	PhaseMailSent = "MailSent"
	// PhaseSignedIn: the person signed in once. The invitation is finished.
	PhaseSignedIn = "SignedIn"
	// PhaseFailed: nothing more happens by itself, the invitation needs an administrator;
	// the Ready condition says why.
	PhaseFailed = "Failed"
	// PhaseWithdrawn: deleted before the first sign-in; the account is disabled.
	PhaseWithdrawn = "Withdrawn"
)

// Finalizer is set right before the account is created and taken off once the person
// signed in, or the invitation is withdrawn. Without it, deleting the object ends
// nothing: there is no account, or it is no longer the invitation's business.
const Finalizer = "identity.krateo.io/account-invitation"

// Annotations.
const (
	// AnnotationInvitedBy names the inviting person. The admission policy stamps it on
	// the CREATE from the request's user, whatever the object says, and refuses every
	// later change. An invitation without it was not admitted by the policy: the
	// controller must do nothing for it (ReasonNotAttributed).
	AnnotationInvitedBy = "access.krateo.io/invited-by"

	// AnnotationResend asks for the mail again: set it to a new value (a timestamp). An
	// account that was mailed before is replaced by a new one, which gets the mail.
	// Each value is processed once (status.lastResend). With AnnotationResendConfirmed it is
	// all an administrator may change on an invitation.
	AnnotationResend = "access.krateo.io/resend"

	// AnnotationResendConfirmed confirms a replacement of the account: it has to carry the
	// same value as AnnotationResend, or the request is answered without one.
	AnnotationResendConfirmed = "access.krateo.io/resend-confirmed"
)

// Reasons of the Ready condition while it is False.
const (
	// ReasonNotAttributed: the object carries no access.krateo.io/invited-by, so the
	// admission policy did not see it. Nothing is done for it.
	ReasonNotAttributed prv1.ConditionReason = "NotAttributed"

	ReasonUsernameTaken    prv1.ConditionReason = "UsernameTaken"
	ReasonInvalidUsername  prv1.ConditionReason = "InvalidUsername"
	ReasonEmailAlreadyUsed prv1.ConditionReason = "EmailAlreadyUsed"
	// ReasonGroupNotFound: phase Failed when the group did not exist before the account
	// was created; phase Creating, tried again, when it went away afterwards.
	ReasonGroupNotFound prv1.ConditionReason = "GroupNotFound"
	// ReasonGroupNotAllowed: a group outside accountInvitation.allowedGroups, or a
	// protected one. The admission policy refuses it first; this is the second check.
	ReasonGroupNotAllowed prv1.ConditionReason = "GroupNotAllowed"
	// ReasonUserIDMismatch: before the person had joined every group, the username went to
	// another account, which joins nothing. Phase Creating, looked at again at
	// status.nextAttemptAt; an administrator gives the name back or withdraws.
	ReasonUserIDMismatch prv1.ConditionReason = "UserIDMismatch"
	// ReasonMailFailed: the identity provider did not accept the mail. Tried again at
	// status.nextAttemptAt.
	ReasonMailFailed           prv1.ConditionReason = "MailFailed"
	ReasonNameCheckUnavailable prv1.ConditionReason = "NameCheckUnavailable"
	// ReasonNameReservationRefused: authn does not let this service reserve names, or
	// cannot be called as configured. An operator has to act; the message says what is
	// missing. Tried again at status.nextAttemptAt.
	ReasonNameReservationRefused prv1.ConditionReason = "NameReservationRefused"
	// ReasonIdentityProviderUnavailable: a step that needs the identity provider got no
	// usable answer. Tried again at status.nextAttemptAt.
	ReasonIdentityProviderUnavailable prv1.ConditionReason = "IdentityProviderUnavailable"
	// ReasonReplacingAccount: the account is being replaced by a new one, which gets the mail.
	ReasonReplacingAccount prv1.ConditionReason = "ReplacingAccount"
	// ReasonMailOutcomeUnknown: the mail may or may not have been sent, and no other one goes
	// to this account. The resend annotation replaces the account.
	ReasonMailOutcomeUnknown prv1.ConditionReason = "MailOutcomeUnknown"
	// ReasonNotReplaced: the account was not replaced and no mail was sent; the message says
	// why and what to do.
	ReasonNotReplaced prv1.ConditionReason = "NotReplaced"
	// ReasonSignedInDuringReplacement: the person signed in while the account was being
	// replaced. Nothing was deleted; the account is disabled and has to be enabled by hand.
	ReasonSignedInDuringReplacement prv1.ConditionReason = "SignedInDuringReplacement"
)

// TypeRetentionBlocked: True while an invitation is past its period (accountInvitation.retention) and is kept anyway; the reason says why. It
// is never set while the period is off.
const TypeRetentionBlocked prv1.ConditionType = "RetentionBlocked"

// Reasons of RetentionBlocked.
const (
	// ReasonRetentionClear: nothing holds the invitation back from its deletion.
	ReasonRetentionClear prv1.ConditionReason = "Clear"
	// ReasonAuditRecordNotConfirmed: the record of the deletion is not confirmed in the audit trail. Nothing is deleted without it.
	ReasonAuditRecordNotConfirmed prv1.ConditionReason = "AuditRecordNotConfirmed"
	// ReasonProvisioningInProgress: the account is being replaced, or a mail was asked for again and is not answered yet.
	ReasonProvisioningInProgress prv1.ConditionReason = "ProvisioningInProgress"
	// ReasonLinkStillValid: the last mailed link has neither been used nor expired (status.retention.linkValidUntil).
	ReasonLinkStillValid prv1.ConditionReason = "LinkStillValid"
	// ReasonSignInNotKnown: authn does not say whether the person has signed in.
	ReasonSignInNotKnown prv1.ConditionReason = "SignInNotKnown"
	// ReasonAccountUnreadable: the identity provider, or the UserLifecycles, could not be read.
	ReasonAccountUnreadable prv1.ConditionReason = "AccountUnreadable"
	// ReasonAccountLeftDisabled: the person signed in while the account was being replaced, and it has not been enabled since.
	ReasonAccountLeftDisabled prv1.ConditionReason = "AccountLeftDisabled"
	// ReasonDeclaredElsewhere: the invitation carries the marks of a deployment tool, which would create it again.
	ReasonDeclaredElsewhere prv1.ConditionReason = "DeclaredElsewhere"
)

// An AccountInvitationSpec names the person an administrator invites and the groups
// they join. It is immutable: a wrong invitation is deleted and written again.
// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="an invitation is immutable: delete it and create a new one"
type AccountInvitationSpec struct {
	// Username of the account. It is also the name of this object, so the API server
	// itself keeps two invitations from asking for the same username.
	// +kubebuilder:validation:MinLength=3
	// +kubebuilder:validation:MaxLength=56
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	Username string `json:"username"`

	// Email the invitation goes to, in lower case.
	// +kubebuilder:validation:MaxLength=254
	// +kubebuilder:validation:Pattern=`^[^@\s]+@[^@\s]+\.[^@\s]+$`
	// +kubebuilder:validation:XValidation:rule="self == self.lowerAscii()",message="email must be in lower case"
	Email string `json:"email"`

	// FirstName of the person.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=100
	FirstName string `json:"firstName"`

	// LastName of the person.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=100
	LastName string `json:"lastName"`

	// Groups the person joins, each as its full path in the realm ("/org-a/dev").
	// Only groups the chart allows (accountInvitation.allowedGroups) are admitted, and
	// never a protected one (accountInvitation.protectedGroups).
	// +optional
	// +listType=set
	// +kubebuilder:validation:MaxItems=20
	// +kubebuilder:validation:items:MaxLength=255
	// +kubebuilder:validation:items:Pattern=`^(/[^/\x00-\x1F]+)+$`
	Groups []string `json:"groups,omitempty"`
}

// An AccountInvitationStatus is the observed state of an AccountInvitation. Every
// "done" field is set only from a successful write's answer.
type AccountInvitationStatus struct {
	prv1.ConditionedStatus `json:",inline"`

	// Phase (Creating, MailSent, SignedIn, Failed, Withdrawn).
	// +kubebuilder:validation:Enum=Creating;MailSent;SignedIn;Failed;Withdrawn
	Phase string `json:"phase,omitempty"`

	// InvitedBy: the inviting person, copied only from the server-side
	// access.krateo.io/invited-by annotation.
	InvitedBy string `json:"invitedBy,omitempty"`

	// KeycloakUserID: the id the identity provider answered when it created the
	// account. Written before anything else is sent.
	KeycloakUserID string `json:"keycloakUserId,omitempty"`

	// UsernameReservedAt: when authn confirmed that the username is held for the account.
	// Never set where names are not reserved.
	UsernameReservedAt *metav1.Time `json:"usernameReservedAt,omitempty"`

	// MailSentAt: when the identity provider last accepted the mail.
	MailSentAt *metav1.Time `json:"mailSentAt,omitempty"`

	// LastResend: the last access.krateo.io/resend value processed.
	LastResend string `json:"lastResend,omitempty"`

	// SignedInAt: when the first sign-in was observed.
	SignedInAt *metav1.Time `json:"signedInAt,omitempty"`

	// Failures: consecutive attempts at the current step without a success. An attempt to
	// send the mail is counted before it is made.
	Failures int32 `json:"failures,omitempty"`

	// NextAttemptAt: the current step is not tried again before this time.
	NextAttemptAt *metav1.Time `json:"nextAttemptAt,omitempty"`

	// MailAttempt: a mail asked for and not known to have been accepted.
	MailAttempt *provisioningv1alpha1.MailAttempt `json:"mailAttempt,omitempty"`

	// Replacement: set while the account is replaced by a new one.
	Replacement *provisioningv1alpha1.Replacement `json:"replacement,omitempty"`

	// AutomaticReplacements: how often the account was replaced without being asked, after a
	// server error from the identity provider on the mail.
	// +kubebuilder:validation:Minimum=0
	AutomaticReplacements int32 `json:"automaticReplacements,omitempty"`

	// ResendEffect: what asking for the mail again does now (Replace: the account is replaced
	// by a new one; None: nothing is replaced). Always set once the controller has looked at
	// the object.
	// +kubebuilder:validation:Enum=Replace;None
	// +kubebuilder:validation:MaxLength=16
	ResendEffect string `json:"resendEffect,omitempty"`

	// NotReplacedCause: why the account was not replaced, while the Ready reason is
	// NotReplaced.
	// +kubebuilder:validation:Enum=Linked;Renamed;NotMarked;Disabled;Gone;HasLifecycle;NotConfirmed;GroupNotFound;NameUnavailable
	// +kubebuilder:validation:MaxLength=32
	NotReplacedCause string `json:"notReplacedCause,omitempty"`

	// AccountDisabled: true while an account that a replacement disabled, and did not
	// delete, has not been seen enabled since.
	AccountDisabled bool `json:"accountDisabled,omitempty"`

	// Retention: when this invitation is deleted, while a period is set for it (accountInvitation.retention).
	Retention *RetentionStatus `json:"retention,omitempty"`
}

// What the deletion of an invitation after its period takes with it.
const (
	// RetentionDeletesInvitation: only the invitation. Its account stays as it is, with its groups and its username.
	RetentionDeletesInvitation = "Invitation"
	// RetentionDeletesAccount: the invitation and the account made for it, which nobody used.
	RetentionDeletesAccount = "InvitationAndAccount"
)

// A RetentionStatus says when an invitation is deleted after its period.
type RetentionStatus struct {
	// DueAt: the invitation is deleted from this time on, never earlier than 24 hours after shownAt. Another mail does not move it.
	DueAt *metav1.Time `json:"dueAt,omitempty"`

	// ShownAt: when dueAt was first shown.
	ShownAt *metav1.Time `json:"shownAt,omitempty"`

	// LinkValidUntil: when the last mailed link expires. An unused invitation is not deleted before it.
	LinkValidUntil *metav1.Time `json:"linkValidUntil,omitempty"`

	// Deletes: what the deletion under way takes with it (Invitation, InvitationAndAccount).
	// +kubebuilder:validation:Enum=Invitation;InvitationAndAccount
	// +kubebuilder:validation:MaxLength=32
	Deletes string `json:"deletes,omitempty"`

	// RequestID: the request id of the deletion's audit records, kept over a restart.
	// +kubebuilder:validation:MaxLength=64
	RequestID string `json:"requestId,omitempty"`

	// StartedAt: when the audit trail had accepted the record that announces the deletion.
	StartedAt *metav1.Time `json:"startedAt,omitempty"`
}

// +kubebuilder:object:root=true

// An AccountInvitation is an administrator inviting a person: the account is created,
// joins its groups, and the person sets their own password from a mail. Deleting it
// before the first sign-in withdraws the invitation and disables the account; deleting
// it later changes nothing about the account.
// +kubebuilder:printcolumn:name="PHASE",type="string",JSONPath=".status.phase"
// +kubebuilder:printcolumn:name="READY",type="string",JSONPath=".status.conditions[?(@.type=='Ready')].status"
// +kubebuilder:printcolumn:name="REASON",type="string",JSONPath=".status.conditions[?(@.type=='Ready')].reason"
// +kubebuilder:printcolumn:name="INVITED-BY",type="string",JSONPath=".metadata.annotations.access\\.krateo\\.io/invited-by"
// +kubebuilder:printcolumn:name="MAIL-SENT",type="date",JSONPath=".status.mailSentAt"
// +kubebuilder:printcolumn:name="AGE",type="date",JSONPath=".metadata.creationTimestamp"
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Namespaced,categories={identity,krateo}
// +kubebuilder:metadata:annotations="helm.sh/resource-policy=keep"
// +kubebuilder:validation:XValidation:rule="self.metadata.name == self.spec.username",message="metadata.name must be the username"
type AccountInvitation struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   AccountInvitationSpec   `json:"spec"`
	Status AccountInvitationStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// AccountInvitationList contains a list of AccountInvitation.
type AccountInvitationList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []AccountInvitation `json:"items"`
}

// GetCondition of this AccountInvitation.
func (mg *AccountInvitation) GetCondition(ct prv1.ConditionType) prv1.Condition {
	return mg.Status.GetCondition(ct)
}

// SetConditions of this AccountInvitation.
func (mg *AccountInvitation) SetConditions(c ...prv1.Condition) {
	mg.Status.SetConditions(c...)
}

// GetItems of this AccountInvitationList.
func (l *AccountInvitationList) GetItems() []resource.Managed {
	items := make([]resource.Managed, len(l.Items))
	for i := range l.Items {
		items[i] = &l.Items[i]
	}
	return items
}
