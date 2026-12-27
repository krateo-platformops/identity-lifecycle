package v1alpha1

import (
	provisioningv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/provisioning/v1alpha1"
	prv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	"github.com/krateo-platformops/provider-runtime/pkg/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Decisions (spec.decision): the only field an administrator changes.
const (
	DecisionPending  = "Pending"
	DecisionApproved = "Approved"
	DecisionRejected = "Rejected"
)

// Prior-trial choices (spec.priorTrialChoice): what the administrator decides
// when the requested username already had a trial that expired.
const (
	// PriorTrialNewTrial removes the username's entry from the trial ledger, so
	// the next sign-in starts a fresh trial.
	PriorTrialNewTrial = "newTrial"
	// PriorTrialStandard sets the tenant's plan to standard, then removes the
	// ledger entry (which would otherwise still refuse the sign-in).
	PriorTrialStandard = "standard"
)

// Sources (spec.source): where the request was filed.
const (
	SourceAgentiko = "agentiko.eu"
	SourcePortal   = "portal"
)

// Phases (status.phase), observed.
const (
	// PhasePending: no attributed decision yet.
	PhasePending = "Pending"
	// PhaseApproved: approved and available; the user is being created.
	PhaseApproved = "Approved"
	// PhaseAwaitingPriorTrialChoice: approved, but the username's trial
	// expired earlier (status.priorTrial.expiredAt) and the approval carries
	// no spec.priorTrialChoice. Nothing was written; Ready is False with
	// reason PriorTrialChoiceRequired.
	PhaseAwaitingPriorTrialChoice = "AwaitingPriorTrialChoice"
	// PhaseConflict: approved, but the username is not available (a
	// Keycloak user, a credential Secret or a binding already has it, or it
	// breaks the username rules). Nothing was written.
	PhaseConflict = "Conflict"
	// PhaseUserCreated: the Keycloak user exists (status.keycloakUserId);
	// the set-password email is not sent yet.
	PhaseUserCreated = "UserCreated"
	// PhaseEmailQueued: Keycloak accepted the set-password email for
	// sending (204). Accepted is not delivered.
	PhaseEmailQueued = "EmailQueued"
	// PhaseOnboarded: the user signed in once: authn wrote the user's
	// credential Secret, claimed by this Keycloak user.
	PhaseOnboarded = "Onboarded"
	// PhaseRejected: rejected; nothing was written to Keycloak.
	PhaseRejected = "Rejected"
)

// Annotations.
const (
	// AnnotationDecidedBy is stamped server-side (a Kyverno CEL mutation on the
	// UPDATE that changes spec.decision) with the requesting user's name,
	// and copied into status.decidedBy.
	AnnotationDecidedBy = "access.krateo.io/decided-by"

	// AnnotationDecidedValue is stamped in the same UPDATE with the decision
	// it attributes. An annotation survives later updates, so the stamp is
	// history: the controller acts on a decision only when decided-value
	// equals the current spec.decision (and decided-by is set), never on a
	// stamp left by an earlier decision.
	AnnotationDecidedValue = "access.krateo.io/decided-value"

	// AnnotationResend asks for the set-password email again: set it to a new
	// value (a timestamp) on an approved request whose email was sent. Each
	// distinct value is processed once (status.lastResend). The account was
	// mailed before, so it is replaced by a new one, which gets the email.
	AnnotationResend = "access.krateo.io/resend"

	// AnnotationResendConfirmed confirms a replacement of the account: it has to carry the
	// same value as AnnotationResend, or the request is answered without one.
	AnnotationResendConfirmed = "access.krateo.io/resend-confirmed"

	// AnnotationRepeatNotice is the RFC 3339 time the controller last emailed
	// the address that filed a second submission while this request exists. It
	// is the rate limit of that email: at most one per window, kept on the
	// object so it survives a restart. Controller-written; changing it never
	// changes a decision.
	AnnotationRepeatNotice = "access.krateo.io/repeat-notice-at"
)

// The access values the CRM copy of a request is brought to (a CRM provider writes them in its own
// property: HubSpot's krateo_demo_access).
const (
	CRMAccessApproved = "approved"
	CRMAccessRejected = "rejected"
	CRMAccessActive   = "active"
)

// Condition types next to Ready and Synced.
const (
	// TypeCRMSynced: the CRM copy of the request is current. False
	// never blocks the request: the copy is retried with backoff.
	TypeCRMSynced prv1.ConditionType = "CRMSynced"

	// TypeDuplicateUsername: True when another request that is not
	// rejected asks for the same username. Informational: approving one
	// request never acts on another, and the availability check at approval
	// decides.
	TypeDuplicateUsername prv1.ConditionType = "DuplicateUsername"

	// TypeRetentionBlocked: True when retention (accessRequest.retention.afterDecision) is on, the
	// request is past its window and is kept anyway (see the reasons). Set only then; never set
	// while retention is off.
	TypeRetentionBlocked prv1.ConditionType = "RetentionBlocked"

	// TypeProvisioningInterrupted: True when the decision changed while the
	// controller was provisioning, so the remaining steps were not sent. The
	// message says what was done (a user created is left as is).
	TypeProvisioningInterrupted prv1.ConditionType = "ProvisioningInterrupted"

	// TypeNameCheck: authn's username check. True when authn answered a
	// verdict; False with authn's cause as the reason (UsernameCheckNotAllowed,
	// NoMapping, UsernameCheckFailed, ...) when it did not.
	TypeNameCheck prv1.ConditionType = "NameCheck"
)

// Reasons of the Ready and CRMSynced conditions.
const (
	ReasonAwaitingDecision      prv1.ConditionReason = "AwaitingDecision"
	ReasonDecisionNotAttributed prv1.ConditionReason = "DecisionNotAttributed"
	ReasonDecisionStampStale    prv1.ConditionReason = "DecisionStampStale"
	// ReasonDecisionByServiceAccount: the stamp names a ServiceAccount, which
	// never decides (the policy refuses it too; this is defence in depth).
	ReasonDecisionByServiceAccount prv1.ConditionReason = "DecisionByServiceAccount"
	ReasonKeycloakUserMismatch     prv1.ConditionReason = "KeycloakUserMismatch"
	// ReasonEmailFailed: the identity provider answered the set-password
	// email with anything but 204 (or did not answer); the message carries
	// the HTTP status. Retried with backoff.
	ReasonEmailFailed prv1.ConditionReason = "EmailFailed"
	// ReasonReplacingAccount: the account is being replaced by a new one, which gets the email.
	ReasonReplacingAccount prv1.ConditionReason = "ReplacingAccount"
	// ReasonMailOutcomeUnknown: the email may or may not have been sent, and no other one goes
	// to this account. The resend annotation replaces the account.
	ReasonMailOutcomeUnknown prv1.ConditionReason = "MailOutcomeUnknown"
	// ReasonNotReplaced: the account was not replaced and no email was sent; the message says
	// why and what to do.
	ReasonNotReplaced prv1.ConditionReason = "NotReplaced"
	// ReasonSignedInDuringReplacement: the person signed in while the account was being
	// replaced. Nothing was deleted; the account is disabled and has to be enabled by hand.
	ReasonSignedInDuringReplacement prv1.ConditionReason = "SignedInDuringReplacement"
	ReasonUsernameTaken             prv1.ConditionReason = "UsernameTaken"
	// ReasonInvalidUsername: at approval, the username breaks the platform's
	// rules (naming.CheckUsername); the request is a Conflict and nothing is
	// written. Defence in depth behind the intake and the CRD's validation.
	ReasonInvalidUsername prv1.ConditionReason = "InvalidUsername"
	ReasonProvisioning    prv1.ConditionReason = "Provisioning"

	// ReasonGroupMembershipPending: the GroupMembership of the approved user is not Member yet;
	// the set-password email waits for it. ReasonGroupMembershipConflict: a GroupMembership of the
	// request's name exists with another membership; it is not overwritten.
	ReasonGroupMembershipPending  prv1.ConditionReason = "GroupMembershipPending"
	ReasonGroupMembershipConflict prv1.ConditionReason = "GroupMembershipConflict"
	// ReasonGroupMembershipNotAdmitted: the GroupMembership is NotAdmitted: the API server refuses
	// the KeycloakUserGroupMembership it needs (an admission policy that does not admit the
	// namespace, missing RBAC, or validation). The request keeps waiting and no email is sent until it is admitted.
	ReasonGroupMembershipNotAdmitted prv1.ConditionReason = "GroupMembershipNotAdmitted"
	// ReasonConflictRetriesExhausted: the username stayed taken through every
	// backed-off re-check (status.conflict.attempts = maxAttempts). The
	// message carries the last cause. The regular poll still re-checks, and
	// the request provisions on its own if the name is freed.
	ReasonConflictRetriesExhausted prv1.ConditionReason = "ConflictRetriesExhausted"

	ReasonCRMSynced  prv1.ConditionReason = "Synced"
	ReasonCRMPending prv1.ConditionReason = "Pending"
	ReasonCRMFailed  prv1.ConditionReason = "Failed"
	// ReasonContactNotSeen: the CRM accepted the copy and a look by the person's address, made some minutes later, found no contact. Nothing
	// is sent again by this; the looks go on with a growing gap until the contact is seen, an outcome is written, the cleanup begins, or 24
	// hours after the copy.
	ReasonContactNotSeen prv1.ConditionReason = "ContactNotSeen"
	// ReasonCRMHandedOver: the request is within the margin before the end of its retention window (or its cleanup has begun): the
	// controller writes nothing more to the CRM copy, whatever was not written stays unwritten, and the retention cleanup removes what
	// the CRM holds of it.
	ReasonCRMHandedOver prv1.ConditionReason = "HandedOver"

	ReasonDecisionWithdrawn prv1.ConditionReason = "DecisionWithdrawn"

	// The username check failed (fail closed): a misconfigured opt-in or
	// caller (authn 401/403), a request authn refused (400), or authn not
	// answering (503, transport).
	ReasonNameCheckMisconfigured prv1.ConditionReason = "NameCheckMisconfigured"
	ReasonNameCheckRejected      prv1.ConditionReason = "NameCheckRejected"
	ReasonNameCheckUnavailable   prv1.ConditionReason = "NameCheckUnavailable"

	// ReasonPriorTrialChoiceRequired: the approved username has an expired
	// trial in the trial ledger and the approval carries no
	// spec.priorTrialChoice. Nothing was written; the request waits.
	ReasonPriorTrialChoiceRequired prv1.ConditionReason = "PriorTrialChoiceRequired"
	// ReasonTenantPlansNotFound: the choice is standard but the tenant-plans
	// ConfigMap does not exist (it is never created). Nothing was written.
	ReasonTenantPlansNotFound prv1.ConditionReason = "TenantPlansNotFound"
	// ReasonPriorTrialUnreadable: the trial ledger or tenant-plans could not
	// be read (not "absent": an error). Fail closed; retried with backoff.
	ReasonPriorTrialUnreadable prv1.ConditionReason = "PriorTrialUnreadable"
	// ReasonPriorTrialResolveFailed: the ledger or tenant-plans write failed
	// (or lost a concurrent edit); retried with backoff.
	ReasonPriorTrialResolveFailed prv1.ConditionReason = "PriorTrialResolveFailed"

	// ReasonCRMCleanupPending: retention is on and the request is past its window, but the
	// CRM copy of it is not cleaned up yet (the CRM down, the token missing or refused). The
	// request holds the only link to the contact, so it is kept and the cleanup retried on a
	// doubling backoff.
	ReasonCRMCleanupPending prv1.ConditionReason = "CRMCleanupPending"

	// ReasonAuditRecordNotConfirmed: retention is on and the request is past its window, but its
	// decision record is not confirmed in the audit trail (the audit plane is off, or the sink did
	// not accept it). Nothing is deleted without its record: the request is kept and the controller
	// retries.
	ReasonAuditRecordNotConfirmed prv1.ConditionReason = "AuditRecordNotConfirmed"
	// ReasonProvisioningInProgress: retention is on and the request is past its window, but an
	// approved request is still being provisioned (user not yet created or set-password email not
	// yet queued). It is kept until provisioning has settled.
	ReasonProvisioningInProgress prv1.ConditionReason = "ProvisioningInProgress"
	// ReasonRetentionClear: nothing holds the request back from its retention.
	ReasonRetentionClear prv1.ConditionReason = "Clear"

	ReasonDuplicateUsername prv1.ConditionReason = "OtherRequestsAskForIt"
	ReasonUniqueUsername    prv1.ConditionReason = "NoOtherRequest"
)

// An AccessRequestSpec is a request for a platform account, filed by the
// public intake (never by the requester directly). Every field but decision
// is immutable.
// +kubebuilder:validation:XValidation:rule="self.source != 'agentiko.eu' || has(self.hubspotContactId)",message="hubspotContactId is required for source agentiko.eu"
// +kubebuilder:validation:XValidation:rule="self.firstName == oldSelf.firstName && self.lastName == oldSelf.lastName && self.email == oldSelf.email && self.company == oldSelf.company && self.country == oldSelf.country && self.username == oldSelf.username && self.useCase == oldSelf.useCase && self.consentProcessing == oldSelf.consentProcessing && self.source == oldSelf.source && has(self.phone) == has(oldSelf.phone) && (!has(self.phone) || self.phone == oldSelf.phone) && has(self.hubspotContactId) == has(oldSelf.hubspotContactId) && (!has(self.hubspotContactId) || self.hubspotContactId == oldSelf.hubspotContactId) && (has(self.consentNewsletter) && self.consentNewsletter) == (has(oldSelf.consentNewsletter) && oldSelf.consentNewsletter) && has(self.submissionUID) == has(oldSelf.submissionUID) && (!has(self.submissionUID) || self.submissionUID == oldSelf.submissionUID) && has(self.consent) == has(oldSelf.consent) && (!has(self.consent) || self.consent == oldSelf.consent)",message="only spec.decision may change"
// +kubebuilder:validation:XValidation:rule="!has(self.consent) || has(self.consent.newsletter) == (has(self.consentNewsletter) && self.consentNewsletter)",message="consent.newsletter is present exactly when consentNewsletter is true"
// +kubebuilder:validation:XValidation:rule="!has(self.priorTrialChoice) || self.decision != 'Pending'",message="spec.priorTrialChoice is part of an approval: it needs a decision"
// +kubebuilder:validation:XValidation:rule="!has(oldSelf.priorTrialChoice) || (has(self.priorTrialChoice) && self.priorTrialChoice == oldSelf.priorTrialChoice)",message="spec.priorTrialChoice cannot be changed or removed once set"
type AccessRequestSpec struct {
	// FirstName of the requester.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=100
	FirstName string `json:"firstName"`

	// LastName of the requester.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=100
	LastName string `json:"lastName"`

	// Email of the requester, lowercase: the address the set-password email
	// goes to.
	// +kubebuilder:validation:MaxLength=254
	// +kubebuilder:validation:Pattern=`^[^@\s]+@[^@\s]+\.[^@\s]+$`
	Email string `json:"email"`

	// Company of the requester.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=200
	Company string `json:"company"`

	// Country: ISO 3166-1 alpha-2 code.
	// +kubebuilder:validation:Pattern=`^[A-Z]{2}$`
	Country string `json:"country"`

	// Phone: optional, E.164.
	// +optional
	// +kubebuilder:validation:Pattern=`^\+[1-9][0-9]{6,14}$`
	Phone string `json:"phone,omitempty"`

	// Username requested: the Keycloak username and the platform username.
	// +kubebuilder:validation:MinLength=3
	// +kubebuilder:validation:MaxLength=56
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	Username string `json:"username"`

	// UseCase: what the requester wants to do with the platform.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=2000
	UseCase string `json:"useCase"`

	// ConsentProcessing: the first tick, the text shown and confirmed before
	// the request is processed. Must be true. Its meaning follows the kind
	// recorded in spec.consent.processing.kind (a notice read, or a consent);
	// the name is kept for compatibility.
	// +kubebuilder:validation:XValidation:rule="self == true",message="consentProcessing must be true"
	ConsentProcessing bool `json:"consentProcessing"`

	// ConsentNewsletter: consent to marketing communications.
	// +optional
	ConsentNewsletter bool `json:"consentNewsletter,omitempty"`

	// Consent: the proof of each consent (text version, fingerprint, time),
	// copied from the submission. Absent on a request filed before consent
	// versions were turned on. Immutable, like every field but decision: it
	// cannot be added, changed or removed.
	// +optional
	Consent *Consent `json:"consent,omitempty"`

	// Source: where the request was filed.
	// +kubebuilder:validation:Enum=agentiko.eu;portal
	Source string `json:"source"`

	// HubSpotContactID: the HubSpot contact the request came from (source
	// agentiko.eu).
	// +optional
	// +kubebuilder:validation:Pattern=`^[0-9]{1,20}$`
	HubSpotContactID string `json:"hubspotContactId,omitempty"`

	// SubmissionUID is the UID of the AccessRequestSubmission this request was
	// filed from: the link between the audit trail before the request existed
	// (session.id and cause_ref = the submission) and after (the request's
	// UID). Set by the controller at creation; immutable.
	// +optional
	// +kubebuilder:validation:Pattern=`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`
	SubmissionUID string `json:"submissionUID,omitempty"`

	// Decision: the administrator's decision, the only field an
	// administrator patches. It never goes back to Pending.
	// +kubebuilder:validation:Enum=Pending;Approved;Rejected
	// +kubebuilder:default:=Pending
	// +kubebuilder:validation:XValidation:rule="self != 'Pending' || oldSelf == 'Pending'",message="a decision cannot be reset to Pending"
	Decision string `json:"decision"`

	// PriorTrialChoice: what to do when the requested username already had a
	// trial that expired (status.priorTrial.expiredAt is set while that is
	// the case). It is part of the decision: set by a decider with, or after,
	// the approval (not on a Pending request), covered by the same decided-by
	// stamp as spec.decision, and set once: it cannot be changed or removed.
	//   - newTrial: the ledger entry is removed; the next sign-in starts a
	//     fresh trial.
	//   - standard: the tenant's plan is set to standard in tenant-plans and
	//     the ledger entry is removed.
	// An approval of such a username without a choice creates nothing and
	// waits (Ready=False, reason PriorTrialChoiceRequired). Ignored, and
	// recorded as status.priorTrial.ignoredChoice, when the username has no
	// expired trial.
	// +optional
	// +kubebuilder:validation:Enum=newTrial;standard
	PriorTrialChoice string `json:"priorTrialChoice,omitempty"`

	// RejectReason: an optional plain-text reason, set by a decider in the
	// same update that sets decision Rejected (admission refuses it on a
	// create, on any other decision, from a non-decider, and as a change
	// without a decision change). The controller copies it to
	// status.rejectReason. Never rendered as HTML.
	// +optional
	// +kubebuilder:validation:MaxLength=500
	RejectReason string `json:"rejectReason,omitempty"`
}

// PriorTrialStatus is what the controller found and did about an expired
// trial of the requested username (the trial ledger written by the
// trial-reaper). Absent when the username has no entry in the ledger.
type PriorTrialStatus struct {
	// ExpiredAt: the ledger's value for the username, RFC 3339 (normalised
	// to UTC when it parses; the raw value when it does not).
	ExpiredAt string `json:"expiredAt,omitempty"`

	// Resolution: the choice carried out (newTrial or standard). Set only
	// once every write of it was done.
	Resolution string `json:"resolution,omitempty"`

	// ResolvedAt: when the resolution was recorded.
	ResolvedAt *metav1.Time `json:"resolvedAt,omitempty"`

	// IgnoredChoice: spec.priorTrialChoice, when it was set but the username
	// has no expired trial, so nothing was done for it.
	IgnoredChoice string `json:"ignoredChoice,omitempty"`
}

// CRMStatus is the state of the request's copy in the CRM.
type CRMStatus struct {
	// Provider: the CRM the copy is in (accessRequest.crm.provider).
	// +kubebuilder:validation:MaxLength=64
	Provider string `json:"provider,omitempty"`

	// ContactBeforeCopy: whether the CRM already held a contact for the address just before the copy was sent (present or
	// absent). Stored before the copy, written once and never replaced. Only absent lets a permanent removal happen.
	// +kubebuilder:validation:Enum=absent;present
	ContactBeforeCopy string `json:"contactBeforeCopy,omitempty"`

	// ContactSeenAt: when a look by the person's address found the contact the CRM was told to make.
	// Set once; the looks stop then. Empty while no look has found it.
	ContactSeenAt *metav1.Time `json:"contactSeenAt,omitempty"`

	// ContactCheckedAt: when the last look by the person's address was made (found or not).
	// The next look comes after a gap that grows with the time since the copy.
	ContactCheckedAt *metav1.Time `json:"contactCheckedAt,omitempty"`

	// CopiedAt: when the CRM accepted the copy of the request (source portal).
	CopiedAt *metav1.Time `json:"copiedAt,omitempty"`

	// CopyAttemptedAt: when the first attempt to send the copy began (the controller's own clock), stored BEFORE the copy is sent and
	// never replaced. A copy whose answer was lost may have created the contact without copiedAt being set; a cleanup then judges
	// "created by this request" against this time.
	CopyAttemptedAt *metav1.Time `json:"copyAttemptedAt,omitempty"`

	// Access: the access value the CRM last accepted (approved, rejected or active).
	Access string `json:"access,omitempty"`

	// SyncedAt: when the CRM last accepted a write.
	SyncedAt *metav1.Time `json:"syncedAt,omitempty"`

	// Failures: consecutive failed CRM writes; reset by a success.
	Failures int32 `json:"failures,omitempty"`

	// NewsletterResult: what the newsletter step did, for a request whose first tick was a notice and whose person ticked the newsletter: already
	// (the CRM already held the subscription), set (the CRM accepted it) or leftalone (the person had unsubscribed: nothing was sent). Empty until done.
	// +kubebuilder:validation:Enum=already;set;leftalone
	NewsletterResult string `json:"newsletterResult,omitempty"`

	// NewsletterAt: when the newsletter step was done (the time of newsletterResult).
	// Set together with it.
	NewsletterAt *metav1.Time `json:"newsletterAt,omitempty"`

	// NewsletterFailures: consecutive failed attempts of the newsletter step; reset by a success.
	// Kept apart from failures so that the step never holds up the outcome update.
	NewsletterFailures int32 `json:"newsletterFailures,omitempty"`

	// NewsletterNextAttemptAt: the newsletter step is not retried before this time (doubling backoff).
	// Kept apart from nextAttemptAt so that the step never holds up the outcome update.
	NewsletterNextAttemptAt *metav1.Time `json:"newsletterNextAttemptAt,omitempty"`

	// NextAttemptAt: no CRM write is retried before this time.
	NextAttemptAt *metav1.Time `json:"nextAttemptAt,omitempty"`

	// RetentionDoneAt: when the retention cleanup of the CRM copy was done (the contact
	// archived, the properties the controller wrote cleared, or no contact found). Set only from
	// the CRM's answer. A request is deleted by retention only after this is set (when the
	// CRM copy is on): the request holds the only link to the contact.
	RetentionDoneAt *metav1.Time `json:"retentionDoneAt,omitempty"`

	// RetentionResult: what the cleanup did: archived, erased, cleared, notfound, notfoundrecoverable (see the constant), removedearlier (the contact was
	// already gone when an interrupted cleanup was resumed: an earlier try of it presumably removed the contact), recreated (the contact was erased
	// and made again with only a name and the address, and the person is subscribed again), or keptsubscriber (the contact stays
	// for the newsletter and is watched until its owner unsubscribes).
	// +kubebuilder:validation:Enum=archived;erased;cleared;notfound;notfoundrecoverable;removedearlier;recreated;keptsubscriber
	RetentionResult string `json:"retentionResult,omitempty"`

	// RetentionRecordedAt: when the audit sink accepted the record of the cleanup.
	RetentionRecordedAt *metav1.Time `json:"retentionRecordedAt,omitempty"`

	// RetentionIntentAt: when the audit sink accepted the intent of the cleanup that is under way. A cleanup that finds
	// it set was interrupted after the CRM may have been called: it writes no second intent under the same request id.
	// Cleared together with retentionRequestId.
	RetentionIntentAt *metav1.Time `json:"retentionIntentAt,omitempty"`

	// CleanupStartedBy: how the cleanup of the CRM copy was started, retention's sweep or the request's deletion (a decider's delete). Set once
	// when the cleanup begins, kept across failed attempts, cleared when the result is recorded. It decides the text of the audit records of the
	// cleanup, so that a record never says something that did not happen. Empty is read as retention.
	// +kubebuilder:validation:Enum=retention;deletion;expiry
	CleanupStartedBy string `json:"cleanupStartedBy,omitempty"`

	// RetentionContactID: the CRM's own id of the contact the cleanup found, stored before the cleanup changes anything. A later
	// attempt (the first was interrupted) looks the contact up by this id and not by the address again, so that a contact that is
	// gone, or that sits in the CRM's recycle bin, is told from one that never existed. Cleared when the result is recorded.
	// +kubebuilder:validation:MaxLength=64
	RetentionContactID string `json:"retentionContactId,omitempty"`

	// RetentionRequestID: the request id of the audit records of the cleanup that is under way (its intent and its
	// result share it). It is stored before the intent is written, so that after a restart the result closes the same
	// intent; cleared once the result is recorded, and by a failed attempt.
	RetentionRequestID string `json:"retentionRequestId,omitempty"`

	// RetentionFailures: consecutive failed cleanup attempts; reset by a success.
	RetentionFailures int32 `json:"retentionFailures,omitempty"`

	// RetentionNextAttemptAt: the cleanup is not retried before this time (doubling backoff).
	RetentionNextAttemptAt *metav1.Time `json:"retentionNextAttemptAt,omitempty"`

	// RecreatePhase: set while the controller erases the contact it made for this request and makes it again with only a name and the
	// address (a person who was refused and ticked the newsletter stays a subscriber). Empty: not under way. It is cleared in the same patch
	// that records the clean-up as done. A release that does not write it knows the field so that it never drops it, keeps the request and
	// does nothing to the contact while the field is set.
	// +kubebuilder:validation:Enum=Intended;Erased;Created;Subscribed;Taken
	RecreatePhase string `json:"recreatePhase,omitempty"`

	// RecreateOldContactID: the CRM's id of the contact that is erased, stored before the erase. A step that is resumed erases only a
	// contact with this id, never the new one.
	// +kubebuilder:validation:MaxLength=64
	RecreateOldContactID string `json:"recreateOldContactId,omitempty"`

	// RecreateNewContactID: the CRM's id of the contact made again, stored as soon as it is known.
	// +kubebuilder:validation:MaxLength=64
	RecreateNewContactID string `json:"recreateNewContactId,omitempty"`
}

// The values of status.crm.cleanupStartedBy.
const (
	CRMCleanupStartedByRetention = "retention"
	CRMCleanupStartedByDeletion  = "deletion"
	// CRMCleanupStartedByExpiry: the request expired undecided (accessRequest.retention.undecidedAfter).
	CRMCleanupStartedByExpiry = "expiry"
)

// The values of status.crm.newsletterResult.
const (
	CRMNewsletterAlready   = "already"
	CRMNewsletterSet       = "set"
	CRMNewsletterLeftAlone = "leftalone"
)

// The values of status.crm.contactBeforeCopy.
const (
	CRMContactAbsent  = "absent"
	CRMContactPresent = "present"
)

// The results of the CRM retention cleanup (status.crm.retentionResult).
const (
	CRMCleanupArchived = "archived"
	// CRMCleanupErased: the contact the copy created was deleted permanently (accessRequest.crm.hubspot.contactRemoval set to erase).
	CRMCleanupErased   = "erased"
	CRMCleanupCleared  = "cleared"
	CRMCleanupNotFound = "notfound"
	// CRMCleanupNotFoundRecoverable: no live contact was found by its address, and the CRM's recycle bin cannot be searched by address: a
	// contact removed there in the restorable way (by hand, say) may still be restorable. Nothing more was done.
	CRMCleanupNotFoundRecoverable = "notfoundrecoverable"
	// CRMCleanupRemovedEarlier: a resumed cleanup (an intent was accepted already) found the contact gone; presumably an earlier try removed it.
	CRMCleanupRemovedEarlier = "removedearlier"
	// CRMCleanupRecreated: the contact the copy made was erased and made again with only a name and the address, and the person is subscribed
	// again.
	CRMCleanupRecreated = "recreated"
	// CRMCleanupKeptSubscriber: the contact was kept only because it holds the newsletter subscription (its owner ticked it), the
	// request's own standard fields were emptied where nobody had changed them since, and a CRMSubscriber object watches the contact until
	// the person unsubscribes.
	CRMCleanupKeptSubscriber = "keptsubscriber"
)

// The values of status.crm.recreatePhase.
const (
	CRMRecreateIntended   = "Intended"
	CRMRecreateErased     = "Erased"
	CRMRecreateCreated    = "Created"
	CRMRecreateSubscribed = "Subscribed"
	CRMRecreateTaken      = "Taken"
)

// ConflictStatus is the retry of a Conflict: the controller re-checks the
// username with exponential backoff and jitter, and gives up the fast retries
// after a bounded number of attempts (the regular poll still re-checks).
type ConflictStatus struct {
	// Attempts: the checks that found the name taken, counted when due.
	Attempts int64 `json:"attempts,omitempty"`

	// MaxAttempts: the bound in force when the last attempt was counted.
	MaxAttempts int64 `json:"maxAttempts,omitempty"`

	// NextAttemptAt: the next backed-off re-check; absent once exhausted.
	NextAttemptAt *metav1.Time `json:"nextAttemptAt,omitempty"`

	// ExhaustedAt: when the attempts ran out (Ready reason
	// ConflictRetriesExhausted); absent while they last.
	ExhaustedAt *metav1.Time `json:"exhaustedAt,omitempty"`
}

// AuditStatus is what the controller knows of the audit trail's copy of this request's decision.
type AuditStatus struct {
	// DecisionRecordedAt: when the audit sink ACCEPTED the record of the current decision (the
	// OTLP exporter got a 2xx for it). Set only from that answer, never from having emitted the
	// record. A request is deleted by retention only when this is set for the current decision.
	DecisionRecordedAt *metav1.Time `json:"decisionRecordedAt,omitempty"`

	// RecordedDecidedAt: the status.decidedAt of the decision DecisionRecordedAt is for. A later
	// decision (another decider, approval turned into rejection) has another decidedAt, so its
	// own record is needed before the request may be deleted.
	RecordedDecidedAt *metav1.Time `json:"recordedDecidedAt,omitempty"`

	// DecisionRequestID is the request id of the record of a decision. It is stored before the record is
	// written, so that a record written again (the sink did not confirm it, or the confirmation could not be
	// stored) carries the same id and is the same record.
	// +optional
	DecisionRequestID string `json:"decisionRequestId,omitempty"`

	// DecisionRequestDecidedAt: the status.decidedAt of the decision DecisionRequestID is for; another decision
	// gets another id.
	// +optional
	DecisionRequestDecidedAt *metav1.Time `json:"decisionRequestDecidedAt,omitempty"`
}

// ExpiryStatus is what the controller knows of the expiry of a request that nobody decided (accessRequest.retention.undecidedAfter).
type ExpiryStatus struct {
	// StartedAt: when the expiry was LOCKED. Written first, with the resource version checked: from then on spec.decision can no longer be
	// changed (the CRD refuses it), and a decision made just before wins, because this write then fails and no record is written.
	StartedAt *metav1.Time `json:"startedAt,omitempty"`

	// RecordedAt: when the audit sink ACCEPTED the record of the expiry. Until then the request is kept (RetentionBlocked) and the record is
	// tried again under the same requestId.
	RecordedAt *metav1.Time `json:"recordedAt,omitempty"`

	// RequestID: the id of the expiry's record and of the records of its deletion (the intent and the result).
	RequestID string `json:"requestId,omitempty"`
}

// An AccessRequestStatus is the observed state of an AccessRequest. Every
// "done" field is set only from a successful write's answer.
type AccessRequestStatus struct {
	prv1.ConditionedStatus `json:",inline"`

	// Phase (Pending, Approved, AwaitingPriorTrialChoice, Conflict, UserCreated, EmailQueued, Onboarded,
	// Rejected).
	Phase string `json:"phase,omitempty"`

	// KeycloakUserID: the id Keycloak answered when it created the user.
	KeycloakUserID string `json:"keycloakUserId,omitempty"`

	// Group: the Keycloak group the user was added to.
	Group string `json:"group,omitempty"`

	// EmailQueuedAt: when Keycloak last accepted the set-password email (204).
	EmailQueuedAt *metav1.Time `json:"emailQueuedAt,omitempty"`

	// LastResend: the last access.krateo.io/resend value processed.
	LastResend string `json:"lastResend,omitempty"`

	// DecidedBy: the user who made the decision, copied only from the
	// server-side access.krateo.io/decided-by annotation.
	DecidedBy string `json:"decidedBy,omitempty"`

	// DecidedAt: when the controller first acted on the current decision.
	DecidedAt *metav1.Time `json:"decidedAt,omitempty"`

	// RejectReason: spec.rejectReason, copied while the request is Rejected
	// and attributed; empty otherwise. Shown where Decided is shown.
	RejectReason string `json:"rejectReason,omitempty"`

	// Conflict: the bounded retry of a Conflict (a username that is taken),
	// present while the phase is Conflict.
	Conflict *ConflictStatus `json:"conflict,omitempty"`

	// OnboardedAt: when the user's first sign-in was observed.
	OnboardedAt *metav1.Time `json:"onboardedAt,omitempty"`

	// CRM: the state of the CRM copy, when a CRM is configured (accessRequest.crm.enabled).
	CRM *CRMStatus `json:"crm,omitempty"`

	// PriorTrial: the expired trial of this username, when there is one.
	PriorTrial *PriorTrialStatus `json:"priorTrial,omitempty"`

	// Audit: the audit trail's copy of the decision; written only while retention is on.
	Audit *AuditStatus `json:"audit,omitempty"`

	// UndecidedExpiresAt: when this request expires if nobody decides, while it is Pending and accessRequest.retention.undecidedAfter is
	// set: the later of its creation plus the period and UndecidedShownAt plus 24 hours. A decision made before the expiry is recorded wins.
	// +optional
	UndecidedExpiresAt *metav1.Time `json:"undecidedExpiresAt,omitempty"`

	// UndecidedShownAt: when a date first appeared in undecidedExpiresAt. Nothing expires earlier than 24 hours after it, so switching the
	// period on (or making it shorter) never deletes old requests at once.
	// +optional
	UndecidedShownAt *metav1.Time `json:"undecidedShownAt,omitempty"`

	// Expiry: set once the request expired undecided and its record is confirmed.
	// +optional
	Expiry *ExpiryStatus `json:"expiry,omitempty"`

	// MailAttempt: a set-password email asked for and not known to have been accepted.
	// +optional
	MailAttempt *provisioningv1alpha1.MailAttempt `json:"mailAttempt,omitempty"`

	// Replacement: set while the account is replaced by a new one.
	// +optional
	Replacement *provisioningv1alpha1.Replacement `json:"replacement,omitempty"`

	// AutomaticReplacements: how often the account was replaced without being asked, after a
	// server error from the identity provider on the email.
	// +kubebuilder:validation:Minimum=0
	// +optional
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
}

// +kubebuilder:object:root=true

// An AccessRequest asks for a platform account. The public intake files it
// (decision Pending); an administrator approves or rejects it. On approval,
// the controller checks that the username is free, creates the Keycloak user
// in the tenants group and has Keycloak send the set-password email. Deleting
// a request never deletes the Keycloak user.
// +kubebuilder:printcolumn:name="USERNAME",type="string",JSONPath=".spec.username"
// +kubebuilder:printcolumn:name="SOURCE",type="string",JSONPath=".spec.source"
// +kubebuilder:printcolumn:name="DECISION",type="string",JSONPath=".spec.decision"
// +kubebuilder:printcolumn:name="PHASE",type="string",JSONPath=".status.phase"
// +kubebuilder:printcolumn:name="EMAIL-QUEUED",type="date",JSONPath=".status.emailQueuedAt"
// +kubebuilder:printcolumn:name="READY",type="string",JSONPath=".status.conditions[?(@.type=='Ready')].status"
// +kubebuilder:printcolumn:name="AGE",type="date",JSONPath=".metadata.creationTimestamp"
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Namespaced,categories={identity,krateo}
// +kubebuilder:metadata:annotations="helm.sh/resource-policy=keep"
// +kubebuilder:validation:XValidation:rule="!has(oldSelf.status) || !has(oldSelf.status.expiry) || self.spec.decision == oldSelf.spec.decision",message="this request has expired undecided and is being deleted: its decision can no longer be changed"
type AccessRequest struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   AccessRequestSpec   `json:"spec"`
	Status AccessRequestStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// AccessRequestList contains a list of AccessRequest.
type AccessRequestList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []AccessRequest `json:"items"`
}

// GetCondition of this AccessRequest.
func (mg *AccessRequest) GetCondition(ct prv1.ConditionType) prv1.Condition {
	return mg.Status.GetCondition(ct)
}

// SetConditions of this AccessRequest.
func (mg *AccessRequest) SetConditions(c ...prv1.Condition) {
	mg.Status.SetConditions(c...)
}

// GetItems of this AccessRequestList.
func (l *AccessRequestList) GetItems() []resource.Managed {
	items := make([]resource.Managed, len(l.Items))
	for i := range l.Items {
		items[i] = &l.Items[i]
	}
	return items
}
