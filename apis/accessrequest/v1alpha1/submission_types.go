package v1alpha1

import (
	prv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Submission phases (status.phase).
const (
	// PhaseUnconfirmed: the confirmation email is (being) sent; nothing is
	// actionable until the requester opens the link.
	PhaseUnconfirmed = "Unconfirmed"
)

// AccessRequestSubmissionResource and AccessRequestConfirmationResource are
// the plural resource names.
const (
	AccessRequestSubmissionResource   = "accessrequestsubmissions"
	AccessRequestConfirmationResource = "accessrequestconfirmations"
)

// An AccessRequestSubmissionSpec is a request as filed, before its email
// address is confirmed: the AccessRequest's fields, without the username
// (chosen on the confirmation page) and without a decision. It is immutable.
// +kubebuilder:validation:XValidation:rule="self.source != 'agentiko.eu' || has(self.hubspotContactId)",message="hubspotContactId is required for source agentiko.eu"
// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="a submission is immutable"
// +kubebuilder:validation:XValidation:rule="!has(self.consent) || has(self.consent.newsletter) == (has(self.consentNewsletter) && self.consentNewsletter)",message="consent.newsletter is present exactly when consentNewsletter is true"
type AccessRequestSubmissionSpec struct {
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

	// Consent: the proof of each consent (text version, fingerprint, time).
	// Set by the intake when consent versions are on; absent otherwise.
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
}

// An AccessRequestSubmissionStatus is the confirmation's state. Only the
// SHA-256 of the one-time token is kept; the token itself is in the email
// only.
type AccessRequestSubmissionStatus struct {
	prv1.ConditionedStatus `json:",inline"`

	// Phase (Unconfirmed).
	Phase string `json:"phase,omitempty"`

	// TokenHash is the hex SHA-256 of the token the confirmation email
	// carries.
	TokenHash string `json:"tokenHash,omitempty"`

	// EmailSentAt is when the SMTP server accepted the confirmation email.
	EmailSentAt *metav1.Time `json:"emailSentAt,omitempty"`

	// EmailAttempts counts the sends of the first confirmation email that
	// failed. It sets the delay before the next one (doubling).
	EmailAttempts int32 `json:"emailAttempts,omitempty"`

	// NextEmailAttemptAt is when the first confirmation email may be tried
	// again after a failure. It is stored, so that no wake-up of the controller
	// (a status write, a restart) sends sooner.
	NextEmailAttemptAt *metav1.Time `json:"nextEmailAttemptAt,omitempty"`

	// ExpiresAt is when the link TokenHash belongs to stops working: the TTL
	// after the first successful send (until then, after the first attempt,
	// and a submission whose email never goes out is deleted then). A
	// resend never extends it. The submission is deleted unconfirmed once
	// every live link (this one and the next) has expired.
	ExpiresAt *metav1.Time `json:"expiresAt,omitempty"`

	// NextTokenHash is the hex SHA-256 of the token a resend emailed, held
	// beside TokenHash until one of them is used: the requester's earlier
	// link keeps working (anyone knowing the address can ask for a resend),
	// and a failed resend mail leaves it intact. At most two links are ever
	// live. The first use of the next link promotes it (and the earlier one
	// stops working); the first use of the earlier link clears it. A new
	// resend replaces it.
	NextTokenHash string `json:"nextTokenHash,omitempty"`

	// NextExpiresAt is when the link NextTokenHash belongs to stops working.
	NextExpiresAt *metav1.Time `json:"nextExpiresAt,omitempty"`

	// SupersededHash is the hex SHA-256 of the last link a promotion, a
	// clearing or a newer resend retired. A retired link used later is
	// answered Expired without being counted as a wrong token.
	SupersededHash string `json:"supersededHash,omitempty"`

	// Failures counts the confirmations whose token did not match. It is a
	// signal (a Warning Event and a metric each), never a reason to discard
	// the submission: its name is derived from the email address, so anyone
	// knowing the address could otherwise discard it.
	Failures int32 `json:"failures,omitempty"`

	// NameChecks counts the username checks this submission's token has
	// spent; past the configured maximum a check is answered Limit.
	NameChecks int32 `json:"nameChecks,omitempty"`

	// FinalSubmits counts the final submits this submission's token has
	// spent, a budget of their own: a link whose checks are spent can still
	// file, and an Unavailable submit (an answer about a name too) is still
	// bounded. Past the configured maximum a submit is answered Limit.
	FinalSubmits int32 `json:"finalSubmits,omitempty"`

	// Resends counts the confirmation emails re-sent on request (each one
	// replaces the next token); past the configured maximum a resend is dropped.
	// It is a budget of the request, not of one token: it is never reset.
	Resends int32 `json:"resends,omitempty"`

	// LastResendAt is when the last resend was accepted; a resend sooner than
	// the configured interval after it is dropped.
	LastResendAt *metav1.Time `json:"lastResendAt,omitempty"`
}

// +kubebuilder:object:root=true

// An AccessRequestSubmission is a request for an account whose email address
// is not confirmed yet. The intake files it; the controller emails a one-time
// confirmation link, and turns it into an AccessRequest (decision Pending)
// once the link is opened. Unconfirmed, it expires and is deleted. Nothing is
// actionable, counted against the request cap or copied to HubSpot before it
// is confirmed.
// +kubebuilder:printcolumn:name="SOURCE",type="string",JSONPath=".spec.source"
// +kubebuilder:printcolumn:name="CHECKS",type="integer",JSONPath=".status.nameChecks"
// +kubebuilder:printcolumn:name="EMAIL-SENT",type="date",JSONPath=".status.emailSentAt"
// +kubebuilder:printcolumn:name="EXPIRES",type="string",JSONPath=".status.expiresAt"
// +kubebuilder:printcolumn:name="AGE",type="date",JSONPath=".metadata.creationTimestamp"
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Namespaced,categories={identity,krateo}
// +kubebuilder:metadata:annotations="helm.sh/resource-policy=keep"
type AccessRequestSubmission struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   AccessRequestSubmissionSpec   `json:"spec"`
	Status AccessRequestSubmissionStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// AccessRequestSubmissionList contains a list of AccessRequestSubmission.
type AccessRequestSubmissionList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []AccessRequestSubmission `json:"items"`
}

// Confirmation results (status.result). None says anything about why a name
// is unavailable; Limit, Expired and Retry describe the token or the backend,
// never the name.
const (
	// ResultAvailable: a check found the name available right now.
	ResultAvailable = "Available"
	// ResultUnavailable: the name is taken, reserved by another request,
	// reserved by the platform, or breaks its rules. A final submit answered
	// so consumed nothing: another name may be submitted.
	ResultUnavailable = "Unavailable"
	// ResultLimit: the link has spent its budget for this kind of answer
	// (checks and final submits have one each).
	ResultLimit = "Limit"
	// ResultExpired: the link is unknown, wrong, expired or already used.
	ResultExpired = "Expired"
	// ResultRetry: the check could not be made (the identity provider or
	// authn did not answer); never read as available.
	ResultRetry = "Retry"
	// ResultFiled: the final submit filed the AccessRequest; the token is
	// consumed.
	ResultFiled = "Filed"
)

// An AccessRequestConfirmationSpec is one use of a confirmation link: a
// username check, or the final submit of the chosen username. The intake
// computes the token's hash; the token itself is stored nowhere.
// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="a confirmation is immutable"
// +kubebuilder:validation:XValidation:rule="has(self.resend) && self.resend ? (!has(self.tokenHash) && !has(self.username) && !has(self.final)) : (has(self.tokenHash) && has(self.username))",message="a resend carries only the submission; a check or submit needs tokenHash and username"
type AccessRequestConfirmationSpec struct {
	// Submission is the name of the submission the link confirms.
	// +kubebuilder:validation:Pattern=`^sub-[0-9a-f]{32}$`
	Submission string `json:"submission"`

	// TokenHash is the hex SHA-256 of the presented token. Absent on a resend.
	// +optional
	// +kubebuilder:validation:Pattern=`^[0-9a-f]{64}$`
	TokenHash string `json:"tokenHash,omitempty"`

	// Username to check, or to file the request with. Absent on a resend.
	// +optional
	// +kubebuilder:validation:MinLength=3
	// +kubebuilder:validation:MaxLength=56
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	Username string `json:"username,omitempty"`

	// Final: the submit that files the request with Username. Otherwise a
	// check, which spends one of the token's checks and consumes nothing.
	// +optional
	Final bool `json:"final,omitempty"`

	// Resend asks for the submission's confirmation email to be sent again,
	// with a new token held beside the current one (status.nextTokenHash). It carries no token and no
	// username, and nobody reads its answer: the controller acts on it only
	// if the submission is still awaiting confirmation and its budget allows,
	// then deletes it, so the requester's response never depends on the
	// address.
	// +optional
	Resend bool `json:"resend,omitempty"`
}

// An AccessRequestConfirmationStatus is the controller's answer.
type AccessRequestConfirmationStatus struct {
	// Result is the answer; empty while it is pending.
	// +optional
	// +kubebuilder:validation:Enum=Available;Unavailable;Limit;Expired;Retry;Filed
	Result string `json:"result,omitempty"`

	// At is when the result was set: the confirmation is deleted a short
	// while after, or once its result has been read.
	// +optional
	At *metav1.Time `json:"at,omitempty"`
}

// +kubebuilder:object:root=true

// An AccessRequestConfirmation is one use of a confirmation link, named by a
// random ticket the requester's page polls. The intake creates it, reads its
// result once (for the holder of the token) and then deletes it; the
// controller answers it, and deletes it after a short while if unread.
// +kubebuilder:printcolumn:name="FINAL",type="boolean",JSONPath=".spec.final"
// +kubebuilder:printcolumn:name="RESULT",type="string",JSONPath=".status.result"
// +kubebuilder:printcolumn:name="AGE",type="date",JSONPath=".metadata.creationTimestamp"
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Namespaced,categories={identity,krateo}
// +kubebuilder:metadata:annotations="helm.sh/resource-policy=keep"
type AccessRequestConfirmation struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   AccessRequestConfirmationSpec   `json:"spec"`
	Status AccessRequestConfirmationStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// AccessRequestConfirmationList contains a list of AccessRequestConfirmation.
type AccessRequestConfirmationList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []AccessRequestConfirmation `json:"items"`
}

func init() {
	SchemeBuilder.Register(&AccessRequestSubmission{}, &AccessRequestSubmissionList{},
		&AccessRequestConfirmation{}, &AccessRequestConfirmationList{})
}

// GetCondition of this AccessRequestSubmission.
func (s *AccessRequestSubmission) GetCondition(ct prv1.ConditionType) prv1.Condition {
	return s.Status.GetCondition(ct)
}

// SetConditions of this AccessRequestSubmission.
func (s *AccessRequestSubmission) SetConditions(c ...prv1.Condition) {
	s.Status.SetConditions(c...)
}
