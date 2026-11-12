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
// address is confirmed: the AccessRequest's fields, without a decision. It is
// immutable.
// +kubebuilder:validation:XValidation:rule="self.source != 'agentiko.eu' || has(self.hubspotContactId)",message="hubspotContactId is required for source agentiko.eu"
// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="a submission is immutable"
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

	// Username requested: the Keycloak username and the platform username.
	// +kubebuilder:validation:MinLength=3
	// +kubebuilder:validation:MaxLength=56
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	Username string `json:"username"`

	// UseCase: what the requester wants to do with the platform.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=2000
	UseCase string `json:"useCase"`

	// ConsentProcessing: consent to process the request's personal data.
	// Must be true.
	// +kubebuilder:validation:XValidation:rule="self == true",message="consentProcessing must be true"
	ConsentProcessing bool `json:"consentProcessing"`

	// ConsentNewsletter: consent to marketing communications.
	// +optional
	ConsentNewsletter bool `json:"consentNewsletter,omitempty"`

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

	// ExpiresAt is when the submission is deleted unconfirmed.
	ExpiresAt *metav1.Time `json:"expiresAt,omitempty"`

	// Failures counts the confirmations whose token did not match; the
	// submission is discarded at the configured maximum.
	Failures int32 `json:"failures,omitempty"`
}

// +kubebuilder:object:root=true

// An AccessRequestSubmission is a request for an account whose email address
// is not confirmed yet. The intake files it; the controller emails a one-time
// confirmation link, and turns it into an AccessRequest (decision Pending)
// once the link is opened. Unconfirmed, it expires and is deleted. Nothing is
// actionable, counted against the request cap or copied to HubSpot before it
// is confirmed.
// +kubebuilder:printcolumn:name="USERNAME",type="string",JSONPath=".spec.username"
// +kubebuilder:printcolumn:name="SOURCE",type="string",JSONPath=".spec.source"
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

// An AccessRequestConfirmationSpec carries the hash of the token presented on
// the confirmation link. The intake computes it; the token itself is stored
// nowhere.
type AccessRequestConfirmationSpec struct {
	// TokenHash is the hex SHA-256 of the presented token.
	// +kubebuilder:validation:Pattern=`^[0-9a-f]{64}$`
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="tokenHash is immutable"
	TokenHash string `json:"tokenHash"`
}

// +kubebuilder:object:root=true

// An AccessRequestConfirmation is one presentation of a confirmation link,
// named after the submission it confirms. The intake creates it (it may
// create nothing else); the controller compares the hash with the
// submission's, then deletes it.
// +kubebuilder:printcolumn:name="AGE",type="date",JSONPath=".metadata.creationTimestamp"
// +kubebuilder:resource:scope=Namespaced,categories={identity,krateo}
// +kubebuilder:metadata:annotations="helm.sh/resource-policy=keep"
type AccessRequestConfirmation struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec AccessRequestConfirmationSpec `json:"spec"`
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
