// Package v1alpha1 holds the status records that the AccountInvitation and the AccessRequest
// share. It declares no kind.
//
// +kubebuilder:object:generate=true
package v1alpha1

import metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

// Outcomes of a mail that is not known to have been accepted. Empty: nothing is known, so no
// further mail goes to that account.
const (
	// MailNotSent: the request did not reach the identity provider, or it refused it (4xx):
	// the same account may be mailed again.
	MailNotSent = "NotSent"
	// MailServerError: the identity provider answered with a server error (5xx): the account
	// is replaced before another mail goes out.
	MailServerError = "ServerError"
)

// Values of status.resendEffect: what asking for the mail again does now.
const (
	// ResendEffectReplace: the account is replaced by a new one, which gets the mail.
	ResendEffectReplace = "Replace"
	// ResendEffectNone: nothing is replaced.
	ResendEffectNone = "None"
)

// Values of status.notReplacedCause. Values are added, never renamed.
const (
	CauseLinked        = "Linked"
	CauseRenamed       = "Renamed"
	CauseNotMarked     = "NotMarked"
	CauseDisabled      = "Disabled"
	CauseGone          = "Gone"
	CauseHasLifecycle  = "HasLifecycle"
	CauseNotConfirmed  = "NotConfirmed"
	CauseGroupNotFound = "GroupNotFound"
	// CauseNameUnavailable: authn would not let a new account have the name.
	CauseNameUnavailable = "NameUnavailable"
)

// A MailAttempt is recorded right before the mail for an account is asked for, and removed
// once the identity provider accepted it.
type MailAttempt struct {
	// AccountID: the account the mail is for.
	// +kubebuilder:validation:MaxLength=255
	AccountID string `json:"accountId,omitempty"`

	// At: when the mail was asked for.
	At metav1.Time `json:"at,omitempty"`

	// Outcome (NotSent, ServerError); empty while nothing is known.
	// +kubebuilder:validation:Enum=NotSent;ServerError
	// +kubebuilder:validation:MaxLength=16
	Outcome string `json:"outcome,omitempty"`

	// RetryAt: after a server error, the account is not replaced before this time.
	RetryAt *metav1.Time `json:"retryAt,omitempty"`
}

// A Replacement is the record of an account being replaced by a new one, written before
// anything is changed and removed once the new account's mail is accepted.
type Replacement struct {
	// AccountID: the account that is replaced. Cleared once that account is deleted.
	// +kubebuilder:validation:MaxLength=255
	AccountID string `json:"accountId,omitempty"`

	// StartedAt: when the replacement began.
	StartedAt metav1.Time `json:"startedAt,omitempty"`

	// DisabledAt: when the replaced account was disabled.
	DisabledAt *metav1.Time `json:"disabledAt,omitempty"`

	// Removed: the replaced account is deleted and the new one is being set up.
	Removed bool `json:"removed,omitempty"`
}
