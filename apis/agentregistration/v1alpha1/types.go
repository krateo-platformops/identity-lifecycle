package v1alpha1

import (
	prv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	"github.com/krateo-platformops/provider-runtime/pkg/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
)

// ModeReport lists the never-enabled registrations and changes nothing.
const ModeReport = "Report"

// MaxCandidates is how many candidates a status lists; status.candidateCount
// counts all of them.
const MaxCandidates = 100

// ReasonEventsNotRecorded is the Ready condition's reason when the realm does
// not record the events the rule reads: nothing can be told, so nothing is
// listed.
const ReasonEventsNotRecorded prv1.ConditionReason = "EventsNotRecorded"

// An AgentRegistrationCleanupSpec defines which self-registered clients of a
// Keycloak realm count as never enabled, and what to do about them.
type AgentRegistrationCleanupSpec struct {
	// Mode: what is done about the clients found. Only `Report` exists: they
	// are listed in the status and in the log, and nothing is deleted.
	// +kubebuilder:validation:Enum=Report
	// +kubebuilder:default:=Report
	// +optional
	Mode string `json:"mode,omitempty"`

	// After: how long after its registration a client that no administrator
	// touched is listed. The realm must keep its user events longer than this.
	// +kubebuilder:default:="168h"
	// +kubebuilder:validation:XValidation:rule="duration(self) >= duration('24h')",message="after must be at least 24h"
	// +optional
	After metav1.Duration `json:"after,omitempty"`

	// Interval: how often the realm is checked.
	// +kubebuilder:default:="1h"
	// +kubebuilder:validation:XValidation:rule="duration(self) >= duration('5m')",message="interval must be at least 5m"
	// +optional
	Interval metav1.Duration `json:"interval,omitempty"`

	// IdentityProvider: connection and credentials of the identity-provider
	// admin API, the same shape as UserLifecycle spec.identityProvider. The
	// client needs realm-management `view-events` ONLY: the rule reads events,
	// never clients (`view-clients` would expose every client secret).
	IdentityProvider userlifecyclev1alpha1.IdentityProviderHook `json:"identityProvider"`
}

// A Candidate is a self-registered client that no administrator enabled,
// changed or deleted.
type Candidate struct {
	// ClientID: the client's id in the realm.
	ClientID string `json:"clientId"`

	// RegisteredAt: when the client registered itself.
	RegisteredAt metav1.Time `json:"registeredAt"`
}

// An AgentRegistrationCleanupStatus lists the last check's findings.
type AgentRegistrationCleanupStatus struct {
	prv1.ConditionedStatus `json:",inline"`

	// LastCheckTime: when the realm was last checked.
	// +optional
	LastCheckTime *metav1.Time `json:"lastCheckTime,omitempty"`

	// ObservedGeneration: the generation the last check answered for.
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// CandidateCount: how many never-enabled registrations were found.
	CandidateCount *int32 `json:"candidateCount,omitempty"`

	// Candidates: the never-enabled registrations, oldest first, at most 100.
	// +kubebuilder:validation:MaxItems=100
	// +optional
	Candidates []Candidate `json:"candidates,omitempty"`
}

// +kubebuilder:object:root=true

// An AgentRegistrationCleanup lists the clients that registered themselves in
// a Keycloak realm (dynamic client registration) and that no administrator
// enabled within spec.after. It deletes nothing.
//
// A client is listed when ALL of these hold: its CLIENT_REGISTER event is
// older than spec.after and was recorded without a user (an anonymous
// registration); the realm records no CLIENT_DELETE event for it; and the
// realm records no admin event on it or beneath it. A registered client starts
// disabled and cannot enable itself, so a client no administrator touched is
// still disabled. One an administrator enabled, even if they disabled it
// again later, is never listed.
// +kubebuilder:printcolumn:name="MODE",type="string",JSONPath=".spec.mode"
// +kubebuilder:printcolumn:name="CANDIDATES",type="integer",JSONPath=".status.candidateCount"
// +kubebuilder:printcolumn:name="CHECKED",type="date",JSONPath=".status.lastCheckTime"
// +kubebuilder:printcolumn:name="READY",type="string",JSONPath=".status.conditions[?(@.type=='Ready')].status"
// +kubebuilder:printcolumn:name="SYNCED",type="string",JSONPath=".status.conditions[?(@.type=='Synced')].status"
// +kubebuilder:printcolumn:name="AGE",type="date",JSONPath=".metadata.creationTimestamp"
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Namespaced,categories={identity,krateo}
// +kubebuilder:metadata:annotations="helm.sh/resource-policy=keep"
type AgentRegistrationCleanup struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   AgentRegistrationCleanupSpec   `json:"spec"`
	Status AgentRegistrationCleanupStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// AgentRegistrationCleanupList contains a list of AgentRegistrationCleanup.
type AgentRegistrationCleanupList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []AgentRegistrationCleanup `json:"items"`
}

// GetCondition of this AgentRegistrationCleanup.
func (mg *AgentRegistrationCleanup) GetCondition(ct prv1.ConditionType) prv1.Condition {
	return mg.Status.GetCondition(ct)
}

// SetConditions of this AgentRegistrationCleanup.
func (mg *AgentRegistrationCleanup) SetConditions(c ...prv1.Condition) {
	mg.Status.SetConditions(c...)
}

// GetItems of this AgentRegistrationCleanupList.
func (l *AgentRegistrationCleanupList) GetItems() []resource.Managed {
	items := make([]resource.Managed, len(l.Items))
	for i := range l.Items {
		items[i] = &l.Items[i]
	}
	return items
}
