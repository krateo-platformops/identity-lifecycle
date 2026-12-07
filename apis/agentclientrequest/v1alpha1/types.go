package v1alpha1

import (
	prv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Decisions (spec.decision): the only field a decider changes. Same values as
// an AccessRequest's.
const (
	DecisionPending  = "Pending"
	DecisionApproved = "Approved"
	DecisionRejected = "Rejected"
	// DecisionRevoked: an Approved request, Enabled, is taken back. Final.
	DecisionRevoked = "Revoked"
)

// Phases (status.phase), observed.
const (
	// PhaseObserving: filed; the client's details (name, redirect URIs, scopes)
	// are not read yet. Nobody can decide in this phase: the decider's page has
	// nothing to show, and the chart's policy refuses a decision.
	PhaseObserving = "Observing"
	// PhasePending: the details are read; waiting for a decision.
	PhasePending = "Pending"
	// PhaseEnabled: approved, and the client is enabled.
	PhaseEnabled = "Enabled"
	// PhaseRevoked: the approval was revoked; the client is disabled again and
	// stays so (a CR enabled by hand is put back).
	PhaseRevoked = "Revoked"
	// PhaseRejected: rejected; the client stays disabled.
	PhaseRejected = "Rejected"
	// PhaseClientGone: the client was deleted in the realm; nothing more is done.
	PhaseClientGone = "ClientGone"
)

// MaxClientNameLength caps status.clientName: it is free text chosen by the
// anonymous registrant.
const MaxClientNameLength = 200

// Labels of the KeycloakClientEnablement CRs this controller creates. It
// patches only the CRs that carry them.
const (
	// LabelManagedBy marks a KeycloakClientEnablement as created for a request.
	LabelManagedBy = "identity.krateo.io/agent-client-request"
	// LabelClientID carries nothing the controller trusts; it is for people.
	LabelClientID = "identity.krateo.io/client-id"
)

// Condition types and reasons.
const (
	ReasonObserving             prv1.ConditionReason = "ObservingClient"
	ReasonAwaitingDecision      prv1.ConditionReason = "AwaitingDecision"
	ReasonDecisionNotAttributed prv1.ConditionReason = "DecisionNotAttributed"
	ReasonDecisionStampStale    prv1.ConditionReason = "DecisionStampStale"
	// ReasonDecisionByServiceAccount: the stamp names a ServiceAccount, which
	// never decides (the policy refuses it too; defence in depth).
	ReasonDecisionByServiceAccount prv1.ConditionReason = "DecisionByServiceAccount"
	ReasonEnabling                 prv1.ConditionReason = "Enabling"
	ReasonEnabled                  prv1.ConditionReason = "ClientEnabled"
	ReasonRejected                 prv1.ConditionReason = "Rejected"
	ReasonRevoking                 prv1.ConditionReason = "Revoking"
	ReasonRevoked                  prv1.ConditionReason = "Revoked"
	ReasonClientGone               prv1.ConditionReason = "ClientGone"
	ReasonEnablementFailed         prv1.ConditionReason = "EnablementFailed"
)

// An AgentClientRequestSpec names a client that registered itself. Every
// field but decision is immutable.
type AgentClientRequestSpec struct {
	// ClientID: the client_id Keycloak generated for the registration, which
	// `openclaw mcp login` prints in its authorize URL. It is the identifier a
	// decider recognises the client by; the name is free text.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="clientId is immutable"
	ClientID string `json:"clientId"`

	// RegisteredAt: when the client registered itself (the CLIENT_REGISTER
	// event's time).
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="registeredAt is immutable"
	RegisteredAt metav1.Time `json:"registeredAt"`

	// Decision: the decider's decision, the only field a decider patches. It
	// never goes back to Pending. Revoked is reached only from Approved, and
	// is final.
	// +kubebuilder:validation:Enum=Pending;Approved;Rejected;Revoked
	// +kubebuilder:default:=Pending
	// +kubebuilder:validation:XValidation:rule="self != 'Pending' || oldSelf == 'Pending'",message="a decision cannot be reset to Pending"
	// +kubebuilder:validation:XValidation:rule="self != 'Revoked' || oldSelf == 'Revoked' || oldSelf == 'Approved'",message="only an Approved request can be revoked"
	// +kubebuilder:validation:XValidation:rule="oldSelf != 'Revoked' || self == 'Revoked'",message="a revoked request stays revoked"
	Decision string `json:"decision"`
}

// An AgentClientRequestStatus is the observed state. The client's details are
// copied from the KeycloakClientEnablement CR's status, never read from
// Keycloak directly.
type AgentClientRequestStatus struct {
	prv1.ConditionedStatus `json:",inline"`

	// Phase (Observing, Pending, Enabled, Rejected, Revoked, ClientGone).
	Phase string `json:"phase,omitempty"`

	// ClientName: the client's display name. FREE TEXT chosen by the anonymous
	// registrant (every OpenClaw client says "OpenClaw MCP"): render it as
	// plain text and never as identity. Truncated to 200 characters.
	// +kubebuilder:validation:MaxLength=200
	ClientName string `json:"clientName,omitempty"`

	// RedirectURIs of the client. The realm's agent-dcr profile admits
	// loopback URIs only.
	// +kubebuilder:validation:MaxItems=50
	RedirectURIs []string `json:"redirectUris,omitempty"`

	// DefaultClientScopes of the client.
	// +kubebuilder:validation:MaxItems=50
	DefaultClientScopes []string `json:"defaultClientScopes,omitempty"`

	// OptionalClientScopes of the client.
	// +kubebuilder:validation:MaxItems=50
	OptionalClientScopes []string `json:"optionalClientScopes,omitempty"`

	// DecidedBy: the user who made the decision (the approval, once the
	// request is revoked), copied only from the server-side
	// access.krateo.io/decided-by annotation.
	DecidedBy string `json:"decidedBy,omitempty"`

	// DecidedAt: when the controller first acted on the decision (the
	// approval, once the request is revoked).
	DecidedAt *metav1.Time `json:"decidedAt,omitempty"`

	// RevokedBy: the user who revoked the approval, copied only from the
	// server-side decided-by annotation of the revoking update.
	RevokedBy string `json:"revokedBy,omitempty"`

	// RevokedAt: when the controller first acted on the revoke.
	RevokedAt *metav1.Time `json:"revokedAt,omitempty"`

	// CleanupCandidate: the request is Pending or Rejected and its client
	// registered longer ago than agentClientRequests.cleanupAfter. Every
	// request stands for a registration no administrator touched, so this is
	// the never-enabled set an AgentRegistrationCleanup lists.
	CleanupCandidate bool `json:"cleanupCandidate,omitempty"`
}

// +kubebuilder:object:root=true

// An AgentClientRequest asks a decider to enable one client that registered
// itself (dynamic client registration, anonymous) and starts disabled. The
// controller files one per such client; a decider approves or rejects it. On
// approval the client is enabled through a KeycloakClientEnablement CR; a
// decider can later revoke an Enabled request, which disables it again.
// Deleting a request never changes the client.
// +kubebuilder:printcolumn:name="CLIENT-ID",type="string",JSONPath=".spec.clientId"
// +kubebuilder:printcolumn:name="REGISTERED",type="date",JSONPath=".spec.registeredAt"
// +kubebuilder:printcolumn:name="NAME",type="string",JSONPath=".status.clientName",priority=1
// +kubebuilder:printcolumn:name="DECISION",type="string",JSONPath=".spec.decision"
// +kubebuilder:printcolumn:name="PHASE",type="string",JSONPath=".status.phase"
// +kubebuilder:printcolumn:name="CANDIDATE",type="boolean",JSONPath=".status.cleanupCandidate"
// +kubebuilder:printcolumn:name="AGE",type="date",JSONPath=".metadata.creationTimestamp"
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Namespaced,categories={identity,krateo}
// +kubebuilder:metadata:annotations="helm.sh/resource-policy=keep"
type AgentClientRequest struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   AgentClientRequestSpec   `json:"spec"`
	Status AgentClientRequestStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// AgentClientRequestList contains a list of AgentClientRequest.
type AgentClientRequestList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []AgentClientRequest `json:"items"`
}
