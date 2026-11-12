package option

import (
	"time"

	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	"github.com/krateo-platformops/provider-runtime/pkg/controller"
	"go.opentelemetry.io/otel/metric"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/hubspot"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
)

// ControllerOptions extends the provider-runtime controller options with
// the per-reconcile timeout.
type ControllerOptions struct {
	controller.Options

	// Timeout for each reconcile.
	Timeout time.Duration
}

// SetupOptions are passed to every controller Setup function.
type SetupOptions struct {
	Controller ControllerOptions

	// Audit is the canonical OTLP AuditEvent emitter (D19a system of
	// record). It is nil when OTEL_ENABLED is unset; a nil *audit.Emitter is
	// a safe no-op, so controllers may hold it unconditionally.
	Audit *audit.Emitter

	// Excluded counts the writes the AUDIT-7 predicate keeps out of the
	// trail (krateo-platformops/installer#413). A nil counter counts nothing.
	Excluded *auditing.Excluded

	// MeterProvider serves the controllers' own counters (with the audit
	// counters, on :8080/metrics); the global one when nil.
	MeterProvider metric.MeterProvider

	// AccessRequest configures the AccessRequest controller; nil leaves it
	// off (the default: its CRD may not be installed).
	AccessRequest *AccessRequestOptions
}

// AccessRequestOptions configure the AccessRequest controller. The identity
// provider comes from here, never from the request: requests are filed by a
// public intake, so nothing in them may choose where a user is created.
type AccessRequestOptions struct {
	// Namespace is the one namespace AccessRequests are reconciled in.
	Namespace string
	// QuotaName is the ResourceQuota capping the stored requests in it (""
	// when there is none): read to export the cap and Event when it fills.
	QuotaName string

	// Keycloak admin API: base URL, realm, the manage-users client and its
	// secret, the same client the other controllers use.
	KeycloakBaseURL string
	KeycloakRealm   string
	KeycloakClient  string
	// KeycloakSecret is the client secret's Secret key.
	KeycloakSecret commonv1.SecretKeySelector
	// KeycloakInsecure skips TLS verification.
	KeycloakInsecure bool

	// Group every approved user joins (tenants).
	Group string

	// EmailLifespan is how long the set-password link is valid.
	EmailLifespan time.Duration
	// EmailClientID and EmailRedirectURI, when set, are where the link lands
	// once the actions are done.
	EmailClientID    string
	EmailRedirectURI string

	// ClientConfigNamespace holds authn's <username>-clientconfig Secrets.
	ClientConfigNamespace string
	// OIDCIssuer, when set, must be the issuer of the clientconfig claim
	// for a sign-in to count as this user's onboarding.
	OIDCIssuer string

	// HubSpot is nil when the HubSpot copy is off.
	HubSpot *HubSpotOptions
}

// HubSpotOptions configure the HubSpot copy.
type HubSpotOptions struct {
	Config hubspot.Config
	// TokenSecret is the private-app token's Secret key. Its value is read
	// on use, and never logged, recorded or written to a status.
	TokenSecret commonv1.SecretKeySelector
}
