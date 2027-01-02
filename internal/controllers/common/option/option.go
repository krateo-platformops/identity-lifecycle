package option

import (
	"context"
	"time"

	"github.com/krateo-platformops/provider-runtime/pkg/controller"
	"go.opentelemetry.io/otel/metric"

	"github.com/krateo-platformops/identity-lifecycle/internal/accountlist"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/mail"
	"github.com/krateo-platformops/identity-lifecycle/internal/consent"
	"github.com/krateo-platformops/identity-lifecycle/internal/naming"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
)

// ControllerOptions extends the provider-runtime controller options with
// the per-reconcile timeout.
type ControllerOptions struct {
	controller.Options

	// Timeout for each reconcile.
	Timeout time.Duration

	// ForegroundDeletionWarnAfter is how long a RoleBinding or
	// ClusterRoleBinding of a deactivated user may stay in foreground deletion
	// (waiting on the objects it owns) before the UserLifecycle controller
	// emits one Warning event naming it. Zero or negative: the default, 10m.
	ForegroundDeletionWarnAfter time.Duration
}

// SetupOptions are passed to every controller Setup function.
type SetupOptions struct {
	// IdentityProviderAddresses: the identity provider addresses the controllers use for a resource that names one itself. Empty:
	// every resource is used as it is.
	IdentityProviderAddresses idp.AddressList
	// OwnNamespaceSecretOnly: a GroupMembership and an AgentRegistrationCleanup use a client Secret of their own namespace only.
	OwnNamespaceSecretOnly bool
	Controller             ControllerOptions

	// Audit is the canonical OTLP AuditEvent emitter (D19a system of
	// record). It is nil when OTEL_ENABLED is unset; a nil *audit.Emitter is
	// a safe no-op, so controllers may hold it unconditionally.
	Audit *audit.Emitter

	// AuditAcks learns which audit records the OTLP endpoint accepted, and
	// AuditFlush exports the batch at once. Together they let a controller
	// CONFIRM a record before it acts on it (the AccessRequest retention).
	// Both are nil when the audit plane is off: nothing can then be confirmed.
	AuditAcks  *auditing.Acks
	AuditFlush func(context.Context) error

	// Excluded counts the writes the AUDIT-7 predicate keeps out of the
	// trail (krateo-platformops/installer#413). A nil counter counts nothing.
	Excluded *auditing.Excluded

	// MeterProvider serves the controllers' own counters (with the audit
	// counters, on :8080/metrics); the global one when nil.
	MeterProvider metric.MeterProvider

	// AccessRequest configures the AccessRequest controller; nil leaves it
	// off (the default: its CRD may not be installed).
	AccessRequest *AccessRequestOptions

	// AccountInvitation configures the AccountInvitation controller; nil leaves it off
	// (the default). It uses AccessRequest's namespace, Keycloak client, authn and mail
	// settings, so it needs AccessRequest.
	AccountInvitation *AccountInvitationOptions

	// AgentRegistrationCleanup turns the AgentRegistrationCleanup controller
	// on; off by default (its CRD may not be installed).
	AgentRegistrationCleanup bool

	// AgentClientRequest configures the AgentClientRequest controller; nil
	// leaves it off (the default: its CRD and KeycloakClientEnablement may not
	// be installed). It reads the realm with AccessRequest's Keycloak client.
	AgentClientRequest *AgentClientRequestOptions

	// GroupMembership configures the GroupMembership controller; nil leaves it
	// off (it is not configured: the controller logs why and reconciles
	// nothing).
	GroupMembership *GroupMembershipOptions

	// UserLifecycle configures how a Deactivated person's access is ended; nil leaves everything at what it always did (labelled
	// search, shared bindings deleted, no mark).
	UserLifecycle *UserLifecycleOptions
}

// Searches of a person's bindings, and what is done with a binding that names others too.
const (
	// SearchLabelled: RoleBindings that carry the user label, cluster-wide, and every RoleBinding of the target namespaces.
	SearchLabelled = "labelled"
	// SearchEverywhere: every RoleBinding and ClusterRoleBinding in the cluster, matched by subject and by label.
	SearchEverywhere = "everywhere"

	// SharedDelete: a binding that names others too is deleted whole (the behaviour before the setting existed).
	SharedDelete = "delete"
	// SharedReport: such a binding is never touched, only named; an administrator takes the person out of it.
	SharedReport = "report"

	// AccountMadeAgainReport: an account made again under the username of a Deactivated person is named, and not touched.
	AccountMadeAgainReport = "report"
	// AccountMadeAgainDeactivate: such an account is deactivated too.
	AccountMadeAgainDeactivate = "deactivate"
)

// UserLifecycleOptions configure the end of a person's access (the UserLifecycle controller).
type UserLifecycleOptions struct {
	// AccessMark: the person's namespaces carry a label before anything is deleted, so that the policies that make bindings do not
	// make them again. Off by default.
	AccessMark AccessMarkOptions

	// Search is SearchLabelled (the default) or SearchEverywhere.
	Search string

	// SharedBindings is SharedDelete (the default) or SharedReport.
	SharedBindings string

	// AccountMadeAgain is AccountMadeAgainReport (the default) or AccountMadeAgainDeactivate.
	AccountMadeAgain string

	// SessionLifetimeSeconds: how long a session that is open can last; 0 = unknown, nothing is written to the status.
	SessionLifetimeSeconds int64

	// SessionEndMarginSeconds: added to SessionLifetimeSeconds for a sign-in that was in progress at the disabling and for clock differences.
	// It alone never produces a time.
	SessionEndMarginSeconds int64

	// SecondLook: how long after the last deletion the bindings are searched again; zero is the default, ten seconds.
	SecondLook time.Duration

	// AccountDeletion: the account is deleted that long after access ended. Off (zero) by default.
	AccountDeletion AccountDeletionOptions

	// ProviderGroups: a Deactivated person is also taken out of the groups they are a direct member of at the identity provider.
	// Off by default.
	ProviderGroups ProviderGroupsOptions

	// PlatformUsername: what becomes of the person's usernames at authn. Off by default.
	PlatformUsername PlatformUsernameOptions

	// AccountList: where the list of blocked and deleted accounts is kept. Off by default.
	AccountList accountlist.Config

	// MembershipOwnerLabel: a GroupMembership with this label is taken away by what it belongs to: it is waited for and named, never
	// deleted. Empty: every GroupMembership of the person is deleted.
	MembershipOwnerLabel string

	// Authn: which authn is asked whose a username on the platform is, where AccessRequest is nil (with it, its Authn is
	// used). An empty URL: none, and grants are looked for under spec.username only. UsernameReserve is not used.
	Authn AuthnOptions
}

// PlatformUsernameOptions: userLifecycle.platformUsername.
type PlatformUsernameOptions struct {
	// Block: the usernames of a Deactivated person are blocked at authn, and the block is lifted when the person is Active again.
	Block bool
	// Retire: once the account is deleted authn keeps only the username, and what names the account here is deleted. Needs Block,
	// AccountDeletion, MembershipOwnerLabel and NamespaceAccountAnnotation.
	Retire bool
	// RetireNamed: a UserLifecycle that names an account that is gone (spec.deletedAccountID) is acted on. The chart sets it with Retire and with
	// userLifecycle.accountDeletion.requestPolicy, which limits who writes that field. Without Retire it changes nothing.
	RetireNamed bool
	// NamespaceAccountAnnotation: the annotation in which a namespace carries the id of its owner's account. While one has the id of the
	// deleted account, what names the account is not deleted.
	NamespaceAccountAnnotation string
}

// AccountDeletionOptions: userLifecycle.accountDeletion.
type AccountDeletionOptions struct {
	// AfterAccessEnded: how long after GrantsRemoved became True the disabled account is deleted; zero = never.
	AfterAccessEnded time.Duration
	// AfterRequested: how long after a request (spec.accountDeletionRequested) was first seen on a person whose access has ended the account
	// is deleted; zero = a request changes nothing. The earlier of the two dates counts.
	AfterRequested time.Duration
	// Hold: nothing is deleted earlier than this after its date was first shown in the status; zero is 24 hours. Only the end-to-end test
	// sets it shorter, directly on the controller.
	Hold time.Duration
	// DeclaredUsers: the kind whose objects declare accounts (the object that makes the account again when it is gone). APIVersion
	// "group/version" and Resource (plural) of it; both are required with either period.
	DeclaredUsers DeclaredUsersOptions
}

// On: accounts are deleted, after the period or on request.
func (o AccountDeletionOptions) On() bool { return o.AfterAccessEnded > 0 || o.AfterRequested > 0 }

// DeclaredUsersOptions names the kind of the objects that declare an account at the identity provider.
type DeclaredUsersOptions struct {
	APIVersion string
	Resource   string
}

// ProviderGroupsOptions: taking a Deactivated person out of their groups at the identity provider.
type ProviderGroupsOptions struct {
	Enabled bool
	// Keep: full group paths the step never takes anybody out of; each covers what is below it.
	Keep []string
	// RemovedKept: how long an entry of status.removedGroups is kept; zero is 720h. It applies whether or not Enabled is set.
	RemovedKept time.Duration
	// KOGGroup and KOGKind: the membership kind of keycloak-config-kog. A membership an object of this kind (or a GroupMembership)
	// still declares is not taken away: the object would put the person back.
	KOGGroup string
	KOGKind  string
}

// AccessMarkOptions: the label put on the namespaces of a Deactivated person.
type AccessMarkOptions struct {
	Enabled bool
	// NamespaceSelector (labels) says which namespaces belong to people at all; the person's own are among them.
	NamespaceSelector map[string]string
	// OwnerAnnotation is the namespace annotation whose value is the exact platform username of the owner. It alone decides whose a
	// namespace is.
	OwnerAnnotation string
	// Label and Value are the mark itself.
	Label string
	Value string
	// PolicyName is the name of the ValidatingAdmissionPolicy that limits the controller's writes to namespaces. Before a mark is set the
	// controller proves that a policy of this name is in force, by a dry run of a write it must refuse.
	PolicyName string
	// TriggerAnnotation is the namespace annotation the controller changes when a binding came back, so that the policies look again.
	TriggerAnnotation string
}

// AccountInvitationOptions configure the AccountInvitation controller.
type AccountInvitationOptions struct {
	// AllowedGroups a person may be invited into, as full paths; each covers those below.
	AllowedGroups []string
	// ProtectedGroups nobody is invited into, the administrators' groups included: a path
	// with a slash in front, or a name that protects every path it is part of.
	ProtectedGroups []string
	// RetentionAfter: how long after its creation an invitation is deleted, or later, once its mailed link is used or has expired;
	// zero = never. An account with any sign of use stays; one nobody used goes too.
	RetentionAfter time.Duration
}

// GroupMembershipOptions configure the GroupMembership controller: it creates
// one KeycloakUserGroupMembership (keycloak-config-kog >= 0.23.0) per
// GroupMembership and derives its status from that object's.
type GroupMembershipOptions struct {
	// Enabled: the chart turns the controller on (groupMemberships.enabled). Enabled without a
	// configurationRef is a startup error, never a silent stop.
	Enabled bool
	// KOGConfigurationName and KOGConfigurationNamespace: the
	// KeycloakUserGroupMembershipConfiguration (bearer token of a realm admin)
	// the created objects name in spec.configurationRef. Required.
	KOGConfigurationName      string
	KOGConfigurationNamespace string

	// KOGGroup, KOGVersion and KOGKind: the kind the keycloak KOG serves for a
	// membership (its resourceGroup, the version of its generated CRD and
	// restDefinitions.usergroupmembership.kind). Defaults: keycloak.ogen.krateo.io,
	// v1, KeycloakUserGroupMembership.
	KOGGroup   string
	KOGVersion string
	KOGKind    string
}

// AgentClientRequestOptions configure the AgentClientRequest controller.
type AgentClientRequestOptions struct {
	// Namespace is the one namespace requests and their KeycloakClientEnablement
	// CRs live in: AccessRequest's.
	Namespace string

	// Keycloak admin API, read-only (realm-management view-events): the
	// AccessRequest client's settings, taken from AccessRequestOptions.
	KeycloakBaseURL    string
	KeycloakRealm      string
	KeycloakClient     string
	KeycloakSecretFile string
	KeycloakInsecure   bool

	// Interval is how often the realm's events are read to file requests.
	Interval time.Duration
	// CleanupAfter is the age past which a Pending or Rejected request is a
	// cleanup candidate.
	CleanupAfter time.Duration

	// KOG: the KeycloakClientEnablement CRs created for requests.
	KOGRealm                  string
	KOGConfigurationName      string
	KOGConfigurationNamespace string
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
	// KeycloakIssuer is the realm's issuer exactly as in its ID tokens (the
	// discovery document's issuer): with status.keycloakUserId it is the
	// claimant asked of authn, so Onboarded means THIS user signed in.
	KeycloakIssuer string
	// KeycloakSecretFile is the client secret, mounted from its Secret: the
	// controller reads no Secret through the API.
	KeycloakSecretFile string
	// KeycloakInsecure skips TLS verification.
	KeycloakInsecure bool

	// Group every approved user joins (tenants).
	Group string

	// EmailLifespan is how long the set-password link is valid.
	EmailLifespan time.Duration
	// EmailActions are the required actions the set-password email asks for, in this order: the
	// CHECKED list, the default (VERIFY_EMAIL, UPDATE_PASSWORD) already filled in by OptionsFromEnv, which refuses an
	// invalid one (see provisioning.MailActions). The invitation mail reads the same field.
	EmailActions []string
	// EmailClientID and EmailRedirectURI, when set, are where the link lands
	// once the actions are done.
	EmailClientID    string
	EmailRedirectURI string

	// Authn is authn's internal username check: whether a name is taken
	// (claimed, held, provisioned, bound, reserved) is authn's verdict.
	Authn AuthnOptions
	// RefusedNames are the lists of names no new account may have (chart: usernames.*), for
	// requests and invitations. Empty (the default): none.
	RefusedNames naming.Refused

	// Confirmation configures the email confirmation of a submission.
	Confirmation ConfirmationOptions

	// CRM is the CRM the requests are copied into; nil when the CRM copy is off (the default), and
	// then no CRM write is ever sent and no status.crm is ever written.
	CRM crm.Provider

	// Consent is the catalog of consent texts (accessRequest.consent); nil when consent versions are
	// off. The CRM copy takes the texts of a request's consent records from it.
	Consent *consent.Catalog

	// PriorTrial is nil when the prior-trial check is off (no trial-reaper).
	PriorTrial *PriorTrialOptions

	// ConflictRetry bounds the re-checks of a Conflict.
	ConflictRetry ConflictRetryOptions

	// RetentionAfterDecision is how long after its decision a request is kept
	// before it is deleted, once the decision's audit record is confirmed. Zero
	// (the default) is off: nothing is deleted.
	RetentionAfterDecision time.Duration

	// SubscriberLookEvery is how often a contact kept for the newsletter after a refusal is read (a contact is watched until its owner
	// unsubscribes); 0 is the default of a day.
	SubscriberLookEvery time.Duration
	// RetentionUndecidedAfter is how long after it was made a request that nobody decided expires: it is then treated as a rejected one
	// (record, CRM cleanup, deletion). Zero (the default) is off.
	RetentionUndecidedAfter time.Duration
}

// ConflictRetryOptions bound the re-checks of a Conflict: delays double from
// BackoffBase up to BackoffMax, with jitter, for at most MaxAttempts checks.
type ConflictRetryOptions struct {
	BackoffBase time.Duration
	BackoffMax  time.Duration
	MaxAttempts int64
}

// PriorTrialOptions name the two ConfigMaps of the trial-reaper that an
// approval reads and, on the administrator's choice, patches: the ledger of
// expired trials (key = username, value = RFC 3339 time) and the tenant plans
// (key = tenant namespace, value = plan).
type PriorTrialOptions struct {
	Namespace  string
	LedgerName string
	PlansName  string
}

// AuthnOptions configure the client of authn's username check.
type AuthnOptions struct {
	// URL is authn's internal base URL.
	URL string
	// TokenFile is the projected ServiceAccount token, audience authn.
	TokenFile string
	// CAFile, when set, is the CA bundle trusted for an https URL (authn's internal TLS).
	CAFile string
	// UsernameReserve: names are reserved for an account before its first sign-in (authn >= 0.82.0, whose check
	// says signedIn). Off by default: a request then goes as before and nothing is reserved.
	UsernameReserve bool
}

// ConfirmationOptions configure the confirmation email.
type ConfirmationOptions struct {
	// LinkBaseURL is the requester's confirmation page.
	LinkBaseURL string
	TTL         time.Duration
	// MaxNameChecks is how many username checks one link may spend.
	MaxNameChecks int32
	// MaxFinalSubmits is how many final submits one link may spend.
	MaxFinalSubmits int32
	// ResultTTL is how long an answered, unread confirmation is kept.
	ResultTTL time.Duration
	// MaxResends is how many times one request's confirmation email may be
	// re-sent; ResendInterval the least time between two.
	MaxResends int
	// ResendDisabled retracts the resend: tickets are dropped unacted on.
	ResendDisabled bool
	ResendInterval time.Duration
	// RepeatNoticeDisabled turns off the email to an address that already has
	// a request (on by default); RepeatNoticeWindow is the minimum time
	// between two such emails to one address.
	RepeatNoticeDisabled bool
	RepeatNoticeWindow   time.Duration
	// RepeatNoticeSignInURL, when set, is the sign-in link of the notice, used
	// verbatim; empty derives the portal origin from LinkBaseURL.
	RepeatNoticeSignInURL string
	Mail                  mail.Config
}
