package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"time"

	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"

	"github.com/go-logr/logr"
	"github.com/krateo-platformops/plumbing/env"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"
	"github.com/krateo-platformops/provider-runtime/pkg/ratelimiter"
	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/identity-lifecycle/apis"
	"github.com/krateo-platformops/identity-lifecycle/internal/accountlist"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/accessrequest"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/accountinvitation"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/agentclientrequest"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/option"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/groupmembership"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/userlifecycle"
	"github.com/krateo-platformops/identity-lifecycle/internal/groups"
	groupskc "github.com/krateo-platformops/identity-lifecycle/internal/groups/provider/keycloak"
	"github.com/krateo-platformops/identity-lifecycle/internal/idpevents"
	"github.com/krateo-platformops/identity-lifecycle/internal/intake"
	"github.com/krateo-platformops/identity-lifecycle/internal/people"
	"github.com/krateo-platformops/identity-lifecycle/internal/stopping"
	"github.com/krateo-platformops/identity-lifecycle/internal/telemetry"
	"github.com/krateo-platformops/provider-runtime/pkg/controller"
)

const (
	providerName = "Identity Lifecycle"
	envVarPrefix = "IDENTITY_LIFECYCLE"

	// The audit export queue holds at most this much (the library's estimate of the records' size, 512 bytes of framing each) and this many
	// records. The library's default is 64 MiB, which does not fit the controller's memory limit (128Mi in the chart): a quarter of the limit
	// holds the records the controller writes in minutes of a busy hour, and what does not fit is counted and reported as a gap.
	auditQueueBytes   = 16 << 20
	auditQueueRecords = 20000
	// The three limits of a stop; together they are less than the pod's terminationGracePeriodSeconds (60 in the chart).
	// workEndTimeout is how long the passes that run may take to end by themselves when the stop was asked for.
	workEndTimeout = 30 * time.Second
	// auditShutdownTimeout is the whole time for sending the audit records that wait.
	auditShutdownTimeout = 15 * time.Second
	// recordsEndTimeout is the part of auditShutdownTimeout that work which is ending may take.
	recordsEndTimeout = 5 * time.Second
)

// build is the service.version stamped on spans and audit records. Overridden
// at link time (-ldflags "-X main.build=...", the image's build argument VERSION).
var build = "dev"

func main() {
	// `identity-lifecycle version` prints the program's version and nothing else.
	if len(os.Args) > 1 && os.Args[1] == "version" {
		fmt.Println(build)
		return
	}

	// `identity-lifecycle intake` runs the public access-request intake, its
	// own Deployment with its own least-privilege ServiceAccount.
	if len(os.Args) > 1 && os.Args[1] == "intake" {
		os.Exit(intake.Main(os.Args[2:], build))
	}

	// `identity-lifecycle groups` runs the groups service: the identity provider's own groups,
	// listed and changed live. Its own Deployment, with its own ServiceAccount.
	if len(os.Args) > 1 && os.Args[1] == "groups" {
		os.Exit(groups.Main(os.Args[2:], build, map[string]groups.ProviderFactory{
			"keycloak": func(kc *idp.Keycloak) (groups.Provider, error) { return groupskc.New(kc), nil },
		}))
	}

	// `identity-lifecycle people` runs the people service: the accounts of the identity provider, and ending and
	// restoring a person's access. Its own Deployment, with its own ServiceAccount.
	if len(os.Args) > 1 && os.Args[1] == "people" {
		os.Exit(people.Main(os.Args[2:], build))
	}

	// `identity-lifecycle events` runs the reader of the identity provider's own stored events, which it writes as
	// audit records. Its own Deployment, with its own ServiceAccount.
	if len(os.Args) > 1 && os.Args[1] == "events" {
		os.Exit(idpevents.Main(os.Args[2:], build))
	}

	// `identity-lifecycle account-list` reads the list of blocked and deleted accounts from the object storage and prints it.
	if len(os.Args) > 1 && os.Args[1] == "account-list" {
		os.Exit(accountlist.Main(os.Args[2:]))
	}

	if err := registerEventTypes(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	debug := flag.Bool("debug", env.Bool(fmt.Sprintf("%s_DEBUG", envVarPrefix), false), "Run with debug logging.")
	syncPeriod := flag.Duration("sync", env.Duration(fmt.Sprintf("%s_SYNC_PERIOD", envVarPrefix), time.Hour), "Controller manager sync period such as 300ms, 1.5h, or 2h45m")
	pollInterval := flag.Duration("poll", env.Duration(fmt.Sprintf("%s_POLL_INTERVAL", envVarPrefix), 3*time.Minute), "Poll interval controls how often an individual resource should be checked for drift. This is the de-provisioning SLO window: a deactivated user is fully de-provisioned within this interval.")
	maxReconcileRate := flag.Int("max-reconcile-rate", env.Int(fmt.Sprintf("%s_MAX_RECONCILE_RATE", envVarPrefix), 5), "The number of concurrent reconciles for each controller. This is the maximum number of resources that can be reconciled at the same time.")
	globalReconcileRate := flag.Int("global-reconcile-rate", env.Int(fmt.Sprintf("%s_GLOBAL_RECONCILE_RATE", envVarPrefix), defaultGlobalReconcileRate), "How many passes a second all controllers together may start (a burst of ten times this). It must be clearly above the number of objects of all kinds divided by the poll interval in seconds.")
	leaderElection := flag.Bool("leader-election", env.Bool(fmt.Sprintf("%s_LEADER_ELECTION", envVarPrefix), false), "Use leader election for the controller manager.")
	maxErrorRetryInterval := flag.Duration("max-error-retry-interval", env.Duration(fmt.Sprintf("%s_MAX_ERROR_RETRY_INTERVAL", envVarPrefix), 1*time.Minute), "The maximum interval between retries when an error occurs. This should be less than the half of the poll interval.")
	minErrorRetryInterval := flag.Duration("min-error-retry-interval", env.Duration(fmt.Sprintf("%s_MIN_ERROR_RETRY_INTERVAL", envVarPrefix), 1*time.Second), "The minimum interval between retries when an error occurs. This should be less than max-error-retry-interval.")
	agentRegistrationCleanup := flag.Bool("agent-registration-cleanup", env.Bool(fmt.Sprintf("%s_AGENT_REGISTRATION_CLEANUP", envVarPrefix), false), "Reconcile AgentRegistrationCleanups (its CRD must be installed).")
	fgWarnAfter := flag.Duration("foreground-deletion-warn-after", env.Duration(fmt.Sprintf("%s_FOREGROUND_DELETION_WARN_AFTER", envVarPrefix), 10*time.Minute), "How long a RoleBinding or ClusterRoleBinding of a deactivated user may wait on its dependents (foreground deletion) before one Warning event names it.")
	keycloakCAFile := flag.String("keycloak-ca-file", env.String(fmt.Sprintf("%s_KEYCLOAK_CA_FILE", envVarPrefix), ""), "A PEM bundle of a private CA, trusted in addition to the system roots for every https call to Keycloak (TLS for internal connections); an http:// or insecure address is not affected. Empty: the system roots only.")
	allowedAddresses := flag.String("identity-provider-allowed-addresses", env.String(fmt.Sprintf("%s_IDENTITY_PROVIDER_ALLOWED_ADDRESSES", envVarPrefix), ""), "JSON list of the identity provider addresses (baseURL, realm, secretRef, insecureAllowed) the controllers use for a resource that names one itself. Empty: every resource is used as it is.")
	ownNamespaceSecret := flag.Bool("identity-provider-own-namespace-secret-only", env.Bool(fmt.Sprintf("%s_IDENTITY_PROVIDER_OWN_NAMESPACE_SECRET_ONLY", envVarPrefix), false), "A GroupMembership and an AgentRegistrationCleanup use a client Secret of their own namespace only.")
	timeout := flag.Duration("timeout", env.Duration(fmt.Sprintf("%s_TIMEOUT", envVarPrefix), 4*time.Minute), "The timeout for each reconcile.")

	flag.Parse()

	logLevel := slog.LevelInfo
	if *debug {
		logLevel = slog.LevelDebug
	}

	// One OTel-shaped JSON line per record on stderr (the collector parses it).
	lh := logging.NewOTelHandler(logLevel, os.Stderr, providerName)
	slog.SetDefault(slog.New(lh)) // the audit queue's lines and telemetry's last one

	logrlog := logr.FromSlogHandler(slog.New(lh).Handler())
	log := logging.NewLogrLogger(logrlog)

	log.WithValues("sync-period", syncPeriod.String()).
		WithValues("poll-interval", pollInterval.String()).
		WithValues("max-reconcile-rate", *maxReconcileRate).
		WithValues("global-reconcile-rate", *globalReconcileRate).
		WithValues("leader-election", *leaderElection).
		WithValues("min-error-retry-interval", minErrorRetryInterval.String()).
		WithValues("max-error-retry-interval", maxErrorRetryInterval.String()).
		WithValues("timeout", timeout.String()).
		Info(fmt.Sprintf("Starting %s Controller", providerName))

	cfg, err := ctrl.GetConfig()
	if err != nil {
		log.Error(err, "Cannot get API server rest config, trying in-cluster config")
		os.Exit(1)
	}

	ctrl.SetLogger(logrlog)

	addresses, err := idp.ParseAddressList(*allowedAddresses)
	if err != nil {
		log.Error(err, "Cannot configure the allowed identity provider addresses")
		os.Exit(1)
	}
	if len(addresses) > 0 {
		log.Info("Only the listed identity provider addresses are used", "entries", len(addresses))
	}

	arOpts, err := accessrequest.OptionsFromEnv()
	if err != nil {
		log.Error(err, "Cannot configure the AccessRequest controller")
		os.Exit(1)
	}
	gmOpts := groupmembership.OptionsFromEnv()
	ulOpts, err := userlifecycle.OptionsFromEnv()
	if err != nil {
		log.Error(err, "Cannot configure the UserLifecycle controller")
		os.Exit(1)
	}
	acrOpts, err := agentclientrequest.OptionsFromEnv(arOpts)
	if err != nil {
		log.Error(err, "Cannot configure the AgentClientRequest controller")
		os.Exit(1)
	}
	aiOpts, err := accountinvitation.OptionsFromEnv(arOpts)
	if err != nil {
		log.Error(err, "Cannot configure the AccountInvitation controller")
		os.Exit(1)
	}
	mopts, err := managerOptions(arOpts, acrOpts, gmOpts.Enabled, *syncPeriod, *leaderElection)
	if err != nil {
		log.Error(err, "Cannot build the manager options")
		os.Exit(1)
	}
	if aiOpts != nil {
		for k, v := range accountinvitation.CacheByObject(arOpts.Namespace) {
			mopts.Cache.ByObject[k] = v
		}
		log.Info("AccountInvitation controller enabled", "namespace", arOpts.Namespace, "allowedGroups", len(aiOpts.AllowedGroups))
	}
	if arOpts != nil {
		log.Info("AccessRequest controller enabled", "namespace", arOpts.Namespace, "group", arOpts.Group, "crm", arOpts.CRM != nil)
	}

	base, err := ctrl.NewManager(cfg, mopts)
	if err != nil {
		log.Error(err, "Cannot create controller manager")
		os.Exit(1)
	}
	mgr := stopping.Track(base)

	if *globalReconcileRate < 1 {
		log.Error(fmt.Errorf("global reconcile rate %d", *globalReconcileRate), "The global reconcile rate must be at least 1")
		os.Exit(1)
	}
	o := controllerOptions(log, *maxReconcileRate, *globalReconcileRate, *pollInterval, *minErrorRetryInterval, *maxErrorRetryInterval)

	// OTel telemetry (D19a): trace pipeline + Logs SDK for the canonical OTLP
	// AuditEvent plane. Default-off — a no-op unless OTEL_ENABLED is set — so
	// the off-path stays byte-identical. The audit emitter is nil when
	// disabled; a nil *audit.Emitter is a safe no-op at every call site.
	telemetryCtx := context.Background()
	acks := auditing.NewAcks()
	// The audit counters (excluded writes, incomplete records, unattached
	// recorded markers, records the export queue could not send) are served
	// with the controller metrics on :8080.
	mp, err := auditing.MeterProvider(metrics.Registry)
	if err != nil {
		log.Error(err, "Cannot setup the audit metrics")
		os.Exit(1)
	}

	// The audit records go through the library's export queue (writer class controller): what the receiver does not take is kept and
	// repeated, and what is lost is counted and written as an audit.gap record by this controller's own Emitter (set below).
	gaps := &auditing.GapSink{}
	lp, shutdown, err := telemetry.Setup(telemetryCtx, build, telemetry.WithAcks(acks), telemetry.WithMeterProvider(mp),
		telemetry.WithAuditQueue(audit.WriterController, gaps.Report, auditQueueBytes, auditQueueRecords))
	if err != nil {
		log.Error(err, "Cannot setup OTel telemetry")
		os.Exit(1)
	}

	excluded, err := auditing.NewExcluded(mp)
	if err != nil {
		log.Error(err, "Cannot setup the audit metrics")
		os.Exit(1)
	}

	// Schema v1, writer class controller: every record names this
	// controller's ServiceAccount (downward API) as its actor.
	var auditEmitter *audit.Emitter
	var auditAcks *auditing.Acks
	var auditFlush func(context.Context) error
	if lp != nil {
		actor := audit.ControllerActor()
		if actor == "" {
			log.Info("Audit actor unknown: " + audit.EnvPodNamespace + " or " + audit.EnvPodServiceAccount +
				" is unset or not a Kubernetes name, so every audit record is marked krateo.audit.incomplete=actor")
		}
		auditEmitter = auditing.NewProviderEmitter(lp, actor, mp)
		gaps.Set(auditEmitter)
		auditAcks, auditFlush = acks, lp.ForceFlush
		log.Info("OTel audit plane enabled", "service", telemetry.ServiceName)
	}

	idp.SetDefaultCAFile(*keycloakCAFile)
	if *keycloakCAFile != "" {
		log.Info("Calls to Keycloak trust the CA bundle in addition to the system roots (the file is read again at every call)")
	}

	if err := controllers.Setup(mgr, option.SetupOptions{
		Controller: option.ControllerOptions{
			Options: o,
			Timeout: *timeout,

			ForegroundDeletionWarnAfter: *fgWarnAfter,
		},
		Audit:              auditEmitter,
		AuditAcks:          auditAcks,
		AuditFlush:         auditFlush,
		Excluded:           excluded,
		AccessRequest:      arOpts,
		AccountInvitation:  aiOpts,
		AgentClientRequest: acrOpts,
		GroupMembership:    gmOpts,
		UserLifecycle:      ulOpts,
		MeterProvider:      mp,

		IdentityProviderAddresses: addresses,
		OwnNamespaceSecretOnly:    *ownNamespaceSecret,

		AgentRegistrationCleanup: *agentRegistrationCleanup,
	}); err != nil {
		log.Error(err, "Cannot setup controllers")
		os.Exit(1)
	}
	code := 0
	if err := mgr.Start(ctrl.SetupSignalHandler()); err != nil {
		log.Error(err, "The controller manager has stopped with an error")
		code = 1
	}
	stop(mgr.Wait, shutdown)
	_ = mp.Shutdown(context.Background())
	os.Exit(code)
}

// stop waits for the work that is ending, then closes the telemetry, which sends the audit records that wait.
func stop(ended func(context.Context) bool, shutdown telemetry.ShutdownFunc) {
	ctx, cancel := context.WithTimeout(context.Background(), auditShutdownTimeout)
	defer cancel()
	ectx, ecancel := context.WithTimeout(ctx, recordsEndTimeout)
	defer ecancel()
	ended(ectx)
	_ = shutdown(ctx)
}

// managerOptions are the controller manager's options. The scheme is
// complete in them: the cache resolves its by-object options (the
// AccessRequest namespace) when the manager is created, so a type added to
// the scheme only afterwards makes the manager fail at startup.
// registerEventTypes adds this project's types to client-go's global scheme.
// plumbing's event recorder resolves an Event's involved object through that
// scheme, so without them an object read with an empty TypeMeta (a typed
// client's answer) gets no Event: live, every AccessRequestSubmission Event
// read "no kind is registered".
func registerEventTypes() error {
	if err := apis.AddToScheme(clientgoscheme.Scheme); err != nil {
		return fmt.Errorf("cannot register the API types for Events: %w", err)
	}
	return nil
}

// defaultGlobalReconcileRate: 30 passes a second are the polls of 5400 objects every three minutes; at 1800 objects the polls
// take a third of it, and the rest is left for changes.
const defaultGlobalReconcileRate = 30

// controllerOptions are the options of the controllers. The limit that every pass goes through is a total rate; the wait after an
// error is each controller's queue, per object.
func controllerOptions(log logging.Logger, concurrent, globalRate int, poll, minRetry, maxRetry time.Duration) controller.Options {
	return controller.Options{
		Logger:                  log,
		MaxConcurrentReconciles: concurrent,
		PollInterval:            poll,
		GlobalRateLimiter:       ratelimiter.NewGlobal(globalRate),
		MinErrorRetryInterval:   minRetry,
		MaxErrorRetryInterval:   maxRetry,
	}
}

func managerOptions(arOpts *option.AccessRequestOptions, acrOpts *option.AgentClientRequestOptions, gmEnabled bool, syncPeriod time.Duration, leaderElection bool) (ctrl.Options, error) {
	scheme, err := apis.NewScheme()
	if err != nil {
		return ctrl.Options{}, err
	}
	cacheOpts := cache.Options{SyncPeriod: &syncPeriod}
	if arOpts != nil {
		// AccessRequests are watched in their one namespace only: a request
		// anywhere else is never acted on, and the controller needs no
		// cluster-wide right on them.
		cacheOpts.ByObject = accessrequest.CacheByObject(arOpts.Namespace)
		if !gmEnabled {
			// The AccessRequest controller watches the GroupMemberships its requests made. With
			// the GroupMembership controller on, those are watched cluster-wide anyway (it
			// reconciles every namespace); without it, only the requests' namespace is cached.
			for k, v := range accessrequest.MembershipCacheByObject(arOpts.Namespace) {
				cacheOpts.ByObject[k] = v
			}
		}
	}
	if acrOpts != nil {
		// Requests and their KeycloakClientEnablement CRs: that namespace only.
		if cacheOpts.ByObject == nil {
			cacheOpts.ByObject = map[client.Object]cache.ByObject{}
		}
		for k, v := range agentclientrequest.CacheByObject(acrOpts.Namespace) {
			cacheOpts.ByObject[k] = v
		}
	}
	graceful := workEndTimeout
	return ctrl.Options{
		Scheme:                  scheme,
		GracefulShutdownTimeout: &graceful,
		LeaderElection:          leaderElection,
		LeaderElectionID:        "leader-election-identity-lifecycle-controller",
		Cache:                   cacheOpts,
		// Secrets are read directly from the API server, never through the informer
		// cache: a cached Get would start a cluster-wide Secret watch. The only Secret
		// read is the identity-provider client secret, so the controller needs nothing
		// beyond `get` on that Secret (chart: identityProvider.secretRefs, a Role with
		// resourceNames; or the broad identityProvider.secretNamespaces).
		Client: client.Options{
			Cache: &client.CacheOptions{
				DisableFor: []client.Object{&corev1.Secret{}},
			},
		},
		Metrics: metricsserver.Options{
			BindAddress: ":8080",
		},
	}, nil
}
