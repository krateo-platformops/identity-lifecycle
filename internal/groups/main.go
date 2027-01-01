package groups

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/plumbing/env"
	"github.com/krateo-platformops/plumbing/jwtutil"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	coordinationv1client "k8s.io/client-go/kubernetes/typed/coordination/v1"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/krateo-platformops/identity-lifecycle/apis"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/krateo-platformops/identity-lifecycle/internal/telemetry"
)

const envPrefix = "IDENTITY_LIFECYCLE_GROUPS_"

// A ProviderFactory builds the provider chosen by the setting; the provider packages register themselves
// through main.go, so that this package does not import them (they import it).
type ProviderFactory func(kc *idp.Keycloak) (Provider, error)

// Main runs the groups service until SIGTERM; it returns the exit code. providers maps the setting's
// value ("keycloak", "scim") to its factory.
func Main(args []string, build string, providers map[string]ProviderFactory) int {
	fs := flag.NewFlagSet("groups", flag.ContinueOnError)
	listen := fs.String("listen", env.String(envPrefix+"LISTEN", ":8091"), "Address to listen on.")
	metricsListen := fs.String("metrics-listen", env.String(envPrefix+"METRICS_LISTEN", ":9091"), "Address of the metrics listener (never routed publicly).")
	prov := fs.String("provider", env.String(envPrefix+"PROVIDER", ""), "Identity provider: keycloak. Empty: the service answers 501 not_configured.")
	prefix := fs.String("prefix", env.String(envPrefix+"PREFIX", ""), "Route prefix, e.g. /identity/v1/groups. Empty: nothing is routed.")
	origin := fs.String("allowed-origin", env.String(envPrefix+"ALLOWED_ORIGIN", ""), "The portal's address; a change must carry exactly it as Origin.")
	protected := fs.String("protected", env.String(envPrefix+"PROTECTED", ""), "Protected groups as a JSON array of paths (each covers what is below it), e.g. [\"/admins\"]. Required when groups are enabled.")
	nameRule := fs.String("name-rule", env.String(envPrefix+"NAME_RULE", ""), "Rule for the last part of a group name; empty: "+DefaultNameRule)
	issuer := fs.String("token-issuer", env.String(envPrefix+"TOKEN_ISSUER", "krateo.io"), "The iss claim of the sign-in service's tokens.")
	audience := fs.String("token-audience", env.String(envPrefix+"TOKEN_AUDIENCE", "krateo-groups"), "This service's audience name: changes accept only tokens made for it.")
	jwks := fs.String("token-jwks-url", env.String(envPrefix+"TOKEN_JWKS_URL", ""), "The sign-in service's JWKS address.")
	acr := fs.String("step-up-acr", env.String(envPrefix+"STEP_UP_ACR", "gold"), "The assurance level the step-up marker asks for.")
	effective := fs.Int("effective-within-seconds", env.Int(envPrefix+"EFFECTIVE_WITHIN_SECONDS", 86400), "How long a change may take to reach a person's token (the sign-in service's token lifetime).")
	readsPM := fs.Int("reads-per-minute", env.Int(envPrefix+"READS_PER_MINUTE", 600), "Reads per minute per person; 0 is unlimited.")
	changesPM := fs.Int("changes-per-minute", env.Int(envPrefix+"CHANGES_PER_MINUTE", 30), "Changes per minute per person; 0 is unlimited.")
	countTimeout := fs.Duration("count-timeout", env.Duration(envPrefix+"COUNT_TIMEOUT", 3*time.Second), "How long a count of people may take before it is left out of the answer.")
	baseURL := fs.String("idp-base-url", env.String(envPrefix+"IDP_BASE_URL", ""), "Keycloak's base URL.")
	realm := fs.String("idp-realm", env.String(envPrefix+"IDP_REALM", ""), "Keycloak's realm.")
	clientID := fs.String("idp-client-id", env.String(envPrefix+"IDP_CLIENT_ID", ""), "The service's client in the realm (roles manage-users and view-identity-providers).")
	secretFile := fs.String("idp-client-secret-file", env.String(envPrefix+"IDP_CLIENT_SECRET_FILE", ""), "File holding the client's secret.")
	caFile := fs.String("idp-ca-file", env.String(envPrefix+"IDP_CA_FILE", ""), "A PEM bundle of a private CA, trusted in addition to the system roots for every call to Keycloak. Empty: the system roots only.")
	kogGroup := fs.String("kog-group", env.String(envPrefix+"KOG_GROUP", "keycloak.ogen.krateo.io"), "API group of keycloak-config-kog's kinds.")
	leasePrefix := fs.String("lease-prefix", env.String(envPrefix+"LEASE_PREFIX", ""), fmt.Sprintf("Start of the names of the %d Leases that let the changes of a group run one after the other (<prefix>-00 and so on); they exist already.", ChangeLeases))
	leaseNamespace := fs.String("lease-namespace", env.String("POD_NAMESPACE", ""), "Namespace of those Leases.")
	refuseDisabled := fs.Bool("refuse-disabled", env.Bool(envPrefix+"REFUSE_DISABLED", false), "Refuse to add a disabled person to a group, and mark disabled people in a list (chart: userLifecycle.providerGroups.enabled).")
	debug := fs.Bool("debug", env.Bool(envPrefix+"DEBUG", false), "Debug logging.")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	level := slog.LevelInfo
	if *debug {
		level = slog.LevelDebug
	}
	logger := slog.New(logging.NewOTelHandler(level, os.Stderr, "Identity Lifecycle Groups"))
	slog.SetDefault(logger)

	names, err := NewNameRule(*nameRule)
	if err != nil {
		logger.Error("Invalid name rule", "error", err.Error())
		return 2
	}
	if *prov == "" || *prefix == "" {
		logger.Info("Groups are not configured: provider or prefix is empty; every route answers 501 not_configured")
		return serve(logger, *listen, *metricsListen, prometheus.NewRegistry(), notConfigured{}, build)
	}
	// An empty list would protect nothing, so groups that are enabled refuse to start without one.
	list, err := parseProtected(*protected)
	if err != nil || len(list) == 0 {
		logger.Error("groups.protected must be a JSON array with at least one group (for example [\"/admins\"]): without it nothing is protected")
		return 2
	}
	prot, err := NewProtected(list)
	if err != nil {
		logger.Error("Invalid protected list", "error", err.Error())
		return 2
	}
	factory, ok := providers[*prov]
	if !ok {
		logger.Error("Unknown provider", "provider", *prov)
		return 2
	}
	if *origin == "" || *jwks == "" || *baseURL == "" || *realm == "" || *clientID == "" || *secretFile == "" || *leasePrefix == "" || *leaseNamespace == "" {
		logger.Error("allowed-origin, token-jwks-url, idp-base-url, idp-realm, idp-client-id, idp-client-secret-file, lease-prefix and lease-namespace are required")
		return 2
	}
	secret, err := os.ReadFile(*secretFile)
	if err != nil || strings.TrimSpace(string(secret)) == "" {
		logger.Error("Cannot read the identity provider's client secret file")
		return 1
	}
	kc := idp.NewKeycloak(idp.KeycloakOpts{BaseURL: *baseURL, Realm: *realm, ClientID: *clientID, ClientSecret: strings.TrimSpace(string(secret)), CAFile: *caFile})
	p, err := factory(kc)
	if err != nil {
		logger.Error("Cannot build the provider", "error", err.Error())
		return 1
	}

	cfg, err := ctrl.GetConfig()
	if err != nil {
		logger.Error("Cannot get the API server config", "error", err.Error())
		return 1
	}
	scheme := clientgoscheme.Scheme
	if err := apis.AddToScheme(scheme); err != nil {
		logger.Error("Cannot build the scheme", "error", err.Error())
		return 1
	}
	kube, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		logger.Error("Cannot create the API client", "error", err.Error())
		return 1
	}

	// A client of its own, without the client's limit of calls per second: a renewal that queues behind the changes that wait
	// for their turn could come too late. How many there are is bounded by changes-per-minute.
	leaseCfg := rest.CopyConfig(cfg)
	leaseCfg.QPS = -1
	leases, err := coordinationv1client.NewForConfig(leaseCfg)
	if err != nil {
		logger.Error("Cannot create the API client of the Leases", "error", err.Error())
		return 1
	}

	reg := prometheus.NewRegistry()
	acks := auditing.NewAcks()
	mp, err := auditing.MeterProvider(reg)
	if err != nil {
		logger.Error("Cannot setup the audit metrics", "error", err.Error())
		return 1
	}
	defer func() { _ = mp.Shutdown(context.Background()) }()
	// The library's export queue, writer class action. It does not wait for room: see AuditQueueSize.
	gaps := &auditing.GapSink{}
	lp, shutdown, err := telemetry.Setup(context.Background(), build, telemetry.WithAcks(acks), telemetry.WithMeterProvider(mp),
		telemetry.WithAuditQueue(audit.WriterAction, gaps.Report, auditQueueBytes, AuditQueueSize), telemetry.WithAuditQueueNoWait())
	if err != nil {
		logger.Error("Cannot setup OTel telemetry", "error", err.Error())
		return 1
	}
	defer func() {
		sctx, cancel := context.WithTimeout(context.Background(), auditShutdownTimeout)
		defer cancel()
		_ = shutdown(sctx)
	}()
	var rec Recorder
	if lp != nil {
		// The service writes under its own scope and writer class (action); the controller's emitter is another one.
		em := auditing.NewActionEmitter(lp, mp)
		gaps.Set(em)
		rec = EmitterRecorder{Em: em, Acks: acks, Flush: lp.ForceFlush, Server: *baseURL}
	} else {
		// Without an audit trail no change is made: the allowed record cannot be handed over.
		logger.Warn("OTEL_ENABLED is off: changes are refused (503) because their audit record cannot be handed over")
	}

	cluster := &Cluster{Client: kube, KOGGroup: *kogGroup, Realm: *realm, Log: logger}
	cluster.Probe(context.Background())

	svc := &Service{
		Settings: Settings{
			Prefix: *prefix, Origin: *origin, ACR: *acr, EffectiveWithinSeconds: *effective,
			ReadsPerMinute: *readsPM, ChangesPerMinute: *changesPM, CountTimeout: *countTimeout,
			RefuseDisabled: *refuseDisabled,
		},
		Provider: p,
		Tokens: JWKSChecker{
			Keys:     jwtutil.NewJWKSKeySource(*jwks),
			Audience: *audience, Issuer: *issuer,
		},
		Auth:      SAR{Client: kube},
		Cluster:   cluster,
		Recorder:  rec,
		Order:     &LeaseOrder{Leases: leases, Namespace: *leaseNamespace, Prefix: *leasePrefix},
		Protected: prot,
		Names:     names,
		Log:       logger,
		Version:   build,
	}
	return serve(logger, *listen, *metricsListen, reg, svc.Handler(), build)
}

const (
	// auditQueueBytes is the library's estimate of the records' size, 512 bytes of framing each: AuditQueueSize records of up to 2 KiB fit.
	auditQueueBytes = 32 << 20
	// drainTimeout is how long an open request may take at a stop: as long as a change.
	drainTimeout = changeTimeout
	// auditShutdownTimeout is what the queue gets after that. Together they are less than the pod's terminationGracePeriodSeconds (140 in the chart).
	auditShutdownTimeout = 15 * time.Second
)

// parseProtected reads the JSON array of protected groups; blank entries are an error, not skipped.
func parseProtected(s string) ([]string, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	var out []string
	if err := json.Unmarshal([]byte(s), &out); err != nil {
		return nil, err
	}
	for _, g := range out {
		if strings.TrimSpace(g) == "" {
			return nil, errors.New("blank protected group")
		}
	}
	return out, nil
}

// notConfigured answers every route 501 not_configured.
type notConfigured struct{}

func (notConfigured) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	refuse(CodeNotConfigured, "groups are not configured on this installation").write(w)
}

func serve(logger *slog.Logger, listen, metricsListen string, reg *prometheus.Registry, h http.Handler, build string) int {
	root := http.NewServeMux()
	root.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	root.Handle("/", h)
	mmux := http.NewServeMux()
	mmux.Handle("GET /metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	ms := &http.Server{Addr: metricsListen, Handler: mmux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if err := ms.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("Metrics listener failed", "error", err.Error())
		}
	}()
	hs := &http.Server{
		Addr: listen, Handler: root,
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 60 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10,
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), drainTimeout)
		defer cancel()
		_ = hs.Shutdown(sctx)
		_ = ms.Shutdown(sctx)
	}()
	logger.Info(fmt.Sprintf("Starting the groups service (%s)", build), "listen", listen)
	if err := hs.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Error("Groups server failed", "error", err.Error())
		return 1
	}
	// ListenAndServe returns as soon as the shutdown begins.
	<-drained
	return 0
}
