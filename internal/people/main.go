package people

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/plumbing/env"
	"github.com/krateo-platformops/plumbing/jwtutil"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"
	"github.com/prometheus/client_golang/prometheus"
	authorizationv1 "k8s.io/api/authorization/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/krateo-platformops/identity-lifecycle/apis"
	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/authn"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/krateo-platformops/identity-lifecycle/internal/people/provider/keycloak"
	"github.com/krateo-platformops/identity-lifecycle/internal/people/record"
	"github.com/krateo-platformops/identity-lifecycle/internal/serve"
	"github.com/krateo-platformops/identity-lifecycle/internal/telemetry"
)

const envPrefix = "IDENTITY_LIFECYCLE_PEOPLE_"

const (
	// The audit queue: a change writes two records, so this is room for hours without a receiver.
	auditQueueBytes   = 8 << 20
	auditQueueRecords = 4000
	// drainTimeout is how long an open request may take at a stop: a change has 45 s, its result resultTimeout.
	drainTimeout = 60 * time.Second
	// auditShutdownTimeout is what the queue gets after that. Both are less than the pod's terminationGracePeriodSeconds (90 in the chart).
	auditShutdownTimeout = 15 * time.Second
)

// Main runs the people service until SIGTERM; it returns the exit code. Its settings come from the environment, as the
// chart writes them.
func Main(args []string, build string) int {
	fs := flag.NewFlagSet("people", flag.ContinueOnError)
	debug := fs.Bool("debug", env.Bool(envPrefix+"DEBUG", false), "Debug logging.")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	level := slog.LevelInfo
	if *debug {
		level = slog.LevelDebug
	}
	logger := slog.New(logging.NewOTelHandler(level, os.Stderr, "Identity Lifecycle People"))
	slog.SetDefault(logger)
	code, err := run(logger, build)
	if err != nil {
		logger.Error("The people service cannot start", "error", err.Error())
	}
	return code
}

// settings are what Main reads, checked.
type settings struct {
	service   Settings
	guard     Config
	provider  userlifecyclev1alpha1.IdentityProviderHook
	resources []userlifecyclev1alpha1.IdentityResourceRef
}

func readSettings(get func(string) string) (settings, error) {
	var s settings
	text := func(name, otherwise string) string {
		if v := get(envPrefix + name); v != "" {
			return v
		}
		return otherwise
	}
	var bad []string
	list := func(name string, into any) {
		if v := get(envPrefix + name); v != "" {
			if err := json.Unmarshal([]byte(v), into); err != nil {
				bad = append(bad, name)
			}
		}
	}
	number := func(name string, otherwise int) int {
		n := otherwise
		if v := get(envPrefix + name); v != "" {
			if _, err := fmt.Sscan(v, &n); err != nil {
				bad = append(bad, name)
			}
		}
		return n
	}
	s.service = Settings{
		Prefix: text("PREFIX", ""), Origin: text("ALLOWED_ORIGIN", ""), ACR: text("STEP_UP_ACR", "gold"),
		ReadsPerMinute: number("READS_PER_MINUTE", 600), ChangesPerMinute: number("CHANGES_PER_MINUTE", 30),
	}
	within, err := secondsAboveZero(get(envPrefix + "ACCESS_ENDS_WITHIN_SECONDS"))
	if err != nil {
		bad = append(bad, "ACCESS_ENDS_WITHIN_SECONDS")
	}
	s.service.AccessEndsWithin = within
	s.service.AccountDeletion = text("ACCOUNT_DELETION", "") == "true"
	s.service.RetiresUsernames = text("RETIRES_USERNAMES", "") == "true"
	if s.service.DeletionDelay, err = secondsAboveZero(get(envPrefix + "ACCOUNT_DELETION_DELAY_SECONDS")); err != nil {
		bad = append(bad, "ACCOUNT_DELETION_DELAY_SECONDS")
	}
	s.guard = Config{AdminGroup: text("ADMIN_GROUP", ""), Keep: number("ADMIN_KEEP", 1), ProtectedNone: text("PROTECTED_NONE", "") == "true"}
	list("PROTECTED_USERNAMES", &s.guard.ProtectedUsernames)
	list("PROTECTED_GROUPS", &s.guard.ProtectedGroups)
	list("LIFECYCLE_IDENTITY_PROVIDER", &s.provider)
	list("LIFECYCLE_IDENTITY_RESOURCES", &s.resources)
	if len(bad) > 0 {
		return s, fmt.Errorf("cannot read the settings %s", strings.Join(bad, ", "))
	}
	if err := s.guard.Validate(); err != nil {
		return s, err
	}
	if s.service.Prefix == "" || s.service.Origin == "" {
		return s, fmt.Errorf("%sPREFIX and %sALLOWED_ORIGIN are required", envPrefix, envPrefix)
	}
	p := s.provider
	if p.BaseURL == "" || p.Realm == "" || p.ClientSecretRef == nil || p.ClientSecretRef.Name == "" {
		return s, fmt.Errorf("%sLIFECYCLE_IDENTITY_PROVIDER must name the address, the realm and the client Secret: without them an account would stay open", envPrefix)
	}
	addresses, err := idp.ParseAddressList(get(envPrefix + "ALLOWED_ADDRESSES"))
	if err != nil {
		return s, err
	}
	if len(addresses) == 0 {
		return s, fmt.Errorf("%sALLOWED_ADDRESSES is required: list the identity provider's address and client Secret in identityProvider.allowedAddresses", envPrefix)
	}
	if _, err := addresses.Use(idp.AddressUse{BaseURL: p.BaseURL, Realm: p.Realm, SecretNamespace: p.ClientSecretRef.Namespace,
		SecretName: p.ClientSecretRef.Name, SecretKey: p.ClientSecretRef.Key, Insecure: p.Insecure}); err != nil {
		return s, err
	}
	return s, nil
}

// secondsAboveZero reads a whole number of seconds above zero; 0 when the setting is absent.
func secondsAboveZero(v string) (int, error) {
	if v == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("%q is not a whole number of seconds above zero", v)
	}
	return n, nil
}

func run(logger *slog.Logger, build string) (int, error) {
	s, err := readSettings(os.Getenv)
	if err != nil {
		return 2, err
	}
	get := func(name string) string { return os.Getenv(envPrefix + name) }
	notices := &Notices{Log: logger}
	prov, err := keycloak.New(keycloak.Config{URL: get("KEYCLOAK_URL"), Realm: get("KEYCLOAK_REALM"), ClientID: get("KEYCLOAK_CLIENT_ID"),
		SecretFile: get("KEYCLOAK_CLIENT_SECRET_FILE"), CAFile: get("KEYCLOAK_CA_FILE"), Failed: notices.Report})
	if err != nil {
		return 2, err
	}
	leaseName, namespace, pod := get("LEASE_NAME"), os.Getenv("POD_NAMESPACE"), os.Getenv("POD_NAME")
	if get("AUTHN_URL") == "" || get("AUTHN_TOKEN_FILE") == "" || get("TOKEN_JWKS_URL") == "" || leaseName == "" || namespace == "" || pod == "" {
		return 2, fmt.Errorf("%sAUTHN_URL, AUTHN_TOKEN_FILE, TOKEN_JWKS_URL, LEASE_NAME, POD_NAMESPACE and POD_NAME are required", envPrefix)
	}
	cfg, err := ctrl.GetConfig()
	if err != nil {
		return 1, fmt.Errorf("the API server: %w", err)
	}
	scheme := clientgoscheme.Scheme
	if err := apis.AddToScheme(scheme); err != nil {
		return 1, err
	}
	kube, err := client.New(cfg, client.Options{
		Scheme:          scheme, // not cached: a count made after a write sees it
		FieldValidation: metav1.FieldValidationStrict,
	})
	if err != nil {
		return 1, fmt.Errorf("the API client: %w", err)
	}
	clientset, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return 1, fmt.Errorf("the API client: %w", err)
	}
	lease := NewKubeLease(clientset.CoordinationV1(), namespace, leaseName, pod)
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	go func() {
		if err := lease.Run(ctx); err != nil {
			logger.Error("The lease cannot be held: every change is refused", "error", err.Error())
		}
	}()

	platform := authn.New(authn.Config{URL: get("AUTHN_URL"), TokenFile: get("AUTHN_TOKEN_FILE"), CAFile: get("AUTHN_CA_FILE")})
	go notices.Probe(ctx, prov, platform.Reach)

	withDefault := func(v, d string) string {
		if v == "" {
			return d
		}
		return v
	}
	svc := &Service{
		Settings: s.service,
		Guard: &Guard{
			Config: s.guard, Provider: prov, Turn: NewTurn(lease),
			Records: record.Kube{Client: kube, IdentityProvider: &s.provider, IdentityResources: s.resources},
			Authn:   notices.Watch(platform),
		},
		Tokens: serve.JWKSChecker{
			Keys:     jwtutil.NewJWKSKeySource(get("TOKEN_JWKS_URL")),
			Audience: withDefault(get("TOKEN_AUDIENCE"), "krateo-people"), Issuer: withDefault(get("TOKEN_ISSUER"), "krateo.io"),
		},
		Allowed: func(ctx context.Context, id serve.Identity, what authorizationv1.ResourceAttributes) (bool, error) {
			return serve.Review(ctx, kube, id, what)
		},
		Names:   platform,
		Log:     logger,
		Version: build,
	}
	reg := prometheus.NewRegistry()
	acks := auditing.NewAcks()
	mp, err := auditing.MeterProvider(reg)
	if err != nil {
		return 1, fmt.Errorf("the audit metrics: %w", err)
	}
	defer func() { _ = mp.Shutdown(context.Background()) }()
	// The library's export queue, as the groups service has it.
	gaps := &auditing.GapSink{}
	lp, shutdown, err := telemetry.Setup(context.Background(), build, telemetry.WithAcks(acks), telemetry.WithMeterProvider(mp),
		telemetry.WithAuditQueue(audit.WriterAction, gaps.Report, auditQueueBytes, auditQueueRecords), telemetry.WithAuditQueueNoWait())
	if err != nil {
		return 1, fmt.Errorf("the telemetry: %w", err)
	}
	defer func() {
		sctx, cancel := context.WithTimeout(context.Background(), auditShutdownTimeout)
		defer cancel()
		_ = shutdown(sctx)
	}()
	if lp != nil {
		// Its own scope and writer class (action); the controller's emitter is another one.
		em := auditing.NewActionEmitter(lp, mp)
		gaps.Set(em)
		svc.Audit = EmitterAuditor{Em: em, Acks: acks, Flush: lp.ForceFlush, Server: s.provider.BaseURL, Realm: s.provider.Realm, Log: logger}
	} else {
		logger.Warn("OTEL_ENABLED is off: changes are refused (503) because their audit record cannot be handed over")
	}
	listen := withDefault(get("LISTEN"), ":8092")
	metrics := withDefault(get("METRICS_LISTEN"), ":9092")
	return serve.Run(logger, "people", listen, metrics, reg, svc.Handler(), build, drainTimeout), nil
}
