package intake

import (
	"context"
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

	"github.com/krateo-platformops/plumbing/env"
	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/krateo-platformops/provider-runtime/pkg/logging"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/consent"
	"github.com/krateo-platformops/identity-lifecycle/internal/naming"
)

const envPrefix = "IDENTITY_LIFECYCLE_INTAKE_"

// Main runs the intake server until SIGTERM; it returns the exit code.
func Main(args []string, build string) int {
	fs := flag.NewFlagSet("intake", flag.ContinueOnError)
	listen := fs.String("listen", env.String(envPrefix+"LISTEN", ":8090"), "Address to listen on.")
	namespace := fs.String("namespace", env.String(envPrefix+"NAMESPACE", "krateo-access-requests"), "Namespace the AccessRequests are created in.")
	maxBody := fs.Int("max-body-bytes", env.Int(envPrefix+"MAX_BODY_BYTES", 16<<10), "Largest request body accepted.")
	perMinute := fs.Int("rate-per-minute", env.Int(envPrefix+"RATE_PER_MINUTE", 10), "Requests per minute per client IP (defence in depth; the gateway limits first).")
	burst := fs.Int("burst", env.Int(envPrefix+"BURST", 5), "Burst per client IP.")
	globalPerMinute := fs.Int("global-rate-per-minute", env.Int(envPrefix+"GLOBAL_RATE_PER_MINUTE", 100), "Requests per minute across all clients, on top of the per-client limit (at least ten clients' worth).")
	globalBurst := fs.Int("global-burst", env.Int(envPrefix+"GLOBAL_BURST", 50), "Burst across all clients.")
	hubspotPerMinute := fs.Int("hubspot-rate-per-minute", env.Int(envPrefix+"HUBSPOT_RATE_PER_MINUTE", 60), "HubSpot webhook calls per minute (its own bucket, every sender together).")
	hubspotBurst := fs.Int("hubspot-burst", env.Int(envPrefix+"HUBSPOT_BURST", 30), "Burst of HubSpot webhook calls.")
	pagePerMinute := fs.Int("page-rate-per-minute", env.Int(envPrefix+"PAGE_RATE_PER_MINUTE", 30), "Username checks and submits per minute per client IP.")
	pageBurst := fs.Int("page-burst", env.Int(envPrefix+"PAGE_BURST", 10), "Burst of checks and submits per client IP.")
	pageGlobalPerMinute := fs.Int("page-global-rate-per-minute", env.Int(envPrefix+"PAGE_GLOBAL_RATE_PER_MINUTE", 120), "Checks and submits per minute across all clients.")
	pageGlobalBurst := fs.Int("page-global-burst", env.Int(envPrefix+"PAGE_GLOBAL_BURST", 60), "Burst of checks and submits across all clients.")
	holdTimeout := fs.Duration("hold-timeout", env.Duration(envPrefix+"HOLD_TIMEOUT", DefaultHoldTimeout), "How long a check or a submit waits for the controller's answer (then retry); at most 10s.")
	expiredFloor := fs.Duration("expired-floor", env.Duration(envPrefix+"EXPIRED_FLOOR", DefaultExpiredFloor), "The least time an expired answer takes, so its timing does not tell an unknown link from a wrong token.")
	maxHolds := fs.Int("max-holds", env.Int(envPrefix+"MAX_HOLDS", DefaultMaxHolds), "Checks and submits held at once by this pod (then 503).")
	tokenPerMinute := fs.Int("token-checks-per-minute", env.Int(envPrefix+"TOKEN_CHECKS_PER_MINUTE", 10), "Username checks per minute per link token (best effort; the controller's budget is the gate).")
	tokenBurst := fs.Int("token-burst", env.Int(envPrefix+"TOKEN_BURST", 10), "Burst of username checks per link token.")
	resendPerMinute := fs.Int("resend-rate-per-minute", env.Int(envPrefix+"RESEND_RATE_PER_MINUTE", DefaultResendRatePerMinute), "Confirmation-email resends per minute per client IP.")
	resendBurst := fs.Int("resend-burst", env.Int(envPrefix+"RESEND_BURST", DefaultResendBurst), "Burst of resends per client IP.")
	resendGlobalPerMinute := fs.Int("resend-global-rate-per-minute", env.Int(envPrefix+"RESEND_GLOBAL_RATE_PER_MINUTE", DefaultResendGlobalRatePerMinute), "Resends per minute across all clients (their own bucket, burst equal to it).")
	resendEnabled := fs.Bool("resend-enabled", env.Bool(envPrefix+"RESEND_ENABLED", true), "Serve POST /request-access/api/v1/resend; false retracts the route (404) and the config route reports resend unavailable.")
	resendInterval := fs.Duration("resend-interval", env.Duration(envPrefix+"RESEND_INTERVAL", DefaultResendInterval), "The controller's least time between two resends of a request, served on the config route (the controller enforces it).")
	resendFloor := fs.Duration("resend-floor", env.Duration(envPrefix+"RESEND_FLOOR", DefaultResendFloor), "The least time a resend answer takes, so its timing does not tell whether the address has a pending request.")
	confirmationTTL := fs.Duration("confirmation-ttl", env.Duration(envPrefix+"CONFIRMATION_TTL", 0), "The confirmation link's lifetime, the controller's own confirmation.ttl, served on GET /request-access/api/v1/config; unset, the route is 404.")
	metricsListen := fs.String("metrics-listen", env.String(envPrefix+"METRICS_LISTEN", ":9090"), "Address of the metrics listener (never routed publicly).")
	trusted := fs.String("trusted-proxies", env.String(envPrefix+"TRUSTED_PROXIES", ""), "Comma-separated CIDRs whose X-Forwarded-For is believed (the gateway's).")
	publicBase := fs.String("public-base-url", env.String(envPrefix+"PUBLIC_BASE_URL", ""), "Scheme and host HubSpot sends the webhook to, e.g. https://cmp.example.com (the signed URI).")
	secretFile := fs.String("hubspot-secret-file", env.String(envPrefix+"HUBSPOT_SECRET_FILE", ""), "File holding the HubSpot app's client secret (the webhook signing secret); empty disables the webhook.")
	allowV2 := fs.Bool("hubspot-allow-v2", env.Bool(envPrefix+"HUBSPOT_ALLOW_V2", true), "Accept HubSpot v2 signatures (workflow webhooks) on requests without a v3 signature; they must carry a fresh signed timestamp.")
	v2Field := fs.String("hubspot-v2-timestamp-field", env.String(envPrefix+"HUBSPOT_V2_TIMESTAMP_FIELD", DefaultV2TimestampField), "Body key of a v2 request's signed timestamp (epoch ms or RFC 3339).")
	v2Skew := fs.Duration("hubspot-v2-max-skew", env.Duration(envPrefix+"HUBSPOT_V2_MAX_SKEW", DefaultV2MaxSkew), "How far a v2 request's signed timestamp may be from now.")
	consentFile := fs.String("consent-file", env.String(envPrefix+"CONSENT_FILE", ""), "The consent texts (JSON, rendered from accessRequest.consent); empty: consent versions are off.")
	refusedPrefixes := fs.String("refused-username-prefixes", env.String(naming.EnvRefusedPrefixes, ""), "Comma-separated: no new name may start with one (compared with the label made of the name).")
	refusedParts := fs.String("refused-username-parts", env.String(naming.EnvRefusedParts, ""), "Comma-separated: no new name may contain one (compared with the label made of the name).")
	debug := fs.Bool("debug", env.Bool(envPrefix+"DEBUG", false), "Debug logging.")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	level := slog.LevelInfo
	if *debug {
		level = slog.LevelDebug
	}
	logger := slog.New(logging.NewOTelHandler(level, os.Stderr, "Identity Lifecycle Intake"))

	// A hold must end well before the server's write timeout (15s).
	if *holdTimeout <= 0 || *holdTimeout > 10*time.Second {
		logger.Error("hold-timeout must be in (0, 10s]")
		return 2
	}
	nets, err := parseCIDRs(*trusted)
	if err != nil {
		logger.Error("Invalid trusted proxies", "error", err.Error())
		return 2
	}
	if *secretFile != "" && !strings.HasPrefix(*publicBase, "https://") {
		logger.Error("The HubSpot webhook needs public-base-url (https://...): the signature covers the public URI")
		return 2
	}

	refused, err := naming.ParseRefused(*refusedPrefixes, *refusedParts)
	if err != nil {
		logger.Error("Invalid lists of refused names", "error", err.Error())
		return 2
	}

	var catalog *consent.Catalog
	if *consentFile != "" {
		c, err := consent.Load(*consentFile)
		if err != nil {
			logger.Error("Invalid consent texts", "error", err.Error())
			return 2
		}
		catalog = c
	}

	cfg, err := ctrl.GetConfig()
	if err != nil {
		logger.Error("Cannot get the API server config", "error", err.Error())
		return 1
	}
	scheme := runtime.NewScheme()
	if err := accessrequestv1alpha1.SchemeBuilder.AddToScheme(scheme); err != nil {
		logger.Error("Cannot build the scheme", "error", err.Error())
		return 1
	}
	// A plain client, no cache: the intake creates submissions, and creates,
	// gets and deletes confirmations, and is allowed nothing else.
	kube, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		logger.Error("Cannot create the API client", "error", err.Error())
		return 1
	}

	var secret func() ([]byte, error)
	if *secretFile != "" {
		path := *secretFile
		secret = func() ([]byte, error) {
			b, err := os.ReadFile(path) // re-read: a rotated Secret is picked up
			if err != nil {
				return nil, err
			}
			return []byte(strings.TrimSpace(string(b))), nil
		}
	}

	srv := New(Config{
		Rules:                     platformRules{refused: refused},
		Namespace:                 *namespace,
		MaxBodyBytes:              int64(*maxBody),
		RatePerMinute:             float64(*perMinute),
		Burst:                     *burst,
		GlobalRatePerMinute:       float64(*globalPerMinute),
		GlobalBurst:               *globalBurst,
		HubSpotRatePerMinute:      float64(*hubspotPerMinute),
		HubSpotBurst:              *hubspotBurst,
		PageRatePerMinute:         float64(*pagePerMinute),
		PageBurst:                 *pageBurst,
		PageGlobalRatePerMinute:   float64(*pageGlobalPerMinute),
		PageGlobalBurst:           *pageGlobalBurst,
		HoldTimeout:               *holdTimeout,
		ExpiredFloor:              *expiredFloor,
		MaxHolds:                  *maxHolds,
		ResendRatePerMinute:       float64(*resendPerMinute),
		ResendBurst:               *resendBurst,
		ResendGlobalRatePerMinute: float64(*resendGlobalPerMinute),
		ResendDisabled:            !*resendEnabled,
		ResendInterval:            *resendInterval,
		ResendFloor:               *resendFloor,
		ConfirmationTTL:           *confirmationTTL,
		TokenChecksPerMinute:      float64(*tokenPerMinute),
		TokenBurst:                *tokenBurst,
		TrustedProxies:            nets,
		HubSpotSecret:             secret,
		Consent:                   catalog,
		Version:                   build,
		Verifier:                  Verifier{PublicBaseURL: *publicBase, AllowV2: *allowV2, V2TimestampField: *v2Field, V2MaxSkew: *v2Skew},
	}, kube, func(msg string, kv ...any) { logger.Info(msg, kv...) })
	srv.SetWarn(func(msg string, kv ...any) { logger.Warn(msg, kv...) })

	ms := &http.Server{Addr: *metricsListen, Handler: srv.Metrics().Handler(), ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if err := ms.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("Metrics listener failed", "error", err.Error())
		}
	}()

	hs := &http.Server{
		Addr:              *listen,
		Handler:           srv,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	go srv.Sweep(ctx) // ends with ctx: the limiters forget a client 10 minutes after its last request
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = hs.Shutdown(sctx)
		_ = ms.Shutdown(sctx)
	}()
	logger.Info(fmt.Sprintf("Starting the access-request intake (%s)", build),
		"listen", *listen, "namespace", *namespace, "hubspotWebhook", secret != nil, "consentVersions", catalog != nil)
	if err := hs.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Error("Intake server failed", "error", err.Error())
		return 1
	}
	return 0
}
