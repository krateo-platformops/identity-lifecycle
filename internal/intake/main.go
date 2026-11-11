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
	trusted := fs.String("trusted-proxies", env.String(envPrefix+"TRUSTED_PROXIES", ""), "Comma-separated CIDRs whose X-Forwarded-For is believed (the gateway's).")
	publicBase := fs.String("public-base-url", env.String(envPrefix+"PUBLIC_BASE_URL", ""), "Scheme and host HubSpot sends the webhook to, e.g. https://cmp.example.com (the signed URI).")
	secretFile := fs.String("hubspot-secret-file", env.String(envPrefix+"HUBSPOT_SECRET_FILE", ""), "File holding the HubSpot app's client secret (the webhook signing secret); empty disables the webhook.")
	allowV2 := fs.Bool("hubspot-allow-v2", env.Bool(envPrefix+"HUBSPOT_ALLOW_V2", true), "Accept HubSpot v2 signatures (workflow webhooks) on requests without a v3 signature.")
	debug := fs.Bool("debug", env.Bool(envPrefix+"DEBUG", false), "Debug logging.")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	level := slog.LevelInfo
	if *debug {
		level = slog.LevelDebug
	}
	logger := slog.New(logging.NewOTelHandler(level, os.Stderr, "Identity Lifecycle Intake"))

	nets, err := parseCIDRs(*trusted)
	if err != nil {
		logger.Error("Invalid trusted proxies", "error", err.Error())
		return 2
	}
	if *secretFile != "" && !strings.HasPrefix(*publicBase, "https://") {
		logger.Error("The HubSpot webhook needs public-base-url (https://...): the signature covers the public URI")
		return 2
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
	// A plain client, no cache: the intake only creates, and is allowed
	// nothing else.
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
		Namespace:      *namespace,
		MaxBodyBytes:   int64(*maxBody),
		RatePerMinute:  float64(*perMinute),
		Burst:          *burst,
		TrustedProxies: nets,
		HubSpotSecret:  secret,
		Verifier:       Verifier{PublicBaseURL: *publicBase, AllowV2: *allowV2},
	}, kube, func(msg string, kv ...any) { logger.Info(msg, kv...) })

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
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = hs.Shutdown(sctx)
	}()
	logger.Info(fmt.Sprintf("Starting the access-request intake (%s)", build),
		"listen", *listen, "namespace", *namespace, "hubspotWebhook", secret != nil)
	if err := hs.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Error("Intake server failed", "error", err.Error())
		return 1
	}
	return 0
}
