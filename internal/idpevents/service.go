package idpevents

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/krateo-platformops/provider-runtime/pkg/logging"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/leaderelection"
	"k8s.io/client-go/tools/leaderelection/resourcelock"
	ctrl "sigs.k8s.io/controller-runtime"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/krateo-platformops/identity-lifecycle/internal/telemetry"
)

// The audit export queue holds at most this much (the library's estimate, 512 bytes of framing included) and this many records. The library's
// default, 64 MiB, is a quarter of the reader's memory limit (256Mi in the chart) before the records' own overhead in memory: half of that is
// kept free, and a batch of events is far below it. What does not fit is counted (krateo.audit.queue.not_sent) and read again.
const (
	auditQueueBytes   = 32 << 20
	auditQueueRecords = 50000
)

// auditShutdownTimeout is what the queue gets at shutdown, after the batch had up to 45 s to finish: the pod's
// terminationGracePeriodSeconds is 60 s.
const auditShutdownTimeout = 10 * time.Second

// stuckAfter is how long the loop may go without a sign of life before liveness fails. The loop beats every few
// seconds, also while it waits for a provider or a collector that is away, and after each look-up, which ends within lookupLimit.
const stuckAfter = 15 * time.Minute

// Health is what the liveness and status answers say.
type Health struct {
	mu      sync.Mutex
	leading bool
	started time.Time
	beats   map[string]time.Time
	readers []*RealmReader
}

// Beat records a sign of life of one reader's loop, named by its key.
func (h *Health) Beat(key string) {
	h.mu.Lock()
	if h.beats == nil {
		h.beats = map[string]time.Time{}
	}
	h.beats[key] = time.Now()
	h.mu.Unlock()
}

// SetLeading says whether this process holds the lease. A process that waits for it is healthy.
func (h *Health) SetLeading(v bool) {
	h.mu.Lock()
	h.leading = v
	h.started = time.Now()
	h.mu.Unlock()
}

// Alive is false only for a process that holds the lease and in which some reader's loop has not moved for
// stuckAfter: one stuck reader is not hidden by a healthy one. Being behind is not a reason to be killed: the pod is
// waiting for something, and a restart would not help.
func (h *Health) Alive() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.leading {
		return true
	}
	for _, r := range h.readers {
		last, ok := h.beats[r.Key()]
		if !ok || last.Before(h.started) {
			last = h.started
		}
		if time.Since(last) >= stuckAfter {
			return false
		}
	}
	return true
}

type realmStatus struct {
	Realm string `json:"realm"`
	// Events is "admin" for the reader of a realm's admin events; it is left out for the user events.
	Events             string `json:"events,omitempty"`
	Behind             bool   `json:"behind"`
	LagSeconds         int64  `json:"lagSeconds"`
	PositionTime       string `json:"positionTime,omitempty"`
	BehindLimitSeconds int64  `json:"behindLimitSeconds"`
}

// status is the readable condition: for each realm whether the reader is behind by more than its limit. It holds no
// name, no address and no event.
func (h *Health) status() []realmStatus {
	out := make([]realmStatus, 0, len(h.readers))
	for _, r := range h.readers {
		s := realmStatus{Realm: r.Realm, Behind: r.Behind(), LagSeconds: int64(r.Lag().Seconds()), BehindLimitSeconds: int64(r.Set.BehindAfter.Seconds())}
		if _, ok := r.Feed.(*AdminFeed); ok {
			s.Events = "admin"
		}
		if t := r.PositionTime(); t > 0 {
			s.PositionTime = time.UnixMilli(t).UTC().Format(time.RFC3339)
		}
		out = append(out, s)
	}
	return out
}

// Handler serves GET /healthz (liveness: false only when the loop is stuck) and GET /status.
func (h *Health) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		if !h.Alive() {
			http.Error(w, "stuck", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(h.status())
	})
	return mux
}

// Main runs the events reader until SIGTERM; it returns the exit code.
func Main(_ []string, build string) int {
	cfg, cfgErr := ConfigFromEnv()
	level := slog.LevelInfo
	if cfg.Debug {
		level = slog.LevelDebug
	}
	logger := slog.New(logging.NewOTelHandler(level, os.Stderr, "Identity Lifecycle Events"))
	slog.SetDefault(logger)
	if cfgErr != nil {
		logger.Error("Invalid settings", "error", cfgErr.Error())
		return 2
	}

	reg := prometheus.NewRegistry()
	acks := auditing.NewAcks()
	mp, err := auditing.MeterProvider(reg)
	if err != nil {
		logger.Error("Cannot setup the audit metrics", "error", err.Error())
		return 1
	}
	defer func() { _ = mp.Shutdown(context.Background()) }()
	// The records go through the library's export queue, writer class identity_provider, WITHOUT a gap reporter: the reader reads the
	// provider's events again from its stored position until every record was accepted (Acks), so what the queue loses is read again,
	// and a gap record of its own would say that something is missing that is not.
	lp, shutdown, err := telemetry.Setup(context.Background(), build, telemetry.WithAcks(acks), telemetry.WithMeterProvider(mp),
		telemetry.WithAuditQueue(audit.WriterIdentityProvider, nil, auditQueueBytes, auditQueueRecords))
	if err != nil {
		logger.Error("Cannot setup OTel telemetry", "error", err.Error())
		return 1
	}
	defer func() {
		sctx, cancel := context.WithTimeout(context.Background(), auditShutdownTimeout)
		defer cancel()
		_ = shutdown(sctx)
	}()
	if lp == nil {
		logger.Error("OTEL_ENABLED is off: the reader's only output is the audit trail, so it does not start")
		return 2
	}
	metrics, err := NewMetrics(reg)
	if err != nil {
		logger.Error("Cannot register the metrics", "error", err.Error())
		return 1
	}
	sink := &AuditSink{Em: NewEmitter(lp, mp), Acks: acks, FlushAll: lp.ForceFlush}

	restCfg, err := ctrl.GetConfig()
	if err != nil {
		logger.Error("Cannot get the API server config", "error", err.Error())
		return 1
	}
	cs, err := kubernetes.NewForConfig(restCfg)
	if err != nil {
		logger.Error("Cannot create the API client", "error", err.Error())
		return 1
	}
	store := &KubeStore{ConfigMaps: cs.CoreV1().ConfigMaps(cfg.Namespace), Name: cfg.PositionName}

	health := &Health{}
	var programs *Programs
	var adminCounts *AdminMetrics
	if cfg.Admin.Enabled {
		programs = NewPrograms(cfg.Admin.Programs, time.Now(), logger)
		if adminCounts, err = NewAdminMetrics(reg); err == nil {
			err = adminCounts.RegisterPrograms(reg, programs)
		}
		if err != nil {
			logger.Error("Cannot register the metrics of the admin events", "error", err.Error())
			return 1
		}
	}
	sources := make([]*KeycloakSource, 0, len(cfg.Realms))
	for _, rc := range cfg.Realms {
		secret, err := os.ReadFile(rc.SecretFile)
		if err != nil || strings.TrimSpace(string(secret)) == "" {
			logger.Error("Cannot read a realm's client secret file", "realm", rc.Realm)
			return 1
		}
		kcOpts := RealmOpts(rc, strings.TrimSpace(string(secret)), cfg.CAFile)
		kc := idp.NewKeycloak(kcOpts)
		src := &KeycloakSource{KC: kc, SecretFile: rc.SecretFile, Opts: kcOpts}
		sources = append(sources, src)
		r := NewRealmReader(rc.Realm, src, sink, store, cfg.Settings, logger, metrics)
		r.Feed = userFeed{src: src, programs: programs}
		if err := metrics.RegisterRealm(reg, r, cfg.Settings.BehindAfter); err != nil {
			logger.Error("Cannot register the metrics of a realm", "realm", rc.Realm, "error", err.Error())
			return 1
		}
		health.readers = append(health.readers, r)
	}
	if cfg.Admin.Enabled {
		for _, r := range adminReaders(cfg, sources, programs, sink, store, logger, adminCounts) {
			if err := adminCounts.RegisterRealm(reg, r, cfg.Settings.BehindAfter); err != nil {
				logger.Error("Cannot register the metrics of a realm's admin events", "realm", r.Realm, "error", err.Error())
				return 1
			}
			health.readers = append(health.readers, r)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	servers := serve(logger, cfg, reg, health)
	defer servers()

	host, _ := os.Hostname()
	lock := &resourcelock.LeaseLock{
		LeaseMeta:  metav1.ObjectMeta{Name: cfg.LeaseName, Namespace: cfg.Namespace},
		Client:     cs.CoordinationV1(),
		LockConfig: resourcelock.ResourceLockConfig{Identity: fmt.Sprintf("%s-%d", host, time.Now().UnixNano())},
	}
	lost := false
	var working atomic.Bool
	finished := make(chan struct{})
	le, err := leaderelection.NewLeaderElector(leaderelection.LeaderElectionConfig{
		Lock: lock, LeaseDuration: 30 * time.Second, RenewDeadline: 20 * time.Second, RetryPeriod: 5 * time.Second,
		ReleaseOnCancel: true, Name: "identity-provider-events",
		Callbacks: leaderelection.LeaderCallbacks{
			OnStartedLeading: func(lctx context.Context) {
				working.Store(true)
				defer close(finished)
				health.SetLeading(true)
				logger.Info(fmt.Sprintf("Starting the identity provider events reader (%s)", build), "realms", len(cfg.Realms), "admin_events", cfg.Admin.Enabled)
				var wg sync.WaitGroup
				for _, r := range health.readers {
					wg.Add(1)
					go func() { defer wg.Done(); r.Run(lctx, func() { health.Beat(r.Key()) }) }()
				}
				wg.Wait()
			},
			OnStoppedLeading: func() {
				health.SetLeading(false)
				if ctx.Err() == nil {
					lost = true
				}
			},
		},
	})
	if err != nil {
		logger.Error("Cannot set up the lease", "error", err.Error())
		return 1
	}
	le.Run(ctx)
	if working.Load() {
		// The loops finish the batch they are in (flush and position) before they stop; the process waits for that.
		select {
		case <-finished:
		case <-time.After(45 * time.Second):
			logger.Warn("The reader did not finish its batch in time")
		}
	}
	if lost {
		logger.Error("The lease was lost: stopping, so that a single reader runs")
		return 1
	}
	return 0
}

// adminReaders makes the readers of the admin events, one for each realm. When the administration realm is one of them, its
// client is also asked for the names of its administrators who act in the other realms.
func adminReaders(cfg Config, sources []*KeycloakSource, programs *Programs, sink Sink, store PositionStore, logger *slog.Logger, m *AdminMetrics) []*RealmReader {
	var administrators AccountSource
	for i, rc := range cfg.Realms {
		if rc.Realm == cfg.Admin.AdministrationRealm {
			administrators = sources[i]
		}
	}
	var counts *Metrics
	if m != nil {
		counts = m.Metrics
	}
	set := cfg.Settings
	set.MaxIDs = cfg.Admin.MaxIDs
	out := make([]*RealmReader, 0, len(cfg.Realms))
	for i, rc := range cfg.Realms {
		out = append(out, NewAdminReader(rc.Realm, &AdminFeed{
			Src: sources[i], Programs: programs, AdministrationRealm: cfg.Admin.AdministrationRealm, Administrators: administrators,
			MaxLookups: cfg.Admin.MaxLookups, KeptFor: cfg.Admin.KeptFor, Log: logger, Metrics: m,
		}, sink, store, set, logger, counts))
	}
	return out
}

// serve starts the health and metrics listeners; the function it returns shuts them down.
func serve(logger *slog.Logger, cfg Config, reg *prometheus.Registry, health *Health) func() {
	mmux := http.NewServeMux()
	mmux.Handle("GET /metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	ms := &http.Server{Addr: cfg.MetricsListen, Handler: mmux, ReadHeaderTimeout: 5 * time.Second}
	hs := &http.Server{Addr: cfg.Listen, Handler: health.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second}
	for _, s := range []*http.Server{ms, hs} {
		go func() {
			if err := s.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				logger.Error("A listener failed", "addr", s.Addr, "error", err.Error())
			}
		}()
	}
	return func() {
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = hs.Shutdown(sctx)
		_ = ms.Shutdown(sctx)
	}
}

// RealmOpts are the settings of a realm's client. The CA bundle is given to a realm whose address is https and which is not insecure,
// and to no other: a reader has several realms, and they move to https one by one, so a realm that is still http:// or insecure keeps
// working as it did.
func RealmOpts(rc RealmConfig, secret, caFile string) idp.KeycloakOpts {
	o := idp.KeycloakOpts{BaseURL: rc.URL, Realm: rc.Realm, ClientID: rc.ClientID, ClientSecret: secret, Insecure: rc.Insecure}
	if caFile != "" && !rc.Insecure && strings.HasPrefix(strings.ToLower(rc.URL), "https://") {
		o.CAFile = caFile
	}
	return o
}
