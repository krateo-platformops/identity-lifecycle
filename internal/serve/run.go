package serve

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Run serves h on listen, with /healthz, and the metrics on metricsListen, until the process is told to stop. name is the
// service's name in the log lines. At a stop the requests that are open have the time drain to end; Run returns after them, so that what comes
// next can close the audit queue. It returns the process's exit code.
func Run(logger *slog.Logger, name, listen, metricsListen string, reg *prometheus.Registry, h http.Handler, build string, drain time.Duration) int {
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
		sctx, cancel := context.WithTimeout(context.Background(), drain)
		defer cancel()
		_ = hs.Shutdown(sctx)
		_ = ms.Shutdown(sctx)
	}()
	logger.Info(fmt.Sprintf("Starting the %s service (%s)", name, build), "listen", listen)
	if err := hs.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Error(strings.ToUpper(name[:1])+name[1:]+" server failed", "error", err.Error())
		return 1
	}
	// ListenAndServe returns as soon as the shutdown begins.
	<-drained
	return 0
}
