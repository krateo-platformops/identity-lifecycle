package serve

import (
	"io"
	"log/slog"
	"net"
	"net/http"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// A request that is open when the stop is asked for ends, with its records written, before Run returns: what comes after Run closes the
// audit queue.
func TestRunWaitsForOpenRequests(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	open := make(chan struct{})
	var ended atomic.Bool
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(open)
		time.Sleep(1500 * time.Millisecond)
		ended.Store(true)
		w.WriteHeader(http.StatusNoContent)
	})
	done := make(chan int, 1)
	go func() {
		done <- Run(slog.New(slog.NewTextHandler(io.Discard, nil)), "test", addr, "127.0.0.1:0", prometheus.NewRegistry(), h, "test", 20*time.Second)
	}()
	answered := make(chan int, 1)
	go func() {
		for i := 0; i < 100; i++ {
			if r, err := http.Get("http://" + addr + "/x"); err == nil { //nolint:gosec // the test's own server
				_ = r.Body.Close()
				answered <- r.StatusCode
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		answered <- 0
	}()
	<-open
	if err := syscall.Kill(syscall.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case code := <-done:
		if code != 0 {
			t.Errorf("exit code %d", code)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("Run did not return")
	}
	if !ended.Load() {
		t.Error("Run returned while a request was open")
	}
	if s := <-answered; s != http.StatusNoContent {
		t.Errorf("the open request was answered %d", s)
	}
}
