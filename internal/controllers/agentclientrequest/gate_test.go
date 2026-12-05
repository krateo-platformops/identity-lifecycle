package agentclientrequest

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/krateo-platformops/provider-runtime/pkg/logging"
)

// fakeMapper misses (a NoKindMatchError) until served is set.
type fakeMapper struct {
	meta.RESTMapper
	mu     sync.Mutex
	served bool
	calls  int
}

func (m *fakeMapper) RESTMapping(gk schema.GroupKind, versions ...string) (*meta.RESTMapping, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls++
	if !m.served {
		return nil, &meta.NoKindMatchError{GroupKind: gk, SearchedVersions: versions}
	}
	return &meta.RESTMapping{}, nil
}

func (m *fakeMapper) serve() { m.mu.Lock(); m.served = true; m.mu.Unlock() }

// recLog records the Error and Info lines.
type recLog struct {
	logging.Logger
	mu    sync.Mutex
	errs  []string
	infos []string
}

func (l *recLog) Error(_ error, msg string, _ ...any) {
	l.mu.Lock()
	l.errs = append(l.errs, msg)
	l.mu.Unlock()
}
func (l *recLog) Info(msg string, _ ...any) {
	l.mu.Lock()
	l.infos = append(l.infos, msg)
	l.mu.Unlock()
}
func (l *recLog) counts() (int, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.errs), len(l.infos)
}

func TestGateStartsOnceWhenKindAppears(t *testing.T) {
	m, l := &fakeMapper{}, &recLog{Logger: logging.NewNopLogger()}
	var starts int
	done := make(chan error, 1)
	g := &gate{mapper: m, interval: 5 * time.Millisecond, log: l, start: func(context.Context) error { starts++; return nil }}
	go func() { done <- g.Start(context.Background()) }()

	time.Sleep(50 * time.Millisecond)
	if e, _ := l.counts(); starts != 0 || e < 2 {
		t.Fatalf("while the kind is missing nothing may start and each miss logs an error: starts=%d errors=%d", starts, e)
	}
	m.serve()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the gate did not start the controllers once the kind was served")
	}
	if e, i := l.counts(); starts != 1 || i != 1 || e < 2 {
		t.Fatalf("want one start and one info line, got starts=%d infos=%d errors=%d", starts, i, e)
	}
	if !g.NeedLeaderElection() {
		t.Fatal("the gate must be leader-only")
	}
}

func TestGateNeverStartsWhileMissing(t *testing.T) {
	m, l := &fakeMapper{}, &recLog{Logger: logging.NewNopLogger()}
	var starts int
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	g := &gate{mapper: m, interval: 5 * time.Millisecond, log: l, start: func(context.Context) error { starts++; return nil }}
	go func() { done <- g.Start(ctx) }()
	time.Sleep(40 * time.Millisecond)
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("the gate must never fail the manager, got %v", err)
	}
	if e, i := l.counts(); starts != 0 || i != 0 || e == 0 {
		t.Fatalf("starts=%d infos=%d errors=%d", starts, i, e)
	}
}

func TestGateRetriesAFailedStart(t *testing.T) {
	m, l := &fakeMapper{served: true}, &recLog{Logger: logging.NewNopLogger()}
	var starts int
	g := &gate{mapper: m, interval: 5 * time.Millisecond, log: l, start: func(context.Context) error {
		starts++
		if starts < 3 {
			return errors.New("boom")
		}
		return nil
	}}
	if err := g.Start(context.Background()); err != nil || starts != 3 {
		t.Fatalf("err=%v starts=%d", err, starts)
	}
}
