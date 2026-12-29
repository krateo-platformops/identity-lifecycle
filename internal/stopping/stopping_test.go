package stopping

import (
	"context"
	"testing"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/manager"
)

// fake keeps what is added and starts it, as the manager does.
type fake struct {
	manager.Manager
	added []manager.Runnable
}

func (f *fake) Add(r manager.Runnable) error { f.added = append(f.added, r); return nil }

type noLease struct{ manager.RunnableFunc }

func (noLease) NeedLeaderElection() bool { return false }

type warm struct {
	manager.RunnableFunc
	warmed chan struct{}
}

func (w warm) Warmup(context.Context) error { close(w.warmed); return nil }

type withCache struct{ manager.RunnableFunc }

func (withCache) GetCache() cache.Cache { return nil }

func within(d time.Duration) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	_ = time.AfterFunc(2*d, cancel)
	return ctx
}

func TestWaitIsForWhatStillRuns(t *testing.T) {
	f := &fake{}
	m := Track(f)
	if !m.Wait(within(time.Second)) {
		t.Fatal("nothing was started, and Wait says that something runs")
	}
	leave := make(chan struct{})
	started := make(chan struct{})
	// The pass has seen that its context is cancelled and still takes a moment.
	if err := m.Add(manager.RunnableFunc(func(ctx context.Context) error { close(started); <-ctx.Done(); <-leave; return nil })); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = f.added[0].Start(ctx) }()
	<-started
	cancel()
	if m.Wait(within(100 * time.Millisecond)) {
		t.Fatal("Wait says that everything has ended while a pass runs")
	}
	time.AfterFunc(100*time.Millisecond, func() { close(leave) })
	begin := time.Now()
	if !m.Wait(within(10 * time.Second)) {
		t.Fatal("the pass has ended and Wait does not say so")
	}
	if d := time.Since(begin); d > 5*time.Second {
		t.Errorf("Wait took %s: it waits for its limit and not for the pass", d)
	}
}

func TestTheManagerSeesTheRunnableAsItIs(t *testing.T) {
	f := &fake{}
	m := Track(f)
	run := manager.RunnableFunc(func(context.Context) error { return nil })
	warmed := make(chan struct{})
	for _, r := range []manager.Runnable{run, noLease{run}, warm{run, warmed}, withCache{run}} {
		if err := m.Add(r); err != nil {
			t.Fatal(err)
		}
	}
	lease := func(i int) bool { return f.added[i].(manager.LeaderElectionRunnable).NeedLeaderElection() }
	if !lease(0) || lease(1) || !lease(2) {
		t.Errorf("needs the lease: %t %t %t, want true false true", lease(0), lease(1), lease(2))
	}
	for i, want := range []bool{false, false, true} {
		if _, ok := f.added[i].(warmer); ok != want {
			t.Errorf("runnable %d has a warm-up: %t, want %t", i, ok, want)
		}
	}
	_ = f.added[2].(warmer).Warmup(context.Background())
	<-warmed
	if _, ok := f.added[3].(withCache); !ok {
		t.Errorf("a runnable with a cache of its own was wrapped: %T", f.added[3])
	}
}
