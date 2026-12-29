// Package stopping lets a program wait for the work of its controller manager to end before it closes what that work uses.
package stopping

import (
	"context"
	"sync"

	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	"sigs.k8s.io/controller-runtime/pkg/webhook"
)

// Manager is a manager that knows whether what was added to it is still running.
type Manager struct {
	manager.Manager

	mu      sync.Mutex
	cond    *sync.Cond
	running int
}

// Track returns m with its runnables counted. Everything has to be added through the result.
func Track(m manager.Manager) *Manager {
	t := &Manager{Manager: m}
	t.cond = sync.NewCond(&t.mu)
	return t
}

// Add adds r. A runnable the manager treats by its type (a server, a cluster's cache, a webhook server) is added as it is and not counted:
// none of them writes records.
func (t *Manager) Add(r manager.Runnable) error {
	switch r.(type) {
	case *manager.Server, webhook.Server, interface{ GetCache() cache.Cache }:
		return t.Manager.Add(r)
	}
	c := &counted{Runnable: r, m: t}
	if w, ok := r.(warmer); ok {
		return t.Manager.Add(&countedWarmer{counted: c, warmer: w})
	}
	return t.Manager.Add(c)
}

// Wait waits until nothing that was added runs any more, or ctx is done; it reports whether everything has ended.
func (t *Manager) Wait(ctx context.Context) bool {
	stop := context.AfterFunc(ctx, func() { t.mu.Lock(); t.cond.Broadcast(); t.mu.Unlock() })
	defer stop()
	t.mu.Lock()
	defer t.mu.Unlock()
	for t.running > 0 && ctx.Err() == nil {
		t.cond.Wait()
	}
	return t.running == 0
}

func (t *Manager) add(n int) {
	t.mu.Lock()
	t.running += n
	t.cond.Broadcast()
	t.mu.Unlock()
}

type warmer interface{ Warmup(context.Context) error }

type counted struct {
	manager.Runnable
	m *Manager
}

func (c *counted) Start(ctx context.Context) error {
	c.m.add(1)
	defer c.m.add(-1)
	return c.Runnable.Start(ctx)
}

// NeedLeaderElection is the runnable's own answer; the manager's default for one that has none is true.
func (c *counted) NeedLeaderElection() bool {
	if l, ok := c.Runnable.(manager.LeaderElectionRunnable); ok {
		return l.NeedLeaderElection()
	}
	return true
}

type countedWarmer struct {
	*counted
	warmer
}
