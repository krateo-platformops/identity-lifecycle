package agentclientrequest

import (
	"sync"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
)

// What the last successful read of the realm's events said about a client.
type clientState struct {
	// Untouched: no administrator touched it (the cleanup's predicate).
	Untouched bool
	// Deleted: it was deleted in the realm.
	Deleted bool
	// TouchedAt: the newest admin event on the client (zero if none, or if the
	// time is unknown).
	TouchedAt time.Time
}

// A realmState is the last snapshot of the realm, shared by the filer (which
// reads the events) and the reconciler (the only writer of requests' status).
type realmState struct {
	mu     sync.RWMutex
	synced bool
	snap   idp.Snapshot
	by     map[string]bool // clientId -> in snap.Untouched
}

func (s *realmState) set(snap idp.Snapshot) {
	by := make(map[string]bool, len(snap.Untouched))
	for _, r := range snap.Untouched {
		by[r.ClientID] = true
	}
	s.mu.Lock()
	s.synced, s.snap, s.by = true, snap, by
	s.mu.Unlock()
}

// get reports what the last snapshot says; known is false before the first
// successful read.
func (s *realmState) get(clientID string) (st clientState, known bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !s.synced {
		return clientState{}, false
	}
	return clientState{Untouched: s.by[clientID], Deleted: s.snap.Deleted[clientID], TouchedAt: s.snap.Touched[clientID]}, true
}

// wake is the channel the filer wakes the reconciler through.
type wake chan event.GenericEvent

func (w wake) send(o client.Object) {
	select {
	case w <- event.GenericEvent{Object: o}:
	default: // the reconciler is behind; the next read wakes it again
	}
}
