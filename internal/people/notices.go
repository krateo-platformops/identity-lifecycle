package people

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/authn"
	"github.com/krateo-platformops/identity-lifecycle/internal/people/provider"
)

// noticeEvery is how often one notice is written at most.
const noticeEvery = time.Minute

// Notices writes the log lines that say what an operator has to repair, one line for each, each at most once a minute.
type Notices struct {
	Log *slog.Logger
	// Now is time.Now when nil.
	Now func() time.Time

	mu   sync.Mutex
	last map[string]time.Time
}

// Report writes the notice that err calls for; most errors call for none.
func (n *Notices) Report(err error) {
	var p *provider.Unanswered
	var a *authn.Error
	switch {
	case errors.Is(err, provider.ErrClientSecrets):
		n.say("people: Keycloak shows this client the secrets of other clients: every change is refused",
			"hint", "Keycloak 26.8.0 or later is needed")
	case errors.As(err, &p) && p.TokenRefused:
		n.say("people: Keycloak refused the service's token",
			"hint", "on Keycloak 26.8.2 and later the service's client needs the default client scope kc-admin-api; it also needs its realm-management roles",
			"error", err.Error())
	case errors.As(err, &a) && a.Cause == "Transport":
		n.say("people: authn's internal port isn't reachable",
			"hint", "authn's network rule (internal.networkPolicy.from) must admit this service's pods")
	}
}

func (n *Notices) say(msg string, args ...any) {
	now := time.Now
	if n.Now != nil {
		now = n.Now
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if at, ok := n.last[msg]; ok && now().Sub(at) < noticeEvery {
		return
	}
	if n.last == nil {
		n.last = map[string]time.Time{}
	}
	n.last[msg] = now()
	n.Log.Error(msg, args...)
}

// Probe asks once, at the start, what would otherwise be noticed only when somebody opens the page. The provider
// reports its own failures. Nothing is refused because of it.
func (n *Notices) Probe(ctx context.Context, p provider.Provider, reach func(context.Context) error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	_, _ = p.ServiceAccountIDs(ctx)
	if err := reach(ctx); err != nil {
		n.Report(err)
	}
}

type watched struct {
	authn   Authn
	notices *Notices
}

// Watch is a, with its failures reported.
func (n *Notices) Watch(a Authn) Authn { return watched{a, n} }

func (w watched) Lookup(ctx context.Context, who authn.Claimant) (authn.Lookup, error) {
	l, err := w.authn.Lookup(ctx, who)
	if err != nil {
		w.notices.Report(err)
	}
	return l, err
}
