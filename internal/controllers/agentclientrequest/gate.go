package agentclientrequest

import (
	"context"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"

	"github.com/krateo-platformops/provider-runtime/pkg/logging"
)

// gateInterval is how often the gate looks again for the kind.
const gateInterval = 30 * time.Second

// A gate holds the AgentClientRequest controller and its filer back until the
// cluster serves the KeycloakClientEnablement kind (keycloak-config-kog >=
// 0.17.0). Neither runs before: the filer creates KOG CRs, and a controller
// that watches an unserved kind fails the whole manager (AccessRequest and the
// other controllers with it). The manager's mapper rediscovers on a miss, so a
// CRD installed later is seen without a restart. A leader-only runnable: only
// the leader waits, and only the leader starts them.
type gate struct {
	mapper   meta.RESTMapper
	interval time.Duration
	log      logging.Logger
	// start adds the controller and the filer to the running manager; the gate
	// calls it until it succeeds, once the kind is served.
	start func(context.Context) error
}

// NeedLeaderElection: the controller and the filer are the leader's.
func (g *gate) NeedLeaderElection() bool { return true }

// Start returns when the controllers are started, or ctx ends. It never
// returns an error: the manager must not stop because the kind is missing.
func (g *gate) Start(ctx context.Context) error {
	t := time.NewTicker(g.interval)
	defer t.Stop()
	for {
		_, err := g.mapper.RESTMapping(kogGVK.GroupKind(), kogGVK.Version)
		if err != nil {
			g.log.Error(err, "AgentClientRequest controller waiting: the KeycloakClientEnablement kind (keycloak.ogen.krateo.io/v1) is not served; install keycloak-config-kog >= 0.17.0")
		} else if err = g.start(ctx); err != nil {
			g.log.Error(err, "Cannot start the AgentClientRequest controller; trying again")
		} else {
			g.log.Info("AgentClientRequest controller starting: the KeycloakClientEnablement kind is served", "kind", kogGVK.String())
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}
