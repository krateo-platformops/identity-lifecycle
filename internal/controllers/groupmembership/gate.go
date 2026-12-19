package groupmembership

import (
	"context"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/krateo-platformops/provider-runtime/pkg/logging"
)

// A gate holds the GroupMembership controller back until the cluster serves
// the KeycloakUserGroupMembership kind (keycloak-config-kog >= 0.23.0): a
// controller that watches an unserved kind fails the whole manager, and the
// other controllers with it. The manager's mapper rediscovers on a miss, so a
// CRD installed later is seen without a restart. A leader-only runnable: only
// the leader waits, and only the leader starts the controller.
type gate struct {
	mapper   meta.RESTMapper
	gvk      schema.GroupVersionKind
	interval time.Duration
	log      logging.Logger
	// start adds the controller to the running manager; the gate calls it
	// until it succeeds once the kind is served.
	start func(context.Context) error
}

// NeedLeaderElection: the controller is the leader's.
func (g *gate) NeedLeaderElection() bool { return true }

// Start returns when the controller is started, or ctx ends. It never returns
// an error: the manager must not stop because the kind is missing.
func (g *gate) Start(ctx context.Context) error {
	t := time.NewTicker(g.interval)
	defer t.Stop()
	for {
		_, err := g.mapper.RESTMapping(g.gvk.GroupKind(), g.gvk.Version)
		if err != nil {
			g.log.Error(err, "GroupMembership controller waiting: the membership kind is not served (install keycloak-config-kog >= 0.23.0); no GroupMembership is reconciled meanwhile", "kind", g.gvk.String())
		} else if err = g.start(ctx); err != nil {
			g.log.Error(err, "Cannot start the GroupMembership controller; trying again")
		} else {
			g.log.Info("GroupMembership controller starting: the membership kind is served", "kind", g.gvk.String())
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}
