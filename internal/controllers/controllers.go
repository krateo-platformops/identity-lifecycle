package controllers

import (
	ctrl "sigs.k8s.io/controller-runtime"

	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/accessrequest"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/accountinvitation"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/agentclientrequest"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/agentregistration"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/option"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/groupmembership"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/userlifecycle"
)

// Setup creates all controllers with the supplied logger and adds them to
// the supplied manager.
func Setup(mgr ctrl.Manager, o option.SetupOptions) error {
	for _, setup := range []func(ctrl.Manager, option.SetupOptions) error{
		userlifecycle.Setup,
		groupmembership.Setup,
		accessrequest.Setup,      // a no-op unless o.AccessRequest is set
		accountinvitation.Setup,  // a no-op unless o.AccountInvitation is set
		agentregistration.Setup,  // a no-op unless o.AgentRegistrationCleanup is set
		agentclientrequest.Setup, // a no-op unless o.AgentClientRequest is set
	} {
		if err := setup(mgr, o); err != nil {
			return err
		}
	}
	return nil
}
