package groupmembership

import (
	"github.com/krateo-platformops/plumbing/env"

	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/option"
)

// EnvPrefix is the prefix of the controller's settings (the chart maps
// values.groupMemberships.kog onto them).
const EnvPrefix = "IDENTITY_LIFECYCLE_GM_"

// Defaults: the kind keycloak-config-kog >= 0.23.0 serves for a membership.
const (
	DefaultKOGGroup   = "keycloak.ogen.krateo.io"
	DefaultKOGVersion = "v1"
	DefaultKOGKind    = "KeycloakUserGroupMembership"
)

// OptionsFromEnv reads the controller's settings. It never fails: a missing
// configurationRef is reported by Setup, which leaves the controller off.
func OptionsFromEnv() *option.GroupMembershipOptions {
	return &option.GroupMembershipOptions{
		KOGConfigurationName:      env.String(EnvPrefix+"KOG_CONFIGURATION_NAME", ""),
		KOGConfigurationNamespace: env.String(EnvPrefix+"KOG_CONFIGURATION_NAMESPACE", ""),
		KOGGroup:                  env.String(EnvPrefix+"KOG_GROUP", DefaultKOGGroup),
		KOGVersion:                env.String(EnvPrefix+"KOG_VERSION", DefaultKOGVersion),
		KOGKind:                   env.String(EnvPrefix+"KOG_KIND", DefaultKOGKind),
	}
}
