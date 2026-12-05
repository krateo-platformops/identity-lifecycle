package agentclientrequest

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/krateo-platformops/plumbing/env"

	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/option"
)

// EnvPrefix is the prefix of the controller's settings (the chart maps
// values.agentClientRequests onto them).
const EnvPrefix = "IDENTITY_LIFECYCLE_ACR_"

// Defaults.
const (
	DefaultInterval     = 5 * time.Minute
	DefaultCleanupAfter = 168 * time.Hour
)

// OptionsFromEnv reads the controller's settings; nil when it is off. The
// realm is read with the AccessRequest client (which holds view-events when the
// realm chart enables agentRegistration), so it needs the AccessRequest
// controller's settings.
func OptionsFromEnv(ar *option.AccessRequestOptions) (*option.AgentClientRequestOptions, error) {
	if !env.Bool(EnvPrefix+"ENABLED", false) {
		return nil, nil
	}
	if ar == nil {
		return nil, fmt.Errorf("%sENABLED needs the AccessRequest controller (its namespace, its Keycloak client and its deciders)", EnvPrefix)
	}
	o := &option.AgentClientRequestOptions{
		Namespace:          ar.Namespace,
		KeycloakBaseURL:    ar.KeycloakBaseURL,
		KeycloakRealm:      ar.KeycloakRealm,
		KeycloakClient:     ar.KeycloakClient,
		KeycloakSecretFile: ar.KeycloakSecretFile,
		KeycloakInsecure:   ar.KeycloakInsecure,

		Interval:                  env.Duration(EnvPrefix+"INTERVAL", DefaultInterval),
		CleanupAfter:              env.Duration(EnvPrefix+"CLEANUP_AFTER", DefaultCleanupAfter),
		KOGRealm:                  env.String(EnvPrefix+"KOG_REALM", ar.KeycloakRealm),
		KOGConfigurationName:      env.String(EnvPrefix+"KOG_CONFIGURATION_NAME", ""),
		KOGConfigurationNamespace: env.String(EnvPrefix+"KOG_CONFIGURATION_NAMESPACE", ""),
	}
	var missing []string
	if o.KOGConfigurationName == "" {
		missing = append(missing, EnvPrefix+"KOG_CONFIGURATION_NAME")
	}
	if o.KOGConfigurationNamespace == "" {
		missing = append(missing, EnvPrefix+"KOG_CONFIGURATION_NAMESPACE")
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return nil, errors.New("the AgentClientRequest controller is enabled but unset: " + strings.Join(missing, ", "))
	}
	if o.Interval < time.Minute {
		return nil, fmt.Errorf("%sINTERVAL must be at least 1m", EnvPrefix)
	}
	if o.CleanupAfter < 24*time.Hour {
		return nil, fmt.Errorf("%sCLEANUP_AFTER must be at least 24h", EnvPrefix)
	}
	return o, nil
}
