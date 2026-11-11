package main

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/krateo-platformops/plumbing/env"
	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/hubspot"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/accessrequest"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/option"
)

// arEnv is the prefix of the AccessRequest controller's settings (the chart
// maps values.accessRequest.controller onto them).
const arEnv = envVarPrefix + "_AR_"

// accessRequestOptions reads the AccessRequest controller's settings. It
// returns nil when the controller is off (the default).
func accessRequestOptions() (*option.AccessRequestOptions, error) {
	if !env.Bool(arEnv+"ENABLED", false) {
		return nil, nil
	}
	o := &option.AccessRequestOptions{
		Namespace:        env.String(arEnv+"NAMESPACE", "krateo-access-requests"),
		KeycloakBaseURL:  env.String(arEnv+"KEYCLOAK_URL", ""),
		KeycloakRealm:    env.String(arEnv+"KEYCLOAK_REALM", ""),
		KeycloakClient:   env.String(arEnv+"KEYCLOAK_CLIENT_ID", ""),
		KeycloakSecret:   secretRef(arEnv + "KEYCLOAK_SECRET_"),
		KeycloakInsecure: env.Bool(arEnv+"KEYCLOAK_INSECURE", false),

		Group:            env.String(arEnv+"GROUP", accessrequest.DefaultGroup),
		EmailLifespan:    env.Duration(arEnv+"EMAIL_LIFESPAN", accessrequest.DefaultEmailLifespan),
		EmailClientID:    env.String(arEnv+"EMAIL_CLIENT_ID", ""),
		EmailRedirectURI: env.String(arEnv+"EMAIL_REDIRECT_URI", ""),

		ClientConfigNamespace: env.String(arEnv+"CLIENTCONFIG_NAMESPACE", accessrequest.DefaultClientConfigNamespace),
		OIDCIssuer:            env.String(arEnv+"OIDC_ISSUER", ""),
	}
	var missing []string
	for k, v := range map[string]string{
		"KEYCLOAK_URL": o.KeycloakBaseURL, "KEYCLOAK_REALM": o.KeycloakRealm, "KEYCLOAK_CLIENT_ID": o.KeycloakClient,
		"KEYCLOAK_SECRET_NAMESPACE": o.KeycloakSecret.Namespace, "KEYCLOAK_SECRET_NAME": o.KeycloakSecret.Name,
		"KEYCLOAK_SECRET_KEY": o.KeycloakSecret.Key,
	} {
		if v == "" {
			missing = append(missing, arEnv+k)
		}
	}
	if o.EmailLifespan < time.Minute {
		return nil, fmt.Errorf("%sEMAIL_LIFESPAN must be at least 1m", arEnv)
	}

	if env.Bool(arEnv+"HUBSPOT_ENABLED", false) {
		h := &option.HubSpotOptions{
			Config: hubspot.Config{
				PortalID:                     env.String(arEnv+"HUBSPOT_PORTAL_ID", ""),
				FormGUID:                     env.String(arEnv+"HUBSPOT_FORM_GUID", ""),
				FormsBaseURL:                 env.String(arEnv+"HUBSPOT_FORMS_URL", hubspot.DefaultFormsBaseURL),
				APIBaseURL:                   env.String(arEnv+"HUBSPOT_API_URL", hubspot.DefaultAPIBaseURL),
				ProcessingConsentText:        env.String(arEnv+"HUBSPOT_PROCESSING_CONSENT_TEXT", ""),
				NewsletterSubscriptionTypeID: int64(env.Int(arEnv+"HUBSPOT_NEWSLETTER_SUBSCRIPTION_TYPE_ID", 0)),
				NewsletterConsentText:        env.String(arEnv+"HUBSPOT_NEWSLETTER_CONSENT_TEXT", ""),
				PageURI:                      env.String(arEnv+"HUBSPOT_PAGE_URI", ""),
				PageName:                     env.String(arEnv+"HUBSPOT_PAGE_NAME", ""),
			},
			TokenSecret: secretRef(arEnv + "HUBSPOT_TOKEN_SECRET_"),
		}
		for k, v := range map[string]string{
			"HUBSPOT_PORTAL_ID": h.Config.PortalID, "HUBSPOT_FORM_GUID": h.Config.FormGUID,
			"HUBSPOT_PROCESSING_CONSENT_TEXT": h.Config.ProcessingConsentText,
			"HUBSPOT_TOKEN_SECRET_NAMESPACE":  h.TokenSecret.Namespace, "HUBSPOT_TOKEN_SECRET_NAME": h.TokenSecret.Name,
			"HUBSPOT_TOKEN_SECRET_KEY": h.TokenSecret.Key,
		} {
			if v == "" {
				missing = append(missing, arEnv+k)
			}
		}
		o.HubSpot = h
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return nil, errors.New("the AccessRequest controller is enabled but unset: " + strings.Join(missing, ", "))
	}
	return o, nil
}

func secretRef(prefix string) commonv1.SecretKeySelector {
	return commonv1.SecretKeySelector{
		Reference: commonv1.Reference{
			Namespace: env.String(prefix+"NAMESPACE", ""),
			Name:      env.String(prefix+"NAME", ""),
		},
		Key: env.String(prefix+"KEY", ""),
	}
}
