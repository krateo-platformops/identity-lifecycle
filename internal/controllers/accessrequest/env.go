package accessrequest

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/krateo-platformops/plumbing/env"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/hubspot"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/mail"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/option"
)

// EnvPrefix is the prefix of the AccessRequest controller's settings (the
// chart maps values.accessRequest onto them).
const EnvPrefix = "IDENTITY_LIFECYCLE_AR_"

const arEnv = EnvPrefix

// groupPath is what a group's full path looks like: the test the chart makes (the template's
// checkAccessRequestGroup) before the controller ever starts.
var groupPath = regexp.MustCompile(`^(/[^/]+)+$`)

// OptionsFromEnv reads the AccessRequest controller's settings. It returns
// nil when the controller is off (the default).
func OptionsFromEnv() (*option.AccessRequestOptions, error) {
	if !env.Bool(arEnv+"ENABLED", false) {
		return nil, nil
	}
	o := &option.AccessRequestOptions{
		Namespace:          env.String(arEnv+"NAMESPACE", "krateo-access-requests"),
		QuotaName:          env.String(arEnv+"QUOTA_NAME", ""),
		KeycloakBaseURL:    env.String(arEnv+"KEYCLOAK_URL", ""),
		KeycloakRealm:      env.String(arEnv+"KEYCLOAK_REALM", ""),
		KeycloakClient:     env.String(arEnv+"KEYCLOAK_CLIENT_ID", ""),
		KeycloakIssuer:     env.String(arEnv+"KEYCLOAK_ISSUER", ""),
		KeycloakSecretFile: env.String(arEnv+"KEYCLOAK_SECRET_FILE", ""),
		KeycloakInsecure:   env.Bool(arEnv+"KEYCLOAK_INSECURE", false),

		Group:            env.String(arEnv+"GROUP", DefaultGroup),
		EmailLifespan:    env.Duration(arEnv+"EMAIL_LIFESPAN", DefaultEmailLifespan),
		EmailClientID:    env.String(arEnv+"EMAIL_CLIENT_ID", ""),
		EmailRedirectURI: env.String(arEnv+"EMAIL_REDIRECT_URI", ""),

		Authn: option.AuthnOptions{
			URL:       env.String(arEnv+"AUTHN_URL", ""),
			TokenFile: env.String(arEnv+"AUTHN_TOKEN_FILE", ""),
			CAFile:    env.String(arEnv+"AUTHN_CA_FILE", ""),
		},
		Confirmation: option.ConfirmationOptions{
			LinkBaseURL:     env.String(arEnv+"CONFIRM_LINK_BASE_URL", ""),
			TTL:             env.Duration(arEnv+"CONFIRM_TTL", DefaultConfirmationTTL),
			MaxNameChecks:   int32(env.Int(arEnv+"CONFIRM_MAX_NAME_CHECKS", DefaultMaxNameChecks)),
			MaxFinalSubmits: int32(env.Int(arEnv+"CONFIRM_MAX_FINAL_SUBMITS", DefaultMaxFinalSubmits)),
			ResultTTL:       env.Duration(arEnv+"CONFIRM_RESULT_TTL", DefaultResultTTL),
			MaxResends:      env.Int(arEnv+"CONFIRM_MAX_RESENDS", DefaultMaxResends),
			ResendInterval:  env.Duration(arEnv+"CONFIRM_RESEND_INTERVAL", DefaultResendInterval),
			Mail: mail.Config{
				Mode:             env.String(arEnv+"SMTP_MODE", mail.ModeXOAUTH2),
				Host:             env.String(arEnv+"SMTP_HOST", ""),
				Port:             env.Int(arEnv+"SMTP_PORT", 587),
				Mailbox:          env.String(arEnv+"SMTP_MAILBOX", ""),
				FromName:         env.String(arEnv+"SMTP_FROM_NAME", "Krateo"),
				TenantID:         env.String(arEnv+"SMTP_TENANT_ID", ""),
				ClientID:         env.String(arEnv+"SMTP_CLIENT_ID", ""),
				ClientSecretFile: env.String(arEnv+"SMTP_CLIENT_SECRET_FILE", ""),
			},
		},
	}
	o.Confirmation.ResendDisabled = !env.Bool(arEnv+"CONFIRM_RESEND_ENABLED", true)
	o.Confirmation.RepeatNoticeDisabled = !env.Bool(arEnv+"REPEAT_NOTICE_ENABLED", true)
	o.Confirmation.RepeatNoticeWindow = env.Duration(arEnv+"REPEAT_NOTICE_WINDOW", DefaultRepeatNoticeWindow)
	o.Confirmation.RepeatNoticeSignInURL = env.String(arEnv+"REPEAT_NOTICE_SIGN_IN_URL", "")
	o.ConflictRetry = option.ConflictRetryOptions{
		BackoffBase: env.Duration(arEnv+"CONFLICT_RETRY_BASE", DefaultConflictBackoffBase),
		BackoffMax:  env.Duration(arEnv+"CONFLICT_RETRY_MAX", DefaultConflictBackoffMax),
		MaxAttempts: int64(env.Int(arEnv+"CONFLICT_RETRY_ATTEMPTS", DefaultConflictMaxAttempts)),
	}
	// Parsed strictly: env.Duration would read a typo as "unset", which here is "off".
	if v := strings.TrimSpace(env.String(arEnv+"RETENTION_AFTER_DECISION", "")); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return nil, fmt.Errorf("%sRETENTION_AFTER_DECISION %q is not a Go duration (for example 720h)", arEnv, v)
		}
		o.RetentionAfterDecision = d
	}
	if o.RetentionAfterDecision < 0 {
		return nil, fmt.Errorf("%sRETENTION_AFTER_DECISION must not be negative", arEnv)
	}
	if o.RetentionAfterDecision > 0 && o.RetentionAfterDecision < MinRetention {
		return nil, fmt.Errorf("%sRETENTION_AFTER_DECISION must be at least %s (or 0 for off)", arEnv, MinRetention)
	}
	var missing []string
	need := func(k, v string) {
		if v == "" {
			missing = append(missing, arEnv+k)
		}
	}
	need("KEYCLOAK_URL", o.KeycloakBaseURL)
	need("KEYCLOAK_REALM", o.KeycloakRealm)
	need("KEYCLOAK_CLIENT_ID", o.KeycloakClient)
	need("KEYCLOAK_ISSUER", o.KeycloakIssuer)
	need("KEYCLOAK_SECRET_FILE", o.KeycloakSecretFile)
	need("AUTHN_URL", o.Authn.URL)
	need("AUTHN_TOKEN_FILE", o.Authn.TokenFile)
	need("CONFIRM_LINK_BASE_URL", o.Confirmation.LinkBaseURL)
	need("SMTP_HOST", o.Confirmation.Mail.Host)
	need("SMTP_MAILBOX", o.Confirmation.Mail.Mailbox)
	switch o.Confirmation.Mail.Mode {
	case mail.ModeXOAUTH2:
		need("SMTP_TENANT_ID", o.Confirmation.Mail.TenantID)
		need("SMTP_CLIENT_ID", o.Confirmation.Mail.ClientID)
		need("SMTP_CLIENT_SECRET_FILE", o.Confirmation.Mail.ClientSecretFile)
	case mail.ModePlain:
	default:
		return nil, fmt.Errorf("%sSMTP_MODE must be %s or %s", arEnv, mail.ModeXOAUTH2, mail.ModePlain)
	}
	if o.Authn.CAFile != "" && !strings.HasPrefix(o.Authn.URL, "https://") {
		// A CA bundle only means something for https: with http it would be ignored, and the
		// operator who set it believes the call is verified when it is not.
		return nil, fmt.Errorf("%sAUTHN_CA_FILE is set but %sAUTHN_URL is not https:// (%q)", arEnv, arEnv, o.Authn.URL)
	}
	if g := o.Group; !groupPath.MatchString(g) {
		// The membership is written by the keycloak KOG from the group's full path ("/parent/child": a
		// name is unique only among the groups of one parent). A bare name is refused here, not
		// resolved: a bare name needs the admin-API lookup this controller no longer makes, and
		// could match another group than the one meant.
		return nil, fmt.Errorf("%sGROUP (accessRequest.group) must be the group's full path in the realm (for example /tenants or /parent/child). A bare name (here %q) is no longer accepted: releases up to 0.12.0 defaulted to the bare name \"tenants\" and stored it in existing installs. Before upgrading, set accessRequest.group to that group's full path (for the old default, usually /tenants: check the group's path in the realm)", arEnv, g)
	}
	if o.EmailLifespan < time.Minute {
		return nil, fmt.Errorf("%sEMAIL_LIFESPAN must be at least 1m", arEnv)
	}
	if u := o.Confirmation.RepeatNoticeSignInURL; u != "" {
		if p, err := url.Parse(u); err != nil || p.Scheme != "https" || p.Host == "" {
			return nil, fmt.Errorf("%sREPEAT_NOTICE_SIGN_IN_URL must be an absolute https URL", arEnv)
		}
	}
	if o.Confirmation.RepeatNoticeWindow < time.Minute {
		return nil, fmt.Errorf("%sREPEAT_NOTICE_WINDOW must be at least 1m", arEnv)
	}
	if o.Confirmation.MaxResends < 1 || o.Confirmation.MaxResends > 10 {
		return nil, fmt.Errorf("%sCONFIRM_MAX_RESENDS must be between 1 and 10", arEnv)
	}
	if o.Confirmation.ResendInterval < 10*time.Second {
		return nil, fmt.Errorf("%sCONFIRM_RESEND_INTERVAL must be at least 10s", arEnv)
	}
	if cr := o.ConflictRetry; cr.BackoffBase <= 0 || cr.BackoffMax < cr.BackoffBase || cr.MaxAttempts < 1 {
		return nil, fmt.Errorf("%sCONFLICT_RETRY_BASE must be positive, CONFLICT_RETRY_MAX at least the base, and CONFLICT_RETRY_ATTEMPTS at least 1", arEnv)
	}
	if o.Confirmation.TTL < time.Minute {
		return nil, fmt.Errorf("%sCONFIRM_TTL must be at least 1m", arEnv)
	}

	if env.Bool(arEnv+"PRIOR_TRIAL_ENABLED", false) {
		o.PriorTrial = &option.PriorTrialOptions{
			Namespace:  env.String(arEnv+"PRIOR_TRIAL_NAMESPACE", DefaultPriorTrialNamespace),
			LedgerName: env.String(arEnv+"PRIOR_TRIAL_LEDGER", DefaultTrialLedger),
			PlansName:  env.String(arEnv+"PRIOR_TRIAL_PLANS", DefaultTenantPlans),
		}
		need("PRIOR_TRIAL_NAMESPACE", o.PriorTrial.Namespace)
		need("PRIOR_TRIAL_LEDGER", o.PriorTrial.LedgerName)
		need("PRIOR_TRIAL_PLANS", o.PriorTrial.PlansName)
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
				FormUsernameProperty:         env.String(arEnv+"HUBSPOT_FORM_USERNAME_PROPERTY", ""),
				PageURI:                      env.String(arEnv+"HUBSPOT_PAGE_URI", ""),
				PageName:                     env.String(arEnv+"HUBSPOT_PAGE_NAME", ""),
			},
			TokenFile: env.String(arEnv+"HUBSPOT_TOKEN_FILE", ""),
		}
		need("HUBSPOT_PORTAL_ID", h.Config.PortalID)
		need("HUBSPOT_FORM_GUID", h.Config.FormGUID)
		need("HUBSPOT_PROCESSING_CONSENT_TEXT", h.Config.ProcessingConsentText)
		need("HUBSPOT_TOKEN_FILE", h.TokenFile)
		o.HubSpot = h
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return nil, errors.New("the AccessRequest controller is enabled but unset: " + strings.Join(missing, ", "))
	}
	return o, nil
}
