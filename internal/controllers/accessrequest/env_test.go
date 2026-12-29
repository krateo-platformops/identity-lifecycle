package accessrequest

import (
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/mail"
	"github.com/krateo-platformops/identity-lifecycle/internal/naming"
)

func TestAccessRequestOptions(t *testing.T) {
	if o, err := OptionsFromEnv(); o != nil || err != nil {
		t.Fatalf("off by default: got %+v %v", o, err)
	}

	t.Setenv(arEnv+"ENABLED", "true")
	_, err := OptionsFromEnv()
	for _, k := range []string{"KEYCLOAK_URL", "KEYCLOAK_ISSUER", "KEYCLOAK_SECRET_FILE", "AUTHN_URL", "AUTHN_TOKEN_FILE", "CONFIRM_LINK_BASE_URL",
		"SMTP_HOST", "SMTP_MAILBOX", "SMTP_CLIENT_ID", "SMTP_SECRET_FILE", "SMTP_TOKEN_URL", "SMTP_TOKEN_SCOPE"} {
		if err == nil || !strings.Contains(err.Error(), arEnv+k) {
			t.Fatalf("enabled without settings: want an error naming %s, got %v", k, err)
		}
	}
	for k, v := range map[string]string{
		"KEYCLOAK_URL": "https://kc.example.com", "KEYCLOAK_REALM": "r", "KEYCLOAK_CLIENT_ID": "c", "KEYCLOAK_ISSUER": "https://kc.example.com/realms/r",
		"KEYCLOAK_SECRET_FILE": "/var/run/secrets/keycloak/clientSecret",
		"AUTHN_URL":            "http://authn-internal.krateo-system.svc:8090", "AUTHN_TOKEN_FILE": "/var/run/secrets/authn/token",
		"CONFIRM_LINK_BASE_URL": "https://cmp.example.com/request-access/confirm",
		"SMTP_HOST":             "smtp.example.com", "SMTP_MAILBOX": "noreply@example.com",
		"SMTP_CLIENT_ID": "a", "SMTP_SECRET_FILE": "/var/run/secrets/smtp/secret",
		"SMTP_TOKEN_URL": "https://idp.example.com/oauth2/token", "SMTP_TOKEN_SCOPE": "smtp.send",
	} {
		t.Setenv(arEnv+k, v)
	}
	o, err := OptionsFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if o.Confirmation.RepeatNoticeDisabled || o.Confirmation.RepeatNoticeWindow != 24*time.Hour {
		t.Fatalf("the repeat notice is on by default, 24h: %+v", o.Confirmation)
	}
	if o.Namespace != "krateo-access-requests" || o.Group != "/tenants" || o.EmailLifespan != 72*time.Hour || o.CRM != nil ||
		o.Confirmation.TTL != 24*time.Hour || o.Confirmation.MaxNameChecks != 10 || o.Confirmation.MaxFinalSubmits != 3 || o.Confirmation.ResultTTL != time.Minute || o.Confirmation.Mail.Mode != mail.ModeXOAUTH2 ||
		o.Confirmation.Mail.Port != 587 || o.KeycloakSecretFile == "" || o.Authn.TokenFile == "" {
		t.Fatalf("defaults: %+v", o)
	}

	// The lists of refused names: empty by default, read from the two variables, and one that cannot be read stops the start.
	if o.RefusedNames.Prefixes != nil || o.RefusedNames.Parts != nil {
		t.Fatalf("no lists by default: %+v", o.RefusedNames)
	}
	t.Setenv(naming.EnvRefusedPrefixes, "t-")
	t.Setenv(naming.EnvRefusedParts, "-t-")
	if o2, err := OptionsFromEnv(); err != nil || o2.RefusedNames.UsernameRule("max-t-meier") != naming.RuleReserved || o2.RefusedNames.UsernameRule("t-ray") != naming.RuleReserved {
		t.Fatalf("the lists are read: %v %v", o2, err)
	}
	t.Setenv(naming.EnvRefusedParts, "-t-,")
	if _, err := OptionsFromEnv(); err == nil {
		t.Fatal("a list with an empty entry is refused")
	}
	t.Setenv(naming.EnvRefusedPrefixes, "")
	t.Setenv(naming.EnvRefusedParts, "")

	// The mail's actions: the checked list, the default filled in; an invalid list stops the start.
	if strings.Join(o.EmailActions, ",") != "VERIFY_EMAIL,UPDATE_PASSWORD" {
		t.Fatalf("the default list is filled in: %v", o.EmailActions)
	}
	t.Setenv(arEnv+"EMAIL_ACTIONS", "VERIFY_EMAIL, UPDATE_PASSWORD,CONFIGURE_TOTP")
	if o2, err := OptionsFromEnv(); err != nil || strings.Join(o2.EmailActions, ",") != "VERIFY_EMAIL,UPDATE_PASSWORD,CONFIGURE_TOTP" {
		t.Fatalf("a configured list is kept: %v %v", o2, err)
	}
	t.Setenv(arEnv+"EMAIL_ACTIONS", "VERIFY_EMAIL,CONFIGURE_TOTP")
	if _, err := OptionsFromEnv(); err == nil || !strings.Contains(err.Error(), "UPDATE_PASSWORD") {
		t.Fatalf("a list without a password is refused, not replaced by the default: %v", err)
	}
	t.Setenv(arEnv+"EMAIL_ACTIONS", "")

	if o.Confirmation.Mail.TLS != mail.TLSStartTLS {
		t.Fatalf("TLS defaults to starttls: %q", o.Confirmation.Mail.TLS)
	}
	// xoauth2 without its token endpoint or scope is a startup error naming each.
	t.Setenv(arEnv+"SMTP_TOKEN_URL", "")
	t.Setenv(arEnv+"SMTP_TOKEN_SCOPE", "")
	if _, err := OptionsFromEnv(); err == nil || !strings.Contains(err.Error(), arEnv+"SMTP_TOKEN_URL") || !strings.Contains(err.Error(), arEnv+"SMTP_TOKEN_SCOPE") {
		t.Fatalf("xoauth2 without token url and scope: got %v", err)
	}
	t.Setenv(arEnv+"SMTP_TOKEN_SCOPE", "smtp.send")
	t.Setenv(arEnv+"SMTP_TOKEN_URL", "http://idp.example.com/oauth2/token")
	if _, err := OptionsFromEnv(); err == nil || !strings.Contains(err.Error(), "SMTP_TOKEN_URL must be an https://") {
		t.Fatalf("an http token URL is a startup error: got %v", err)
	}
	t.Setenv(arEnv+"SMTP_TOKEN_URL", "https://idp.example.com/oauth2/token")
	t.Setenv(arEnv+"SMTP_MODE", "plain")
	t.Setenv(arEnv+"SMTP_TLS", "implicit")
	if _, err := OptionsFromEnv(); err == nil || !strings.Contains(err.Error(), "SMTP_TLS is implicit but SMTP_MODE is plain") {
		t.Fatalf("implicit TLS with plain is a startup error: got %v", err)
	}
	t.Setenv(arEnv+"SMTP_TLS", "starttls")
	t.Setenv(arEnv+"SMTP_MODE", "basic")
	t.Setenv(arEnv+"SMTP_CLIENT_ID", "")
	if _, err := OptionsFromEnv(); err != nil {
		t.Fatalf("basic mode needs a host, a mailbox and a password file only: %v", err)
	}
	t.Setenv(arEnv+"SMTP_SECRET_FILE", "")
	if _, err := OptionsFromEnv(); err == nil || !strings.Contains(err.Error(), arEnv+"SMTP_SECRET_FILE") {
		t.Fatalf("basic without a password file: got %v", err)
	}
	t.Setenv(arEnv+"SMTP_SECRET_FILE", "/var/run/secrets/smtp/secret")
	t.Setenv(arEnv+"SMTP_TLS", "ssl")
	if _, err := OptionsFromEnv(); err == nil || !strings.Contains(err.Error(), "SMTP_TLS") {
		t.Fatalf("an unknown TLS mode: got %v", err)
	}
	t.Setenv(arEnv+"SMTP_TLS", "implicit")
	if o, err := OptionsFromEnv(); err != nil || o.Confirmation.Mail.TLS != mail.TLSImplicit {
		t.Fatalf("implicit TLS: %v", err)
	}
	t.Setenv(arEnv+"SMTP_CA_FILE", "/etc/identity-lifecycle/smtp-ca/ca.crt")
	if o, err := OptionsFromEnv(); err != nil || o.Confirmation.Mail.CAFile == "" {
		t.Fatalf("a CA bundle with basic: %v", err)
	}
	t.Setenv(arEnv+"SMTP_TLS", "starttls")
	t.Setenv(arEnv+"SMTP_MODE", "plain")
	if _, err := OptionsFromEnv(); err == nil || !strings.Contains(err.Error(), "SMTP_CA_FILE is set but SMTP_MODE is plain") {
		t.Fatalf("a CA bundle with plain is a startup error: got %v", err)
	}
	t.Setenv(arEnv+"SMTP_CA_FILE", "")
	if _, err := OptionsFromEnv(); err != nil {
		t.Fatalf("plain mode needs no credentials: %v", err)
	}
	t.Setenv(arEnv+"SMTP_MODE", "starttls-please")
	if _, err := OptionsFromEnv(); err == nil || !strings.Contains(err.Error(), "SMTP_MODE") {
		t.Fatalf("an unknown mode: got %v", err)
	}
	t.Setenv(arEnv+"SMTP_MODE", "plain")

	// The prior-trial check: off unless enabled, then the trial-reaper's names.
	if o, _ := OptionsFromEnv(); o.PriorTrial != nil {
		t.Fatalf("prior trial is off by default: %+v", o.PriorTrial)
	}
	t.Setenv(arEnv+"PRIOR_TRIAL_ENABLED", "true")
	if o, err := OptionsFromEnv(); err != nil || o.PriorTrial == nil || o.PriorTrial.Namespace != "krateo-system" ||
		o.PriorTrial.LedgerName != "trial-ledger" || o.PriorTrial.PlansName != "tenant-plans" {
		t.Fatalf("prior trial defaults: %+v %v", o, err)
	}
	t.Setenv(arEnv+"PRIOR_TRIAL_LEDGER", "my-ledger")
	if o, _ := OptionsFromEnv(); o.PriorTrial.LedgerName != "my-ledger" {
		t.Fatalf("ledger name: %+v", o.PriorTrial)
	}
	t.Setenv(arEnv+"PRIOR_TRIAL_ENABLED", "false")

	t.Setenv(arEnv+"CRM_ENABLED", "true")
	if _, err := OptionsFromEnv(); err == nil || !strings.Contains(err.Error(), arEnv+"CRM_PROVIDER") {
		t.Fatalf("CRM enabled without a provider: got %v", err)
	}
	t.Setenv(arEnv+"CRM_PROVIDER", "nope")
	if _, err := OptionsFromEnv(); err == nil || !strings.Contains(err.Error(), "unknown CRM provider") || !strings.Contains(err.Error(), "hubspot") {
		t.Fatalf("an unknown provider is refused and the known ones listed: got %v", err)
	}
	t.Setenv(arEnv+"CRM_PROVIDER", "hubspot")
	if _, err := OptionsFromEnv(); err == nil || !strings.Contains(err.Error(), arEnv+"CRM_HUBSPOT_TOKEN_FILE") {
		t.Fatalf("HubSpot enabled without settings: got %v", err)
	}
	t.Setenv(arEnv+"CRM_HUBSPOT_PORTAL_ID", "1")
	t.Setenv(arEnv+"CRM_HUBSPOT_FORM_GUID", "form-1")
	t.Setenv(arEnv+"CRM_HUBSPOT_PROCESSING_CONSENT_TEXT", "I agree")
	t.Setenv(arEnv+"CRM_HUBSPOT_TOKEN_FILE", "/var/run/token")
	t.Setenv(arEnv+"CRM_HUBSPOT_FORM_USERNAME_PROPERTY", "username")
	if _, err := OptionsFromEnv(); err == nil || !strings.Contains(err.Error(), arEnv+"CRM_HUBSPOT_FORMS_URL") {
		t.Fatalf("HubSpot enabled without a Forms host is a startup error naming it: got %v", err)
	}
	t.Setenv(arEnv+"CRM_HUBSPOT_FORMS_URL", "https://forms.example.com")
	if o, err := OptionsFromEnv(); err != nil || o.CRM == nil || o.CRM.Name() != "hubspot" {
		t.Fatalf("a complete HubSpot setting builds the provider: %v %v", o, err)
	}
	// The retention window must leave time for the copy's writes: longer than twice the margin when the copy is on.
	need := 2 * crmMargin(func() crm.Provider { o, _ := OptionsFromEnv(); return o.CRM }())
	for _, c := range []struct {
		window time.Duration
		ok     bool
	}{{need - time.Second, false}, {need, false}, {need + time.Second, true}} {
		t.Setenv(arEnv+"RETENTION_AFTER_DECISION", c.window.String())
		o, err := OptionsFromEnv()
		if c.ok != (err == nil) || (err != nil && (!strings.Contains(err.Error(), "RETENTION_AFTER_DECISION") || !strings.Contains(err.Error(), "CRM_ENABLED"))) {
			t.Fatalf("window %s with the copy on: accepted=%v, error %v", c.window, err == nil, err)
		}
		if err == nil && o.RetentionAfterDecision != c.window {
			t.Fatalf("window %s read as %s", c.window, o.RetentionAfterDecision)
		}
	}
	t.Setenv(arEnv+"CRM_ENABLED", "false")
	t.Setenv(arEnv+"RETENTION_AFTER_DECISION", time.Minute.String()) // copy off: the shortest window is still accepted
	if _, err := OptionsFromEnv(); err != nil {
		t.Fatalf("1m with the copy off: %v", err)
	}
	t.Setenv(arEnv+"RETENTION_AFTER_DECISION", "")

	// authn's internal TLS: a CA bundle only means something for https.
	t.Setenv(arEnv+"AUTHN_CA_FILE", "/etc/identity-lifecycle/authn-ca/ca.crt")
	if _, err := OptionsFromEnv(); err == nil || !strings.Contains(err.Error(), "AUTHN_CA_FILE") {
		t.Fatalf("a CA bundle with an http authn URL must be refused: got %v", err)
	}
	t.Setenv(arEnv+"AUTHN_URL", "https://authn-internal.krateo-system.svc:8090")
	if o, err := OptionsFromEnv(); err != nil || o.Authn.CAFile != "/etc/identity-lifecycle/authn-ca/ca.crt" {
		t.Fatalf("https + CA bundle: got %+v %v", o, err)
	}
	t.Setenv(arEnv+"AUTHN_CA_FILE", "")
	t.Setenv(arEnv+"AUTHN_URL", "http://authn-internal.krateo-system.svc:8090")

	t.Setenv(arEnv+"EMAIL_LIFESPAN", "10s")
	if _, err := OptionsFromEnv(); err == nil || !strings.Contains(err.Error(), "EMAIL_LIFESPAN") {
		t.Fatalf("a 10s link: got %v", err)
	}
}

func TestRepeatNoticeEnv(t *testing.T) {
	for k, v := range map[string]string{
		"ENABLED": "true", "KEYCLOAK_URL": "https://kc.example.com", "KEYCLOAK_REALM": "r", "KEYCLOAK_CLIENT_ID": "c",
		"KEYCLOAK_ISSUER": "https://kc.example.com/realms/r", "KEYCLOAK_SECRET_FILE": "/s", "AUTHN_URL": "http://authn:8090",
		"AUTHN_TOKEN_FILE": "/t", "CONFIRM_LINK_BASE_URL": "https://cmp.example.com/c", "SMTP_HOST": "h", "SMTP_MAILBOX": "m",
		"SMTP_MODE": "plain", "REPEAT_NOTICE_ENABLED": "false", "REPEAT_NOTICE_WINDOW": "48h",
	} {
		t.Setenv(arEnv+k, v)
	}
	o, err := OptionsFromEnv()
	if err != nil || !o.Confirmation.RepeatNoticeDisabled || o.Confirmation.RepeatNoticeWindow != 48*time.Hour {
		t.Fatalf("off and 48h: %+v %v", o, err)
	}
	t.Setenv(arEnv+"REPEAT_NOTICE_WINDOW", "10s")
	if _, err := OptionsFromEnv(); err == nil || !strings.Contains(err.Error(), "REPEAT_NOTICE_WINDOW") {
		t.Fatalf("a window under 1m is refused: %v", err)
	}
	t.Setenv(arEnv+"REPEAT_NOTICE_WINDOW", "48h")
	t.Setenv(arEnv+"REPEAT_NOTICE_SIGN_IN_URL", "https://cmp.example.com/cmp/")
	if o, err := OptionsFromEnv(); err != nil || o.Confirmation.RepeatNoticeSignInURL != "https://cmp.example.com/cmp/" {
		t.Fatalf("sign-in URL read: %+v %v", o, err)
	}
	t.Setenv(arEnv+"REPEAT_NOTICE_SIGN_IN_URL", "http://cmp.example.com/")
	if _, err := OptionsFromEnv(); err == nil || !strings.Contains(err.Error(), "REPEAT_NOTICE_SIGN_IN_URL") {
		t.Fatalf("a non-https sign-in URL is refused: %v", err)
	}
}

func TestConflictRetryEnv(t *testing.T) {
	for k, v := range map[string]string{
		"ENABLED": "true", "KEYCLOAK_URL": "https://kc.example.com", "KEYCLOAK_REALM": "r", "KEYCLOAK_CLIENT_ID": "c",
		"KEYCLOAK_ISSUER": "https://kc.example.com/realms/r", "KEYCLOAK_SECRET_FILE": "/s", "AUTHN_URL": "http://authn:8090",
		"AUTHN_TOKEN_FILE": "/t", "CONFIRM_LINK_BASE_URL": "https://cmp.example.com/c", "SMTP_HOST": "h", "SMTP_MAILBOX": "m",
		"SMTP_MODE": "plain",
	} {
		t.Setenv(arEnv+k, v)
	}
	o, err := OptionsFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if c := o.ConflictRetry; c.BackoffBase != 30*time.Second || c.BackoffMax != 10*time.Minute || c.MaxAttempts != 8 {
		t.Fatalf("conflict retry defaults 30s / 10m / 8: %+v", c)
	}

	t.Setenv(arEnv+"CONFLICT_RETRY_BASE", "5s")
	t.Setenv(arEnv+"CONFLICT_RETRY_MAX", "1m")
	t.Setenv(arEnv+"CONFLICT_RETRY_ATTEMPTS", "3")
	o, err = OptionsFromEnv()
	if err != nil || o.ConflictRetry.BackoffBase != 5*time.Second || o.ConflictRetry.BackoffMax != time.Minute || o.ConflictRetry.MaxAttempts != 3 {
		t.Fatalf("settings read: %+v %v", o, err)
	}

	for name, kv := range map[string][2]string{
		"zero attempts":      {"CONFLICT_RETRY_ATTEMPTS", "0"},
		"zero base":          {"CONFLICT_RETRY_BASE", "0s"},
		"max under the base": {"CONFLICT_RETRY_MAX", "1s"},
		"negative max":       {"CONFLICT_RETRY_MAX", "-1m"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(arEnv+kv[0], kv[1])
			if _, err := OptionsFromEnv(); err == nil || !strings.Contains(err.Error(), "CONFLICT_RETRY") {
				t.Fatalf("refused, naming the setting: %v", err)
			}
		})
	}
}

// The group an approved user joins is a path: a GroupMembership is written by the
// keycloak KOG from the path, and a bare name is not resolved here.
func TestGroupIsAPath(t *testing.T) {
	for k, v := range map[string]string{
		"ENABLED": "true", "KEYCLOAK_URL": "https://kc.example.com", "KEYCLOAK_REALM": "r", "KEYCLOAK_CLIENT_ID": "c",
		"KEYCLOAK_ISSUER": "https://kc.example.com/realms/r", "KEYCLOAK_SECRET_FILE": "/s", "AUTHN_URL": "http://authn:8090",
		"AUTHN_TOKEN_FILE": "/t", "CONFIRM_LINK_BASE_URL": "https://cmp.example.com/c", "SMTP_HOST": "h", "SMTP_MAILBOX": "m",
		"SMTP_MODE": "plain",
	} {
		t.Setenv(arEnv+k, v)
	}
	t.Setenv(arEnv+"GROUP", "/org/dev")
	if o, err := OptionsFromEnv(); err != nil || o.Group != "/org/dev" {
		t.Fatalf("a nested path is accepted: %+v %v", o, err)
	}
	for _, bad := range []string{"tenants", "org/dev", "/", "/org/", "//org", "/org//dev", ""} {
		t.Setenv(arEnv+"GROUP", bad)
		if _, err := OptionsFromEnv(); err == nil || !strings.Contains(err.Error(), "GROUP") {
			t.Fatalf("%q must be refused, naming the setting: %v", bad, err)
		} else if !strings.Contains(err.Error(), "must be the group's full path") || !strings.Contains(err.Error(), "up to 0.12.0") {
			t.Fatalf("%q: the refusal does not explain itself: %v", bad, err)
		}
	}
}
