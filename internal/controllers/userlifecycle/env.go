package userlifecycle

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/krateo-platformops/identity-lifecycle/internal/accountlist"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/option"
)

// EnvPrefix is the prefix of the settings that end a person's access (the chart maps values.userLifecycle onto them).
const EnvPrefix = "IDENTITY_LIFECYCLE_UL_"

// Defaults of the mark: the label and its value, and the annotation changed when a binding came back.
const (
	DefaultMarkLabel         = "identity.krateo.io/access"
	DefaultMarkValue         = "none"
	DefaultTriggerAnnotation = "identity.krateo.io/access-rechecked-at"

	// DefaultSecondLook is how long after the last deletion the bindings are searched again.
	DefaultSessionEndMargin = 900 // seconds
	DefaultSecondLook       = 10 * time.Second
)

// The membership kind of keycloak-config-kog, as the GroupMembership controller has it.
const (
	DefaultKOGGroup = "keycloak.ogen.krateo.io"
	DefaultKOGKind  = "KeycloakUserGroupMembership"

	// MaxKeep is how many paths the provider-groups step can be told to keep.
	MaxKeep = 100
)

// OptionsFromEnv reads the settings. Unset is off: only the chart turns a part on. A value that does not mean anything is an error
// at start, never a silent fallback to a safer or a riskier setting.
func OptionsFromEnv() (*option.UserLifecycleOptions, error) {
	get := func(key, def string) string {
		if v, ok := os.LookupEnv(EnvPrefix + key); ok && v != "" {
			return v
		}
		return def
	}
	o := &option.UserLifecycleOptions{
		Search:         get("SEARCH", option.SearchLabelled),
		SharedBindings: get("SHARED_BINDINGS", option.SharedDelete),
		SecondLook:     DefaultSecondLook,

		AccountMadeAgain: get("ACCOUNT_MADE_AGAIN", option.AccountMadeAgainReport),
		AccessMark: option.AccessMarkOptions{
			OwnerAnnotation:   get("OWNER_ANNOTATION", ""),
			PolicyName:        get("POLICY_NAME", ""),
			Label:             get("MARK_LABEL", DefaultMarkLabel),
			Value:             get("MARK_VALUE", DefaultMarkValue),
			TriggerAnnotation: get("TRIGGER_ANNOTATION", DefaultTriggerAnnotation),
		},
	}
	selector, err := parseSelector(get("NAMESPACE_SELECTOR", ""))
	if err != nil {
		return nil, err
	}
	o.AccessMark.NamespaceSelector = selector
	o.ProviderGroups = option.ProviderGroupsOptions{KOGGroup: get("PROVIDER_GROUPS_KOG_GROUP", DefaultKOGGroup), KOGKind: get("PROVIDER_GROUPS_KOG_KIND", DefaultKOGKind)}
	providerGroups := get("PROVIDER_GROUPS", "false")
	if o.ProviderGroups.Enabled, err = strconv.ParseBool(providerGroups); err != nil {
		return nil, fmt.Errorf("%sPROVIDER_GROUPS %q is not true or false", EnvPrefix, providerGroups)
	}
	if kept := get("PROVIDER_GROUPS_REMOVED_KEPT", ""); kept != "" {
		d, err := time.ParseDuration(kept)
		if err != nil || d < time.Hour {
			return nil, fmt.Errorf("%sPROVIDER_GROUPS_REMOVED_KEPT %q is not a duration of at least 1h", EnvPrefix, kept)
		}
		o.ProviderGroups.RemovedKept = d
	}
	if keep := get("PROVIDER_GROUPS_KEEP", ""); keep != "" {
		if err := json.Unmarshal([]byte(keep), &o.ProviderGroups.Keep); err != nil {
			return nil, fmt.Errorf("%sPROVIDER_GROUPS_KEEP is not a JSON list of group paths: %v", EnvPrefix, err)
		}
	}
	enabled := get("ACCESS_MARK", "false")
	lifetime := get("SESSION_LIFETIME_SECONDS", "0")
	margin := get("SESSION_END_MARGIN_SECONDS", strconv.Itoa(DefaultSessionEndMargin))
	if o.AccessMark.Enabled, err = strconv.ParseBool(enabled); err != nil {
		return nil, fmt.Errorf("%sACCESS_MARK %q is not true or false", EnvPrefix, enabled)
	}
	if o.SessionLifetimeSeconds, err = strconv.ParseInt(lifetime, 10, 64); err != nil || o.SessionLifetimeSeconds < 0 {
		return nil, fmt.Errorf("%sSESSION_LIFETIME_SECONDS %q is not a number of seconds, zero or more", EnvPrefix, lifetime)
	}
	if o.SessionEndMarginSeconds, err = strconv.ParseInt(margin, 10, 64); err != nil || o.SessionEndMarginSeconds < 0 {
		return nil, fmt.Errorf("%sSESSION_END_MARGIN_SECONDS %q is not a number of seconds, zero or more", EnvPrefix, margin)
	}
	if o.AccountDeletion, err = accountDeletionFromEnv(get); err != nil {
		return nil, err
	}
	if o.Authn, err = authnFromEnv(get); err != nil {
		return nil, err
	}
	if o.AccountList, err = accountListFromEnv(get); err != nil {
		return nil, err
	}
	o.MembershipOwnerLabel = get("MEMBERSHIP_OWNER_LABEL", "")
	o.PlatformUsername.NamespaceAccountAnnotation = get("NAMESPACE_ACCOUNT_ANNOTATION", "")
	for key, dst := range map[string]*bool{"USERNAME_BLOCK": &o.PlatformUsername.Block, "USERNAME_RETIRE": &o.PlatformUsername.Retire,
		"USERNAME_RETIRE_NAMED": &o.PlatformUsername.RetireNamed} {
		v := get(key, "false")
		if *dst, err = strconv.ParseBool(v); err != nil {
			return nil, fmt.Errorf("%s%s %q is not true or false", EnvPrefix, key, v)
		}
	}
	return o, validateOptions(o)
}

// accountDeletionFromEnv reads userLifecycle.accountDeletion. Unset is off.
func accountDeletionFromEnv(get func(key, def string) string) (option.AccountDeletionOptions, error) {
	var d option.AccountDeletionOptions
	var err error
	for key, dst := range map[string]*time.Duration{"ACCOUNT_DELETION_AFTER_ACCESS_ENDED": &d.AfterAccessEnded, "ACCOUNT_DELETION_AFTER_REQUESTED": &d.AfterRequested, "ACCOUNT_DELETION_HOLD": &d.Hold} {
		v := get(key, "")
		if v == "" {
			continue
		}
		if *dst, err = time.ParseDuration(v); err != nil || *dst < 0 {
			return d, fmt.Errorf("%s%s %q is not a duration, zero or more", EnvPrefix, key, v)
		}
	}
	d.DeclaredUsers = option.DeclaredUsersOptions{APIVersion: get("DECLARED_USERS_API_VERSION", ""), Resource: get("DECLARED_USERS_RESOURCE", "")}
	return d, nil
}

// accountListFromEnv reads userLifecycle.accountList. Unset is off.
func accountListFromEnv(get func(key, def string) string) (accountlist.Config, error) {
	c := accountlist.Config{Endpoint: get("ACCOUNT_LIST_ENDPOINT", ""), Region: get("ACCOUNT_LIST_REGION", ""), Bucket: get("ACCOUNT_LIST_BUCKET", ""),
		Prefix: get("ACCOUNT_LIST_PREFIX", ""), CAFile: get("ACCOUNT_LIST_CA_FILE", ""),
		AccessKeyIDFile: get("ACCOUNT_LIST_ACCESS_KEY_ID_FILE", ""), SecretAccessKeyFile: get("ACCOUNT_LIST_SECRET_ACCESS_KEY_FILE", "")}
	if !c.On() {
		return accountlist.Config{}, nil
	}
	style := get("ACCOUNT_LIST_PATH_STYLE", "true")
	var err error
	if c.PathStyle, err = strconv.ParseBool(style); err != nil {
		return c, fmt.Errorf("%sACCOUNT_LIST_PATH_STYLE %q is not true or false", EnvPrefix, style)
	}
	if err := c.Validate(); err != nil {
		return c, fmt.Errorf("%sACCOUNT_LIST: %w", EnvPrefix, err)
	}
	return c, nil
}

// authnFromEnv reads which authn is asked about usernames where the access requests are off. Unset is none.
func authnFromEnv(get func(key, def string) string) (option.AuthnOptions, error) {
	a := option.AuthnOptions{URL: get("AUTHN_URL", ""), TokenFile: get("AUTHN_TOKEN_FILE", ""), CAFile: get("AUTHN_CA_FILE", "")}
	switch {
	case (a.URL == "") != (a.TokenFile == ""):
		return a, fmt.Errorf("%sAUTHN_URL and %sAUTHN_TOKEN_FILE are set together or not at all", EnvPrefix, EnvPrefix)
	case a.CAFile != "" && !strings.HasPrefix(a.URL, "https://"):
		return a, fmt.Errorf("%sAUTHN_CA_FILE is set but %sAUTHN_URL is not https:// (%q)", EnvPrefix, EnvPrefix, a.URL)
	}
	return a, nil
}

// validateOptions refuses what cannot work: the mark without the label that names the person's namespaces, a label that is not a
// label, a setting that is none of the known ones.
func validateOptions(o *option.UserLifecycleOptions) error {
	switch o.Search {
	case option.SearchLabelled, option.SearchEverywhere:
	default:
		return fmt.Errorf("%sSEARCH %q is neither %q nor %q", EnvPrefix, o.Search, option.SearchLabelled, option.SearchEverywhere)
	}
	switch o.SharedBindings {
	case option.SharedDelete, option.SharedReport:
	default:
		return fmt.Errorf("%sSHARED_BINDINGS %q is neither %q nor %q", EnvPrefix, o.SharedBindings, option.SharedDelete, option.SharedReport)
	}
	switch o.AccountMadeAgain {
	case option.AccountMadeAgainReport, option.AccountMadeAgainDeactivate:
	default:
		return fmt.Errorf("%sACCOUNT_MADE_AGAIN %q is neither %q nor %q", EnvPrefix, o.AccountMadeAgain, option.AccountMadeAgainReport, option.AccountMadeAgainDeactivate)
	}
	if err := validateAccountDeletion(o); err != nil {
		return err
	}
	if err := validateProviderGroups(o.ProviderGroups); err != nil {
		return err
	}
	if err := validatePlatformUsername(o); err != nil {
		return err
	}
	m := o.AccessMark
	if !m.Enabled {
		return nil
	}
	if len(m.NamespaceSelector) == 0 {
		return fmt.Errorf("%sNAMESPACE_SELECTOR is required with the access mark: it says which namespaces belong to people", EnvPrefix)
	}
	if m.PolicyName == "" {
		return fmt.Errorf("%sPOLICY_NAME is required with the access mark: it is the admission policy that limits the controller's writes to namespaces", EnvPrefix)
	}
	if m.OwnerAnnotation == "" {
		return fmt.Errorf("%sOWNER_ANNOTATION is required with the access mark: its value is the platform username of the owner", EnvPrefix)
	}
	for key, name := range map[string]string{"OWNER_ANNOTATION": m.OwnerAnnotation, "MARK_LABEL": m.Label, "TRIGGER_ANNOTATION": m.TriggerAnnotation} {
		if errs := validation.IsQualifiedName(name); len(errs) > 0 {
			return fmt.Errorf("%s%s %q is not a valid label or annotation name: %v", EnvPrefix, key, name, errs)
		}
	}
	if errs := validation.IsValidLabelValue(m.Value); len(errs) > 0 || m.Value == "" {
		return fmt.Errorf("%sMARK_VALUE %q is not a valid label value", EnvPrefix, m.Value)
	}
	for k, v := range m.NamespaceSelector {
		if errs := validation.IsQualifiedName(k); len(errs) > 0 {
			return fmt.Errorf("%sNAMESPACE_SELECTOR key %q is not a label name: %v", EnvPrefix, k, errs)
		}
		if errs := validation.IsValidLabelValue(v); len(errs) > 0 {
			return fmt.Errorf("%sNAMESPACE_SELECTOR value %q of %q is not a label value", EnvPrefix, v, k)
		}
	}
	if _, in := m.NamespaceSelector[m.Label]; in {
		return fmt.Errorf("%sMARK_LABEL is in NAMESPACE_SELECTOR: the mark would take a namespace out of the people's namespaces", EnvPrefix)
	}
	if m.OwnerAnnotation == m.TriggerAnnotation {
		return fmt.Errorf("%sOWNER_ANNOTATION and TRIGGER_ANNOTATION are the same annotation", EnvPrefix)
	}
	return nil
}

// parseSelector reads "key=value,key=value" (a label value never holds a comma). Empty is no selector.
func parseSelector(s string) (map[string]string, error) {
	if s == "" {
		return nil, nil
	}
	out := map[string]string{}
	for _, pair := range strings.Split(s, ",") {
		k, v, ok := strings.Cut(pair, "=")
		if !ok || k == "" {
			return nil, fmt.Errorf("%sNAMESPACE_SELECTOR %q is not key=value pairs separated by commas", EnvPrefix, s)
		}
		out[k] = v
	}
	return out, nil
}

// validateAccountDeletion refuses a deletion of accounts that cannot be made safely: it needs the mark (the policies that make bindings
// leave a marked namespace alone), the search everywhere, and the lifetime of a session (so that the end of access is a time).
func validateAccountDeletion(o *option.UserLifecycleOptions) error {
	d := o.AccountDeletion
	key := "ACCOUNT_DELETION_AFTER_ACCESS_ENDED"
	switch {
	case d.AfterAccessEnded > 0:
	case d.AfterRequested > 0:
		key = "ACCOUNT_DELETION_AFTER_REQUESTED"
	default:
		return nil
	}
	switch {
	case !o.AccessMark.Enabled:
		return fmt.Errorf("%s%s needs %sACCESS_MARK=true", EnvPrefix, key, EnvPrefix)
	case o.Search != option.SearchEverywhere:
		return fmt.Errorf("%s%s needs %sSEARCH=%s", EnvPrefix, key, EnvPrefix, option.SearchEverywhere)
	case o.SessionLifetimeSeconds <= 0:
		return fmt.Errorf("%s%s needs %sSESSION_LIFETIME_SECONDS above zero", EnvPrefix, key, EnvPrefix)
	case d.DeclaredUsers.APIVersion == "" || d.DeclaredUsers.Resource == "":
		return fmt.Errorf("%s%s needs %sDECLARED_USERS_API_VERSION and %sDECLARED_USERS_RESOURCE: the objects that would make the account again are looked for", EnvPrefix, key, EnvPrefix, EnvPrefix)
	}
	if _, err := schema.ParseGroupVersion(d.DeclaredUsers.APIVersion); err != nil {
		return fmt.Errorf("%sDECLARED_USERS_API_VERSION %q is not group/version: %w", EnvPrefix, d.DeclaredUsers.APIVersion, err)
	}
	return nil
}

// validatePlatformUsername refuses a retirement that cannot be made safely: only a blocked username is retired, only after the account was
// deleted, and it has to be known what lets go of the account first.
func validatePlatformUsername(o *option.UserLifecycleOptions) error {
	p := o.PlatformUsername
	for key, name := range map[string]string{"MEMBERSHIP_OWNER_LABEL": o.MembershipOwnerLabel, "NAMESPACE_ACCOUNT_ANNOTATION": p.NamespaceAccountAnnotation} {
		if name == "" {
			continue
		}
		if errs := validation.IsQualifiedName(name); len(errs) > 0 {
			return fmt.Errorf("%s%s %q is not a valid label or annotation name: %v", EnvPrefix, key, name, errs)
		}
	}
	if !p.Retire {
		return nil
	}
	switch {
	case !p.Block:
		return fmt.Errorf("%sUSERNAME_RETIRE needs %sUSERNAME_BLOCK=true", EnvPrefix, EnvPrefix)
	case !o.AccountDeletion.On():
		return fmt.Errorf("%sUSERNAME_RETIRE needs %sACCOUNT_DELETION_AFTER_ACCESS_ENDED or %sACCOUNT_DELETION_AFTER_REQUESTED", EnvPrefix, EnvPrefix, EnvPrefix)
	case o.MembershipOwnerLabel == "":
		return fmt.Errorf("%sUSERNAME_RETIRE needs %sMEMBERSHIP_OWNER_LABEL: a membership that something else declares is not deleted", EnvPrefix, EnvPrefix)
	case p.NamespaceAccountAnnotation == "":
		return fmt.Errorf("%sUSERNAME_RETIRE needs %sNAMESPACE_ACCOUNT_ANNOTATION: a namespace that still names the account is waited for", EnvPrefix, EnvPrefix)
	}
	return nil
}

// validateProviderGroups refuses a list of paths to keep that cannot mean what it says: a path is a full path, no piece of it is empty.
func validateProviderGroups(p option.ProviderGroupsOptions) error {
	if len(p.Keep) > MaxKeep {
		return fmt.Errorf("%sPROVIDER_GROUPS_KEEP has %d paths, at most %d", EnvPrefix, len(p.Keep), MaxKeep)
	}
	for _, path := range p.Keep {
		if !strings.HasPrefix(path, "/") || len(path) < 2 || strings.Contains(path, "//") || strings.HasSuffix(path, "/") {
			return fmt.Errorf("%sPROVIDER_GROUPS_KEEP: %q is not a full group path (a leading /, no empty piece)", EnvPrefix, path)
		}
	}
	if p.Enabled && (p.KOGGroup == "" || p.KOGKind == "") {
		return fmt.Errorf("%sPROVIDER_GROUPS_KOG_GROUP and PROVIDER_GROUPS_KOG_KIND must not be empty with the provider groups on", EnvPrefix)
	}
	return nil
}
