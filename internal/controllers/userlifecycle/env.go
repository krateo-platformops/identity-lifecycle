package userlifecycle

import (
	"fmt"
	"os"
	"strconv"
	"time"

	"k8s.io/apimachinery/pkg/util/validation"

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
	DefaultSecondLook = 10 * time.Second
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
		AccessMark: option.AccessMarkOptions{
			OwnerLabel:        get("OWNER_LABEL", ""),
			Label:             get("MARK_LABEL", DefaultMarkLabel),
			Value:             get("MARK_VALUE", DefaultMarkValue),
			TriggerAnnotation: get("TRIGGER_ANNOTATION", DefaultTriggerAnnotation),
		},
	}
	enabled := get("ACCESS_MARK", "false")
	lifetime := get("SESSION_LIFETIME_SECONDS", "0")
	var err error
	if o.AccessMark.Enabled, err = strconv.ParseBool(enabled); err != nil {
		return nil, fmt.Errorf("%sACCESS_MARK %q is not true or false", EnvPrefix, enabled)
	}
	if o.SessionLifetimeSeconds, err = strconv.ParseInt(lifetime, 10, 64); err != nil || o.SessionLifetimeSeconds < 0 {
		return nil, fmt.Errorf("%sSESSION_LIFETIME_SECONDS %q is not a number of seconds, zero or more", EnvPrefix, lifetime)
	}
	return o, validateOptions(o)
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
	m := o.AccessMark
	if !m.Enabled {
		return nil
	}
	if m.OwnerLabel == "" {
		return fmt.Errorf("%sOWNER_LABEL is required with the access mark: it is the namespace label that names the person", EnvPrefix)
	}
	for key, name := range map[string]string{"OWNER_LABEL": m.OwnerLabel, "MARK_LABEL": m.Label, "TRIGGER_ANNOTATION": m.TriggerAnnotation} {
		if errs := validation.IsQualifiedName(name); len(errs) > 0 {
			return fmt.Errorf("%s%s %q is not a valid label or annotation name: %v", EnvPrefix, key, name, errs)
		}
	}
	if errs := validation.IsValidLabelValue(m.Value); len(errs) > 0 || m.Value == "" {
		return fmt.Errorf("%sMARK_VALUE %q is not a valid label value", EnvPrefix, m.Value)
	}
	if m.Label == m.OwnerLabel {
		return fmt.Errorf("%sMARK_LABEL and OWNER_LABEL are the same label", EnvPrefix)
	}
	return nil
}
