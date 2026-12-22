package provisioning

import (
	"fmt"
	"strings"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
)

// DefaultMailActions is what the set-password mail asks for when the installation says nothing.
var DefaultMailActions = []string{idp.ActionVerifyEmail, idp.ActionUpdatePassword}

// allowedMailActions is the closed list an installation may choose from.
var allowedMailActions = []string{idp.ActionVerifyEmail, idp.ActionUpdatePassword, idp.ActionConfigureTotp}

// MailActions is the list of required actions a set-password mail asks for, from the installation's setting
// (accessRequest.email.actions, the env IDENTITY_LIFECYCLE_AR_EMAIL_ACTIONS: a comma-separated list, read by the
// caller). Empty is the default (VERIFY_EMAIL, UPDATE_PASSWORD). Otherwise only the closed list (VERIFY_EMAIL,
// UPDATE_PASSWORD, CONFIGURE_TOTP, the last one makes the person set up an authenticator app in the same
// visit), each once, and always UPDATE_PASSWORD (a person never asked for a password cannot sign in). The order
// given is the order the steps are shown in. It returns a copy: callers may keep or change it.
func MailActions(configured []string) ([]string, error) {
	if len(configured) == 0 {
		return append([]string(nil), DefaultMailActions...), nil
	}
	seen := map[string]bool{}
	for _, a := range configured {
		ok := false
		for _, w := range allowedMailActions {
			ok = ok || a == w
		}
		if !ok {
			return nil, fmt.Errorf("%q is not an action the mail may ask for (one of %s)", a, strings.Join(allowedMailActions, ", "))
		}
		if seen[a] {
			return nil, fmt.Errorf("%q is listed twice", a)
		}
		seen[a] = true
	}
	if !seen[idp.ActionUpdatePassword] {
		return nil, fmt.Errorf("the list must contain %s", idp.ActionUpdatePassword)
	}
	return append([]string(nil), configured...), nil
}

// SplitActions reads the setting as it comes from an environment variable: comma-separated, blanks trimmed, empty
// items dropped. Pass the result to MailActions.
func SplitActions(csv string) []string {
	var out []string
	for _, p := range strings.Split(csv, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
