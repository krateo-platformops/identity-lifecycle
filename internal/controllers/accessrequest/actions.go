package accessrequest

import "github.com/krateo-platformops/identity-lifecycle/internal/provisioning"

// emailActions is the list the email asks for (validated at start; the default when unset).
func (e *external) emailActions() []string {
	a, err := provisioning.MailActions(e.opts.EmailActions)
	if err != nil {
		return append([]string(nil), provisioning.DefaultMailActions...)
	}
	return a
}
