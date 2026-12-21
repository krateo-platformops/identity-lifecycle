// Package providers builds the CRM Provider the values select. It is the one place that knows every
// provider: the controller imports it, never a provider's package.
package providers

import (
	"fmt"
	"sort"
	"strings"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm/hubspot"
)

// A factory builds a provider from the settings, and names every required setting it found empty.
type factory func(e crm.Env) (p crm.Provider, missing []string)

var all = map[string]factory{
	hubspot.Name: hubspot.FromEnv,
}

// Names are the providers there are.
func Names() []string {
	out := make([]string, 0, len(all))
	for n := range all {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// New builds the provider named. missing names the required settings the provider found unset (the
// caller reports them); an unknown provider is an error that lists the known ones.
func New(provider string, e crm.Env) (p crm.Provider, missing []string, err error) {
	f, ok := all[provider]
	if !ok {
		return nil, nil, fmt.Errorf("unknown CRM provider %q (known: %s)", provider, strings.Join(Names(), ", "))
	}
	p, missing = f(e)
	return p, missing, nil
}
