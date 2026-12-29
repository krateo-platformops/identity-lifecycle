package idp

import (
	"net/http"
	"sync"

	"github.com/krateo-platformops/plumbing/kubeutil/errortext"
)

// The CA bundle for the calls to Keycloak is one setting of the process: every caller (the controllers, whatever object names the
// address, and the groups service) goes through NewKeycloak, so one place decides.

var (
	errCAWithInsecure error = errortext.New("keycloak: a CA bundle is set together with insecure: the verification is either skipped or done against the bundle, not both")
	errCANotHTTPS     error = errortext.New("keycloak: a CA bundle is set but the address of the identity provider does not start with https://")
)

var (
	defaultCAMu   sync.Mutex
	defaultCAFile string
)

// SetDefaultCAFile sets the CA bundle used by every Keycloak gateway made without one of its own (KeycloakOpts.CAFile). The process sets
// it once at start, from its settings; empty is the system roots only.
func SetDefaultCAFile(path string) {
	defaultCAMu.Lock()
	defer defaultCAMu.Unlock()
	defaultCAFile = path
}

// DefaultCAFile is the file SetDefaultCAFile set.
func DefaultCAFile() string {
	defaultCAMu.Lock()
	defer defaultCAMu.Unlock()
	return defaultCAFile
}

// refusingTransport fails every request without sending anything: a setting that cannot be honoured (see KeycloakOpts.CAFile) is
// never turned into a call that is less safe than asked for.
type refusingTransport struct{ err error }

func (r refusingTransport) RoundTrip(*http.Request) (*http.Response, error) { return nil, r.err }
