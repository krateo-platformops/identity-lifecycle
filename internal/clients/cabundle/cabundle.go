// Package cabundle is the transport for a call to a service whose certificate is signed by a private CA that is mounted into the pod
// as a file (a trust-manager Bundle's ConfigMap key). It is shared by every client that has such a setting.
package cabundle

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"os"
	"sync"

	"github.com/krateo-platformops/identity-lifecycle/internal/actionable"
	"github.com/krateo-platformops/plumbing/kubeutil/errortext"
)

// Transport trusts the certificates in File and re-reads the file on every request: when the kubelet updates the mounted ConfigMap (a CA
// rotation), the next request builds a new pool, so no restart is needed. A file that is missing, unreadable or holds no certificate fails
// the request before anything is dialled (ErrBundle). Verification is never skipped. It is the default transport cloned, so HTTPS_PROXY and
// NO_PROXY are honoured. Reading a small PEM file per request costs nothing that matters for calls that are infrequent.
type Transport struct {
	file   string
	system bool // trusted IN ADDITION to the system roots (otherwise EXACTLY the certificates in the file)

	mu  sync.Mutex
	sum [sha256.Size]byte
	rt  *http.Transport
}

// systemPool is the system roots (a variable so a test can stand in for them).
var systemPool = x509.SystemCertPool

// ErrBundle marks a CA file that is missing, unreadable or holds no certificate.
var ErrBundle error = errortext.New("CA bundle")

// New returns a Transport for the file. With systemRoots the file's certificates are trusted in addition to the system's; without, only them.
func New(file string, systemRoots bool) *Transport {
	return &Transport{file: file, system: systemRoots}
}

// Current returns the transport for the CA file's present content, rebuilding it when that changed.
func (t *Transport) Current() (*http.Transport, error) {
	pem, err := os.ReadFile(t.file)
	if err != nil {
		full := fmt.Errorf("%w: %v", ErrBundle, err)
		return nil, actionable.With(errortext.NewError("CA bundle: the file cannot be read", full), full.Error())
	}
	sum := sha256.Sum256(pem)
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.rt != nil && sum == t.sum {
		return t.rt, nil
	}
	var pool *x509.CertPool
	if t.system {
		pool, _ = systemPool()
	}
	if pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(bytes.TrimSpace(pem)) {
		full := fmt.Errorf("%w: %s holds no PEM certificate", ErrBundle, t.file)
		return nil, actionable.With(errortext.NewError("CA bundle: the file holds no PEM certificate", full), full.Error())
	}
	if t.rt != nil {
		t.rt.CloseIdleConnections()
	}
	base, _ := http.DefaultTransport.(*http.Transport)
	rt := base.Clone()
	rt.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	t.sum, t.rt = sum, rt
	return rt, nil
}

// RoundTrip implements http.RoundTripper.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	rt, err := t.Current()
	if err != nil {
		return nil, err
	}
	return rt.RoundTrip(req)
}
