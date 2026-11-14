package authn

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"os"
	"sync"
)

// caTransport is the RoundTripper used when authn's internal listener serves HTTPS with a certificate
// signed by a platform CA (authn >= 0.49.0, internal.tls). It trusts EXACTLY the certificates in
// caFile (a trust-manager Bundle's ConfigMap key, mounted into the pod), never the system roots and
// never an unverified connection, and it re-reads the file on every request: when the kubelet
// updates the mounted ConfigMap (a CA rotation published by trust-manager), the next request builds a
// new pool, so no restart is needed. Name checks are infrequent, so reading a small PEM file per
// request costs nothing that matters.
type caTransport struct {
	caFile string

	mu  sync.Mutex
	sum [sha256.Size]byte
	rt  *http.Transport
}

// errCABundle marks a CA file that is missing, unreadable or holds no certificate.
var errCABundle = errors.New("authn CA bundle")

func newCATransport(caFile string) *caTransport { return &caTransport{caFile: caFile} }

// current returns the transport for the CA file's present content, rebuilding it when that changed.
func (t *caTransport) current() (*http.Transport, error) {
	pem, err := os.ReadFile(t.caFile)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errCABundle, err)
	}
	sum := sha256.Sum256(pem)
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.rt != nil && sum == t.sum {
		return t.rt, nil
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(bytes.TrimSpace(pem)) {
		return nil, fmt.Errorf("%w: %s holds no PEM certificate", errCABundle, t.caFile)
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

func (t *caTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	rt, err := t.current()
	if err != nil {
		return nil, err
	}
	return rt.RoundTrip(req)
}
