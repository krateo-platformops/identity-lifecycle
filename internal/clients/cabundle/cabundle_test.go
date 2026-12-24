package cabundle

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// testCA is an in-memory CA, like the platform CA trust-manager publishes (authn's internal
// certificate is ECDSA P-256 and signed by the issuer's CA).
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func newTestCA(t *testing.T, cn string) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return &testCA{cert: cert, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

// leaf issues a server certificate for 127.0.0.1 (the httptest listener) signed by the CA.
func (ca *testCA) leaf(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "internal-service"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// server is an HTTPS service whose certificate is signed by ca; hits counts the requests that reached its handler.
func server(t *testing.T, ca *testCA) (*httptest.Server, *int) {
	t.Helper()
	hits := 0
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++ }))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{ca.leaf(t)}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, &hits
}

func get(t *testing.T, tr http.RoundTripper, url string) error {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	res, err := tr.RoundTrip(req)
	if err == nil {
		res.Body.Close()
	}
	return err
}

func TestTransportTrustsTheBundleAndFollowsItsRenewal(t *testing.T) {
	a, b := newTestCA(t, "ca-a"), newTestCA(t, "ca-b")
	srv, hits := server(t, a)
	file := filepath.Join(t.TempDir(), "ca.crt")

	writeFile(t, file, a.pem)
	tr := New(file, false)
	if err := get(t, tr, srv.URL); err != nil || *hits != 1 {
		t.Fatalf("with the issuing CA: %v, %d hits", err, *hits)
	}
	// Renewed while running: another CA is in the file, and the service's certificate is no longer trusted.
	writeFile(t, file, b.pem)
	if err := get(t, tr, srv.URL); err == nil || *hits != 1 {
		t.Fatalf("with another CA: %v, %d hits, want a refusal and no new hit", err, *hits)
	}
	// The bundle now holds both: trusted again, with no new transport.
	writeFile(t, file, append(append([]byte{}, b.pem...), a.pem...))
	if err := get(t, tr, srv.URL); err != nil || *hits != 2 {
		t.Fatalf("with both CAs: %v, %d hits", err, *hits)
	}
}

func TestTransportWithoutAUsableFileSendsNothing(t *testing.T) {
	a := newTestCA(t, "ca-a")
	srv, hits := server(t, a)
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing.crt")
	empty := filepath.Join(dir, "empty.crt")
	writeFile(t, empty, nil)
	text := filepath.Join(dir, "text.crt")
	writeFile(t, text, []byte("not a certificate"))
	for name, file := range map[string]string{"missing": missing, "empty": empty, "no certificate": text} {
		for _, system := range []bool{false, true} {
			err := get(t, New(file, system), srv.URL)
			if err == nil || !errors.Is(err, ErrBundle) {
				t.Fatalf("%s (system roots %v): %v, want ErrBundle", name, system, err)
			}
		}
	}
	if *hits != 0 {
		t.Fatalf("%d requests reached the service", *hits)
	}
}

func TestTransportKeepsTheProxySettingsOfTheDefaultTransport(t *testing.T) {
	a := newTestCA(t, "ca-a")
	file := filepath.Join(t.TempDir(), "ca.crt")
	writeFile(t, file, a.pem)
	rt, err := New(file, true).Current()
	if err != nil || rt.Proxy == nil || rt.TLSClientConfig.MinVersion != tls.VersionTLS12 || rt.TLSClientConfig.InsecureSkipVerify {
		t.Fatalf("%v %#v", err, rt)
	}
}

// A certificate chain from a public CA (one of the system roots) is still accepted with the bundle on, and only with systemRoots: a
// bundle alone trusts exactly its own certificates. A second CA stands in for the system roots.
func TestTransportWithSystemRootsStillTrustsAPublicChain(t *testing.T) {
	public, private := newTestCA(t, "public-ca"), newTestCA(t, "private-ca")
	pubSrv, _ := server(t, public)
	privSrv, _ := server(t, private)
	file := filepath.Join(t.TempDir(), "ca.crt")
	writeFile(t, file, private.pem)

	old := systemPool
	systemPool = func() (*x509.CertPool, error) {
		p := x509.NewCertPool()
		p.AddCert(public.cert)
		return p, nil
	}
	t.Cleanup(func() { systemPool = old })

	with := New(file, true)
	if err := get(t, with, pubSrv.URL); err != nil {
		t.Fatalf("a public chain with the bundle on: %v", err)
	}
	if err := get(t, with, privSrv.URL); err != nil {
		t.Fatalf("the private chain with the bundle on: %v", err)
	}
	alone := New(file, false)
	if err := get(t, alone, pubSrv.URL); err == nil {
		t.Fatal("a bundle without the system roots trusted a public chain")
	}
	if err := get(t, alone, privSrv.URL); err != nil {
		t.Fatalf("the private chain with the bundle alone: %v", err)
	}
}
