package authn

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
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
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "authn-internal"},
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

// newTLSAuthn is authn's internal listener over HTTPS, serving a certificate signed by ca.
func newTLSAuthn(t *testing.T, ca *testCA) (*httptest.Server, *int) {
	t.Helper()
	calls := 0
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"available":true}`))
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{ca.leaf(t)}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, &calls
}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func wantClass(t *testing.T, err error, class Class, cause string) {
	t.Helper()
	e, ok := AsError(err)
	if !ok || e.Class != class || e.Cause != cause {
		t.Fatalf("got %v, want %s/%s", err, class, cause)
	}
}

func TestCheckOverTLSTrustsExactlyTheBundle(t *testing.T) {
	platform := newTestCA(t, "platform-ca")
	srv, calls := newTLSAuthn(t, platform)
	tok := tokenFile(t, fixtureToken)
	dir := t.TempDir()

	right := filepath.Join(dir, "right.crt")
	writeFile(t, right, platform.pem)
	v, _, err := New(Config{URL: srv.URL, TokenFile: tok, CAFile: right}).Check(context.Background(), "mario", nil)
	if err != nil || !v.Available {
		t.Fatalf("with the issuing CA's bundle: verdict %+v err %v, want available", v, err)
	}

	other := filepath.Join(dir, "other.crt")
	writeFile(t, other, newTestCA(t, "someone-else").pem)
	_, _, err = New(Config{URL: srv.URL, TokenFile: tok, CAFile: other}).Check(context.Background(), "mario", nil)
	wantClass(t, err, ClassMisconfigured, "CertificateUntrusted")

	// https without a bundle: the system roots do not trust a platform CA.
	_, _, err = New(Config{URL: srv.URL, TokenFile: tok}).Check(context.Background(), "mario", nil)
	wantClass(t, err, ClassMisconfigured, "CertificateUntrusted")

	if *calls != 1 {
		t.Fatalf("authn served %d requests, want 1 (an untrusted handshake must never reach the handler)", *calls)
	}
}

func TestCheckPicksUpARotatedBundleWithoutRestart(t *testing.T) {
	platform := newTestCA(t, "platform-ca")
	srv, _ := newTLSAuthn(t, platform)
	tok := tokenFile(t, fixtureToken)
	ca := filepath.Join(t.TempDir(), "ca.crt")

	writeFile(t, ca, newTestCA(t, "previous-ca").pem)
	c := New(Config{URL: srv.URL, TokenFile: tok, CAFile: ca})
	_, _, err := c.Check(context.Background(), "mario", nil)
	wantClass(t, err, ClassMisconfigured, "CertificateUntrusted")

	// trust-manager publishes the CA that now signs authn's certificate; the kubelet updates the
	// mounted file in place. The SAME client must trust it on its next call.
	writeFile(t, ca, platform.pem)
	v, _, err := c.Check(context.Background(), "mario", nil)
	if err != nil || !v.Available {
		t.Fatalf("after the bundle changed: verdict %+v err %v, want available with no new client", v, err)
	}
}

func TestCheckRefusesAMissingOrEmptyBundleWithoutDialling(t *testing.T) {
	platform := newTestCA(t, "platform-ca")
	srv, calls := newTLSAuthn(t, platform)
	tok := tokenFile(t, fixtureToken)
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty.crt")
	writeFile(t, empty, []byte("not a certificate\n"))

	for name, file := range map[string]string{"missing": filepath.Join(dir, "absent.crt"), "no PEM": empty} {
		_, _, err := New(Config{URL: srv.URL, TokenFile: tok, CAFile: file}).Check(context.Background(), "mario", nil)
		e, ok := AsError(err)
		if !ok || e.Class != ClassMisconfigured || e.Cause != "CABundle" {
			t.Fatalf("%s bundle: got %v, want Misconfigured/CABundle", name, err)
		}
	}
	if *calls != 0 {
		t.Fatalf("authn served %d requests, want 0: a bad bundle must be refused before dialling", *calls)
	}
}

func TestCheckNamesPlainHTTPToTheHTTPSListener(t *testing.T) {
	platform := newTestCA(t, "platform-ca")
	srv, calls := newTLSAuthn(t, platform)
	// The url says http:// but authn serves https (internal.tls on): the real Go TLS server's 400.
	plain := "http://" + strings.TrimPrefix(srv.URL, "https://")
	_, w, err := New(Config{URL: plain, TokenFile: tokenFile(t, fixtureToken)}).Check(context.Background(), "mario", nil)
	wantClass(t, err, ClassMisconfigured, "PlainHTTPToHTTPS")
	if w.Status != http.StatusBadRequest || *calls != 0 {
		t.Fatalf("status %d, handler calls %d: want 400 from the TLS layer and no request reaching authn", w.Status, *calls)
	}
}
