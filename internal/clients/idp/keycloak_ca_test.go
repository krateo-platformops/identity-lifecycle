package idp

import (
	"context"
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
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/cabundle"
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
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "keycloak"},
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

// tlsKeycloak is a fake Keycloak over HTTPS: the token endpoint answers, every other path is an empty list (no such account). hits counts
// the requests that reached it.
func tlsKeycloak(t *testing.T, ca *testCA, redirectTo string) (*httptest.Server, *int) {
	t.Helper()
	hits := 0
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if redirectTo != "" {
			http.Redirect(w, r, redirectTo, http.StatusTemporaryRedirect)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/token") {
			_, _ = w.Write([]byte(`{"access_token":"tok"}`))
			return
		}
		_, _ = w.Write([]byte(`[]`))
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{ca.leaf(t)}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, &hits
}

func caFile(t *testing.T, pems ...[]byte) string {
	t.Helper()
	var all []byte
	for _, p := range pems {
		all = append(all, p...)
	}
	f := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(f, all, 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

func asked(kc *Keycloak) error {
	_, err := kc.IsDisabled(context.Background(), "ada")
	return err
}

func TestKeycloakTrustsItsCABundleOnly(t *testing.T) {
	ca, other := newTestCA(t, "keycloak-ca"), newTestCA(t, "someone-else")
	srv, hits := tlsKeycloak(t, ca, "")

	right := NewKeycloak(KeycloakOpts{BaseURL: srv.URL, Realm: "r", ClientID: "c", ClientSecret: "s", CAFile: caFile(t, ca.pem)})
	if err := asked(right); err != nil || *hits == 0 {
		t.Fatalf("with the issuing CA: %v, %d hits", err, *hits)
	}
	before := *hits
	wrong := NewKeycloak(KeycloakOpts{BaseURL: srv.URL, Realm: "r", ClientID: "c", ClientSecret: "s", CAFile: caFile(t, other.pem)})
	if err := asked(wrong); err == nil || *hits != before {
		t.Fatalf("with another CA: %v, %d new hits, want a refusal before any request", err, *hits-before)
	}
	none := NewKeycloak(KeycloakOpts{BaseURL: srv.URL, Realm: "r", ClientID: "c", ClientSecret: "s"})
	if err := asked(none); err == nil || *hits != before {
		t.Fatalf("without a bundle: %v, %d new hits: the system roots do not trust this CA", err, *hits-before)
	}
}

func TestKeycloakFollowsARenewedBundle(t *testing.T) {
	a, b := newTestCA(t, "ca-a"), newTestCA(t, "ca-b")
	srv, _ := tlsKeycloak(t, a, "")
	file := caFile(t, a.pem)
	kc := NewKeycloak(KeycloakOpts{BaseURL: srv.URL, Realm: "r", ClientID: "c", ClientSecret: "s", CAFile: file})
	if err := asked(kc); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, b.pem, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := asked(kc); err == nil {
		t.Fatal("the old CA was still trusted after the file changed")
	}
	if err := os.WriteFile(file, append(append([]byte{}, b.pem...), a.pem...), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := asked(kc); err != nil {
		t.Fatalf("a bundle with both CAs: %v", err)
	}
}

func TestKeycloakWithAnUnusableBundleFileMakesNoCall(t *testing.T) {
	ca := newTestCA(t, "keycloak-ca")
	srv, hits := tlsKeycloak(t, ca, "")
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty.crt")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, file := range map[string]string{"missing": filepath.Join(dir, "missing.crt"), "empty": empty} {
		err := asked(NewKeycloak(KeycloakOpts{BaseURL: srv.URL, Realm: "r", ClientID: "c", ClientSecret: "s", CAFile: file}))
		if err == nil || !errors.Is(err, cabundle.ErrBundle) {
			t.Fatalf("%s: %v, want the CA bundle error", name, err)
		}
	}
	if *hits != 0 {
		t.Fatalf("%d requests were made", *hits)
	}
}

func TestKeycloakRefusesABundleWithInsecureOrWithoutHTTPS(t *testing.T) {
	ca := newTestCA(t, "keycloak-ca")
	srv, hits := tlsKeycloak(t, ca, "")
	file := caFile(t, ca.pem)
	plain := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { *hits++ }))
	defer plain.Close()

	err := asked(NewKeycloak(KeycloakOpts{BaseURL: srv.URL, Realm: "r", ClientID: "c", ClientSecret: "s", CAFile: file, Insecure: true}))
	if err == nil || !strings.Contains(err.Error(), "together with insecure") {
		t.Fatalf("a bundle with insecure: %v", err)
	}
	err = asked(NewKeycloak(KeycloakOpts{BaseURL: plain.URL, Realm: "r", ClientID: "c", ClientSecret: "s", CAFile: file}))
	if err == nil || !strings.Contains(err.Error(), "does not start with https://") {
		t.Fatalf("a bundle with an http address: %v", err)
	}
	if *hits != 0 {
		t.Fatalf("%d requests were made", *hits)
	}
}

// The process default reaches every gateway made without a file of its own; a redirect is still not followed.
func TestKeycloakTakesTheProcessDefaultAndFollowsNoRedirect(t *testing.T) {
	ca := newTestCA(t, "keycloak-ca")
	target, targetHits := tlsKeycloak(t, ca, "")
	srv, _ := tlsKeycloak(t, ca, target.URL+"/x")
	SetDefaultCAFile(caFile(t, ca.pem))
	t.Cleanup(func() { SetDefaultCAFile("") })

	err := asked(NewKeycloak(KeycloakOpts{BaseURL: srv.URL, Realm: "r", ClientID: "c", ClientSecret: "s"}))
	if err == nil || !strings.Contains(err.Error(), http.StatusText(http.StatusTemporaryRedirect)) || *targetHits != 0 {
		t.Fatalf("%v, the redirect target got %d requests", err, *targetHits)
	}
	if err := asked(NewKeycloak(KeycloakOpts{BaseURL: target.URL, Realm: "r", ClientID: "c", ClientSecret: "s"})); err != nil {
		t.Fatalf("the default bundle was not used: %v", err)
	}
}

// With the process default set, an address that is http:// and one with insecure work exactly as without it; only https is verified
// against the bundle.
func TestTheProcessDefaultLeavesHTTPAndInsecureAddressesAsTheyWere(t *testing.T) {
	ca := newTestCA(t, "keycloak-ca")
	srv, _ := tlsKeycloak(t, ca, "")
	other := newTestCA(t, "other-ca")
	otherSrv, _ := tlsKeycloak(t, other, "")
	SetDefaultCAFile(caFile(t, ca.pem))
	t.Cleanup(func() { SetDefaultCAFile("") })

	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/token") {
			_, _ = w.Write([]byte(`{"access_token":"tok"}`))
			return
		}
		_, _ = w.Write([]byte(`[]`))
	}))
	defer plain.Close()

	if err := asked(NewKeycloak(KeycloakOpts{BaseURL: plain.URL, Realm: "r", ClientID: "c", ClientSecret: "s"})); err != nil {
		t.Fatalf("an http address with the default bundle: %v", err)
	}
	if err := asked(NewKeycloak(KeycloakOpts{BaseURL: otherSrv.URL, Realm: "r", ClientID: "c", ClientSecret: "s", Insecure: true})); err != nil {
		t.Fatalf("insecure with the default bundle: %v", err)
	}
	if err := asked(NewKeycloak(KeycloakOpts{BaseURL: srv.URL, Realm: "r", ClientID: "c", ClientSecret: "s"})); err != nil {
		t.Fatalf("https with the default bundle: %v", err)
	}
	if err := asked(NewKeycloak(KeycloakOpts{BaseURL: otherSrv.URL, Realm: "r", ClientID: "c", ClientSecret: "s"})); err == nil {
		t.Fatal("https signed by a CA that is not in the bundle was accepted")
	}
}
