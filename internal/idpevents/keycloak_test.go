package idpevents

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
)

// fakeKeycloak is the little of Keycloak's admin API the reader uses.
type fakeKeycloak struct {
	mu       sync.Mutex
	tokens   int
	reject   int // answer 401 to this many admin calls
	users    map[string]string
	events   []byte
	answers  map[string]string  // by path, for everything else
	onGet    func(n int) string // the answer to the n-th admin call for a path in answers, when set
	requests []string           // "METHOD path?query" of every admin call
	auths    []string
	secrets  []string // the client secret of every token request
}

func (f *fakeKeycloak) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if strings.HasSuffix(r.URL.Path, "/protocol/openid-connect/token") {
		f.tokens++
		_ = r.ParseForm()
		f.secrets = append(f.secrets, r.PostForm.Get("client_secret"))
		_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "token-" + string(rune('0'+f.tokens))})
		return
	}
	f.requests = append(f.requests, r.Method+" "+r.URL.RequestURI())
	f.auths = append(f.auths, r.Header.Get("Authorization"))
	if f.reject > 0 {
		f.reject--
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	switch {
	case r.URL.Path == "/admin/realms/example/events":
		_, _ = w.Write(f.events)
	case f.answers[r.URL.Path] != "":
		body := f.answers[r.URL.Path]
		if f.onGet != nil {
			body = f.onGet(len(f.requests))
		}
		_, _ = w.Write([]byte(body))
	case strings.HasPrefix(r.URL.Path, "/admin/realms/example/groups/"):
		w.WriteHeader(http.StatusNotFound)
	case strings.HasPrefix(r.URL.Path, "/admin/realms/example/users/"):
		id := strings.TrimPrefix(r.URL.Path, "/admin/realms/example/users/")
		body, ok := f.users[id]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(body))
	default:
		w.WriteHeader(http.StatusForbidden)
	}
}

func newKeycloakSource(t *testing.T, f *fakeKeycloak) *KeycloakSource {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return &KeycloakSource{KC: idp.NewKeycloak(idp.KeycloakOpts{BaseURL: srv.URL, Realm: "example", ClientID: "reader", ClientSecret: "not-a-real-secret"})}
}

func TestTheEventsAreAskedOldestFirstFromAMillisecondWithNoTypeFilter(t *testing.T) {
	raw, err := os.ReadFile("testdata/user-events.json")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeKeycloak{events: raw}
	src := newKeycloakSource(t, f)
	got, err := src.UserEvents(context.Background(), 1796083201000, 500)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 20 || got[0].ID != "00000000-0000-4000-8000-000000000001" || got[0].UserID != "u-alice" || got[0].Details["code_id"] == "" {
		t.Fatalf("decoded %d events, first %+v", len(got), got[0])
	}
	want := "GET /admin/realms/example/events?dateFrom=1796083201000&direction=asc&max=500"
	if len(f.requests) != 1 || f.requests[0] != want {
		t.Fatalf("request %v, want %q", f.requests, want)
	}
	if f.auths[0] != "Bearer token-1" {
		t.Fatalf("authorization %q", f.auths[0])
	}
}

func TestAnAccountIsLookedUpById(t *testing.T) {
	f := &fakeKeycloak{users: map[string]string{
		"u-1":   `{"id":"u-1","username":"alice","email":"alice@example.com"}`,
		"u-svc": `{"id":"u-svc","username":"service-account-job"}`,
		"u-x":   `{"id":"another","username":"mallory"}`,
	}}
	src := newKeycloakSource(t, f)
	ctx := context.Background()
	if a, err := src.Account(ctx, "u-1"); err != nil || a != (Account{Name: "alice"}) {
		t.Fatalf("%+v %v", a, err)
	}
	if a, err := src.Account(ctx, "u-svc"); err != nil || a != (Account{Name: "service-account-job"}) {
		t.Fatalf("%+v %v", a, err)
	}
	if _, err := src.Account(ctx, "u-gone"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a 404 is ErrNotFound, got %v", err)
	}
	if _, err := src.Account(ctx, "u-x"); err == nil || errors.Is(err, ErrNotFound) {
		t.Fatalf("an answer about another account is an error, not gone: %v", err)
	}
	if got := f.requests[0]; got != "GET /admin/realms/example/users/u-1" {
		t.Fatalf("%q", got)
	}
}

func TestAnExpiredTokenIsReplacedOnceAndAnythingElseIsAnErrorNamingTheRoles(t *testing.T) {
	f := &fakeKeycloak{events: []byte(`[]`), reject: 1}
	src := newKeycloakSource(t, f)
	if _, err := src.UserEvents(context.Background(), 0, 10); err != nil {
		t.Fatal(err)
	}
	if f.tokens != 2 || f.auths[1] != "Bearer token-2" {
		t.Fatalf("tokens %d, auths %v", f.tokens, f.auths)
	}
	f.reject = 5
	_, err := src.UserEvents(context.Background(), 0, 10)
	var se *StatusError
	if !errors.As(err, &se) || se.Code != 401 || !strings.Contains(err.Error(), "view-events") || !strings.Contains(err.Error(), "view-users") {
		t.Fatalf("got %v", err)
	}
	if strings.Contains(err.Error(), "not-a-real-secret") || strings.Contains(err.Error(), "token-") {
		t.Fatalf("a secret is in the error: %v", err)
	}
	f.reject = 0
	f.events = nil // the path now answers an empty body: not JSON
	if _, err := src.UserEvents(context.Background(), 0, 10); err == nil {
		t.Fatal("an empty answer is not a list of events")
	}
}

func TestAChangedSecretFileIsReadAgainWhenTheNextTokenIsAsked(t *testing.T) {
	f := &fakeKeycloak{events: []byte("[]")}
	src := newKeycloakSource(t, f)
	file := t.TempDir() + "/client-secret"
	if err := os.WriteFile(file, []byte("first-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	src.SecretFile = file
	src.Opts = idp.KeycloakOpts{BaseURL: src.KC.AdminURL()[:strings.Index(src.KC.AdminURL(), "/admin")], Realm: "example", ClientID: "reader", ClientSecret: "not-a-real-secret"}
	if _, err := src.UserEvents(context.Background(), 0, 10); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("second-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	src.mu.Lock()
	src.tokAt = src.tokAt.Add(-2 * tokenLife) // the token is old: a new one is asked for
	src.mu.Unlock()
	if _, err := src.UserEvents(context.Background(), 0, 10); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.secrets) != 2 || f.secrets[0] != "first-secret" || f.secrets[1] != "second-secret" {
		t.Fatalf("secrets used: %v", f.secrets)
	}
}

// pemOf is the certificate of a test server as a PEM bundle: the server's own certificate stands in for a private CA.
func pemOf(srv *httptest.Server) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
}

func tlsSource(t *testing.T, caFile string) (*KeycloakSource, *httptest.Server) {
	t.Helper()
	srv := httptest.NewTLSServer(&fakeKeycloak{events: []byte("[]")})
	t.Cleanup(srv.Close)
	rc := RealmConfig{Realm: "example", URL: srv.URL, ClientID: "reader"}
	return &KeycloakSource{KC: idp.NewKeycloak(RealmOpts(rc, "not-a-real-secret", caFile))}, srv
}

func TestARealmOverHTTPSWithAPrivateCAIsReadWithTheFileAndNotWithout(t *testing.T) {
	_, srv := tlsSource(t, "")
	file := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(file, pemOf(srv), 0o600); err != nil {
		t.Fatal(err)
	}
	rc := RealmConfig{Realm: "example", URL: srv.URL, ClientID: "reader"}
	with := &KeycloakSource{KC: idp.NewKeycloak(RealmOpts(rc, "not-a-real-secret", file))}
	if _, err := with.UserEvents(context.Background(), 0, 10); err != nil {
		t.Fatalf("with the CA file: %v", err)
	}
	none := &KeycloakSource{KC: idp.NewKeycloak(RealmOpts(rc, "not-a-real-secret", ""))}
	if _, err := none.UserEvents(context.Background(), 0, 10); err == nil {
		t.Fatal("control: without the CA file the private certificate was accepted")
	}
}

// otherCA is a self-signed CA certificate made here, as a PEM: a CA that is not the test server's.
func otherCA(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "another-ca.example.invalid"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestARenewedCAFileIsUsedWithoutARestart(t *testing.T) {
	src, srv := tlsSource(t, "")
	file := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(file, otherCA(t), 0o600); err != nil {
		t.Fatal(err)
	}
	src.KC = idp.NewKeycloak(RealmOpts(RealmConfig{Realm: "example", URL: srv.URL, ClientID: "reader"}, "not-a-real-secret", file))
	if _, err := src.UserEvents(context.Background(), 0, 10); err == nil {
		t.Fatal("control: the file holds another CA and the read worked")
	}
	if err := os.WriteFile(file, pemOf(srv), 0o600); err != nil {
		t.Fatal(err)
	}
	src.mu.Lock()
	src.tokAt = time.Time{}
	src.mu.Unlock()
	if _, err := src.UserEvents(context.Background(), 0, 10); err != nil {
		t.Fatalf("after the file was renewed, the same client: %v", err)
	}
}

func TestTheCAFileIsGivenOnlyToAnHTTPSRealmThatIsNotInsecure(t *testing.T) {
	for _, c := range []struct {
		name string
		rc   RealmConfig
		want string
	}{
		{"https", RealmConfig{URL: "https://kc.example.invalid"}, "/ca.crt"},
		{"https upper case", RealmConfig{URL: "HTTPS://kc.example.invalid"}, "/ca.crt"},
		{"http", RealmConfig{URL: "http://kc.example.invalid"}, ""},
		{"https insecure", RealmConfig{URL: "https://kc.example.invalid", Insecure: true}, ""},
	} {
		if got := RealmOpts(c.rc, "x", "/ca.crt").CAFile; got != c.want {
			t.Errorf("%s: CAFile %q, want %q", c.name, got, c.want)
		}
	}
	if got := RealmOpts(RealmConfig{URL: "https://kc.example.invalid"}, "x", "").CAFile; got != "" {
		t.Errorf("without a file: %q", got)
	}
}

func TestTheCAFileComesFromTheEnvironment(t *testing.T) {
	env := map[string]string{
		EnvPrefix + "REALMS":        `[{"realm":"example","url":"https://kc.example.invalid","clientId":"reader","secretFile":"/s"}]`,
		EnvPrefix + "POSITION_NAME": "p", EnvPrefix + "LEASE_NAME": "l", "POD_NAMESPACE": "ns",
	}
	c, err := ConfigFrom(func(k string) string { return env[k] })
	if err != nil || c.CAFile != "" {
		t.Fatalf("default: %v %q", err, c.CAFile)
	}
	env[EnvPrefix+"CA_FILE"] = "/etc/identity-lifecycle/keycloak-ca/ca.crt"
	if c, err = ConfigFrom(func(k string) string { return env[k] }); err != nil || c.CAFile != "/etc/identity-lifecycle/keycloak-ca/ca.crt" {
		t.Fatalf("set: %v %q", err, c.CAFile)
	}
}

// A connection that fails: the error of net/http names the whole address, and the address holds the account's id.
func TestAFailedConnectionNamesNoAddressAndNoAccount(t *testing.T) {
	const id = "f:directory:erika.example"
	for name, fail := range map[string]func(http.ResponseWriter, *http.Request){
		"closes the connection": func(w http.ResponseWriter, _ *http.Request) {
			if c, _, err := w.(http.Hijacker).Hijack(); err == nil {
				_ = c.Close()
			}
		},
		"does not answer in time": func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() },
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeKeycloak{events: []byte(`[{"id":"e1","time":` + strconv.FormatInt(at(0), 10) + `,"type":"LOGIN","clientId":"app","userId":"` + id + `"}]`)}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.Contains(r.URL.Path, "/users/") || strings.Contains(r.URL.Path, "/groups/") {
					fail(w, r)
					return
				}
				f.ServeHTTP(w, r)
			}))
			t.Cleanup(srv.Close)
			src := &KeycloakSource{KC: idp.NewKeycloak(idp.KeycloakOpts{BaseURL: srv.URL, Realm: "example", ClientID: "reader", ClientSecret: "not-a-real-secret"})}
			clean := func(what, text string) {
				t.Helper()
				for _, part := range []string{id, "erika", "/users/", "/groups/", srv.URL} {
					if strings.Contains(text, part) {
						t.Errorf("%s names %q: %s", what, part, text)
					}
				}
			}
			for what, ask := range map[string]func(context.Context) error{
				"account": func(ctx context.Context) error { _, err := src.Account(ctx, id); return err },
				"groups":  func(ctx context.Context) error { _, err := src.UserGroups(ctx, id); return err },
				"group":   func(ctx context.Context) error { _, err := src.GroupPath(ctx, id); return err },
			} {
				ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
				err := ask(ctx)
				cancel()
				if err == nil {
					t.Fatalf("control: %s did not fail", what)
				}
				clean(what, err.Error())
			}

			// What the reader logs: while it waits, and when it gives the look-up up.
			logs := &logBuf{}
			set := DefaultSettings()
			set.LookupLimit = 200 * time.Millisecond
			r := NewRealmReader("example", src, &fakeSink{}, &MemStore{}, set, logs.logger(), nil)
			ctx, cancel := context.WithCancel(context.Background())
			ended := make(chan struct{})
			go func() { defer close(ended); r.Run(ctx, nil) }()
			for range 500 {
				if strings.Contains(logs.String(), "trying again") {
					break
				}
				time.Sleep(20 * time.Millisecond)
			}
			cancel()
			<-ended
			r.Set.LookupGiveUp = 0
			if _, err := r.Pass(context.Background()); err != nil {
				t.Fatal(err)
			}
			for _, line := range []string{"trying again", "could not be looked up"} {
				if !strings.Contains(logs.String(), line) {
					t.Fatalf("control: the log has no line %q: %s", line, logs)
				}
			}
			clean("the log", logs.String())
		})
	}
}
