package idp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// A redirect to another host is never followed: not by the token request, which carries the client secret, and not by an admin call,
// which carries the token and, for a write, a body.
func TestKeycloakFollowsNoRedirect(t *testing.T) {
	codes := []int{http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect}
	for _, code := range codes {
		for _, where := range []string{"token", "read", "write"} {
			t.Run(http.StatusText(code)+" at the "+where+" call", func(t *testing.T) {
				var hits, redirected atomic.Int32
				other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
				defer other.Close()
				// Another host name for the second server, not only another port.
				target := strings.Replace(other.URL, "127.0.0.1", "localhost", 1) + "/x"
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					token := strings.HasSuffix(r.URL.Path, "/token")
					switch {
					case token && where != "token":
						_, _ = w.Write([]byte(`{"access_token":"tok"}`))
					case where == "write" && r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/users"):
						_, _ = w.Write([]byte(`[{"id":"u1","username":"ada","enabled":true}]`))
					case where == "write" && r.Method == http.MethodGet:
						_, _ = w.Write([]byte(`{"id":"u1","username":"ada","enabled":true}`))
					default:
						redirected.Add(1)
						http.Redirect(w, r, target, code)
					}
				}))
				defer srv.Close()
				kc := NewKeycloak(KeycloakOpts{BaseURL: srv.URL, Realm: "krateo", ClientID: "c", ClientSecret: "s"})
				var err error
				if where == "write" {
					_, err = kc.Disable(context.Background(), "ada")
				} else {
					_, err = kc.IsDisabled(context.Background(), "ada")
				}
				if err == nil {
					t.Fatal("a redirect must be an error")
				}
				if want := http.StatusText(code); !strings.Contains(err.Error(), want) {
					t.Fatalf("the error must carry the status (%q): %v", want, err)
				}
				if redirected.Load() != 1 || hits.Load() != 0 {
					t.Fatalf("redirects answered %d, requests at the other host %d", redirected.Load(), hits.Load())
				}
			})
		}
	}
}

// The Insecure path keeps the proxy settings of the default transport and only drops verification.
func TestKeycloakInsecureKeepsProxy(t *testing.T) {
	kc := NewKeycloak(KeycloakOpts{BaseURL: "https://kc.example.com", Insecure: true})
	tr, ok := kc.http.Transport.(*http.Transport)
	if !ok || tr.Proxy == nil {
		t.Fatalf("the insecure transport must honour the proxy environment: %#v", kc.http.Transport)
	}
	if !tr.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("insecure must skip verification")
	}
}
