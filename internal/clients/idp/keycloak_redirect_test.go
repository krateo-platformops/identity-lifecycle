package idp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// A redirect is never followed: the token request carries the client secret and every other call a bearer token.
func TestKeycloakFollowsNoRedirect(t *testing.T) {
	for _, code := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		for _, where := range []string{"token", "admin"} {
			t.Run(http.StatusText(code)+" at the "+where+" call", func(t *testing.T) {
				var hits atomic.Int32
				other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
				defer other.Close()
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if strings.HasSuffix(r.URL.Path, "/token") && where == "admin" {
						_, _ = w.Write([]byte(`{"access_token":"tok"}`))
						return
					}
					http.Redirect(w, r, other.URL+"/x", code)
				}))
				defer srv.Close()
				kc := NewKeycloak(KeycloakOpts{BaseURL: srv.URL, Realm: "krateo", ClientID: "c", ClientSecret: "s"})
				_, err := kc.IsDisabled(context.Background(), "ada")
				if err == nil {
					t.Fatal("a redirect must be an error")
				}
				if want := http.StatusText(code); !strings.Contains(err.Error(), want) {
					t.Fatalf("the error must carry the status (%q): %v", want, err)
				}
				if hits.Load() != 0 {
					t.Fatalf("the redirect target received %d requests", hits.Load())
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
