package userlifecycle

import (
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/option"
)

// authnServer answers every question with the same body, to the token it knows only.
func authnServer(t *testing.T, token, answer string) (option.AuthnOptions, *atomic.Int32) {
	t.Helper()
	asked := &atomic.Int32{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/usernames/check" || r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		asked.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(answer))
	}))
	t.Cleanup(srv.Close)
	file := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte(token), 0o600); err != nil {
		t.Fatal(err)
	}
	return option.AuthnOptions{URL: srv.URL, TokenFile: file}, asked
}

const (
	heldByAnother = `{"available":false,"reason":"name_claimed","claimedBy":"another"}`
	heldByPerson  = `{"available":false,"reason":"name_claimed","claimedBy":"you","signedIn":true}`
)

// Without the access requests the controller asks the authn of its own settings, as the chart gives them with the people service.
// The grant under the platform's username goes only when that authn says the name is this account's.
func TestAuthnIsAskedWithoutTheAccessRequests(t *testing.T) {
	for name, c := range map[string]struct {
		answer, reason string
		set            bool
		deleted        bool
		username       string
	}{
		"another's name, spelled alike":      {heldByAnother, "NameHeldByAnother", true, false, onPlatform},
		"another's name, spelled another":    {heldByAnother, "NameHeldByAnother", true, false, atProvider},
		"the person's name":                  {heldByPerson, "Confirmed", true, true, atProvider},
		"control, no setting":                {heldByAnother, "NotAsked", false, false, atProvider},
		"control, no setting, spelled alike": {heldByAnother, "NotAsked", false, true, onPlatform},
	} {
		t.Run(name, func(t *testing.T) {
			at, asked := authnServer(t, "controller", c.answer)
			if !c.set {
				at = option.AuthnOptions{}
			}
			t.Setenv(EnvPrefix+"AUTHN_URL", at.URL)
			t.Setenv(EnvPrefix+"AUTHN_TOKEN_FILE", at.TokenFile)
			ul, err := OptionsFromEnv()
			if err != nil {
				t.Fatal(err)
			}
			f := namesFixture(t, idp.Account{Found: true, ID: "id-1", Issuer: testIssuer}, namesFrom(option.SetupOptions{UserLifecycle: ul}),
				func(cr *userlifecyclev1alpha1.UserLifecycle) { cr.Spec.Username = c.username }, onPlatform)
			f.passes(t, 6)
			cr, err := f.get(t)
			if err != nil {
				t.Fatal(err)
			}
			if got := string(cr.GetCondition(userlifecyclev1alpha1.TypeNamesChecked).Reason); got != c.reason {
				t.Errorf("NamesChecked %q, want %q", got, c.reason)
			}
			if gone := !f.has(t, onPlatform); gone != c.deleted {
				t.Errorf("the grant of %q is deleted: %v, want %v", onPlatform, gone, c.deleted)
			}
			if (asked.Load() > 0) != c.set {
				t.Errorf("authn was asked %d times", asked.Load())
			}
		})
	}
}

// With the access requests on, theirs is the one that is asked, whatever the other setting says; with neither there is none.
func TestWhichAuthnIsAsked(t *testing.T) {
	theirs, askedTheirs := authnServer(t, "controller", heldByPerson)
	own, askedOwn := authnServer(t, "controller", heldByPerson)
	ar, ul := &option.AccessRequestOptions{Authn: theirs}, &option.UserLifecycleOptions{Authn: own}
	for name, c := range map[string]struct {
		o             option.SetupOptions
		theirs, owned int32
	}{
		"both":                       {option.SetupOptions{AccessRequest: ar, UserLifecycle: ul}, 1, 0},
		"the access requests alone":  {option.SetupOptions{AccessRequest: ar, UserLifecycle: &option.UserLifecycleOptions{}}, 1, 0},
		"its own settings alone":     {option.SetupOptions{UserLifecycle: ul}, 0, 1},
		"neither":                    {option.SetupOptions{UserLifecycle: &option.UserLifecycleOptions{}}, 0, 0},
		"nothing configured, at all": {option.SetupOptions{}, 0, 0},
	} {
		askedTheirs.Store(0)
		askedOwn.Store(0)
		names := namesFrom(c.o)
		if (names != nil) != (c.theirs+c.owned > 0) {
			t.Fatalf("%s: a check: %v", name, names != nil)
		}
		if names != nil {
			if _, _, err := names.Check(t.Context(), onPlatform, nil); err != nil {
				t.Errorf("%s: %v", name, err)
			}
		}
		if askedTheirs.Load() != c.theirs || askedOwn.Load() != c.owned {
			t.Errorf("%s: asked %d and %d times, want %d and %d", name, askedTheirs.Load(), askedOwn.Load(), c.theirs, c.owned)
		}
	}
}

// Over https authn's certificate is checked against the CA of the setting, and only that one.
func TestAuthnOverHTTPS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(heldByPerson))
	}))
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	token, ca := filepath.Join(dir, "token"), filepath.Join(dir, "ca.crt")
	pemCA := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := errors.Join(os.WriteFile(token, []byte("controller"), 0o600), os.WriteFile(ca, pemCA, 0o600)); err != nil {
		t.Fatal(err)
	}
	for file, trusted := range map[string]bool{ca: true, "": false} {
		a := option.AuthnOptions{URL: srv.URL, TokenFile: token, CAFile: file}
		_, _, err := namesFrom(option.SetupOptions{UserLifecycle: &option.UserLifecycleOptions{Authn: a}}).Check(t.Context(), onPlatform, nil)
		if (err == nil) != trusted {
			t.Errorf("CA %q: %v", file, err)
		}
	}
}

func TestAuthnFromEnv(t *testing.T) {
	const url, token, ca = "AUTHN_URL", "AUTHN_TOKEN_FILE", "AUTHN_CA_FILE"
	for name, c := range map[string]struct {
		env     map[string]string
		refused string
	}{
		"unset":                 {nil, ""},
		"plain":                 {map[string]string{url: "http://authn.example.com:8090", token: "/t"}, ""},
		"with a CA":             {map[string]string{url: "https://authn.example.com:8090", token: "/t", ca: "/ca"}, ""},
		"no token":              {map[string]string{url: "http://authn.example.com:8090"}, token},
		"no address":            {map[string]string{token: "/t"}, url},
		"a CA without https://": {map[string]string{url: "http://authn.example.com:8090", token: "/t", ca: "/ca"}, ca},
	} {
		for _, k := range []string{url, token, ca} {
			t.Setenv(EnvPrefix+k, c.env[k])
		}
		o, err := OptionsFromEnv()
		if c.refused != "" {
			if err == nil || !strings.Contains(err.Error(), c.refused) {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if want := (option.AuthnOptions{URL: c.env[url], TokenFile: c.env[token], CAFile: c.env[ca]}); err != nil || o.Authn != want {
			t.Errorf("%s: %+v, %v", name, o, err)
		}
	}
}
