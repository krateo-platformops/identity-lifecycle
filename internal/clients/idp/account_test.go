package idp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The issuer is given only when the discovery document and the client's own token name the same one.
func TestAccountIssuer(t *testing.T) {
	for name, c := range map[string]struct {
		discovered, inToken, want string
		noAccount                 bool
	}{
		"the same":           {discovered: "https://sso.example.com/realms/r", inToken: "https://sso.example.com/realms/r", want: "https://sso.example.com/realms/r"},
		"two different ones": {discovered: "http://keycloak.svc/realms/r", inToken: "https://sso.example.com/realms/r"},
		"a slash at the end": {discovered: "https://sso.example.com/realms/r/", inToken: "https://sso.example.com/realms/r"},
		"no discovery":       {inToken: "https://sso.example.com/realms/r"},
		"no such account":    {discovered: "https://sso.example.com/realms/r", inToken: "https://sso.example.com/realms/r", noAccount: true, want: "https://sso.example.com/realms/r"},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case strings.HasSuffix(r.URL.Path, "/protocol/openid-connect/token"):
					body, _ := json.Marshal(map[string]string{"iss": c.inToken})
					_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "h." + base64.RawURLEncoding.EncodeToString(body) + ".s"})
				case strings.HasSuffix(r.URL.Path, "/.well-known/openid-configuration") && c.discovered != "":
					_ = json.NewEncoder(w).Encode(map[string]string{"issuer": c.discovered})
				case strings.HasSuffix(r.URL.Path, "/admin/realms/r/users") && !c.noAccount:
					_ = json.NewEncoder(w).Encode([]map[string]any{{"id": "id-1", "username": "alice.smith", "enabled": true}})
				case strings.HasSuffix(r.URL.Path, "/admin/realms/r/users"):
					_, _ = w.Write([]byte("[]"))
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer srv.Close()
			got, err := NewKeycloak(KeycloakOpts{BaseURL: srv.URL, Realm: "r", ClientID: "c", ClientSecret: "s"}).Account(context.Background(), "alice.smith")
			if err != nil {
				t.Fatal(err)
			}
			want := Account{Found: true, ID: "id-1", Username: "alice.smith", Enabled: true, Issuer: c.want}
			if c.noAccount {
				want = Account{Issuer: c.want}
			}
			if got != want {
				t.Fatalf("got %+v, want %+v", got, want)
			}
		})
	}
}
