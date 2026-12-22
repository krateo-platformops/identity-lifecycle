package idp

import (
	"context"
	"net/http"
	"net/url"
	"strings"
)

// The admin API client the groups service builds on: the same token grant, the same HTTP client (no redirect is
// followed, the proxy settings are honoured) and the same realm as the gateway above. Additive: nothing here
// changes how the gateway behaves.

// Token returns an access token of the gateway's client (the client_credentials grant).
func (k *Keycloak) Token(ctx context.Context) (string, error) { return k.token(ctx) }

// HTTPClient is the gateway's HTTP client; it follows no redirect.
func (k *Keycloak) HTTPClient() *http.Client { return k.http }

// AdminURL is the base of the realm's admin API, "<base>/admin/realms/<realm>", without a trailing slash.
func (k *Keycloak) AdminURL() string {
	return strings.TrimSuffix(k.opts.BaseURL, "/") + "/admin/realms/" + url.PathEscape(k.opts.Realm)
}
