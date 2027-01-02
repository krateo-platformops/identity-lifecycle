package idp

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/cabundle"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/httpx"
	"github.com/krateo-platformops/plumbing/kubeutil/errortext"
)

// KeycloakOpts configures a Keycloak admin-API gateway.
type KeycloakOpts struct {
	// BaseURL of the Keycloak server, e.g. https://sso.example.com
	BaseURL string
	// Realm the user belongs to.
	Realm string
	// ClientID of a service-account-enabled client allowed to manage users.
	ClientID string
	// ClientSecret of the client (client_credentials grant).
	ClientSecret string
	// Insecure skips TLS verification.
	Insecure bool
	// CAFile is a PEM bundle of a private CA, trusted IN ADDITION to the system roots for every call to Keycloak (TLS for internal
	// connections, an option). The file is read again at every call, so a renewed CA is followed without a restart. Empty: the process's
	// default (SetDefaultCAFile) for an https address without Insecure, and otherwise the system roots only, as ever. A file given here is
	// refused together with Insecure and with an address that is not https://, and a file that is missing or holds no certificate stops the call before anything is sent: no call is made.
	CAFile string
	// PageSize is how many members GroupMembers asks for at a time; 0 is
	// DefaultMemberPageSize.
	PageSize int
}

// A Keycloak Gateway implementation on top of the Keycloak admin REST API.
//
// Disable performs `PUT /admin/realms/{realm}/users/{id}` with
// `enabled=false`; Logout performs `POST /admin/realms/{realm}/users/{id}/logout`,
// which removes every user session and propagates the OIDC back-channel
// logout to all clients that registered a back-channel logout URL.
type Keycloak struct {
	opts KeycloakOpts
	http *http.Client
	pin  string // the id of the only account this gateway acts on; empty: the one the username leads to (see Pinned)
}

var _ pinner = (*Keycloak)(nil)

// Pinned is this gateway for the account with that id only (see the function Pinned).
func (k *Keycloak) Pinned(id string) Gateway {
	pinned := *k
	pinned.pin = id
	return &pinned
}

// NewKeycloak returns a Gateway backed by the Keycloak admin REST API.
func NewKeycloak(opts KeycloakOpts) *Keycloak {
	// The process's default bundle serves an https address that verifies, and nothing else: an address that is http:// or insecure
	// works exactly as without the option (so addresses can be moved to https one by one, in any order). Only a file asked for
	// explicitly is refused together with either.
	if opts.CAFile == "" && !opts.Insecure && strings.HasPrefix(strings.ToLower(opts.BaseURL), "https://") {
		opts.CAFile = DefaultCAFile()
	}
	transport := http.DefaultTransport
	switch {
	case opts.CAFile != "" && opts.Insecure:
		transport = refusingTransport{errCAWithInsecure}
	case opts.CAFile != "" && !strings.HasPrefix(strings.ToLower(opts.BaseURL), "https://"):
		transport = refusingTransport{errCANotHTTPS}
	case opts.CAFile != "":
		// In addition to the system roots: an installation may have a public certificate on Keycloak and switch over later. The default
		// transport is cloned, so HTTPS_PROXY and NO_PROXY are honoured; no redirect is followed (below).
		transport = cabundle.New(opts.CAFile, true)
	case opts.Insecure:
		// The default transport, so HTTPS_PROXY and NO_PROXY are honoured here too; only the verification is changed.
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // opt-in via spec.identityProvider.insecure
		transport = tr
	}
	return &Keycloak{
		opts: opts,
		http: &http.Client{
			Timeout:   30 * time.Second,
			Transport: transport,
			// No redirect is followed: the token request carries the client secret and every other call a bearer token, and
			// Go re-sends a POST body on 307/308 (and keeps the headers on a same-host https to http downgrade). A 3xx
			// is an unexpected status like any other, reported with its code.
			CheckRedirect: httpx.NoRedirect,
		},
	}
}

type keycloakUser struct {
	ID         string              `json:"id"`
	Username   string              `json:"username"`
	Enabled    bool                `json:"enabled"` // true also where the answer does not say it (enabledUnknown)
	Attributes map[string][]string `json:"attributes,omitempty"`
	// ServiceClient is the client the account belongs to, where the provider fills it in.
	ServiceClient string `json:"serviceAccountClientId,omitempty"`

	enabledUnknown bool
}

// UnmarshalJSON takes an account for enabled when the answer does not say whether it is: nobody's access has ended because a field is missing.
func (u *keycloakUser) UnmarshalJSON(data []byte) error {
	type plain keycloakUser
	said := struct {
		*plain
		Enabled *bool `json:"enabled"`
	}{plain: (*plain)(u)}
	if err := json.Unmarshal(data, &said); err != nil {
		return err
	}
	u.enabledUnknown = said.Enabled == nil
	u.Enabled = u.enabledUnknown || *said.Enabled
	return nil
}

// IsDisabled implements Gateway.
func (k *Keycloak) IsDisabled(ctx context.Context, username string) (bool, error) {
	tok, err := k.token(ctx)
	if err != nil {
		return false, err
	}
	usr, err := k.lookupUser(ctx, tok, username)
	if err != nil {
		return false, err
	}
	if usr == nil {
		// the account does not exist anymore: nothing to disable
		return true, nil
	}
	return !usr.Enabled, nil
}

// AccountState implements Gateway: one token, one read of the account and, for a disabled account when withSessions is set, one read of
// its sessions:
//
//	GET /admin/realms/{realm}/users/{id}/sessions
//
// An answer that cannot be read is State.SessionsErr, never "no sessions".
func (k *Keycloak) AccountState(ctx context.Context, username string, withSessions bool) (State, error) {
	tok, err := k.token(ctx)
	if err != nil {
		return State{}, err
	}
	usr, err := k.lookupUser(ctx, tok, username)
	if err != nil {
		return State{}, err
	}
	if usr == nil {
		return State{Disabled: true, Gone: true}, nil // the account does not exist anymore
	}
	st := State{Disabled: !usr.Enabled, Username: usr.Username}
	if !st.Disabled || !withSessions {
		return st, nil
	}
	var sessions []struct {
		ID string `json:"id"`
	}
	uri := fmt.Sprintf("%s/admin/realms/%s/users/%s/sessions", k.baseURL(), url.PathEscape(k.opts.Realm), url.PathEscape(usr.ID))
	if err := k.getJSON(ctx, tok, uri, &sessions); err != nil {
		st.SessionsErr = errortext.With(err, "keycloak: list sessions of the user")
		return st, nil
	}
	st.Sessions = len(sessions)
	return st, nil
}

// Account implements Gateway.
func (k *Keycloak) Account(ctx context.Context, username string) (Account, error) {
	tok, err := k.token(ctx)
	if err != nil {
		return Account{}, err
	}
	usr, err := k.lookupUser(ctx, tok, username)
	if err != nil {
		return Account{}, err
	}
	var acc Account
	if usr != nil {
		acc.Found, acc.ID, acc.Username, acc.Enabled, acc.Service = true, usr.ID, usr.Username, usr.Enabled, usr.ServiceClient != ""
	}
	if iss := k.discoveredIssuer(ctx); iss != "" && iss == issuerOf(tok) {
		acc.Issuer = iss
	}
	return acc, nil
}

// discoveredIssuer is the issuer in the realm's discovery document, empty when it cannot be read.
func (k *Keycloak) discoveredIssuer(ctx context.Context) string {
	uri := fmt.Sprintf("%s/realms/%s/.well-known/openid-configuration", strings.TrimSuffix(k.opts.BaseURL, "/"), url.PathEscape(k.opts.Realm))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	if err != nil {
		return ""
	}
	res, err := k.http.Do(req)
	if err != nil {
		return ""
	}
	defer res.Body.Close()
	var doc struct {
		Issuer string `json:"issuer"`
	}
	if res.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&doc) != nil {
		return ""
	}
	return doc.Issuer
}

// issuerOf is the iss of a token this client was just given by the provider (read, not verified: it only has to agree with the
// discovery document).
func issuerOf(tok string) string {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var c struct {
		Issuer string `json:"iss"`
	}
	if json.Unmarshal(raw, &c) != nil {
		return ""
	}
	return c.Issuer
}

// Disable implements Gateway.
func (k *Keycloak) Disable(ctx context.Context, username string) (Write, error) {
	return k.setEnabled(ctx, username, false)
}

// Enable implements Gateway: PUT {"enabled":true} on the account, only when it
// is disabled. No account is ErrUserNotFound.
func (k *Keycloak) Enable(ctx context.Context, username string) (Write, error) {
	return k.setEnabled(ctx, username, true)
}

func (k *Keycloak) setEnabled(ctx context.Context, username string, enabled bool) (Write, error) {
	verb := "disable"
	if enabled {
		verb = "enable"
	}
	tok, err := k.token(ctx)
	if err != nil {
		return Write{}, err
	}
	usr, err := k.lookupUser(ctx, tok, username)
	if err != nil {
		return Write{}, err
	}
	if usr == nil {
		if enabled {
			return Write{}, ErrUserNotFound
		}
		return Write{}, nil // idempotent
	}
	if usr.Enabled == enabled && !usr.enabledUnknown {
		return Write{}, nil // idempotent
	}

	body := strings.NewReader(fmt.Sprintf(`{"enabled":%t}`, enabled))
	uri := fmt.Sprintf("%s/admin/realms/%s/users/%s",
		strings.TrimSuffix(k.opts.BaseURL, "/"), url.PathEscape(k.opts.Realm), url.PathEscape(usr.ID))
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, uri, body)
	if err != nil {
		return Write{}, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")

	w := Write{Method: http.MethodPut}
	res, err := k.http.Do(req)
	if err != nil {
		return w, err
	}
	defer res.Body.Close()
	w.Status = res.StatusCode
	if res.StatusCode >= 300 {
		status := unexpectedStatus(res.StatusCode)
		// verb is one of the two words above, and the status text is public.
		return w, errortext.NewError("keycloak: "+verb+" the user: "+status.Error(), status)
	}
	return w, nil
}

// Logout implements Gateway.
func (k *Keycloak) Logout(ctx context.Context, username string) (Write, error) {
	tok, err := k.token(ctx)
	if err != nil {
		return Write{}, err
	}
	usr, err := k.lookupUser(ctx, tok, username)
	if err != nil {
		return Write{}, err
	}
	if usr == nil {
		return Write{}, nil // no account, no sessions
	}

	uri := fmt.Sprintf("%s/admin/realms/%s/users/%s/logout",
		strings.TrimSuffix(k.opts.BaseURL, "/"), url.PathEscape(k.opts.Realm), url.PathEscape(usr.ID))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, uri, nil)
	if err != nil {
		return Write{}, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)

	w := Write{Method: http.MethodPost}
	res, err := k.http.Do(req)
	if err != nil {
		return w, err
	}
	defer res.Body.Close()
	w.Status = res.StatusCode
	if res.StatusCode >= 300 {
		return w, errortext.With(unexpectedStatus(res.StatusCode), "keycloak: logout the user")
	}
	return w, nil
}

func (k *Keycloak) token(ctx context.Context) (string, error) {
	form := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {k.opts.ClientID},
		"client_secret": {k.opts.ClientSecret},
	}
	uri := fmt.Sprintf("%s/realms/%s/protocol/openid-connect/token",
		strings.TrimSuffix(k.opts.BaseURL, "/"), url.PathEscape(k.opts.Realm))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, uri, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	res, err := k.http.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		// The code and its standard name, not the server's reason phrase.
		return "", errortext.NewError(fmt.Sprintf("keycloak: token endpoint returned status %d %s", res.StatusCode, http.StatusText(res.StatusCode)), nil)
	}

	var out struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
		return "", err
	}
	if out.AccessToken == "" {
		return "", errortext.New("keycloak: empty access token")
	}
	return out.AccessToken, nil
}

// lookupUser finds the account a call acts on: the pinned one by its id, else by the username. None is nil, not an error.
func (k *Keycloak) lookupUser(ctx context.Context, tok, username string) (*keycloakUser, error) {
	if k.pin == "" {
		return k.findUser(ctx, tok, username)
	}
	var usr keycloakUser
	err := k.getJSON(ctx, tok, fmt.Sprintf("%s/admin/realms/%s/users/%s", k.baseURL(), url.PathEscape(k.opts.Realm), url.PathEscape(k.pin)), &usr)
	switch {
	case errors.Is(err, errNotFound):
		return nil, nil
	case err != nil:
		return nil, errortext.With(err, "keycloak: lookup the user by id")
	case usr.ID != k.pin:
		return nil, errortext.New("keycloak: lookup the user by id: the answer is about another account")
	}
	return &usr, nil
}

func (k *Keycloak) findUser(ctx context.Context, tok, username string) (*keycloakUser, error) {
	uri := fmt.Sprintf("%s/admin/realms/%s/users?username=%s&exact=true",
		strings.TrimSuffix(k.opts.BaseURL, "/"), url.PathEscape(k.opts.Realm), url.QueryEscape(username))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)

	res, err := k.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, errortext.With(unexpectedStatus(res.StatusCode), "keycloak: lookup the user")
	}

	all := []keycloakUser{}
	if err := json.NewDecoder(res.Body).Decode(&all); err != nil {
		return nil, err
	}
	for i := range all {
		if all[i].Username == username {
			return &all[i], nil
		}
	}
	return nil, nil
}
