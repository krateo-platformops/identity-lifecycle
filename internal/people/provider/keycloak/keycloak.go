// Package keycloak reads accounts and groups through Keycloak's admin API, with a client of its own that holds the roles
// view-users, view-identity-providers and view-clients. It sends no write: the only request that is not a GET is the one
// for its own token. One GET is not a pure read at the server: asking a client for its service account makes Keycloak
// create that account when the client has service accounts on and the user is missing. Normally it exists, and nothing
// changes.
//
// What the answers leave out in Keycloak 26.8.3, and what is done about it:
//   - serviceAccountClientId is filled by no admin answer: ServiceAccountIDs asks each client for its service account;
//   - group members include service accounts, a search does not, a lookup by exact username does;
//   - the list of clients has no entry for a client whose data Keycloak cannot read: a caller checks the username prefix
//     of service accounts as well;
//   - credentials and links to outside providers are in no list answer: they are read per account;
//   - a list without "max" is cut at a default (100 users or members, 10 subgroups) with nothing that says so.
package keycloak

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/cabundle"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/httpx"
	"github.com/krateo-platformops/identity-lifecycle/internal/people/provider"
)

// Config configures the client. URL, Realm, ClientID and SecretFile are required.
type Config struct {
	// URL is Keycloak's base address.
	URL, Realm, ClientID string
	// SecretFile is the mounted client secret, read at each token request.
	SecretFile string
	// CAFile, when set, is a PEM bundle trusted in addition to the system roots; it needs an https URL.
	CAFile string
	// HTTP is the client (a 10s-timeout default when nil). No redirect is followed either way.
	HTTP *http.Client
	// Failed, when set, hears every admin read that failed, and that client secrets are shown.
	Failed func(error)
}

// A Client reads one realm.
type Client struct {
	cfg  Config
	http *http.Client
	now  func() time.Time

	// asking is held by whoever asks for a token; the others wait for it as long as their context lasts.
	asking chan struct{}

	mu    sync.Mutex // of what follows, never held while waiting for the network
	tok   string
	until time.Time
}

var _ provider.Provider = (*Client)(nil)

const (
	maxAnswer = 32 << 20
	// maxSubgroups bounds the direct children of one group.
	maxSubgroups = 10000
	// tokenMargin is how long before its end a token is not used again.
	tokenMargin = 30 * time.Second
)

// New returns a Client. It sends nothing.
func New(cfg Config) (*Client, error) {
	cfg.URL = strings.TrimSuffix(cfg.URL, "/")
	u, err := url.Parse(cfg.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return nil, errors.New("keycloak: the address is not an http or https URL")
	}
	if cfg.Realm == "" || cfg.ClientID == "" || cfg.SecretFile == "" {
		return nil, errors.New("keycloak: realm, client id and secret file are required")
	}
	h := http.Client{Timeout: 10 * time.Second}
	if cfg.HTTP != nil {
		h = *cfg.HTTP
	}
	h.CheckRedirect = httpx.NoRedirect // the secret and the token go to the configured address only
	if cfg.CAFile != "" {
		if u.Scheme != "https" {
			return nil, errors.New("keycloak: a CA file needs an https address")
		}
		h.Transport = cabundle.New(cfg.CAFile, true)
	}
	return &Client{cfg: cfg, http: &h, now: time.Now, asking: make(chan struct{}, 1)}, nil
}

// vaultReference is what Keycloak shows as it is: a pointer into a vault, not a secret.
var vaultReference = regexp.MustCompile(`^\$\{vault\..+\}$`)

// masked says that v, a secret as an answer shows it, tells nothing.
func masked(v string) bool { return strings.Trim(v, "*") == "" || vaultReference.MatchString(v) }

// statusError is an answer other than 200.
type statusError int

func (s statusError) Error() string { return "HTTP " + strconv.Itoa(int(s)) }

// unavailable are the statuses that say that Keycloak, or what stands in front of it, answers nobody right now. Any other,
// 500 included, is about the one thing that was asked: an entry it cannot load, for example.
var unavailable = []int{http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout}

// send runs one request and decodes a whole 200 answer into out. Its errors name neither the URL nor anything in it.
func (c *Client) send(req *http.Request, out any) error {
	res, err := c.http.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return &provider.Unanswered{Err: err}
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		err := statusError(res.StatusCode)
		if res.StatusCode == http.StatusTooManyRequests || res.StatusCode >= http.StatusInternalServerError {
			return &provider.Unanswered{Err: err, RetryAfter: httpx.RetryAfter(res.Header.Get("Retry-After"), c.now()),
				OneThing: !slices.Contains(unavailable, res.StatusCode)}
		}
		return err
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxAnswer+1))
	if err != nil {
		return &provider.Unanswered{Err: fmt.Errorf("the answer was cut short: %w", err)}
	}
	if len(raw) > maxAnswer {
		return errors.New("the answer is too large")
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return errors.New("the answer cannot be read")
	}
	return nil
}

func (c *Client) realm() string { return url.PathEscape(c.cfg.Realm) }

// token is the client's own access token, kept until shortly before it ends. Its errors are ErrNoToken.
func (c *Client) token(ctx context.Context) (string, error) {
	tok, err := c.askToken(ctx)
	if err == nil {
		return tok, nil
	}
	var u *provider.Unanswered
	if !errors.As(err, &u) {
		err = errors.New(err.Error()) // a 404 here is not one about what the token was for
	}
	return "", fmt.Errorf("%w: %w", provider.ErrNoToken, err)
}

func (c *Client) askToken(ctx context.Context) (string, error) {
	if tok := c.kept(); tok != "" {
		return tok, nil
	}
	select {
	case c.asking <- struct{}{}:
		defer func() { <-c.asking }()
	case <-ctx.Done():
		return "", &provider.Unanswered{Err: fmt.Errorf("keycloak: token: %w", ctx.Err())}
	}
	if tok := c.kept(); tok != "" { // another request got it meanwhile
		return tok, nil
	}
	secret, err := os.ReadFile(c.cfg.SecretFile)
	if err != nil || strings.TrimSpace(string(secret)) == "" {
		return "", &provider.Unanswered{Err: errors.New("keycloak: the client secret cannot be read from its file")}
	}
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {c.cfg.ClientID}, "client_secret": {strings.TrimSpace(string(secret))}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.URL+"/realms/"+c.realm()+"/protocol/openid-connect/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", errors.New("keycloak: the token request cannot be built")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	var t struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	asked := c.now()
	if err := c.send(req, &t); err != nil {
		// 400 and 401 here are about this service's own client: it gets no token, so it can ask nothing.
		var s statusError
		if errors.As(err, &s) && (s == http.StatusBadRequest || s == http.StatusUnauthorized || s == http.StatusForbidden) {
			err = &provider.Unanswered{Err: err}
		}
		return "", fmt.Errorf("keycloak: token: %w", err)
	}
	if t.AccessToken == "" {
		return "", errors.New("keycloak: token: the answer has none")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.tok, c.until = t.AccessToken, asked.Add(time.Duration(t.ExpiresIn)*time.Second-tokenMargin)
	return c.tok, nil
}

// kept is the token while it can still be used, otherwise empty.
func (c *Client) kept() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.now().Before(c.until) {
		return c.tok
	}
	return ""
}

func (c *Client) forget(tok string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.tok == tok {
		c.tok = ""
	}
}

// failed tells whoever listens.
func (c *Client) failed(err error) {
	if c.cfg.Failed != nil {
		c.cfg.Failed(err)
	}
}

// get reads one admin resource under the realm. what names it in an error.
func (c *Client) get(ctx context.Context, what, path string, q url.Values, out any) (rerr error) {
	defer func() {
		if rerr != nil {
			c.failed(rerr)
		}
	}()
	tok, err := c.token(ctx)
	if err != nil {
		return err
	}
	uri := c.cfg.URL + "/admin/realms/" + c.realm() + path
	if len(q) > 0 {
		uri += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	if err != nil {
		return fmt.Errorf("keycloak: %s: the request cannot be built", what)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	if err := c.send(req, out); err != nil {
		var s statusError
		if errors.As(err, &s) && (s == http.StatusUnauthorized || s == http.StatusForbidden) {
			c.forget(tok) // a changed secret or role is followed at the next call
			err = &provider.Unanswered{Err: err, TokenRefused: true, OneThing: true}
		}
		return fmt.Errorf("keycloak: %s: %w", what, err)
	}
	return nil
}

// notFound turns a 404 about the object that was asked for into ErrNotFound. It is used nowhere else: a 404 on anything
// else is a failed read.
func notFound(err error) error {
	var s statusError
	if errors.As(err, &s) && s == http.StatusNotFound {
		return provider.ErrNotFound
	}
	return err
}

// segment is s as one path segment; false for what would name another resource.
func segment(s string) (string, bool) {
	if s == "" || s == "." || s == ".." {
		return "", false
	}
	return url.PathEscape(s), true
}

type user struct {
	ID             string `json:"id"`
	Username       string `json:"username"`
	FirstName      string `json:"firstName"`
	LastName       string `json:"lastName"`
	Email          string `json:"email"`
	Enabled        *bool  `json:"enabled"`
	FederationLink string `json:"federationLink"`
}

func (u user) account() (provider.Account, error) {
	if u.ID == "" || u.Username == "" || u.Enabled == nil {
		return provider.Account{}, errors.New("keycloak: an account without id, username or enabled state")
	}
	return provider.Account{ID: u.ID, Username: u.Username, FirstName: u.FirstName, LastName: u.LastName, Email: u.Email,
		Enabled: *u.Enabled, FederationLink: u.FederationLink}, nil
}

// users reads a list of accounts; null is not a list.
func (c *Client) users(ctx context.Context, what, path string, q url.Values) ([]provider.Account, error) {
	var us []user
	if err := c.get(ctx, what, path, q, &us); err != nil {
		return nil, err
	}
	if us == nil {
		return nil, fmt.Errorf("keycloak: %s: no list in the answer", what)
	}
	out := make([]provider.Account, 0, len(us))
	for _, u := range us {
		a, err := u.account()
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, nil
}

func page(first, max int) url.Values {
	return url.Values{"first": {strconv.Itoa(first)}, "max": {strconv.Itoa(max)}, "briefRepresentation": {"true"}}
}

// Issuer is the discovery document's issuer. It has to be the iss of the tokens this client is given, as far as that can
// be read: an address that answers discovery with another name would otherwise be passed on as the issuer.
func (c *Client) Issuer(ctx context.Context) (string, error) {
	tok, err := c.token(ctx)
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.cfg.URL+"/realms/"+c.realm()+"/.well-known/openid-configuration", nil)
	if err != nil {
		return "", errors.New("keycloak: discovery: the request cannot be built")
	}
	var doc struct {
		Issuer string `json:"issuer"`
	}
	if err := c.send(req, &doc); err != nil {
		return "", fmt.Errorf("keycloak: discovery: %w", err)
	}
	if doc.Issuer == "" || doc.Issuer != issuerOf(tok) {
		return "", errors.New("keycloak: the issuer of the discovery document is not the issuer of the tokens")
	}
	return doc.Issuer, nil
}

// issuerOf is the iss of a token just given by the provider, read and not verified.
func issuerOf(tok string) string {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	var claims struct {
		Issuer string `json:"iss"`
	}
	if err != nil || json.Unmarshal(raw, &claims) != nil {
		return ""
	}
	return claims.Issuer
}

// Account reads one account by its id.
func (c *Client) Account(ctx context.Context, id string) (provider.Account, error) {
	seg, ok := segment(id)
	if !ok {
		return provider.Account{}, provider.ErrNotFound
	}
	var u user
	if err := c.get(ctx, "account", "/users/"+seg, nil, &u); err != nil {
		return provider.Account{}, notFound(err)
	}
	a, err := u.account()
	if err == nil && a.ID != id {
		return provider.Account{}, errors.New("keycloak: account: another account was answered")
	}
	return a, err
}

// ByUsername reads the account with exactly this username. Unlike a search, this lookup finds service accounts too.
func (c *Client) ByUsername(ctx context.Context, username string) (provider.Account, error) {
	if username == "" {
		return provider.Account{}, provider.ErrNotFound
	}
	q := page(0, 2)
	q.Set("username", username)
	q.Set("exact", "true")
	as, err := c.users(ctx, "account by username", "/users", q)
	if err != nil {
		return provider.Account{}, err
	}
	as = slices.DeleteFunc(as, func(a provider.Account) bool { return a.Username != username })
	switch len(as) {
	case 0:
		return provider.Account{}, provider.ErrNotFound
	case 1:
		return as[0], nil
	}
	return provider.Account{}, errors.New("keycloak: account by username: two accounts have it")
}

// Search is one page of the accounts that match query (all of them for an empty one), without service accounts.
func (c *Client) Search(ctx context.Context, query string, first, limit int) ([]provider.Account, error) {
	if first < 0 || limit < 1 {
		return nil, errors.New("keycloak: search: a page starts at 0 or later and holds at least 1")
	}
	q := page(first, limit)
	if query != "" {
		// "id:", "username:" and "email:" make Keycloak look the terms up directly, past the paging and service
		// accounts included: a text that starts like that is searched as a text.
		for _, p := range []string{"id:", "username:", "email:"} {
			if strings.HasPrefix(query, p) {
				query = "*" + query
				break
			}
		}
		q.Set("search", query)
	}
	as, err := c.users(ctx, "search", "/users", q)
	if err == nil && len(as) > limit {
		return nil, errors.New("keycloak: search: more than the page was answered")
	}
	return as, err
}

type group struct {
	ID   string `json:"id"`
	Path string `json:"path"`
}

// Group reads the group with this full path.
func (c *Client) Group(ctx context.Context, path string) (provider.Group, error) {
	rest, ok := strings.CutPrefix(path, "/")
	if !ok {
		return provider.Group{}, errors.New("keycloak: group: not a full path")
	}
	segs := strings.Split(rest, "/")
	for i, s := range segs {
		if segs[i], ok = segment(s); !ok {
			return provider.Group{}, errors.New("keycloak: group: not a full path")
		}
	}
	var g group
	if err := c.get(ctx, "group", "/group-by-path/"+strings.Join(segs, "/"), nil, &g); err != nil {
		return provider.Group{}, notFound(err)
	}
	if g.ID == "" || g.Path != path {
		return provider.Group{}, errors.New("keycloak: group: the answer is not the group with this path")
	}
	return provider.Group{ID: g.ID, Path: g.Path}, nil
}

// Subgroups reads the direct children of a group, all of them or an error.
func (c *Client) Subgroups(ctx context.Context, id string) ([]provider.Group, error) {
	seg, ok := segment(id)
	if !ok {
		return nil, provider.ErrNotFound
	}
	var out []provider.Group
	// One request for one more than the bound, then a look past it: rows dropped from a page do not move others out.
	for _, q := range []url.Values{page(0, maxSubgroups+1), page(maxSubgroups+1, 1)} {
		q.Set("subGroupsCount", "false")
		var gs []group
		if err := c.get(ctx, "subgroups", "/groups/"+seg+"/children", q, &gs); err != nil {
			return nil, notFound(err)
		}
		if gs == nil {
			return nil, errors.New("keycloak: subgroups: no list in the answer")
		}
		for _, g := range gs {
			if g.ID == "" || g.Path == "" {
				return nil, errors.New("keycloak: subgroups: a group without id or path")
			}
			out = append(out, provider.Group{ID: g.ID, Path: g.Path})
		}
		if len(out) > maxSubgroups {
			return nil, provider.ErrCapped
		}
	}
	return out, nil
}

// Members reads the direct members of a group, service accounts included.
func (c *Client) Members(ctx context.Context, id string, max int) ([]provider.Account, error) {
	seg, ok := segment(id)
	if !ok {
		return nil, provider.ErrNotFound
	}
	if max < 0 {
		return nil, errors.New("keycloak: members: a negative cap")
	}
	var out []provider.Account
	for _, q := range []url.Values{page(0, max+1), page(max+1, 1)} {
		as, err := c.users(ctx, "members", "/groups/"+seg+"/members", q)
		if err != nil {
			return nil, notFound(err)
		}
		out = append(out, as...)
		if len(out) > max {
			return nil, provider.ErrCapped
		}
	}
	return out, nil
}

// links are the outside providers the account is linked to, whether they are enabled or not.
func (c *Client) links(ctx context.Context, seg string) ([]string, error) {
	var links []struct {
		Provider string `json:"identityProvider"`
	}
	if err := c.get(ctx, "links", "/users/"+seg+"/federated-identity", nil, &links); err != nil {
		return nil, notFound(err)
	}
	if links == nil {
		return nil, errors.New("keycloak: links: no list in the answer")
	}
	out := make([]string, 0, len(links))
	for _, l := range links {
		out = append(out, l.Provider)
	}
	return out, nil
}

// Linked implements provider.Provider. A link counts also when its provider is switched off.
func (c *Client) Linked(ctx context.Context, a provider.Account) (bool, error) {
	if a.FederationLink != "" {
		return true, nil
	}
	seg, ok := segment(a.ID)
	if !ok {
		return false, provider.ErrNotFound
	}
	links, err := c.links(ctx, seg)
	return len(links) > 0, err
}

// SignIn reads what the account has to sign in with: the types of its credentials, its links to outside providers and
// whether those sign people in, and, for an account of a user store, what the store holds.
func (c *Client) SignIn(ctx context.Context, a provider.Account) (provider.SignIn, error) {
	var none provider.SignIn
	seg, ok := segment(a.ID)
	if !ok {
		return none, provider.ErrNotFound
	}
	var creds []struct {
		Type string `json:"type"`
	}
	if err := c.get(ctx, "credentials", "/users/"+seg+"/credentials", nil, &creds); err != nil {
		return none, notFound(err)
	}
	links, err := c.links(ctx, seg)
	if err != nil {
		return none, err
	}
	if creds == nil {
		return none, errors.New("keycloak: sign-in: no list in the answer")
	}
	var s provider.SignIn
	for _, cr := range creds {
		s.Password = s.Password || cr.Type == "password"
		s.Passkey = s.Passkey || cr.Type == "webauthn-passwordless"
	}
	for _, l := range links {
		alias, ok := segment(l)
		if !ok {
			return none, errors.New("keycloak: links: a link without a provider")
		}
		var idp struct {
			Enabled  *bool `json:"enabled"`
			LinkOnly bool  `json:"linkOnly"`
		}
		if err := c.get(ctx, "outside provider", "/identity-provider/instances/"+alias, nil, &idp); err != nil {
			return none, err
		}
		if idp.Enabled == nil {
			return none, errors.New("keycloak: outside provider: it does not say whether it is enabled")
		}
		s.Link = s.Link || (*idp.Enabled && !idp.LinkOnly) // a link-only provider signs nobody in
	}
	if a.FederationLink != "" {
		var types []string
		if err := c.get(ctx, "user store credentials", "/users/"+seg+"/configured-user-storage-credential-types", nil, &types); err != nil {
			return none, notFound(err)
		}
		if types == nil {
			return none, errors.New("keycloak: user store credentials: no list in the answer")
		}
		s.StorePassword = slices.Contains(types, "password")
	}
	return s, nil
}

// ServiceAccountIDs asks every client with service accounts on for its account. A list of clients that carries a secret
// is refused: from Keycloak 26.8.0 on, a client that may only view clients is shown their secrets masked.
func (c *Client) ServiceAccountIDs(ctx context.Context) (map[string]bool, error) {
	var clients []struct {
		ID      string `json:"id"`
		Enabled *bool  `json:"serviceAccountsEnabled"`
		Secret  string `json:"secret"`
		// Keycloak masks the rotated secret and the registration token as it masks the secret.
		Registration string            `json:"registrationAccessToken"`
		Attributes   map[string]string `json:"attributes"`
	}
	if err := c.get(ctx, "clients", "/clients", nil, &clients); err != nil {
		return nil, err
	}
	if len(clients) == 0 { // every realm has clients of its own: none means they are not shown to this client
		return nil, errors.New("keycloak: clients: none in the answer")
	}
	for _, cl := range clients {
		if !masked(cl.Secret) || !masked(cl.Registration) || !masked(cl.Attributes["client.secret.rotated"]) {
			c.failed(provider.ErrClientSecrets)
			return nil, provider.ErrClientSecrets
		}
	}
	out := map[string]bool{}
	for _, cl := range clients {
		seg, ok := segment(cl.ID)
		if !ok || cl.Enabled == nil {
			return nil, errors.New("keycloak: clients: a client without id or service account setting")
		}
		if !*cl.Enabled {
			continue
		}
		var u struct {
			ID string `json:"id"`
		}
		if err := c.get(ctx, "service account", "/clients/"+seg+"/service-account-user", nil, &u); err != nil {
			return nil, err
		}
		if u.ID == "" {
			return nil, errors.New("keycloak: service account: no id in the answer")
		}
		out[u.ID] = true
	}
	return out, nil
}
