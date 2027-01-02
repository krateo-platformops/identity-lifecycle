package idp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/krateo-platformops/plumbing/kubeutil/errortext"
)

// ErrUserExists is returned by CreateUser when Keycloak answers 409: a user
// with the username (or the email, in a realm with duplicate emails off)
// exists already.
var ErrUserExists error = errortext.New("user exists")

// A NewUser is the user CreateUser creates: enabled, with the email not
// verified (the set-password email verifies it) and no credential.
type NewUser struct {
	Username  string
	Email     string
	FirstName string
	LastName  string
	// Attributes are set on the user at creation. A realm whose user
	// profile does not declare an attribute (and allows no unmanaged
	// attributes) drops it silently.
	Attributes map[string][]string
}

// A User is a user as the identity provider holds it.
type User struct {
	ID         string
	Username   string
	Attributes map[string][]string
}

// The required actions the set-password email asks the user to complete.
const (
	ActionVerifyEmail    = "VERIFY_EMAIL"
	ActionUpdatePassword = "UPDATE_PASSWORD"
	// ActionConfigureTotp makes the person set up an authenticator app (a code app) in the same visit.
	ActionConfigureTotp = "CONFIGURE_TOTP"
)

// An ActionsEmail is an execute-actions email: Keycloak mails the user a link,
// valid for Lifespan, that completes Actions. ClientID and RedirectURI are
// optional: the page the link lands on once the actions are done.
type ActionsEmail struct {
	Actions     []string
	Lifespan    time.Duration
	ClientID    string
	RedirectURI string
}

// A UserGateway creates identity-provider users and sends them the
// execute-actions email.
type UserGateway interface {
	// LookupUserID returns the id of the user with exactly this username,
	// "" when there is none.
	LookupUserID(ctx context.Context, username string) (string, error)

	// UsersWithAttribute returns the users whose attribute name holds
	// exactly one value, value. The server's search is not trusted to be
	// exact: every user it answers is checked again.
	UsersWithAttribute(ctx context.Context, name, value string) ([]User, error)

	// CreateUser creates the user and returns the id Keycloak answered. A
	// 409 answer returns ErrUserExists (wrapped).
	CreateUser(ctx context.Context, u NewUser) (string, Write, error)

	// ExecuteActionsEmail asks Keycloak to email the user the link that
	// completes the actions. Done only on Keycloak's 204.
	ExecuteActionsEmail(ctx context.Context, userID string, e ActionsEmail) (Write, error)
}

var _ UserGateway = (*Keycloak)(nil)

// LookupUserID implements UserGateway.
//
//	GET /admin/realms/{realm}/users?username={username}&exact=true
func (k *Keycloak) LookupUserID(ctx context.Context, username string) (string, error) {
	tok, err := k.token(ctx)
	if err != nil {
		return "", err
	}
	u, err := k.lookupUser(ctx, tok, username)
	if err != nil || u == nil {
		return "", err
	}
	return u.ID, nil
}

// UsersWithAttribute implements UserGateway.
//
//	GET /admin/realms/{realm}/users?q={name}:{value}&briefRepresentation=false
func (k *Keycloak) UsersWithAttribute(ctx context.Context, name, value string) ([]User, error) {
	if name == "" || value == "" || strings.ContainsAny(name+value, ": \"") {
		return nil, errortext.New("keycloak: attribute search: the name and value must be non-empty, without ':', spaces or quotes")
	}
	tok, err := k.token(ctx)
	if err != nil {
		return nil, err
	}
	uri := fmt.Sprintf("%s/admin/realms/%s/users?q=%s&briefRepresentation=false",
		strings.TrimSuffix(k.opts.BaseURL, "/"), url.PathEscape(k.opts.Realm), url.QueryEscape(name+":"+value))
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
		return nil, errortext.With(unexpectedStatus(res.StatusCode), "keycloak: attribute search")
	}
	all := []keycloakUser{}
	if err := json.NewDecoder(res.Body).Decode(&all); err != nil {
		return nil, err
	}
	out := []User{}
	for _, u := range all {
		if v := u.Attributes[name]; len(v) == 1 && v[0] == value {
			out = append(out, User{ID: u.ID, Username: u.Username, Attributes: u.Attributes})
		}
	}
	return out, nil
}

// CreateUser implements UserGateway.
//
//	POST /admin/realms/{realm}/users   -> 201, Location: .../users/{id}
func (k *Keycloak) CreateUser(ctx context.Context, u NewUser) (string, Write, error) {
	tok, err := k.token(ctx)
	if err != nil {
		return "", Write{}, err
	}
	rep := map[string]any{
		"username":      u.Username,
		"email":         u.Email,
		"firstName":     u.FirstName,
		"lastName":      u.LastName,
		"enabled":       true,
		"emailVerified": false,
	}
	if len(u.Attributes) > 0 {
		rep["attributes"] = u.Attributes
	}
	body, err := json.Marshal(rep)
	if err != nil {
		return "", Write{}, err
	}
	uri := fmt.Sprintf("%s/admin/realms/%s/users", k.baseURL(), url.PathEscape(k.opts.Realm))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, uri, bytes.NewReader(body))
	if err != nil {
		return "", Write{}, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")

	w := Write{Method: http.MethodPost}
	res, err := k.http.Do(req)
	if err != nil {
		return "", w, err
	}
	defer res.Body.Close()
	w.Status = res.StatusCode
	switch {
	case res.StatusCode == http.StatusConflict:
		return "", w, errortext.With(ErrUserExists, "keycloak: create user")
	case res.StatusCode != http.StatusCreated:
		return "", w, errortext.With(unexpectedStatus(res.StatusCode), "keycloak: create user")
	}
	id, err := createdID(res.Header.Get("Location"))
	if err != nil {
		return "", w, errortext.With(err, "keycloak: create user")
	}
	return id, w, nil
}

// createdID is the last path segment of a 201's Location, the new user's id.
func createdID(location string) (string, error) {
	if location == "" {
		return "", errortext.New("201 without a Location")
	}
	u, err := url.Parse(location)
	if err != nil {
		return "", errortext.With(err, "201 with an unparseable Location")
	}
	id := path.Base(u.Path)
	if id == "" || id == "." || id == "/" || id == "users" {
		return "", errortext.New("201 with a Location that names no user")
	}
	return id, nil
}

// ExecuteActionsEmail implements UserGateway.
//
//	PUT /admin/realms/{realm}/users/{id}/execute-actions-email?lifespan={seconds}[&client_id=..&redirect_uri=..]
//	body: ["VERIFY_EMAIL","UPDATE_PASSWORD"]   -> 204
func (k *Keycloak) ExecuteActionsEmail(ctx context.Context, userID string, e ActionsEmail) (Write, error) {
	if userID == "" {
		return Write{}, errortext.New("keycloak: execute actions email: no user id")
	}
	if len(e.Actions) == 0 {
		return Write{}, errortext.New("keycloak: execute actions email: no actions")
	}
	tok, err := k.token(ctx)
	if err != nil {
		return Write{}, err
	}
	body, err := json.Marshal(e.Actions)
	if err != nil {
		return Write{}, err
	}
	q := url.Values{}
	if e.Lifespan > 0 {
		q.Set("lifespan", strconv.FormatInt(int64(e.Lifespan/time.Second), 10))
	}
	if e.ClientID != "" {
		q.Set("client_id", e.ClientID)
	}
	if e.RedirectURI != "" {
		q.Set("redirect_uri", e.RedirectURI)
	}
	uri := fmt.Sprintf("%s/admin/realms/%s/users/%s/execute-actions-email",
		k.baseURL(), url.PathEscape(k.opts.Realm), url.PathEscape(userID))
	if len(q) > 0 {
		uri += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, uri, bytes.NewReader(body))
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
	if res.StatusCode != http.StatusNoContent {
		return w, errortext.With(unexpectedStatus(res.StatusCode), "keycloak: execute actions email")
	}
	return w, nil
}

// DeleteUser deletes the user with this id for good. A user that does not exist is done:
// the Write then carries the 404.
//
//	DELETE /admin/realms/{realm}/users/{id}
//
// Needs the realm-management role manage-users. It is on no interface of this package:
// a caller that may delete says so with one of its own.
func (k *Keycloak) DeleteUser(ctx context.Context, id string) (Write, error) {
	if id == "" {
		return Write{}, errortext.New("keycloak: delete user: no id")
	}
	tok, err := k.token(ctx)
	if err != nil {
		return Write{}, err
	}
	w, err := k.do(ctx, tok, http.MethodDelete, fmt.Sprintf("%s/admin/realms/%s/users/%s", k.baseURL(), url.PathEscape(k.opts.Realm), url.PathEscape(id)))
	switch {
	case err != nil:
		return w, err
	case w.Status == http.StatusNoContent, w.Status == http.StatusNotFound:
		return w, nil
	}
	return w, errortext.With(unexpectedStatus(w.Status), "keycloak: delete user")
}

// AccountEnabled reads the account with this id: found is false when there is none (404). One of which the answer does not say it is enabled.
//
//	GET /admin/realms/{realm}/users/{id}
func (k *Keycloak) AccountEnabled(ctx context.Context, id string) (found, enabled bool, err error) {
	if id == "" {
		return false, false, errors.New("keycloak: read user: no id")
	}
	tok, err := k.token(ctx)
	if err != nil {
		return false, false, err
	}
	var u keycloakUser
	if err := k.getJSON(ctx, tok, fmt.Sprintf("%s/admin/realms/%s/users/%s", k.baseURL(), url.PathEscape(k.opts.Realm), url.PathEscape(id)), &u); err != nil {
		if errors.Is(err, errNotFound) {
			return false, false, nil
		}
		return false, false, err
	}
	return true, u.Enabled, nil
}

// FederatedProviders are the aliases of the outside identity providers the account with this id is linked to. An account that is not there has
// none; a read that fails is an error, never "none".
//
//	GET /admin/realms/{realm}/users/{id}/federated-identity
func (k *Keycloak) FederatedProviders(ctx context.Context, id string) ([]string, error) {
	if id == "" {
		return nil, errors.New("keycloak: read links: no id")
	}
	tok, err := k.token(ctx)
	if err != nil {
		return nil, err
	}
	var links []struct {
		IdentityProvider string `json:"identityProvider"`
	}
	if err := k.getJSON(ctx, tok, fmt.Sprintf("%s/admin/realms/%s/users/%s/federated-identity", k.baseURL(), url.PathEscape(k.opts.Realm), url.PathEscape(id)), &links); err != nil {
		if errors.Is(err, errNotFound) {
			return nil, nil
		}
		return nil, err
	}
	out := make([]string, 0, len(links))
	for _, l := range links {
		out = append(out, l.IdentityProvider)
	}
	return out, nil
}

// Credentials are the types of the credentials the account with this id has (password, otp, webauthn, ...): somebody set each of them. An
// account that is not there has none; a read that fails, or an answer without a list, is an error, never "none".
//
//	GET /admin/realms/{realm}/users/{id}/credentials
func (k *Keycloak) Credentials(ctx context.Context, id string) ([]string, error) {
	if id == "" {
		return nil, errors.New("keycloak: read credentials: no id")
	}
	tok, err := k.token(ctx)
	if err != nil {
		return nil, err
	}
	var creds []struct {
		Type string `json:"type"`
	}
	if err := k.getJSON(ctx, tok, fmt.Sprintf("%s/admin/realms/%s/users/%s/credentials", k.baseURL(), url.PathEscape(k.opts.Realm), url.PathEscape(id)), &creds); err != nil {
		if errors.Is(err, errNotFound) {
			return nil, nil
		}
		return nil, err
	}
	if creds == nil {
		return nil, errors.New("keycloak: read credentials: the answer holds no list")
	}
	out := make([]string, 0, len(creds))
	for _, c := range creds {
		out = append(out, c.Type)
	}
	return out, nil
}
