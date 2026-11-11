package idp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// ErrUserNotFound and ErrGroupNotFound are returned by Join when the user or
// the group does not exist (anymore) at the identity provider.
var (
	ErrUserNotFound  = errors.New("user not found")
	ErrGroupNotFound = errors.New("group not found")
)

// A Membership is the observed membership of a user in a group. An empty
// UserID means the user does not exist; an empty GroupID means the group does
// not exist. Member is only meaningful when both exist.
type Membership struct {
	UserID  string
	GroupID string
	Member  bool
}

// A GroupGateway manages the direct membership of a user in a group of the
// identity provider. Users and groups are addressed by exact name and
// resolved to their ids on every call, so a user or group recreated with a
// new id is followed.
type GroupGateway interface {
	// ObserveMembership resolves the user and the group and reports whether
	// the user is a direct member of the group. A missing user or group is
	// not an error: its id is left empty.
	ObserveMembership(ctx context.Context, username, group string) (Membership, error)

	// Join makes the user a direct member of the group. It returns
	// ErrUserNotFound or ErrGroupNotFound (wrapped) if either is missing.
	Join(ctx context.Context, username, group string) (Membership, Write, error)

	// Leave removes the user from the group. A missing user, group or
	// membership counts as done.
	Leave(ctx context.Context, username, group string) (Write, error)
}

var _ GroupGateway = (*Keycloak)(nil)

// groupPageSize is the page size used to list the groups of a user.
const groupPageSize = 100

type keycloakGroup struct {
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Path      string          `json:"path,omitempty"`
	SubGroups []keycloakGroup `json:"subGroups,omitempty"`
}

// ObserveMembership implements GroupGateway.
//
//	GET /admin/realms/{realm}/users?username={username}&exact=true
//	GET /admin/realms/{realm}/groups?search={group}&exact=true&populateHierarchy=false&briefRepresentation=true
//	GET /admin/realms/{realm}/users/{userId}/groups?search={group}&briefRepresentation=true&first=N&max=100
func (k *Keycloak) ObserveMembership(ctx context.Context, username, group string) (Membership, error) {
	tok, err := k.token(ctx)
	if err != nil {
		return Membership{}, err
	}
	return k.observeMembership(ctx, tok, username, group)
}

// Join implements GroupGateway.
//
//	PUT /admin/realms/{realm}/users/{userId}/groups/{groupId}
func (k *Keycloak) Join(ctx context.Context, username, group string) (Membership, Write, error) {
	tok, err := k.token(ctx)
	if err != nil {
		return Membership{}, Write{}, err
	}
	m, err := k.observeMembership(ctx, tok, username, group)
	if err != nil {
		return m, Write{}, err
	}
	if m.UserID == "" {
		return m, Write{}, fmt.Errorf("keycloak: join group %q: user %q: %w", group, username, ErrUserNotFound)
	}
	if m.GroupID == "" {
		return m, Write{}, fmt.Errorf("keycloak: join group %q: %w", group, ErrGroupNotFound)
	}
	if m.Member {
		return m, Write{}, nil // idempotent
	}

	w, err := k.do(ctx, tok, http.MethodPut, k.membershipURI(m.UserID, m.GroupID))
	if err != nil {
		return m, w, err
	}
	if w.Status >= 300 {
		return m, w, fmt.Errorf("keycloak: add user %q to group %q: unexpected status %d", username, group, w.Status)
	}
	m.Member = true
	return m, w, nil
}

// Leave implements GroupGateway.
//
//	DELETE /admin/realms/{realm}/users/{userId}/groups/{groupId}
func (k *Keycloak) Leave(ctx context.Context, username, group string) (Write, error) {
	tok, err := k.token(ctx)
	if err != nil {
		return Write{}, err
	}
	usr, err := k.lookupUser(ctx, tok, username)
	if err != nil {
		return Write{}, err
	}
	if usr == nil {
		return Write{}, nil // no user, no membership
	}
	grp, err := k.lookupGroup(ctx, tok, group)
	if err != nil {
		return Write{}, err
	}
	if grp == nil {
		return Write{}, nil // no group, no membership
	}

	w, err := k.do(ctx, tok, http.MethodDelete, k.membershipURI(usr.ID, grp.ID))
	if err != nil {
		return w, err
	}
	switch {
	case w.Status == http.StatusNotFound:
		return w, nil // the user or the group went away in between
	case w.Status >= 300:
		return w, fmt.Errorf("keycloak: remove user %q from group %q: unexpected status %d", username, group, w.Status)
	}
	return w, nil
}

func (k *Keycloak) observeMembership(ctx context.Context, tok, username, group string) (Membership, error) {
	out := Membership{}

	usr, err := k.lookupUser(ctx, tok, username)
	if err != nil {
		return out, err
	}
	if usr != nil {
		out.UserID = usr.ID
	}

	grp, err := k.lookupGroup(ctx, tok, group)
	if err != nil {
		return out, err
	}
	if grp != nil {
		out.GroupID = grp.ID
	}

	if out.UserID == "" || out.GroupID == "" {
		return out, nil
	}

	out.Member, err = k.isDirectMember(ctx, tok, out.UserID, out.GroupID, group)
	return out, err
}

// lookupGroup resolves a group by exact name. Keycloak's `exact=true` group
// search matches the name exactly; with `populateHierarchy=false` the
// matching groups are returned flat, top-level or not. The subGroups are
// still walked, and every name compared exactly here, so that a server that
// ignores either parameter (older releases return the hierarchy) is still
// answered correctly. Group names are unique among siblings only: two groups
// with the name under different parents are ambiguous, and refused.
func (k *Keycloak) lookupGroup(ctx context.Context, tok, name string) (*keycloakGroup, error) {
	q := url.Values{
		"search":              {name},
		"exact":               {"true"},
		"populateHierarchy":   {"false"},
		"briefRepresentation": {"true"},
	}
	uri := fmt.Sprintf("%s/admin/realms/%s/groups?%s", k.baseURL(), url.PathEscape(k.opts.Realm), q.Encode())

	all := []keycloakGroup{}
	if err := k.getJSON(ctx, tok, uri, &all); err != nil {
		return nil, fmt.Errorf("keycloak: lookup group %q: %w", name, err)
	}

	matches := map[string]keycloakGroup{}
	var walk func(gs []keycloakGroup)
	walk = func(gs []keycloakGroup) {
		for _, g := range gs {
			if g.Name == name && g.ID != "" {
				matches[g.ID] = g
			}
			walk(g.SubGroups)
		}
	}
	walk(all)

	switch len(matches) {
	case 0:
		return nil, nil
	case 1:
		for _, g := range matches {
			return &g, nil
		}
	}
	paths := make([]string, 0, len(matches))
	for _, g := range matches {
		paths = append(paths, g.Path)
	}
	return nil, fmt.Errorf("keycloak: group name %q is ambiguous: %d groups have it (%s)",
		name, len(matches), strings.Join(paths, ", "))
}

// isDirectMember pages through the user's direct groups (narrowed by a name
// search, a superset of the exact name) and matches the group by id.
func (k *Keycloak) isDirectMember(ctx context.Context, tok, userID, groupID, groupName string) (bool, error) {
	for first := 0; ; first += groupPageSize {
		q := url.Values{
			"search":              {groupName},
			"briefRepresentation": {"true"},
			"first":               {strconv.Itoa(first)},
			"max":                 {strconv.Itoa(groupPageSize)},
		}
		uri := fmt.Sprintf("%s/admin/realms/%s/users/%s/groups?%s",
			k.baseURL(), url.PathEscape(k.opts.Realm), url.PathEscape(userID), q.Encode())

		page := []keycloakGroup{}
		if err := k.getJSON(ctx, tok, uri, &page); err != nil {
			return false, fmt.Errorf("keycloak: list groups of user %q: %w", userID, err)
		}
		for _, g := range page {
			if g.ID == groupID {
				return true, nil
			}
		}
		if len(page) < groupPageSize {
			return false, nil
		}
	}
}

func (k *Keycloak) membershipURI(userID, groupID string) string {
	return fmt.Sprintf("%s/admin/realms/%s/users/%s/groups/%s",
		k.baseURL(), url.PathEscape(k.opts.Realm), url.PathEscape(userID), url.PathEscape(groupID))
}

func (k *Keycloak) baseURL() string {
	return strings.TrimSuffix(k.opts.BaseURL, "/")
}

// do sends a body-less admin request and returns the Write it sent: the
// method, set only once the request is built (a request that cannot be built
// was never sent), and the status the provider answered (0 on a transport
// error).
func (k *Keycloak) do(ctx context.Context, tok, method, uri string) (Write, error) {
	req, err := http.NewRequestWithContext(ctx, method, uri, nil)
	if err != nil {
		return Write{}, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)

	w := Write{Method: method}
	res, err := k.http.Do(req)
	if err != nil {
		return w, err
	}
	defer res.Body.Close()
	w.Status = res.StatusCode
	return w, nil
}

// getJSON sends an admin GET and decodes a 200 answer into out.
func (k *Keycloak) getJSON(ctx context.Context, tok, uri string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+tok)

	res, err := k.http.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status %s", res.Status)
	}
	return json.NewDecoder(res.Body).Decode(out)
}

// JoinUserID makes the user with this id a direct member of the group: the
// id, not the username, so that a user created by an earlier write is the one
// joined even if another user has since taken the name. It returns
// ErrUserNotFound (wrapped) when Keycloak answers 404 for the user, and
// ErrGroupNotFound when the group is missing. The zero Write means the user
// was a member already.
//
//	PUT /admin/realms/{realm}/users/{userId}/groups/{groupId}
func (k *Keycloak) JoinUserID(ctx context.Context, userID, group string) (Write, error) {
	if userID == "" {
		return Write{}, fmt.Errorf("keycloak: join group %q: no user id: %w", group, ErrUserNotFound)
	}
	tok, err := k.token(ctx)
	if err != nil {
		return Write{}, err
	}
	grp, err := k.lookupGroup(ctx, tok, group)
	if err != nil {
		return Write{}, err
	}
	if grp == nil {
		return Write{}, fmt.Errorf("keycloak: join group %q: %w", group, ErrGroupNotFound)
	}
	member, err := k.isDirectMember(ctx, tok, userID, grp.ID, group)
	if err != nil {
		return Write{}, err
	}
	if member {
		return Write{}, nil // idempotent
	}
	w, err := k.do(ctx, tok, http.MethodPut, k.membershipURI(userID, grp.ID))
	if err != nil {
		return w, err
	}
	switch {
	case w.Status == http.StatusNotFound:
		return w, fmt.Errorf("keycloak: join group %q: %w", group, ErrUserNotFound)
	case w.Status >= 300:
		return w, fmt.Errorf("keycloak: join group %q: unexpected status %d", group, w.Status)
	}
	return w, nil
}
