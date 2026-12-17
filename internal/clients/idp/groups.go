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

// ErrUserNotFound and ErrGroupNotFound are returned by JoinUserID when the user or
// the group does not exist (anymore) at the identity provider.
var (
	ErrUserNotFound  = errors.New("user not found")
	ErrGroupNotFound = errors.New("group not found")
)

// A GroupResolver resolves a group name to the path of the one group that
// has it. It only reads: the memberships are written by the keycloak KOG.
type GroupResolver interface {
	// ResolveGroupPath returns the path of the group with this exact name,
	// top-level or not. found is false when no group has the name; a name
	// that two groups share is an error (names are unique only among
	// siblings).
	ResolveGroupPath(ctx context.Context, name string) (path string, found bool, err error)
}

var _ GroupResolver = (*Keycloak)(nil)

// groupPageSize is the page size used to list the groups of a user.
const groupPageSize = 100

type keycloakGroup struct {
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Path      string          `json:"path,omitempty"`
	SubGroups []keycloakGroup `json:"subGroups,omitempty"`
}

// ResolveGroupPath implements GroupResolver.
//
//	GET /admin/realms/{realm}/groups?search={name}&exact=true&populateHierarchy=false&briefRepresentation=true
func (k *Keycloak) ResolveGroupPath(ctx context.Context, name string) (string, bool, error) {
	tok, err := k.token(ctx)
	if err != nil {
		return "", false, err
	}
	g, err := k.lookupGroup(ctx, tok, name)
	if err != nil || g == nil {
		return "", false, err
	}
	if g.Path == "" {
		return "", false, fmt.Errorf("keycloak: group %q has no path in the answer", name)
	}
	return g.Path, true, nil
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
