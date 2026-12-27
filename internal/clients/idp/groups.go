package idp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/krateo-platformops/identity-lifecycle/internal/actionable"
	"github.com/krateo-platformops/plumbing/kubeutil/errortext"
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

// maxAmbiguousPaths is how many of the paths of an ambiguous group name a condition lists.
const maxAmbiguousPaths = 5

// errNotFound marks a 404 answer of getJSON.
var errNotFound error = errortext.New("not found")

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
		return "", false, errortext.New("keycloak: the group has no path in the answer")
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
		return nil, errortext.With(err, "keycloak: lookup group")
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
	// The paths stay in the original; the public text says how many there are and what to do.
	full := fmt.Errorf("keycloak: group name %q is ambiguous: %d groups have it (%s)", name, len(matches), strings.Join(paths, ", "))
	shown := strings.Join(paths, ", ")
	if len(paths) > maxAmbiguousPaths {
		shown = fmt.Sprintf("%s and %d more", strings.Join(paths[:maxAmbiguousPaths], ", "), len(paths)-maxAmbiguousPaths)
	}
	return nil, actionable.With(errortext.NewError(fmt.Sprintf("keycloak: the group name is ambiguous: %d groups have it; give the group as a path", len(matches)), full),
		fmt.Sprintf("group name %q is ambiguous: %d groups have it (%s); give the group as a path", name, len(matches), shown))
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
	if res.StatusCode == http.StatusNotFound {
		return fmt.Errorf("%w: %w", unexpectedStatus(res.StatusCode), errNotFound)
	}
	if res.StatusCode != http.StatusOK {
		return unexpectedStatus(res.StatusCode)
	}
	return json.NewDecoder(res.Body).Decode(out)
}

// DefaultMemberPageSize is how many members GroupMembers reads per request.
const DefaultMemberPageSize = 100

// A GroupMemberReader reads the direct members of a group. It only reads: the
// memberships are written by the keycloak KOG.
type GroupMemberReader interface {
	// GroupMembers returns the usernames of the direct members of the group
	// with this full path. found is false when no group has the path.
	GroupMembers(ctx context.Context, path string) (usernames []string, found bool, err error)

	// IsMember reports whether the user, found by exact username, is a direct
	// member of the group with this full path. A user that does not exist is
	// not a member.
	IsMember(ctx context.Context, path, username string) (bool, error)
}

var _ GroupMemberReader = (*Keycloak)(nil)

// GroupExists reports whether the realm has a group with this full path. Only a 404
// means no: any other failure is an error, never "not found".
func (k *Keycloak) GroupExists(ctx context.Context, path string) (bool, error) {
	if !strings.HasPrefix(path, "/") || len(path) < 2 {
		return false, fmt.Errorf("keycloak: group path %q is not a full path", path)
	}
	tok, err := k.token(ctx)
	if err != nil {
		return false, err
	}
	g, err := k.groupByPath(ctx, tok, path)
	return g != nil, err
}

// groupByPath is the group with this full path, nil when there is none.
//
//	GET /admin/realms/{realm}/group-by-path/{path}
func (k *Keycloak) groupByPath(ctx context.Context, tok, path string) (*keycloakGroup, error) {
	segs := strings.Split(strings.TrimPrefix(path, "/"), "/")
	for i, s := range segs {
		segs[i] = url.PathEscape(s)
	}
	var g keycloakGroup
	uri := fmt.Sprintf("%s/admin/realms/%s/group-by-path/%s", k.baseURL(), url.PathEscape(k.opts.Realm), strings.Join(segs, "/"))
	if err := k.getJSON(ctx, tok, uri, &g); err != nil {
		if errors.Is(err, errNotFound) {
			return nil, nil
		}
		return nil, fmt.Errorf("keycloak: group by path %q: %w", path, err)
	}
	if g.ID == "" || (g.Path != "" && g.Path != path) {
		return nil, fmt.Errorf("keycloak: group by path %q answered another group", path)
	}
	return &g, nil
}

// GroupMembers implements GroupMemberReader. It reads the group by its path,
// then its members a page at a time (first/max) until a page is short.
//
//	GET /admin/realms/{realm}/group-by-path/{path}
//	GET /admin/realms/{realm}/groups/{id}/members?first={n}&max={size}&briefRepresentation=true
//
// Needs the realm-management role view-users (the members of a group are
// users; query-groups alone does not list them).
func (k *Keycloak) GroupMembers(ctx context.Context, path string) ([]string, bool, error) {
	if !strings.HasPrefix(path, "/") || len(path) < 2 {
		return nil, false, fmt.Errorf("keycloak: group path %q is not a full path", path)
	}
	tok, err := k.token(ctx)
	if err != nil {
		return nil, false, err
	}
	g, err := k.groupByPath(ctx, tok, path)
	if err != nil || g == nil {
		return nil, false, err
	}
	realm := url.PathEscape(k.opts.Realm)

	size := k.opts.PageSize
	if size <= 0 {
		size = DefaultMemberPageSize
	}
	var names []string
	for first := 0; ; first += size {
		var page []struct {
			Username string `json:"username"`
		}
		uri := fmt.Sprintf("%s/admin/realms/%s/groups/%s/members?first=%d&max=%d&briefRepresentation=true",
			k.baseURL(), realm, url.PathEscape(g.ID), first, size)
		if err := k.getJSON(ctx, tok, uri, &page); err != nil {
			return nil, true, fmt.Errorf("keycloak: members of group %q: %w", path, err)
		}
		for _, u := range page {
			if u.Username != "" {
				names = append(names, u.Username)
			}
		}
		if len(page) < size {
			return names, true, nil
		}
	}
}

// IsMember implements GroupMemberReader.
//
//	GET /admin/realms/{realm}/users?username={username}&exact=true
//	GET /admin/realms/{realm}/users/{id}/groups?first={n}&max={size}
func (k *Keycloak) IsMember(ctx context.Context, path, username string) (bool, error) {
	tok, err := k.token(ctx)
	if err != nil {
		return false, err
	}
	u, err := k.lookupUser(ctx, tok, username)
	if err != nil || u == nil {
		return false, err
	}
	size := k.opts.PageSize
	if size <= 0 {
		size = DefaultMemberPageSize
	}
	for first := 0; ; first += size {
		var page []keycloakGroup
		uri := fmt.Sprintf("%s/admin/realms/%s/users/%s/groups?first=%d&max=%d&briefRepresentation=true",
			k.baseURL(), url.PathEscape(k.opts.Realm), url.PathEscape(u.ID), first, size)
		if err := k.getJSON(ctx, tok, uri, &page); err != nil {
			return false, fmt.Errorf("keycloak: groups of user %q: %w", username, err)
		}
		for _, g := range page {
			if g.Path == path {
				return true, nil
			}
		}
		if len(page) < size {
			return false, nil
		}
	}
}
