// Package keycloak is the groups service's provider for Keycloak, through Keycloak's own admin API and nothing
// else: nested groups, descriptions, and the sign-in rules that lead into a group need it, and one client with
// the roles manage-users and view-identity-providers is enough (see docs/groups.md).
//
// Every call that does not answer as expected is an error wrapping groups.ErrUnavailable, never "nothing found".
package keycloak

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/krateo-platformops/identity-lifecycle/internal/groups"
)

// pageSize is how many items one request of a listing asks for.
const pageSize = 500

// maxWalk bounds how many groups one listing walks, so a runaway realm cannot hold a request forever.
const maxWalk = 50000

// Provider is the Keycloak provider.
type Provider struct {
	kc *idp.Keycloak
}

var _ groups.Provider = (*Provider)(nil)

// New returns a provider on a Keycloak admin gateway (see idp.NewKeycloak).
func New(kc *idp.Keycloak) *Provider { return &Provider{kc: kc} }

// Capabilities implements groups.Provider.
func (*Provider) Capabilities() groups.Capabilities {
	return groups.Capabilities{Nested: true, Descriptions: true, Rules: true}
}

type kcGroup struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Path          string `json:"path"`
	ParentID      string `json:"parentId"`
	Description   string `json:"description"`
	SubGroupCount int    `json:"subGroupCount"`
}

func (g kcGroup) group() groups.Group {
	return groups.Group{ID: g.ID, Name: g.Path, ParentID: g.ParentID, Description: g.Description}
}

type kcUser struct {
	ID        string `json:"id"`
	Username  string `json:"username"`
	FirstName string `json:"firstName"`
	LastName  string `json:"lastName"`
	Enabled   *bool  `json:"enabled"`
	// The e-mail address is deliberately not read.
}

func (u kcUser) person() groups.Person {
	return groups.Person{ID: u.ID, Username: u.Username, DisplayName: strings.TrimSpace(u.FirstName + " " + u.LastName),
		Disabled: u.Enabled != nil && !*u.Enabled}
}

func unavailable(format string, a ...any) error {
	return fmt.Errorf("%w: %s", groups.ErrUnavailable, fmt.Sprintf(format, a...))
}

// unknown: the request was sent and the answer is missing or broken.
func unknown(format string, a ...any) error {
	return fmt.Errorf("%w: %w: %s", groups.ErrUnavailable, groups.ErrOutcomeUnknown, fmt.Sprintf(format, a...))
}

// sent: the error came after the request left, not from setting up the connection.
func sent(err error) bool {
	var oe *net.OpError
	if errors.As(err, &oe) && oe.Op == "dial" {
		return false
	}
	return true
}

// do sends an admin request. A 2xx answer is decoded into out (when not nil). A status listed in tolerate is
// returned as status with no error, for the caller to interpret; any other status is an error.
func (p *Provider) do(ctx context.Context, method, path string, q url.Values, in, out any, tolerate ...int) (int, http.Header, error) {
	tok, err := p.kc.Token(ctx)
	if err != nil {
		return 0, nil, unavailable("no admin token: %v", err)
	}
	uri := p.kc.AdminURL() + path
	if len(q) > 0 {
		uri += "?" + q.Encode()
	}
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return 0, nil, err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, uri, body)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := p.kc.HTTPClient().Do(req)
	if err != nil {
		if method != http.MethodGet && sent(err) {
			return 0, nil, unknown("%s %s: %v", method, trimQuery(path), errors.Unwrap(err))
		}
		return 0, nil, unavailable("%s %s: %v", method, trimQuery(path), errors.Unwrap(err))
	}
	defer res.Body.Close()
	for _, t := range tolerate {
		if res.StatusCode == t {
			_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 1<<20))
			return res.StatusCode, res.Header, nil
		}
	}
	if res.StatusCode < 200 || res.StatusCode > 299 {
		if res.StatusCode >= 500 && method != http.MethodGet {
			return res.StatusCode, res.Header, unknown("%s %s answered %d", method, trimQuery(path), res.StatusCode)
		}
		// A 4xx is a clear refusal: nothing was changed. A 403 means this service's client lacks a role.
		return res.StatusCode, res.Header, unavailable("%s %s answered %d", method, trimQuery(path), res.StatusCode)
	}
	if out != nil {
		if err := json.NewDecoder(io.LimitReader(res.Body, 64<<20)).Decode(out); err != nil {
			if method != http.MethodGet {
				return res.StatusCode, res.Header, unknown("%s %s: unreadable answer", method, trimQuery(path))
			}
			return res.StatusCode, res.Header, unavailable("%s %s: unreadable answer", method, trimQuery(path))
		}
	} else {
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 1<<20))
	}
	return res.StatusCode, res.Header, nil
}

func trimQuery(p string) string {
	if i := strings.IndexByte(p, '?'); i >= 0 {
		return p[:i]
	}
	// Ids are not secrets but are not worth a log line either.
	parts := strings.Split(p, "/")
	for i, s := range parts {
		if len(s) >= 32 {
			parts[i] = "{id}"
		}
	}
	return strings.Join(parts, "/")
}

func esc(s string) string { return url.PathEscape(s) }

// topLevel reads every top-level group.
func (p *Provider) topLevel(ctx context.Context) ([]kcGroup, error) {
	var all []kcGroup
	for first := 0; ; first += pageSize {
		var page []kcGroup
		q := url.Values{"first": {strconv.Itoa(first)}, "max": {strconv.Itoa(pageSize)}, "briefRepresentation": {"true"}}
		if _, _, err := p.do(ctx, http.MethodGet, "/groups", q, nil, &page); err != nil {
			return nil, err
		}
		all = append(all, page...)
		if len(page) < pageSize || len(all) > maxWalk {
			return all, nil
		}
	}
}

func (p *Provider) children(ctx context.Context, id string) ([]kcGroup, error) {
	var all []kcGroup
	for first := 0; ; first += pageSize {
		var page []kcGroup
		q := url.Values{"first": {strconv.Itoa(first)}, "max": {strconv.Itoa(pageSize)}, "briefRepresentation": {"true"}}
		if _, _, err := p.do(ctx, http.MethodGet, "/groups/"+esc(id)+"/children", q, nil, &page, http.StatusNotFound); err != nil {
			return nil, err
		}
		if page == nil && len(all) == 0 {
			// 404 (tolerated) or an empty list: tell them apart by the group itself.
			if _, err := p.Group(ctx, id); err != nil {
				return nil, err
			}
		}
		all = append(all, page...)
		if len(page) < pageSize || len(all) > maxWalk {
			return all, nil
		}
	}
}

// Children implements groups.Provider. It reads every child or fails.
func (p *Provider) Children(ctx context.Context, id string) ([]groups.Group, error) {
	kids, err := p.children(ctx, id)
	if err != nil {
		return nil, err
	}
	out := make([]groups.Group, len(kids))
	for i, k := range kids {
		out[i] = k.group()
	}
	return out, nil
}

// Groups implements groups.Provider: a walk of the tree, siblings by name, parent before what is inside it,
// skipping what lies wholly before the cursor.
func (p *Provider) Groups(ctx context.Context, after string, limit int) ([]groups.Group, bool, error) {
	afterSeg, _ := groups.Segments(after)
	var out []groups.Group
	more := false
	budget := maxWalk
	var walk func(level []kcGroup) (stop bool, err error)
	walk = func(level []kcGroup) (bool, error) {
		sort.Slice(level, func(i, j int) bool { return level[i].Name < level[j].Name })
		for _, g := range level {
			budget--
			if budget < 0 {
				return false, unavailable("the realm has too many groups to list")
			}
			// Wholly before the cursor: the group is before it and is not a parent of it.
			if after != "" && groups.Less(g.Path, after) && !isPrefix(g.Path, afterSeg) {
				continue
			}
			if after == "" || groups.Less(after, g.Path) {
				if len(out) == limit {
					more = true
					return true, nil
				}
				out = append(out, g.group())
			}
			if g.SubGroupCount > 0 {
				kids, err := p.children(ctx, g.ID)
				if err != nil {
					return false, err
				}
				if stop, err := walk(kids); stop || err != nil {
					return stop, err
				}
			}
		}
		return false, nil
	}
	top, err := p.topLevel(ctx)
	if err != nil {
		return nil, false, err
	}
	if _, err := walk(top); err != nil {
		return nil, false, err
	}
	return out, more, nil
}

// isPrefix: the full name is the cursor's own, or a group above it.
func isPrefix(name string, cursor []string) bool {
	s, ok := groups.Segments(name)
	if !ok || len(s) > len(cursor) {
		return false
	}
	for i := range s {
		if s[i] != cursor[i] {
			return false
		}
	}
	return true
}

// Group implements groups.Provider.
func (p *Provider) Group(ctx context.Context, id string) (groups.Group, error) {
	var g kcGroup
	st, _, err := p.do(ctx, http.MethodGet, "/groups/"+esc(id), nil, nil, &g, http.StatusNotFound)
	if err != nil {
		return groups.Group{}, err
	}
	if st == http.StatusNotFound {
		return groups.Group{}, groups.ErrNotFound
	}
	if g.ID == "" || g.Path == "" {
		return groups.Group{}, unavailable("a group without id or path")
	}
	return g.group(), nil
}

// CountPeople implements groups.Provider. Keycloak has no member count (the endpoint is a 404), so the members
// are paged through: up to limit and one more, to know whether there are more.
func (p *Provider) CountPeople(ctx context.Context, id string, limit int) (int, bool, error) {
	n := 0
	for {
		want := limit + 1 - n
		if want > 1000 {
			want = 1000
		}
		var page []kcUser
		q := url.Values{"first": {strconv.Itoa(n)}, "max": {strconv.Itoa(want)}, "briefRepresentation": {"true"}}
		st, _, err := p.do(ctx, http.MethodGet, "/groups/"+esc(id)+"/members", q, nil, &page, http.StatusNotFound)
		if err != nil {
			return 0, false, err
		}
		if st == http.StatusNotFound {
			return 0, false, groups.ErrNotFound
		}
		n += len(page)
		if n > limit {
			return limit, true, nil
		}
		if len(page) < want {
			return n, false, nil
		}
	}
}

// People implements groups.Provider. The cursor is the offset of the next member.
func (p *Provider) People(ctx context.Context, id, after string, limit int) ([]groups.Person, string, error) {
	first := 0
	if after != "" {
		n, err := strconv.Atoi(strings.TrimPrefix(after, "o"))
		if err != nil || n < 0 || !strings.HasPrefix(after, "o") {
			n = 0 // an "after" that no longer fits starts from the beginning of what follows: never fails
		}
		first = n
	}
	var page []kcUser
	q := url.Values{"first": {strconv.Itoa(first)}, "max": {strconv.Itoa(limit + 1)}, "briefRepresentation": {"true"}}
	st, _, err := p.do(ctx, http.MethodGet, "/groups/"+esc(id)+"/members", q, nil, &page, http.StatusNotFound)
	if err != nil {
		return nil, "", err
	}
	if st == http.StatusNotFound {
		return nil, "", groups.ErrNotFound
	}
	next := ""
	if len(page) > limit {
		page = page[:limit]
		next = "o" + strconv.Itoa(first+limit)
	}
	out := make([]groups.Person, len(page))
	for i, u := range page {
		out[i] = u.person()
	}
	return out, next, nil
}

// FindPerson implements groups.Provider.
func (p *Provider) FindPerson(ctx context.Context, username string) (groups.Person, error) {
	var us []kcUser
	q := url.Values{"username": {username}, "exact": {"true"}, "briefRepresentation": {"true"}}
	if _, _, err := p.do(ctx, http.MethodGet, "/users", q, nil, &us); err != nil {
		return groups.Person{}, err
	}
	for _, u := range us {
		// Keycloak keeps usernames in lower case and matches them without regard to case, so there is at most one.
		if strings.EqualFold(u.Username, username) {
			return u.person(), nil
		}
	}
	return groups.Person{}, groups.ErrPersonNotFound
}

// PersonByID implements groups.Provider.
func (p *Provider) PersonByID(ctx context.Context, id string) (groups.Person, error) {
	var u kcUser
	st, _, err := p.do(ctx, http.MethodGet, "/users/"+esc(id), url.Values{"userProfileMetadata": {"false"}}, nil, &u, http.StatusNotFound)
	if err != nil {
		return groups.Person{}, err
	}
	if st == http.StatusNotFound {
		return groups.Person{}, groups.ErrPersonNotFound
	}
	return u.person(), nil
}

// Linked implements groups.Provider: GET /users?idpAlias=<alias>, one call per page, no per-user lookups.
func (p *Provider) Linked(ctx context.Context, provider string, limit int) (map[string]bool, bool, error) {
	ids := map[string]bool{}
	for first := 0; ; first += 1000 {
		var page []kcUser
		q := url.Values{"idpAlias": {provider}, "first": {strconv.Itoa(first)}, "max": {"1000"}, "briefRepresentation": {"true"}}
		if _, _, err := p.do(ctx, http.MethodGet, "/users", q, nil, &page); err != nil {
			return nil, false, err
		}
		for _, u := range page {
			ids[u.ID] = true
		}
		if len(ids) > limit {
			return ids, false, nil
		}
		if len(page) < 1000 {
			return ids, true, nil
		}
	}
}

// CreateGroup implements groups.Provider.
func (p *Provider) CreateGroup(ctx context.Context, parentID, parentName, name, description string) (groups.Group, error) {
	body := map[string]any{"name": name}
	if description != "" {
		body["description"] = description
	}
	path := "/groups"
	if parentID != "" {
		path = "/groups/" + esc(parentID) + "/children"
	}
	st, hdr, err := p.do(ctx, http.MethodPost, path, nil, body, nil, http.StatusConflict, http.StatusNotFound)
	if err != nil {
		return groups.Group{}, err
	}
	switch st {
	case http.StatusConflict:
		return groups.Group{}, groups.ErrAlreadyExists
	case http.StatusNotFound:
		return groups.Group{}, groups.ErrNotFound
	}
	id := hdr.Get("Location")
	if i := strings.LastIndexByte(id, '/'); i >= 0 {
		id = id[i+1:]
	}
	if id == "" {
		// The group was created (201) and its id is not known: nothing may be said about what was changed.
		return groups.Group{}, unknown("POST %s: a created group without a Location", trimQuery(path))
	}
	return groups.Group{ID: id, Name: parentName + "/" + name, ParentID: parentID, Description: description}, nil
}

// SetDescription implements groups.Provider. A PUT of the group needs its name, and without a description it
// would clear it: both are sent; attributes, roles and members are left out of the body and so left alone.
func (p *Provider) SetDescription(ctx context.Context, id, description string) error {
	g, err := p.Group(ctx, id)
	if err != nil {
		return err
	}
	name := g.Name[strings.LastIndexByte(g.Name, '/')+1:]
	st, _, err := p.do(ctx, http.MethodPut, "/groups/"+esc(id), nil, map[string]any{"name": name, "description": description}, nil, http.StatusNotFound)
	if err != nil {
		return err
	}
	if st == http.StatusNotFound {
		return groups.ErrNotFound
	}
	return nil
}

// DeleteGroup implements groups.Provider.
func (p *Provider) DeleteGroup(ctx context.Context, id string) error {
	st, _, err := p.do(ctx, http.MethodDelete, "/groups/"+esc(id), nil, nil, nil, http.StatusNotFound)
	if err != nil {
		return err
	}
	if st == http.StatusNotFound {
		return groups.ErrNotFound
	}
	return nil
}

// MemberOf implements groups.Provider: the person's direct groups, read page by page until the group is found.
func (p *Provider) MemberOf(ctx context.Context, personID, groupID string) (bool, error) {
	const page = 100
	for first := 0; ; first += page {
		var gs []struct {
			ID string `json:"id"`
		}
		q := url.Values{"first": {strconv.Itoa(first)}, "max": {strconv.Itoa(page)}, "briefRepresentation": {"true"}}
		st, _, err := p.do(ctx, http.MethodGet, "/users/"+esc(personID)+"/groups", q, nil, &gs, http.StatusNotFound)
		if err != nil {
			return false, err
		}
		if st == http.StatusNotFound {
			return false, groups.ErrPersonNotFound
		}
		for _, g := range gs {
			if g.ID == groupID {
				return true, nil
			}
		}
		if len(gs) < page {
			return false, nil
		}
	}
}

// AddPerson implements groups.Provider.
func (p *Provider) AddPerson(ctx context.Context, groupID, personID string) error {
	return p.membership(ctx, http.MethodPut, groupID, personID)
}

// RemovePerson implements groups.Provider.
func (p *Provider) RemovePerson(ctx context.Context, groupID, personID string) error {
	return p.membership(ctx, http.MethodDelete, groupID, personID)
}

func (p *Provider) membership(ctx context.Context, method, groupID, personID string) error {
	st, _, err := p.do(ctx, method, "/users/"+esc(personID)+"/groups/"+esc(groupID), nil, nil, nil, http.StatusNotFound)
	if err != nil {
		return err
	}
	if st == http.StatusNotFound {
		return groups.ErrNotFound
	}
	return nil
}
