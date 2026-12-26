// Package idptest provides a stateful, httptest-backed stand-in for the
// subset of the Keycloak admin REST API the group-membership gateway uses:
// the client_credentials token endpoint, user lookup by username, group
// search, the direct groups of a user, and joining/leaving a group.
//
// It is for tests only: it holds no real credential, and answers any request
// it does not model with a test error.
package idptest

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// Fixed, obviously fake test values.
const (
	Realm        = "test-realm"
	ClientID     = "identity-lifecycle"
	ClientSecret = "test-secret"
	Token        = "test-token"
)

// Call kinds counted by the fake.
const (
	CallToken        = "token"
	CallLookupUser   = "lookupUser"
	CallGroups       = "searchGroups"
	CallUserGroups   = "userGroups"
	CallGroupByPath  = "groupByPath"  // GET /group-by-path/{path}
	CallGroupMembers = "groupMembers" // GET /groups/{id}/members
	CallJoin         = "join"         // PUT    /users/{id}/groups/{groupId}
	CallLeave        = "leave"        // DELETE /users/{id}/groups/{groupId}
	CallCreateUser   = "createUser"   // POST   /users
	CallActions      = "actionsEmail" // PUT    /users/{id}/execute-actions-email
	CallReadUser     = "readUser"     // GET    /users/{id}
	CallSetUser      = "setUser"      // PUT    /users/{id}
	CallLogout       = "logout"       // POST   /users/{id}/logout
	CallDeleteUser   = "deleteUser"   // DELETE /users/{id}
	CallLinks        = "links"        // GET    /users/{id}/federated-identity
)

type group struct {
	id, name, parent string
}

// A Keycloak is the fake server. Its zero value is not usable: use New.
type Keycloak struct {
	t   testing.TB
	srv *httptest.Server

	mu       sync.Mutex
	users    map[string]string // username -> id
	groups   []group
	members  map[string]map[string]bool // userId -> groupId -> member
	calls    map[string]int
	status   map[string]int // forced answer per call kind
	last     map[string]*http.Request
	bodies   map[string][]byte
	created  map[string]map[string]any // userId -> representation POSTed
	nextID   int
	disabled map[string]bool     // userId
	links    map[string][]string // userId -> identity providers

	// NoLocation makes a user creation answer 201 without a Location header.
	NoLocation bool

	// LooseAttributeSearch makes the attribute search (q=key:value) answer
	// every user whose value starts with value, as a non-exact server would.
	LooseAttributeSearch bool

	// DropAttributes makes the fake behave as a realm whose user profile
	// does not declare the attributes a creation sets: they are not stored.
	DropAttributes bool

	// IgnoreExact makes the group search ignore exact=true and answer every
	// group whose name contains the search (as a proxy stripping the
	// parameter would), so exact matching must happen client-side.
	IgnoreExact bool

	// Hierarchy makes the group search answer the top-level ancestors of the
	// matches with their subGroups populated, as Keycloak does without
	// populateHierarchy=false.
	Hierarchy bool
}

// New starts a fake Keycloak, closed when the test ends.
func New(t testing.TB) *Keycloak {
	t.Helper()
	k := &Keycloak{
		t:       t,
		users:   map[string]string{},
		members: map[string]map[string]bool{},
		calls:   map[string]int{},
		status:  map[string]int{},
		last:    map[string]*http.Request{},
		bodies:  map[string][]byte{},
		created: map[string]map[string]any{},

		disabled: map[string]bool{},
		links:    map[string][]string{},
	}
	k.srv = httptest.NewServer(k)
	t.Cleanup(k.srv.Close)
	return k
}

// URL is the base URL of the fake server.
func (k *Keycloak) URL() string { return k.srv.URL }

// AddUser creates a user and returns its id.
func (k *Keycloak) AddUser(username string) string {
	k.mu.Lock()
	defer k.mu.Unlock()
	id := k.newID("user")
	k.users[username] = id
	return id
}

// attributeMatches: the user's attribute key holds value (or, with
// LooseAttributeSearch, a value starting with it). Callers hold k.mu.
func (k *Keycloak) attributeMatches(id, key, value string) bool {
	a, _ := k.created[id]["attributes"].(map[string]any)
	vs, _ := a[key].([]any)
	for _, v := range vs {
		s, _ := v.(string)
		if s == value || (k.LooseAttributeSearch && strings.HasPrefix(s, value)) {
			return true
		}
	}
	return false
}

// AddUserWithAttributes creates a user carrying attributes and returns its id.
func (k *Keycloak) AddUserWithAttributes(username string, attrs map[string][]string) string {
	k.mu.Lock()
	defer k.mu.Unlock()
	id := k.newID("user")
	k.users[username] = id
	a := map[string]any{}
	for key, v := range attrs {
		vs := make([]any, len(v))
		for i := range v {
			vs[i] = v[i]
		}
		a[key] = vs
	}
	k.created[id] = map[string]any{"username": username, "attributes": a}
	return id
}

// SetEnabled enables or disables the user with the id.
func (k *Keycloak) SetEnabled(userID string, enabled bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.disabled[userID] = !enabled
}

// Enabled reports whether the user with the id exists and is enabled.
func (k *Keycloak) Enabled(userID string) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.userExists(userID) && !k.disabled[userID]
}

// SetLinks links the user to outside identity providers.
func (k *Keycloak) SetLinks(userID string, providers ...string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.links[userID] = providers
}

// RemoveUser deletes a user and its memberships.
func (k *Keycloak) RemoveUser(username string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	delete(k.members, k.users[username])
	delete(k.users, username)
}

// AddGroup creates a group (top-level if parentID is empty) and returns its id.
func (k *Keycloak) AddGroup(name, parentID string) string {
	k.mu.Lock()
	defer k.mu.Unlock()
	id := k.newID("group")
	k.groups = append(k.groups, group{id: id, name: name, parent: parentID})
	return id
}

// SetMember makes the user a direct member of the group.
func (k *Keycloak) SetMember(userID, groupID string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.members[userID] == nil {
		k.members[userID] = map[string]bool{}
	}
	k.members[userID][groupID] = true
}

// RemoveMember makes the user no longer a direct member of the group.
func (k *Keycloak) RemoveMember(userID, groupID string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	delete(k.members[userID], groupID)
}

// IsMember reports whether the user is a direct member of the group.
func (k *Keycloak) IsMember(userID, groupID string) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.members[userID][groupID]
}

// Calls returns how many requests of the kind were received.
func (k *Keycloak) Calls(kind string) int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.calls[kind]
}

// LastQuery returns the query of the last request of the kind.
func (k *Keycloak) LastQuery(kind string) url.Values {
	k.mu.Lock()
	defer k.mu.Unlock()
	if r := k.last[kind]; r != nil {
		return r.URL.Query()
	}
	return nil
}

// LastBody returns the body of the last request of the kind.
func (k *Keycloak) LastBody(kind string) []byte {
	k.mu.Lock()
	defer k.mu.Unlock()
	return append([]byte(nil), k.bodies[kind]...)
}

// Created returns the representation POSTed for the user id (nil if the fake
// did not create it).
func (k *Keycloak) Created(userID string) map[string]any {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.created[userID]
}

// UserID returns the id of the user with the username ("" if none).
func (k *Keycloak) UserID(username string) string {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.users[username]
}

// LastPath returns the escaped path of the last request of the kind.
func (k *Keycloak) LastPath(kind string) string {
	k.mu.Lock()
	defer k.mu.Unlock()
	if r := k.last[kind]; r != nil {
		return r.URL.EscapedPath()
	}
	return ""
}

// Force makes every request of the kind answer the status code (0 restores
// the modelled answer).
func (k *Keycloak) Force(kind string, status int) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.status[kind] = status
}

func (k *Keycloak) newID(prefix string) string {
	k.nextID++
	return fmt.Sprintf("%s-%04d-0000-4000-8000-000000000000", prefix, k.nextID)
}

func (k *Keycloak) groupByID(id string) *group {
	for i := range k.groups {
		if k.groups[i].id == id {
			return &k.groups[i]
		}
	}
	return nil
}

func (k *Keycloak) path(g group) string {
	p := "/" + g.name
	for g.parent != "" {
		parent := k.groupByID(g.parent)
		if parent == nil {
			break
		}
		p = "/" + parent.name + p
		g = *parent
	}
	return p
}

type groupRep struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Path      string     `json:"path"`
	SubGroups []groupRep `json:"subGroups,omitempty"`
}

func (k *Keycloak) rep(g group) groupRep {
	return groupRep{ID: g.id, Name: g.name, Path: k.path(g)}
}

// tree returns the top-level ancestor of g with the chain down to g populated.
func (k *Keycloak) tree(g group) groupRep {
	r := k.rep(g)
	for g.parent != "" {
		parent := k.groupByID(g.parent)
		if parent == nil {
			break
		}
		pr := k.rep(*parent)
		pr.SubGroups = []groupRep{r}
		r, g = pr, *parent
	}
	return r
}

func (k *Keycloak) record(kind string, r *http.Request) (forced int) {
	k.calls[kind]++
	k.last[kind] = r
	return k.status[kind]
}

func (k *Keycloak) bearer(w http.ResponseWriter, r *http.Request) bool {
	if r.Header.Get("Authorization") != "Bearer "+Token {
		w.WriteHeader(http.StatusUnauthorized)
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// ServeHTTP implements http.Handler.
func (k *Keycloak) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	k.mu.Lock()
	defer k.mu.Unlock()

	admin := "/admin/realms/" + Realm
	p := r.URL.Path

	switch {
	case r.Method == http.MethodPost && p == "/realms/"+Realm+"/protocol/openid-connect/token":
		if s := k.record(CallToken, r); s != 0 {
			w.WriteHeader(s)
			return
		}
		if err := r.ParseForm(); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if r.PostForm.Get("grant_type") != "client_credentials" ||
			r.PostForm.Get("client_id") != ClientID || r.PostForm.Get("client_secret") != ClientSecret {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		writeJSON(w, map[string]string{"access_token": Token})

	case r.Method == http.MethodGet && p == admin+"/users":
		if s := k.record(CallLookupUser, r); s != 0 {
			w.WriteHeader(s)
			return
		}
		if !k.bearer(w, r) {
			return
		}
		q := r.URL.Query()
		out := []map[string]any{}
		if search := q.Get("q"); search != "" {
			key, value, _ := strings.Cut(search, ":")
			for name, id := range k.users {
				if k.DropAttributes || !k.attributeMatches(id, key, value) {
					continue
				}
				out = append(out, map[string]any{"id": id, "username": name, "enabled": !k.disabled[id], "attributes": k.created[id]["attributes"]})
			}
			sort.Slice(out, func(i, j int) bool { return out[i]["username"].(string) < out[j]["username"].(string) })
			writeJSON(w, out)
			return
		}
		for name, id := range k.users {
			if name == q.Get("username") || (q.Get("exact") != "true" && strings.HasPrefix(name, q.Get("username"))) {
				u := map[string]any{"id": id, "username": name, "enabled": !k.disabled[id]}
				if a, ok := k.created[id]["attributes"]; ok && !k.DropAttributes {
					u["attributes"] = a
				}
				out = append(out, u)
			}
		}
		writeJSON(w, out)

	case r.Method == http.MethodPost && p == admin+"/users":
		k.createUser(w, r)

	case r.Method == http.MethodGet && p == admin+"/groups":
		if s := k.record(CallGroups, r); s != 0 {
			w.WriteHeader(s)
			return
		}
		if !k.bearer(w, r) {
			return
		}
		q := r.URL.Query()
		search := q.Get("search")
		exact := q.Get("exact") == "true" && !k.IgnoreExact
		out := []groupRep{}
		for _, g := range k.groups {
			if (exact && g.name == search) || (!exact && strings.Contains(g.name, search)) {
				if k.Hierarchy || q.Get("populateHierarchy") != "false" {
					out = append(out, k.tree(g))
				} else {
					out = append(out, k.rep(g))
				}
			}
		}
		writeJSON(w, out)

	case r.Method == http.MethodGet && strings.HasPrefix(p, admin+"/group-by-path/"):
		k.groupByPath(w, r, "/"+strings.TrimPrefix(p, admin+"/group-by-path/"))

	case r.Method == http.MethodGet && strings.HasPrefix(p, admin+"/groups/") && strings.HasSuffix(p, "/members"):
		k.groupMembers(w, r, strings.TrimSuffix(strings.TrimPrefix(p, admin+"/groups/"), "/members"))

	case strings.HasPrefix(p, admin+"/users/"):
		rest := strings.Split(strings.TrimPrefix(p, admin+"/users/"), "/")
		switch {
		case r.Method == http.MethodGet && len(rest) == 2 && rest[1] == "groups":
			k.userGroups(w, r, rest[0])
		case (r.Method == http.MethodPut || r.Method == http.MethodDelete) && len(rest) == 3 && rest[1] == "groups":
			k.membership(w, r, rest[0], rest[2])
		case r.Method == http.MethodPut && len(rest) == 2 && rest[1] == "execute-actions-email":
			k.actionsEmail(w, r, rest[0])
		case r.Method == http.MethodGet && len(rest) == 1:
			k.account(w, r, CallReadUser, rest[0])
		case r.Method == http.MethodPut && len(rest) == 1:
			k.account(w, r, CallSetUser, rest[0])
		case r.Method == http.MethodDelete && len(rest) == 1:
			k.account(w, r, CallDeleteUser, rest[0])
		case r.Method == http.MethodPost && len(rest) == 2 && rest[1] == "logout":
			k.account(w, r, CallLogout, rest[0])
		case r.Method == http.MethodGet && len(rest) == 2 && rest[1] == "federated-identity":
			k.account(w, r, CallLinks, rest[0])
		default:
			k.unexpected(w, r)
		}

	default:
		k.unexpected(w, r)
	}
}

func (k *Keycloak) userGroups(w http.ResponseWriter, r *http.Request, userID string) {
	if s := k.record(CallUserGroups, r); s != 0 {
		w.WriteHeader(s)
		return
	}
	if !k.bearer(w, r) {
		return
	}
	if !k.userExists(userID) {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	q := r.URL.Query()
	first, _ := strconv.Atoi(q.Get("first"))
	maxResults := len(k.groups)
	if m := q.Get("max"); m != "" {
		maxResults, _ = strconv.Atoi(m)
	}
	all := []groupRep{}
	for _, g := range k.groups { // stable order: creation order
		if k.members[userID][g.id] && strings.Contains(strings.ToLower(g.name), strings.ToLower(q.Get("search"))) {
			all = append(all, k.rep(g))
		}
	}
	if first > len(all) {
		first = len(all)
	}
	end := first + maxResults
	if end > len(all) {
		end = len(all)
	}
	writeJSON(w, all[first:end])
}

func (k *Keycloak) membership(w http.ResponseWriter, r *http.Request, userID, groupID string) {
	kind := CallJoin
	if r.Method == http.MethodDelete {
		kind = CallLeave
	}
	if s := k.record(kind, r); s != 0 {
		w.WriteHeader(s)
		return
	}
	if !k.bearer(w, r) {
		return
	}
	if !k.userExists(userID) || k.groupByID(groupID) == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if kind == CallJoin {
		if k.members[userID] == nil {
			k.members[userID] = map[string]bool{}
		}
		k.members[userID][groupID] = true
	} else {
		delete(k.members[userID], groupID)
	}
	w.WriteHeader(http.StatusNoContent)
}

func (k *Keycloak) createUser(w http.ResponseWriter, r *http.Request) {
	if s := k.record(CallCreateUser, r); s != 0 {
		w.WriteHeader(s)
		return
	}
	if !k.bearer(w, r) {
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	k.bodies[CallCreateUser] = body
	rep := map[string]any{}
	if err := json.Unmarshal(body, &rep); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	username, _ := rep["username"].(string)
	if username == "" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if _, ok := k.users[username]; ok {
		w.WriteHeader(http.StatusConflict)
		return
	}
	id := k.newID("user")
	k.users[username] = id
	k.created[id] = rep
	if !k.NoLocation {
		w.Header().Set("Location", k.srv.URL+"/admin/realms/"+Realm+"/users/"+id)
	}
	w.WriteHeader(http.StatusCreated)
}

func (k *Keycloak) actionsEmail(w http.ResponseWriter, r *http.Request, userID string) {
	if s := k.record(CallActions, r); s != 0 {
		w.WriteHeader(s)
		return
	}
	if !k.bearer(w, r) {
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	k.bodies[CallActions] = body
	if !k.userExists(userID) {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// account answers the requests about one user.
func (k *Keycloak) account(w http.ResponseWriter, r *http.Request, kind, userID string) {
	if s := k.record(kind, r); s != 0 {
		w.WriteHeader(s)
		return
	}
	if !k.bearer(w, r) {
		return
	}
	if !k.userExists(userID) {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	switch kind {
	case CallReadUser:
		writeJSON(w, map[string]any{"id": userID, "enabled": !k.disabled[userID]})
		return
	case CallLinks:
		out := []map[string]string{}
		for _, p := range k.links[userID] {
			out = append(out, map[string]string{"identityProvider": p})
		}
		writeJSON(w, out)
		return
	case CallSetUser:
		var rep struct {
			Enabled *bool `json:"enabled"`
		}
		if err := json.NewDecoder(r.Body).Decode(&rep); err != nil || rep.Enabled == nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		k.disabled[userID] = !*rep.Enabled
	case CallDeleteUser:
		for name, id := range k.users {
			if id == userID {
				delete(k.users, name)
			}
		}
		delete(k.members, userID)
		delete(k.disabled, userID)
		delete(k.links, userID)
		delete(k.created, userID)
	}
	w.WriteHeader(http.StatusNoContent)
}

func (k *Keycloak) userExists(id string) bool {
	for _, uid := range k.users {
		if uid == id {
			return true
		}
	}
	return false
}

func (k *Keycloak) unexpected(w http.ResponseWriter, r *http.Request) {
	k.t.Errorf("fake keycloak: unexpected request: %s %s", r.Method, r.URL.String())
	w.WriteHeader(http.StatusNotFound)
}

func (k *Keycloak) groupByPath(w http.ResponseWriter, r *http.Request, path string) {
	if s := k.record(CallGroupByPath, r); s != 0 {
		w.WriteHeader(s)
		return
	}
	if !k.bearer(w, r) {
		return
	}
	for _, g := range k.groups {
		if k.path(g) == path {
			writeJSON(w, k.rep(g))
			return
		}
	}
	w.WriteHeader(http.StatusNotFound)
}

// groupMembers answers the direct members of the group, by username, a page
// (first, max) at a time.
func (k *Keycloak) groupMembers(w http.ResponseWriter, r *http.Request, groupID string) {
	if s := k.record(CallGroupMembers, r); s != 0 {
		w.WriteHeader(s)
		return
	}
	if !k.bearer(w, r) {
		return
	}
	if k.groupByID(groupID) == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	names := []string{}
	for name, id := range k.users {
		if k.members[id][groupID] {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	first, _ := strconv.Atoi(r.URL.Query().Get("first"))
	max, err := strconv.Atoi(r.URL.Query().Get("max"))
	if err != nil {
		max = len(names)
	}
	if first > len(names) {
		first = len(names)
	}
	end := first + max
	if end > len(names) {
		end = len(names)
	}
	out := []map[string]any{}
	for _, n := range names[first:end] {
		out = append(out, map[string]any{"id": k.users[n], "username": n, "enabled": true})
	}
	writeJSON(w, out)
}
