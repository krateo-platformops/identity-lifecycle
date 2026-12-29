package keycloak

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/krateo-platformops/identity-lifecycle/internal/groups"
)

// fakeKC is the part of Keycloak's admin API the provider uses.
type fakeKC struct {
	mu     sync.Mutex
	calls  []string
	groups map[string]*kcG
	users  map[string]map[string]any
	member map[string]map[string]bool
	linked map[string][]string
	idps   []map[string]any
	maps   map[string][]map[string]any
	last   map[string]any // the last body written
	status map[string]int // "METHOD path" -> forced status
}

type kcG struct {
	ID, Name, Path, Parent, Desc string
}

func (f *fakeKC) group(id string) *kcG { return f.groups[id] }

func (f *fakeKC) kids(parent string) []*kcG {
	var out []*kcG
	for _, g := range f.groups {
		if g.Parent == parent {
			out = append(out, g)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func page(r *http.Request, n int) (int, int) {
	first, _ := strconv.Atoi(r.URL.Query().Get("first"))
	max, err := strconv.Atoi(r.URL.Query().Get("max"))
	if err != nil {
		max = n
	}
	return first, max
}

func slice[T any](all []T, first, max int) []T {
	if first > len(all) {
		first = len(all)
	}
	end := first + max
	if end > len(all) {
		end = len(all)
	}
	return all[first:end]
}

func (f *fakeKC) rep(g *kcG) map[string]any {
	return map[string]any{"id": g.ID, "name": g.Name, "path": g.Path, "parentId": g.Parent, "description": g.Desc, "subGroupCount": len(f.kids(g.ID))}
}

func (f *fakeKC) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if strings.HasSuffix(r.URL.Path, "/token") {
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "t", "expires_in": 300, "token_type": "Bearer"})
		return
	}
	p := strings.TrimPrefix(r.URL.Path, "/admin/realms/test")
	key := r.Method + " " + p
	f.calls = append(f.calls, key)
	if st, ok := f.status[key]; ok {
		w.WriteHeader(st)
		return
	}
	enc := func(v any) { _ = json.NewEncoder(w).Encode(v) }
	parts := strings.Split(strings.Trim(p, "/"), "/")
	switch {
	case r.Method == "GET" && p == "/groups":
		var out []map[string]any
		for _, g := range slice(f.kids(""), first(r), 500) {
			out = append(out, f.rep(g))
		}
		enc(out)
	case r.Method == "GET" && len(parts) == 3 && parts[0] == "groups" && parts[2] == "children":
		if f.group(parts[1]) == nil {
			w.WriteHeader(404)
			return
		}
		fi, mx := page(r, 500)
		out := []map[string]any{}
		for _, g := range slice(f.kids(parts[1]), fi, mx) {
			out = append(out, f.rep(g))
		}
		enc(out)
	case r.Method == "GET" && len(parts) == 3 && parts[0] == "groups" && parts[2] == "members":
		if f.group(parts[1]) == nil {
			w.WriteHeader(404)
			return
		}
		var ids []string
		for id := range f.member[parts[1]] {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		fi, mx := page(r, 100)
		out := []map[string]any{}
		for _, id := range slice(ids, fi, mx) {
			out = append(out, f.users[id])
		}
		enc(out)
	case r.Method == "GET" && len(parts) == 2 && parts[0] == "groups":
		g := f.group(parts[1])
		if g == nil {
			w.WriteHeader(404)
			return
		}
		enc(f.rep(g))
	case r.Method == "GET" && p == "/users" && r.URL.Query().Get("idpAlias") != "":
		fi, mx := page(r, 100)
		out := []map[string]any{}
		for _, id := range slice(f.linked[r.URL.Query().Get("idpAlias")], fi, mx) {
			out = append(out, f.users[id])
		}
		enc(out)
	case r.Method == "GET" && p == "/users":
		out := []map[string]any{}
		for _, u := range f.users {
			if strings.EqualFold(u["username"].(string), r.URL.Query().Get("username")) {
				out = append(out, u)
			}
		}
		enc(out)
	case r.Method == "GET" && len(parts) == 2 && parts[0] == "users":
		u, ok := f.users[parts[1]]
		if !ok {
			w.WriteHeader(404)
			return
		}
		enc(u)
	case r.Method == "GET" && p == "/identity-provider/instances":
		enc(f.idps)
	case r.Method == "GET" && len(parts) == 4 && parts[3] == "mappers":
		enc(f.maps[parts[2]])
	case r.Method == "POST" && (p == "/groups" || strings.HasSuffix(p, "/children")):
		var b map[string]any
		_ = json.NewDecoder(r.Body).Decode(&b)
		f.last = b
		parent, path := "", "/"+b["name"].(string)
		if p != "/groups" {
			parent = parts[1]
			if f.group(parent) == nil {
				w.WriteHeader(404)
				return
			}
			path = f.group(parent).Path + path
		}
		for _, g := range f.groups {
			if g.Path == path {
				w.WriteHeader(409)
				return
			}
		}
		id := fmt.Sprintf("id%d", len(f.groups)+1)
		d, _ := b["description"].(string)
		f.groups[id] = &kcG{ID: id, Name: b["name"].(string), Path: path, Parent: parent, Desc: d}
		w.Header().Set("Location", "http://kc/admin/realms/test/groups/"+id)
		w.WriteHeader(201)
	case r.Method == "PUT" && len(parts) == 2 && parts[0] == "groups":
		var b map[string]any
		_ = json.NewDecoder(r.Body).Decode(&b)
		f.last = b
		g := f.group(parts[1])
		if g == nil {
			w.WriteHeader(404)
			return
		}
		g.Desc, _ = b["description"].(string)
		w.WriteHeader(204)
	case r.Method == "DELETE" && len(parts) == 2 && parts[0] == "groups":
		if f.group(parts[1]) == nil {
			w.WriteHeader(404)
			return
		}
		delete(f.groups, parts[1])
		w.WriteHeader(204)
	case r.Method == "GET" && len(parts) == 3 && parts[0] == "users" && parts[2] == "groups":
		if _, ok := f.users[parts[1]]; !ok {
			w.WriteHeader(404)
			return
		}
		var in []string
		for id := range f.member {
			if f.member[id][parts[1]] {
				in = append(in, id)
			}
		}
		sort.Strings(in)
		max, _ := strconv.Atoi(r.URL.Query().Get("max"))
		out := []map[string]any{}
		for _, id := range slice(in, first(r), max) {
			out = append(out, map[string]any{"id": id})
		}
		enc(out)
	case len(parts) == 4 && parts[0] == "users" && parts[2] == "groups":
		if f.member[parts[3]] == nil {
			f.member[parts[3]] = map[string]bool{}
		}
		if r.Method == "PUT" {
			f.member[parts[3]][parts[1]] = true
		} else {
			delete(f.member[parts[3]], parts[1])
		}
		w.WriteHeader(204)
	default:
		w.WriteHeader(500)
	}
}

func first(r *http.Request) int {
	n, _ := strconv.Atoi(r.URL.Query().Get("first"))
	return n
}

func newKC(t *testing.T) (*Provider, *fakeKC) {
	f := &fakeKC{groups: map[string]*kcG{}, users: map[string]map[string]any{}, member: map[string]map[string]bool{}, linked: map[string][]string{},
		maps: map[string][]map[string]any{}, status: map[string]int{}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	kc := idp.NewKeycloak(idp.KeycloakOpts{BaseURL: srv.URL, Realm: "test", ClientID: "c", ClientSecret: "s"})
	return New(kc), f
}

func (f *fakeKC) addGroup(path string) *kcG {
	segs := strings.Split(strings.TrimPrefix(path, "/"), "/")
	cur, parent := "", ""
	var g *kcG
	for _, s := range segs {
		cur += "/" + s
		g = nil
		for _, x := range f.groups {
			if x.Path == cur {
				g = x
			}
		}
		if g == nil {
			id := fmt.Sprintf("id%d", len(f.groups)+1)
			g = &kcG{ID: id, Name: s, Path: cur, Parent: parent}
			f.groups[id] = g
		}
		parent = g.ID
	}
	return g
}

func (f *fakeKC) addUser(id, name string) {
	f.users[id] = map[string]any{"id": id, "username": name, "firstName": "First", "lastName": name, "email": name + "@example.com"}
}

func TestGroupsOrderAndPaging(t *testing.T) {
	p, f := newKC(t)
	for _, n := range []string{"/b", "/a/z", "/a/y/deep", "/a", "/c"} {
		f.addGroup(n)
	}
	var all []string
	after := ""
	for {
		gs, more, err := p.Groups(context.Background(), after, 2)
		if err != nil {
			t.Fatal(err)
		}
		for _, g := range gs {
			all = append(all, g.Name)
		}
		if !more {
			break
		}
		after = gs[len(gs)-1].Name
	}
	want := "/a,/a/y,/a/y/deep,/a/z,/b,/c"
	if strings.Join(all, ",") != want {
		t.Fatalf("%v", all)
	}
	t.Run("an after that no longer exists starts from the nearest following", func(t *testing.T) {
		gs, _, err := p.Groups(context.Background(), "/a/q", 10)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, g := range gs {
			names = append(names, g.Name)
		}
		if strings.Join(names, ",") != "/a/y,/a/y/deep,/a/z,/b,/c" {
			t.Fatalf("%v", names)
		}
	})
}

func TestUnreadableAnswersAreErrors(t *testing.T) {
	p, f := newKC(t)
	g := f.addGroup("/a")
	f.addGroup("/a/b")
	for name, fn := range map[string]func() error{
		"groups":   func() error { _, _, err := p.Groups(context.Background(), "", 10); return err },
		"children": func() error { _, err := p.Children(context.Background(), g.ID); return err },
		"count":    func() error { _, _, err := p.CountPeople(context.Background(), g.ID, 10); return err },
		"rules":    func() error { _, err := p.Rules(context.Background()); return err },
		"linked":   func() error { _, _, err := p.Linked(context.Background(), "corp", 10); return err },
	} {
		t.Run(name, func(t *testing.T) {
			f.status = map[string]int{}
			for _, k := range []string{"GET /groups", "GET /groups/" + g.ID + "/children", "GET /groups/" + g.ID + "/members",
				"GET /identity-provider/instances", "GET /users"} {
				f.status[k] = 500
			}
			if err := fn(); !errors.Is(err, groups.ErrUnavailable) {
				t.Fatalf("got %v", err)
			}
		})
	}
	t.Run("a failure at the second level", func(t *testing.T) {
		f.status = map[string]int{"GET /groups/" + g.ID + "/children": 500}
		if _, _, err := p.Groups(context.Background(), "", 10); !errors.Is(err, groups.ErrUnavailable) {
			t.Fatalf("got %v", err)
		}
	})
}

func TestCountAndPeople(t *testing.T) {
	p, f := newKC(t)
	g := f.addGroup("/a")
	f.member[g.ID] = map[string]bool{}
	for i := 0; i < 2500; i++ {
		id := fmt.Sprintf("u%05d", i)
		f.addUser(id, id)
		f.member[g.ID][id] = true
	}
	n, more, err := p.CountPeople(context.Background(), g.ID, 100)
	if err != nil || n != 100 || !more {
		t.Fatalf("%d %v %v", n, more, err)
	}
	n, more, err = p.CountPeople(context.Background(), g.ID, 10000)
	if err != nil || n != 2500 || more {
		t.Fatalf("%d %v %v", n, more, err)
	}
	n, more, _ = p.CountPeople(context.Background(), g.ID, 2500)
	if n != 2500 || more {
		t.Fatalf("exactly at the cap: %d %v", n, more)
	}
	ps, next, err := p.People(context.Background(), g.ID, "", 100)
	if err != nil || len(ps) != 100 || next == "" {
		t.Fatalf("%d %q %v", len(ps), next, err)
	}
	ps2, _, _ := p.People(context.Background(), g.ID, next, 100)
	if ps2[0].ID != "u00100" {
		t.Fatalf("%v", ps2[0])
	}
	if ps[0].DisplayName != "First u00000" {
		t.Fatalf("%q", ps[0].DisplayName)
	}
	if _, _, err := p.People(context.Background(), "nope", "", 10); !errors.Is(err, groups.ErrNotFound) {
		t.Fatalf("%v", err)
	}
	// 10001 people: the count says so, with the cap
	for i := 2500; i < 10001; i++ {
		id := fmt.Sprintf("u%05d", i)
		f.addUser(id, id)
		f.member[g.ID][id] = true
	}
	n, more, _ = p.CountPeople(context.Background(), g.ID, 10000)
	if n != 10000 || !more {
		t.Fatalf("%d %v", n, more)
	}
}

func TestLinkedIsOneCallPerPage(t *testing.T) {
	p, f := newKC(t)
	for i := 0; i < 5; i++ {
		id := fmt.Sprintf("u%d", i)
		f.addUser(id, id)
		f.linked["corp"] = append(f.linked["corp"], id)
	}
	ids, complete, err := p.Linked(context.Background(), "corp", 10000)
	if err != nil || !complete || len(ids) != 5 || !ids["u3"] {
		t.Fatalf("%v %v %v", ids, complete, err)
	}
	users := 0
	for _, c := range f.calls {
		if strings.HasPrefix(c, "GET /users") {
			users++
		}
		if strings.Contains(c, "/federated-identity") {
			t.Fatalf("a per-user lookup: %s", c)
		}
	}
	if users != 1 {
		t.Fatalf("%d calls to /users", users)
	}
	_, complete, _ = p.Linked(context.Background(), "corp", 3)
	if complete {
		t.Fatal("a listing over the limit says complete")
	}
}

func TestRules(t *testing.T) {
	p, f := newKC(t)
	f.idps = []map[string]any{
		{"alias": "corp", "displayName": "Corporate", "config": map[string]any{"syncMode": "FORCE"}},
		{"alias": "saml", "config": map[string]any{"syncMode": "IMPORT"}},
	}
	f.maps["corp"] = []map[string]any{
		{"identityProviderMapper": "oidc-advanced-group-idp-mapper", "config": map[string]any{
			"group": "/projects/orders-team", "syncMode": "INHERIT", "claims": `[{"key":"dept","value":"orders"},{"key":"region","value":"eu"}]`}},
		{"identityProviderMapper": "oidc-advanced-group-idp-mapper", "config": map[string]any{
			"group": "/pat", "syncMode": "IMPORT", "are.claim.values.regex": "true", "claims": `[{"key":"dept","value":"^o.*"}]`}},
		{"identityProviderMapper": "oidc-hardcoded-group-idp-mapper", "config": map[string]any{"group": "/everyone", "syncMode": "FORCE"}},
		{"identityProviderMapper": "oidc-username-idp-mapper", "config": map[string]any{}},
		{"identityProviderMapper": "example-new-group-mapper", "config": map[string]any{"group": "/unknown-type"}},
		{"identityProviderMapper": "oidc-advanced-group-idp-mapper", "config": map[string]any{"group": "/malformed", "claims": "not json"}},
	}
	f.maps["saml"] = []map[string]any{
		{"identityProviderMapper": "saml-advanced-group-idp-mapper", "config": map[string]any{
			"group": "/s", "syncMode": "INHERIT", "attributes": `[{"key":"role","value":"x"}]`}},
	}
	rs, err := p.Rules(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]groups.Rule{}
	for _, r := range rs {
		by[r.Group] = r
	}
	if len(rs) != 6 {
		t.Fatalf("%d rules", len(rs))
	}
	o := by["/projects/orders-team"]
	if len(o.Conditions) != 2 || o.Match != groups.MatchExact || !o.Decides || o.ProviderName != "Corporate" {
		t.Fatalf("%+v", o)
	}
	if by["/pat"].Match != groups.MatchPattern || by["/pat"].Decides {
		t.Fatalf("%+v", by["/pat"])
	}
	if by["/everyone"].Match != groups.MatchEveryone || !by["/everyone"].Decides || len(by["/everyone"].Conditions) != 0 {
		t.Fatalf("%+v", by["/everyone"])
	}
	for _, g := range []string{"/unknown-type", "/malformed"} {
		if by[g].Match != groups.MatchOther || len(by[g].Conditions) != 0 || by[g].Provider != "corp" {
			t.Fatalf("%s: %+v", g, by[g])
		}
	}
	if s := by["/s"]; s.Decides || s.ProviderName != "saml" || s.Conditions[0].Attribute != "role" {
		t.Fatalf("%+v", s)
	}
	calls := 0
	for _, c := range f.calls {
		if strings.Contains(c, "/identity-provider/") {
			calls++
		}
	}
	if calls != 3 {
		t.Fatalf("%d admin calls, want 1 + one per provider", calls)
	}
}

func TestChanges(t *testing.T) {
	p, f := newKC(t)
	ctx := context.Background()
	top, err := p.CreateGroup(ctx, "", "", "projects", "All")
	if err != nil || top.Name != "/projects" || top.Description != "All" {
		t.Fatalf("%+v %v", top, err)
	}
	child, err := p.CreateGroup(ctx, top.ID, top.Name, "orders-team", "")
	if err != nil || child.Name != "/projects/orders-team" || child.ParentID != top.ID {
		t.Fatalf("%+v %v", child, err)
	}
	if _, ok := f.last["description"]; ok {
		t.Fatal("an empty description was sent")
	}
	if _, err := p.CreateGroup(ctx, "", "", "projects", ""); !errors.Is(err, groups.ErrAlreadyExists) {
		t.Fatalf("%v", err)
	}
	if _, err := p.CreateGroup(ctx, "nope", "/nope", "x", ""); !errors.Is(err, groups.ErrNotFound) {
		t.Fatalf("%v", err)
	}
	if err := p.SetDescription(ctx, child.ID, "Orders"); err != nil {
		t.Fatal(err)
	}
	if f.last["name"] != "orders-team" || f.last["description"] != "Orders" {
		t.Fatalf("the PUT must carry the name and the description: %v", f.last)
	}
	if err := p.SetDescription(ctx, child.ID, ""); err != nil || f.last["description"] != "" {
		t.Fatalf("clearing: %v %v", err, f.last)
	}
	f.addUser("u1", "bob")
	if err := p.AddPerson(ctx, child.ID, "u1"); err != nil || !f.member[child.ID]["u1"] {
		t.Fatalf("%v", err)
	}
	if err := p.RemovePerson(ctx, child.ID, "u1"); err != nil || f.member[child.ID]["u1"] {
		t.Fatalf("%v", err)
	}
	if err := p.DeleteGroup(ctx, child.ID); err != nil {
		t.Fatal(err)
	}
	if err := p.DeleteGroup(ctx, child.ID); !errors.Is(err, groups.ErrNotFound) {
		t.Fatalf("%v", err)
	}
	if _, err := p.Group(ctx, child.ID); !errors.Is(err, groups.ErrNotFound) {
		t.Fatalf("%v", err)
	}
}

func TestPeopleLookups(t *testing.T) {
	p, f := newKC(t)
	f.addUser("u1", "bob")
	ctx := context.Background()
	if got, err := p.FindPerson(ctx, "bob"); err != nil || got.ID != "u1" {
		t.Fatalf("%v %v", got, err)
	}
	if _, err := p.FindPerson(ctx, "nobody"); !errors.Is(err, groups.ErrPersonNotFound) {
		t.Fatalf("%v", err)
	}
	if _, err := p.PersonByID(ctx, "zzz"); !errors.Is(err, groups.ErrPersonNotFound) {
		t.Fatalf("%v", err)
	}
}

// A change is "unknown" only when it was sent and then a 5xx or a cut connection came; a clear 4xx, no token or no
// connection at all means nothing was changed.
func TestOutcomeUnknownOnlyWhenSent(t *testing.T) {
	ctx := context.Background()
	p, f := newKC(t)
	g := f.addGroup("/a")
	put := "PUT /groups/" + g.ID
	for st, want := range map[int]bool{500: true, 502: true, 400: false, 403: false, 404: false} {
		f.status = map[string]int{put: st}
		err := p.SetDescription(ctx, g.ID, "d")
		if err == nil || !errors.Is(err, groups.ErrUnavailable) && st != 404 {
			t.Fatalf("%d: %v", st, err)
		}
		if got := errors.Is(err, groups.ErrOutcomeUnknown); got != want {
			t.Errorf("status %d: unknown=%v, want %v (%v)", st, got, want, err)
		}
	}
	// the connection is cut after the request went out
	cut := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/token") {
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "t", "expires_in": 300, "token_type": "Bearer"})
			return
		}
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "x1", "name": "a", "path": "/a"})
			return
		}
		c, _, _ := w.(http.Hijacker).Hijack()
		_ = c.Close()
	}))
	defer cut.Close()
	pc := New(idp.NewKeycloak(idp.KeycloakOpts{BaseURL: cut.URL, Realm: "test", ClientID: "c", ClientSecret: "s"}))
	if err := pc.SetDescription(ctx, "x1", "d"); !errors.Is(err, groups.ErrOutcomeUnknown) {
		t.Errorf("cut connection: %v", err)
	}
	// nothing listens: the change was never sent
	dead := httptest.NewServer(http.NotFoundHandler())
	url := dead.URL
	dead.Close()
	pd := New(idp.NewKeycloak(idp.KeycloakOpts{BaseURL: url, Realm: "test", ClientID: "c", ClientSecret: "s"}))
	if err := pd.SetDescription(ctx, "x1", "d"); err == nil || errors.Is(err, groups.ErrOutcomeUnknown) {
		t.Errorf("no connection: %v", err)
	}
}

// After the 201 nothing is read back: a read that failed would say "nothing was changed" about a group that exists.
func TestCreateReadsNothingBack(t *testing.T) {
	ctx := context.Background()
	p, f := newKC(t)
	top, err := p.CreateGroup(ctx, "", "", "projects", "All")
	if err != nil || top.Name != "/projects" || top.ID == "" || top.Description != "All" {
		t.Fatalf("%+v %v", top, err)
	}
	f.status = map[string]int{}
	for _, k := range []string{"GET /groups", "GET /groups/" + top.ID, "GET /groups/" + top.ID + "/children"} {
		f.status[k] = 500
	}
	before := len(f.calls)
	child, err := p.CreateGroup(ctx, top.ID, top.Name, "orders-team", "")
	if err != nil || child.Name != "/projects/orders-team" || child.ParentID != top.ID || child.ID == "" {
		t.Fatalf("%+v %v", child, err)
	}
	for _, c := range f.calls[before:] {
		if strings.HasPrefix(c, "GET ") {
			t.Fatalf("a read after the creation: %s", c)
		}
	}
	// a 201 with no Location: the group exists and its id is unknown
	f.status = map[string]int{"POST /groups": 201}
	if _, err := p.CreateGroup(ctx, "", "", "other", ""); !errors.Is(err, groups.ErrOutcomeUnknown) {
		t.Fatalf("201 without Location: %v", err)
	}
}

// An account is disabled only when the provider says so: an answer without the field is not a disabled account.
func TestDisabledIsOnlyWhatTheProviderSays(t *testing.T) {
	no, yes := false, true
	for name, c := range map[string]struct {
		enabled *bool
		want    bool
	}{"not said": {nil, false}, "enabled": {&yes, false}, "disabled": {&no, true}} {
		if got := (kcUser{ID: "u1", Username: "bob", Enabled: c.enabled}).person().Disabled; got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}

func TestMemberOfReadsEveryPage(t *testing.T) {
	p, f := newKC(t)
	f.addUser("u1", "bob")
	for i := 0; i < 205; i++ {
		f.member[fmt.Sprintf("id%03d", i)] = map[string]bool{"u1": true}
	}
	ctx := context.Background()
	for group, want := range map[string]bool{"id000": true, "id204": true, "id999": false} {
		if in, err := p.MemberOf(ctx, "u1", group); err != nil || in != want {
			t.Fatalf("%s: %v %v", group, in, err)
		}
	}
	if _, err := p.MemberOf(ctx, "nobody", "id000"); !errors.Is(err, groups.ErrPersonNotFound) {
		t.Fatalf("%v", err)
	}
}
