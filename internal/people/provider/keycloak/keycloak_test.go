package keycloak

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/krateo-platformops/identity-lifecycle/internal/people/provider"
)

// reply is what a broken path answers.
type reply struct {
	code int
	body string
}

// kc is a stand-in for Keycloak 26.8.3's admin API, as far as the client reads it. It keeps what the real one does and
// does not do: the default sizes of lists (100 users and members, 10 subgroups, 100 providers), service accounts left
// out of a search and of the plain list but kept in group members, in a lookup by username and in the "id:" forms (which
// also ignore the paging), no credentials, links or serviceAccountClientId in any list.
type kc struct {
	t      *testing.T
	srv    *httptest.Server
	mu     sync.Mutex
	users  []map[string]any
	sa     map[string]bool
	groups []provider.Group
	member map[string][]string
	creds  map[string][]string
	links  map[string][]string
	store  map[string][]string
	idps   map[string]map[string]any
	// clients: id -> service account id, "" for a client without
	clients map[string]string
	// hidden are clients whose data cannot be read: the list leaves them out and says nothing
	hidden map[string]bool
	// broken answers this status and body for a path that ends so
	broken  map[string]reply
	secrets []string
	issuer  string
	gets    []string
}

func token(iss string) string {
	claims, _ := json.Marshal(map[string]string{"iss": iss})
	return "h." + base64.RawURLEncoding.EncodeToString(claims) + ".s"
}

func newKC(t *testing.T) *kc {
	f := &kc{t: t, sa: map[string]bool{}, member: map[string][]string{}, creds: map[string][]string{}, links: map[string][]string{},
		store: map[string][]string{}, idps: map[string]map[string]any{}, clients: map[string]string{"c-plain": ""},
		broken: map[string]reply{}, issuer: "https://idp.example/realms/r"}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *kc) user(id, name string, extra ...string) {
	u := map[string]any{"id": id, "username": name, "firstName": "F" + name, "lastName": "L" + name, "email": name + "@example.com", "enabled": true}
	for i := 0; i+1 < len(extra); i += 2 {
		u[extra[i]] = extra[i+1]
	}
	f.users = append(f.users, u)
}

func (f *kc) serviceAccount(client, id, name string) {
	f.user(id, name)
	f.sa[id] = true
	f.clients[client] = id
}

func (f *kc) byID(id string) map[string]any {
	for _, u := range f.users {
		if u["id"] == id {
			return u
		}
	}
	return nil
}

func window[T any](all []T, q map[string][]string, def int) []T {
	first, max := 0, def
	if v := q["first"]; len(v) > 0 {
		first, _ = strconv.Atoi(v[0])
	}
	if v := q["max"]; len(v) > 0 {
		max, _ = strconv.Atoi(v[0])
	}
	all = all[min(first, len(all)):]
	return all[:min(max, len(all))]
}

func (f *kc) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	send := func(v any) { w.Header().Set("Content-Type", "application/json"); _ = json.NewEncoder(w).Encode(v) }
	p := r.URL.Path
	if b, ok := f.broken["/protocol/openid-connect/token"]; ok && strings.HasSuffix(p, "/protocol/openid-connect/token") {
		w.WriteHeader(b.code)
		return
	}
	if r.Method == http.MethodPost && p == "/realms/r/protocol/openid-connect/token" {
		_ = r.ParseForm()
		f.secrets = append(f.secrets, r.Form.Get("client_secret"))
		send(map[string]any{"access_token": token("https://idp.example/realms/r"), "expires_in": 60})
		return
	}
	if r.Method != http.MethodGet {
		f.t.Errorf("a write: %s %s", r.Method, p)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	for suffix, b := range f.broken {
		if strings.HasSuffix(p, suffix) {
			w.WriteHeader(b.code)
			_, _ = w.Write([]byte(b.body))
			return
		}
	}
	if p == "/realms/r/.well-known/openid-configuration" {
		send(map[string]any{"issuer": f.issuer})
		return
	}
	rest, ok := strings.CutPrefix(p, "/admin/realms/r/")
	if !ok || r.Header.Get("Authorization") == "" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	f.gets = append(f.gets, rest+"?"+r.URL.RawQuery)
	q := r.URL.Query()
	seg := strings.Split(rest, "/")
	switch {
	case rest == "users":
		out := []map[string]any{}
		search, hasSearch := q["search"]
		switch name := q.Get("username"); {
		case hasSearch && strings.HasPrefix(search[0], "id:"):
			for _, id := range strings.Fields(search[0][3:]) {
				if u := f.byID(id); u != nil {
					out = append(out, u)
				}
			}
			send(out)
			return
		case name != "":
			for _, u := range f.users {
				if n := u["username"].(string); (q.Get("exact") == "true" && strings.EqualFold(n, name)) || (q.Get("exact") != "true" && strings.Contains(n, name)) {
					out = append(out, u)
				}
			}
		default:
			text := ""
			if hasSearch {
				text = strings.Trim(search[0], "*")
			}
			for _, u := range f.users {
				if !f.sa[u["id"].(string)] && strings.Contains(u["username"].(string), text) {
					out = append(out, u)
				}
			}
		}
		send(window(out, q, 100))
	case len(seg) >= 2 && seg[0] == "users":
		u := f.byID(seg[1])
		if u == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		switch strings.Join(seg[2:], "/") {
		case "":
			send(u)
		case "credentials":
			out := []map[string]any{}
			for _, c := range f.creds[seg[1]] {
				out = append(out, map[string]any{"type": c})
			}
			send(out)
		case "federated-identity":
			out := []map[string]any{}
			for _, a := range f.links[seg[1]] {
				out = append(out, map[string]any{"identityProvider": a, "userId": "x"})
			}
			send(out)
		case "configured-user-storage-credential-types":
			out := []string{}
			if u["federationLink"] != nil {
				out = append(out, f.store[seg[1]]...)
			}
			send(out)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	case len(seg) == 3 && seg[0] == "identity-provider" && seg[1] == "instances":
		idp, ok := f.idps[seg[2]]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		send(idp)
	case seg[0] == "group-by-path":
		want := "/" + strings.Join(seg[1:], "/")
		for _, g := range f.groups {
			if g.Path == want {
				send(map[string]any{"id": g.ID, "path": g.Path, "name": seg[len(seg)-1]})
				return
			}
		}
		w.WriteHeader(http.StatusNotFound)
	case len(seg) == 3 && seg[0] == "groups":
		i := slices.IndexFunc(f.groups, func(g provider.Group) bool { return g.ID == seg[1] })
		if i < 0 {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		out := []any{}
		switch seg[2] {
		case "members":
			for _, id := range f.member[seg[1]] {
				out = append(out, f.byID(id))
			}
			send(window(out, q, 100))
		case "children":
			for _, g := range f.groups {
				if tail, ok := strings.CutPrefix(g.Path, f.groups[i].Path+"/"); ok && !strings.Contains(tail, "/") {
					out = append(out, map[string]any{"id": g.ID, "path": g.Path})
				}
			}
			send(window(out, q, 10))
		}
	case rest == "clients":
		out := []map[string]any{}
		for id, user := range f.clients {
			if f.hidden[id] {
				continue
			}
			out = append(out, map[string]any{"id": id, "clientId": "cid-" + id, "serviceAccountsEnabled": user != ""})
		}
		send(out)
	case len(seg) == 3 && seg[0] == "clients" && seg[2] == "service-account-user":
		id := f.clients[seg[1]]
		if id == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if f.byID(id) == nil { // as the server: a missing service account is created by the asking
			f.user(id, "service-account-"+seg[1])
			f.sa[id] = true
		}
		send(f.byID(id))
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func secretFile(t *testing.T, v string) string {
	p := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(p, []byte(v+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func client(t *testing.T, f *kc) *Client {
	c, err := New(Config{URL: f.srv.URL + "/", Realm: "r", ClientID: "people", SecretFile: secretFile(t, "fixture-one")})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

var ctx = context.Background()

func ids(as []provider.Account) (out []string) {
	for _, a := range as {
		out = append(out, a.ID)
	}
	return out
}

func realm(t *testing.T) *kc {
	f := newKC(t)
	f.user("u1", "ada")
	f.user("u2", "adam", "federationLink", "store-1")
	f.serviceAccount("c-svc", "s1", "service-account-svc")
	f.serviceAccount("c-renamed", "s2", "renamed-robot")
	f.groups = []provider.Group{{ID: "g1", Path: "/admins"}, {ID: "g2", Path: "/admins/sub"}, {ID: "g3", Path: "/admins/sub/deeper"}}
	f.member["g1"] = []string{"u1", "s1"}
	return f
}

func TestAccountAndByUsername(t *testing.T) {
	f := realm(t)
	c := client(t, f)
	a, err := c.Account(ctx, "u2")
	if err != nil || a != (provider.Account{ID: "u2", Username: "adam", FirstName: "Fadam", LastName: "Ladam", Email: "adam@example.com", Enabled: true, FederationLink: "store-1"}) {
		t.Fatalf("%+v %v", a, err)
	}
	if a, err = c.ByUsername(ctx, "ada"); err != nil || a.ID != "u1" {
		t.Fatalf("by username: %+v %v", a, err)
	}
	if a, err = c.ByUsername(ctx, "service-account-svc"); err != nil || a.ID != "s1" {
		t.Fatalf("a service account by username: %+v %v", a, err)
	}
	for _, name := range []string{"Ada", "ad", "nobody", ""} {
		if _, err := c.ByUsername(ctx, name); !errors.Is(err, provider.ErrNotFound) {
			t.Errorf("by username %q: %v", name, err)
		}
	}
	for _, id := range []string{"nobody", "", ".", ".."} {
		if _, err := c.Account(ctx, id); !errors.Is(err, provider.ErrNotFound) {
			t.Errorf("account %q: %v", id, err)
		}
	}
	f.broken["/users/u1"] = reply{200, `{"id":"u2","username":"adam","enabled":true}`}
	if _, err := c.Account(ctx, "u1"); err == nil {
		t.Error("another account was taken")
	}
}

func TestSearchShowsNoServiceAccountsAndPages(t *testing.T) {
	f := realm(t)
	c := client(t, f)
	for query, want := range map[string]string{"": "u1 u2", "ada": "u1 u2", "adam": "u2", "service": "", "id:s1 s2": "", "username:ada": "", "email:x": ""} {
		as, err := c.Search(ctx, query, 0, 10)
		if err != nil || strings.Join(ids(as), " ") != want || as == nil {
			t.Errorf("%q: %v %v", query, ids(as), err)
		}
	}
	if as, err := c.Search(ctx, "", 1, 1); err != nil || strings.Join(ids(as), " ") != "u2" {
		t.Errorf("second page: %v %v", ids(as), err)
	}
	for _, bad := range [][2]int{{-1, 1}, {0, 0}} {
		if _, err := c.Search(ctx, "", bad[0], bad[1]); err == nil {
			t.Errorf("page %v was asked", bad)
		}
	}
}

func TestGroupsAreReadWhole(t *testing.T) {
	f := realm(t)
	for i := range 130 {
		id := fmt.Sprintf("m%03d", i)
		f.user(id, id)
		f.member["g2"] = append(f.member["g2"], id)
	}
	for i := range 14 {
		f.groups = append(f.groups, provider.Group{ID: fmt.Sprintf("k%d", i), Path: fmt.Sprintf("/admins/sub/k%d", i)})
	}
	c := client(t, f)
	g, err := c.Group(ctx, "/admins")
	if err != nil || g != (provider.Group{ID: "g1", Path: "/admins"}) {
		t.Fatalf("%+v %v", g, err)
	}
	if _, err := c.Group(ctx, "/nope"); !errors.Is(err, provider.ErrNotFound) {
		t.Errorf("a missing group: %v", err)
	}
	for _, bad := range []string{"admins", "/", "", "/admins/../x", "//admins"} {
		if _, err := c.Group(ctx, bad); err == nil || errors.Is(err, provider.ErrNotFound) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	subs, err := c.Subgroups(ctx, "g2")
	if err != nil || len(subs) != 15 {
		t.Fatalf("subgroups: %d %v", len(subs), err)
	}
	if subs, err = c.Subgroups(ctx, "g1"); err != nil || len(subs) != 1 || subs[0].Path != "/admins/sub" {
		t.Errorf("direct children only: %v %v", subs, err)
	}
	members, err := c.Members(ctx, "g2", 500)
	if err != nil || len(members) != 130 {
		t.Fatalf("members: %d %v", len(members), err)
	}
	if members, err = c.Members(ctx, "g2", 130); err != nil || len(members) != 130 {
		t.Errorf("members at the cap: %d %v", len(members), err)
	}
	if members, err = c.Members(ctx, "g2", 129); !errors.Is(err, provider.ErrCapped) || members != nil {
		t.Errorf("above the cap: %d %v", len(members), err)
	}
	if members, err = c.Members(ctx, "g1", 500); err != nil || strings.Join(ids(members), " ") != "u1 s1" {
		t.Errorf("direct members, service accounts included: %v %v", ids(members), err)
	}
	for name, err := range map[string]error{
		"members":   func() error { _, err := c.Members(ctx, "gone", 5); return err }(),
		"subgroups": func() error { _, err := c.Subgroups(ctx, "gone"); return err }(),
	} {
		if !errors.Is(err, provider.ErrNotFound) {
			t.Errorf("%s of a missing group: %v", name, err)
		}
	}
}

func TestSignIn(t *testing.T) {
	f := realm(t)
	f.idps["on"] = map[string]any{"alias": "on", "enabled": true}
	f.idps["off"] = map[string]any{"alias": "off", "enabled": false}
	f.idps["linking"] = map[string]any{"alias": "linking", "enabled": true, "linkOnly": true}
	c := client(t, f)
	for _, tc := range []struct {
		name         string
		creds, links []string
		id           string
		store        []string
		want         provider.SignIn
	}{
		{"nothing", nil, nil, "u1", nil, provider.SignIn{}},
		{"a second factor only", []string{"otp", "webauthn"}, nil, "u1", nil, provider.SignIn{}},
		{"password", []string{"password"}, nil, "u1", nil, provider.SignIn{Password: true}},
		{"passkey", []string{"webauthn-passwordless"}, nil, "u1", nil, provider.SignIn{Passkey: true}},
		{"a link to a provider that is off", nil, []string{"off"}, "u1", nil, provider.SignIn{}},
		{"a link that signs nobody in", nil, []string{"linking"}, "u1", nil, provider.SignIn{}},
		{"an enabled link among others", nil, []string{"off", "on"}, "u1", nil, provider.SignIn{Link: true}},
		{"a password in a user store", nil, nil, "u2", []string{"password", "otp"}, provider.SignIn{StorePassword: true}},
		{"a user store without one", nil, nil, "u2", []string{"otp"}, provider.SignIn{}},
	} {
		f.creds[tc.id], f.links[tc.id], f.store[tc.id] = tc.creds, tc.links, tc.store
		a, err := c.Account(ctx, tc.id)
		if err != nil {
			t.Fatal(err)
		}
		got, err := c.SignIn(ctx, a)
		if err != nil || got != tc.want || got.Possible() != (tc.want != provider.SignIn{}) {
			t.Errorf("%s: %+v %v", tc.name, got, err)
		}
		f.creds[tc.id], f.links[tc.id], f.store[tc.id] = nil, nil, nil
	}
	if _, err := c.SignIn(ctx, provider.Account{ID: "gone"}); !errors.Is(err, provider.ErrNotFound) {
		t.Errorf("a gone account: %v", err)
	}
	f.links["u1"] = []string{"vanished"}
	if _, err := c.SignIn(ctx, provider.Account{ID: "u1"}); err == nil || errors.Is(err, provider.ErrNotFound) {
		t.Errorf("a provider that cannot be read: %v", err)
	}
}

// A link counts whatever its provider does now: the account could come back through it.
func TestLinked(t *testing.T) {
	f := realm(t)
	f.idps["off"] = map[string]any{"alias": "off", "enabled": false}
	c := client(t, f)
	for _, tc := range []struct {
		name  string
		links []string
		a     provider.Account
		want  bool
	}{
		{"no link", nil, provider.Account{ID: "u1"}, false},
		{"a provider that is off", []string{"off"}, provider.Account{ID: "u1"}, true},
		{"a provider that is not there any more", []string{"vanished"}, provider.Account{ID: "u1"}, true},
		{"a user store", nil, provider.Account{ID: "u1", FederationLink: "store"}, true},
	} {
		f.links["u1"] = tc.links
		if got, err := c.Linked(ctx, tc.a); err != nil || got != tc.want {
			t.Errorf("%s: %v %v", tc.name, got, err)
		}
	}
	if _, err := c.Linked(ctx, provider.Account{ID: "gone"}); !errors.Is(err, provider.ErrNotFound) {
		t.Errorf("a gone account: %v", err)
	}
}

func TestServiceAccountIDs(t *testing.T) {
	f := realm(t)
	c := client(t, f)
	got, err := c.ServiceAccountIDs(ctx)
	if err != nil || len(got) != 2 || !got["s1"] || !got["s2"] {
		t.Fatalf("%v %v", got, err)
	}
	// What the server does behind the two reads: a missing service account comes into being, a client that cannot be
	// read is not in the list; the prefix of its account's name says what it is.
	f.clients["c-new"] = "s-new"
	f.hidden = map[string]bool{"c-renamed": true}
	got, err = c.ServiceAccountIDs(ctx)
	if err != nil || len(got) != 2 || !got["s1"] || !got["s-new"] || f.byID("s-new") == nil {
		t.Fatalf("%v %v", got, err)
	}
	f.hidden = nil
	for name, b := range map[string]struct {
		path, body string
		code       int
	}{
		"one account cannot be read": {"/clients/c-renamed/service-account-user", "", 403},
		"one account is not there":   {"/clients/c-renamed/service-account-user", "", 404},
		"an answer without an id":    {"/clients/c-renamed/service-account-user", `{}`, 200},
		"no clients shown":           {"/clients", `[]`, 200},
		"a client without the field": {"/clients", `[{"id":"c"}]`, 200},
	} {
		f.broken = map[string]reply{b.path: {b.code, b.body}}
		if got, err := c.ServiceAccountIDs(ctx); err == nil || got != nil || errors.Is(err, provider.ErrNotFound) {
			t.Errorf("%s: %v %v", name, got, err)
		}
	}
}

// Every read that fails or is cut short is an error that is neither ErrNotFound nor an empty answer.
func TestAReadThatFailsIsAnError(t *testing.T) {
	f := realm(t)
	f.idps["on"] = map[string]any{"enabled": true}
	f.links["u2"] = []string{"on"}
	c := client(t, f)
	a, err := c.Account(ctx, "u2")
	if err != nil {
		t.Fatal(err)
	}
	calls := map[string]struct {
		path string
		call func() (bool, error) // whether anything came back beside the error
	}{
		"issuer":      {"/openid-configuration", func() (bool, error) { v, err := c.Issuer(ctx); return v != "", err }},
		"account":     {"/users/u2", func() (bool, error) { v, err := c.Account(ctx, "u2"); return v != (provider.Account{}), err }},
		"by username": {"/users", func() (bool, error) { v, err := c.ByUsername(ctx, "ada"); return v != (provider.Account{}), err }},
		"search":      {"/users", func() (bool, error) { v, err := c.Search(ctx, "", 0, 5); return v != nil, err }},
		"group":       {"/group-by-path/admins", func() (bool, error) { v, err := c.Group(ctx, "/admins"); return v != (provider.Group{}), err }},
		"subgroups":   {"/groups/g1/children", func() (bool, error) { v, err := c.Subgroups(ctx, "g1"); return v != nil, err }},
		"members":     {"/groups/g1/members", func() (bool, error) { v, err := c.Members(ctx, "g1", 5); return v != nil, err }},
		"credentials": {"/users/u2/credentials", func() (bool, error) { v, err := c.SignIn(ctx, a); return v != (provider.SignIn{}), err }},
		"links":       {"/users/u2/federated-identity", func() (bool, error) { v, err := c.SignIn(ctx, a); return v != (provider.SignIn{}), err }},
		"linked":      {"/users/u2/federated-identity", func() (bool, error) { v, err := c.Linked(ctx, provider.Account{ID: "u2"}); return v, err }},
		"provider":    {"/instances/on", func() (bool, error) { v, err := c.SignIn(ctx, a); return v != (provider.SignIn{}), err }},
		"store":       {"/configured-user-storage-credential-types", func() (bool, error) { v, err := c.SignIn(ctx, a); return v != (provider.SignIn{}), err }},
		"clients":     {"/clients", func() (bool, error) { v, err := c.ServiceAccountIDs(ctx); return v != nil, err }},
	}
	for name, tc := range calls {
		for how, b := range map[string]reply{
			"500": {500, ""}, "403": {403, ""}, "202": {202, `[]`}, "a redirect": {302, ""}, "not JSON": {200, `<html>`},
			"cut short": {200, `[{"id":"x",`}, "null": {200, `null`}, "empty": {200, ""},
		} {
			f.broken = map[string]reply{tc.path: b}
			some, err := tc.call()
			if err == nil || some || errors.Is(err, provider.ErrNotFound) || errors.Is(err, provider.ErrCapped) {
				t.Errorf("%s, %s: something=%v err=%v", name, how, some, err)
			}
			if err != nil && (strings.Contains(err.Error(), f.srv.URL) || strings.Contains(err.Error(), "username=")) {
				t.Errorf("%s, %s: the text names the request: %v", name, how, err)
			}
		}
	}
}

// What got no answer is told from what was answered.
func TestWhatIsUnanswered(t *testing.T) {
	f := realm(t)
	c := client(t, f)
	var heard []error
	c.cfg.Failed = func(err error) { heard = append(heard, err) }
	for name, tc := range map[string]struct {
		path                string
		b                   reply
		unanswered, refused bool
	}{
		"500":          {"/users/u1", reply{500, ""}, true, false},
		"503":          {"/users/u1", reply{503, ""}, true, false},
		"429":          {"/users/u1", reply{429, ""}, true, false},
		"401":          {"/users/u1", reply{401, ""}, true, true},
		"403":          {"/users/u1", reply{403, ""}, true, true},
		"404":          {"/users/u1", reply{404, ""}, false, false},
		"400":          {"/users/u1", reply{400, ""}, false, false},
		"a redirect":   {"/users/u1", reply{302, ""}, false, false},
		"not JSON":     {"/users/u1", reply{200, "<html>"}, false, false},
		"no username":  {"/users/u1", reply{200, `{"id":"u1"}`}, false, false},
		"no token":     {"/protocol/openid-connect/token", reply{401, ""}, true, false},
		"token is 400": {"/protocol/openid-connect/token", reply{400, ""}, true, false},
		"token is 503": {"/protocol/openid-connect/token", reply{503, ""}, true, false},
	} {
		c.tok, heard = "", nil
		f.broken = map[string]reply{tc.path: tc.b}
		_, err := c.Account(ctx, "u1")
		var u *provider.Unanswered
		got := errors.As(err, &u)
		if err == nil || got != tc.unanswered || (got && u.TokenRefused != tc.refused) {
			t.Errorf("%s: unanswered %v, %v", name, got, err)
		}
		if len(heard) != 1 && name != "no username" {
			t.Errorf("%s: heard %v", name, heard)
		}
	}
	c.tok, f.broken = "", map[string]reply{}
	if _, err := c.Account(ctx, "u1"); err != nil {
		t.Fatal(err)
	}
	f.srv.Close()
	_, err := c.Account(ctx, "u1")
	var u *provider.Unanswered
	if !errors.As(err, &u) || u.TokenRefused {
		t.Errorf("a closed server: %v", err)
	}
}

// A list of clients that carries a secret is refused, before anything else is asked, and the error says nothing of it.
func TestClientSecretsShown(t *testing.T) {
	for name, c := range map[string]struct {
		fields string
		shown  bool
	}{
		"none":                 {``, false},
		"empty":                {`,"secret":""`, false},
		"masked":               {`,"secret":"**********"`, false},
		"one star":             {`,"secret":"*"`, false},
		"a vault reference":    {`,"secret":"${vault.client-one}"`, false},
		"plain":                {`,"secret":"sentinel-value"`, true},
		"stars and more":       {`,"secret":"**sentinel-value"`, true},
		"another reference":    {`,"secret":"${env.sentinel-value}"`, true},
		"an empty reference":   {`,"secret":"${vault.}"`, true},
		"a rotated one":        {`,"attributes":{"client.secret.rotated":"sentinel-value"}`, true},
		"rotated, masked":      {`,"attributes":{"client.secret.rotated":"**********"}`, false},
		"a registration token": {`,"registrationAccessToken":"sentinel-value"`, true},
	} {
		f := realm(t)
		cl := client(t, f)
		var heard []error
		cl.cfg.Failed = func(err error) { heard = append(heard, err) }
		f.broken["/clients"] = reply{200, `[{"id":"c-svc","clientId":"sentinel-client","serviceAccountsEnabled":true` + c.fields + `}]`}
		got, err := cl.ServiceAccountIDs(ctx)
		if !c.shown {
			if err != nil || !got["s1"] || len(heard) != 0 {
				t.Errorf("%s: %v %v", name, got, err)
			}
			continue
		}
		if !errors.Is(err, provider.ErrClientSecrets) || got != nil || len(heard) != 1 {
			t.Errorf("%s: %v %v %v", name, got, err, heard)
			continue
		}
		if strings.Contains(err.Error(), "sentinel") || slices.ContainsFunc(f.gets, func(g string) bool { return strings.Contains(g, "service-account-user") }) {
			t.Errorf("%s: %v %v", name, err, f.gets)
		}
	}
}

// A request that gets no answer names neither the address nor what was asked for.
func TestNoAnswerNamesNothing(t *testing.T) {
	f := realm(t)
	c := client(t, f)
	if _, err := c.Account(ctx, "u1"); err != nil {
		t.Fatal(err)
	}
	address := strings.TrimPrefix(f.srv.URL, "http://")
	f.srv.Close()
	_, err := c.ByUsername(ctx, "sentinel-name")
	if err == nil || errors.Is(err, provider.ErrNotFound) || strings.Contains(err.Error(), "sentinel-name") || strings.Contains(err.Error(), "/admin/") || strings.Contains(err.Error(), "http://"+address) {
		t.Fatalf("%v", err)
	}
}

func TestTokenSecretAndIssuer(t *testing.T) {
	f := realm(t)
	path := secretFile(t, "fixture-one")
	c, err := New(Config{URL: f.srv.URL, Realm: "r", ClientID: "people", SecretFile: path})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	c.now = func() time.Time { return now }
	read := func() {
		if _, err := c.Account(ctx, "u1"); err != nil {
			t.Fatal(err)
		}
	}
	read()
	read()
	if err := os.WriteFile(path, []byte("fixture-two"), 0o600); err != nil {
		t.Fatal(err)
	}
	now = now.Add(31 * time.Second) // 60 s of life less the margin
	read()
	if strings.Join(f.secrets, " ") != "fixture-one fixture-two" {
		t.Errorf("secrets sent: %v", f.secrets)
	}
	f.broken["/users/u1"] = reply{401, ""}
	_, _ = c.Account(ctx, "u1")
	delete(f.broken, "/users/u1")
	read()
	if len(f.secrets) != 3 {
		t.Errorf("a refused token was used again: %d token requests", len(f.secrets))
	}
	if iss, err := c.Issuer(ctx); err != nil || iss != "https://idp.example/realms/r" {
		t.Errorf("issuer: %q %v", iss, err)
	}
	f.issuer = "http://internal.example/realms/r"
	if iss, err := c.Issuer(ctx); err == nil || iss != "" {
		t.Errorf("an issuer the tokens don't carry: %q", iss)
	}
}

func TestNew(t *testing.T) {
	good := Config{URL: "https://idp.example", Realm: "r", ClientID: "c", SecretFile: "/f"}
	if _, err := New(good); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*Config){
		func(c *Config) { c.URL = "" }, func(c *Config) { c.URL = "idp.example" }, func(c *Config) { c.URL = "https://u@idp.example" },
		func(c *Config) { c.Realm = "" }, func(c *Config) { c.ClientID = "" }, func(c *Config) { c.SecretFile = "" },
		func(c *Config) { c.URL, c.CAFile = "http://idp.example", "/ca" },
	} {
		cfg := good
		change(&cfg)
		if _, err := New(cfg); err == nil {
			t.Errorf("accepted %+v", cfg)
		}
	}
}
