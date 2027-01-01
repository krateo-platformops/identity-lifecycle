package groups

// The groups service's answers, row by row: status, headers, body, log lines and audit records of
// every request below, as testdata/rows.golden has them. A change that must not change the interface
// leaves this file and the golden file untouched. ROWS_UPDATE=1 writes the golden file.

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/krateo-platformops/plumbing/jwtutil"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

func compareRows(t *testing.T, got string) {
	t.Helper()
	file := filepath.Join("testdata", "rows.golden")
	if os.Getenv("ROWS_UPDATE") != "" {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if got == string(want) {
		return
	}
	g, w := strings.Split(got, "\n"), strings.Split(string(want), "\n")
	row := ""
	for i := 0; i < len(g) && i < len(w); i++ {
		if strings.HasPrefix(w[i], "== ") {
			row = w[i]
		}
		if g[i] != w[i] {
			t.Fatalf("line %d, %s:\n got %s\nwant %s", i+1, row, g[i], w[i])
		}
	}
	t.Fatalf("%d lines, want %d", len(g), len(w))
}

type rows struct {
	t   *testing.T
	out strings.Builder
	n   int
}

type rowsRig struct {
	*rig
	log        bytes.Buffer
	orders     *Group
	bob, carol Person
	handler    http.Handler
}

func (r *rows) open(mutate ...func(*rowsRig)) *rowsRig {
	s := &rowsRig{rig: newRig(r.t)}
	s.svc.Log = slog.New(slog.NewTextHandler(&s.log, &slog.HandlerOptions{ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
		if len(groups) == 0 && a.Key == slog.TimeKey {
			return slog.Attr{}
		}
		return a
	}}))
	s.orders = s.prov.add("/projects/orders", "Orders")
	s.bob = s.prov.person("bob")
	s.prov.join(s.orders, s.bob)
	s.carol = s.prov.person("carol")
	for _, m := range mutate {
		m(s)
	}
	s.handler = s.svc.Handler()
	return s
}

func (r *rows) send(name string, s *rowsRig, method, path, body, token, origin string) {
	r.t.Helper()
	r.n++
	req := httptest.NewRequest(method, "http://groups.test"+path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	if method == http.MethodOptions {
		req.Header.Set("Access-Control-Request-Method", "POST")
	}
	s.log.Reset()
	before := len(s.rec.entries)
	w := httptest.NewRecorder()
	s.handler.ServeHTTP(serverWriter{w}, req)
	fmt.Fprintf(&r.out, "== %s | %s %s\nstatus %d\n", name, method, path, w.Code)
	var keys []string
	for k := range w.Header() {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(&r.out, "header %s: %s\n", k, strings.Join(w.Header()[k], " | "))
	}
	fmt.Fprintf(&r.out, "body %q\n", w.Body.String())
	for _, l := range strings.Split(strings.TrimSpace(s.log.String()), "\n") {
		if l != "" {
			fmt.Fprintf(&r.out, "log %s\n", l)
		}
	}
	for _, e := range s.rec.entries[before:] {
		fmt.Fprintf(&r.out, "audit %s action=%s group=%s person=%s/%s code=%s reason=%s success=%v status=%d %s %s unknown=%v\n",
			e.Phase, e.Action, e.Group, e.Person, e.PersonID, e.Code, e.Reason, e.Success, e.Status, e.Method, e.Path, e.Unknown)
	}
}

func TestRows(t *testing.T) {
	r := &rows{t: t}
	const p = "/identity/v1/groups"
	base := r.open()
	id := "/" + base.orders.ID
	parent := base.orders.ParentID

	// A token is made for each rig; its text is in no row.
	type call struct {
		name, method, path, body string
	}
	calls := []call{
		{"list", "GET", "", ""},
		{"detail", "GET", id, ""},
		{"people", "GET", id + "/people", ""},
		{"create", "POST", "", `{"name":"billing","parentId":"` + parent + `","description":"Billing"}`},
		{"describe", "PATCH", id, `{"description":"new"}`},
		{"delete", "DELETE", id + "?people=1", ""},
		{"add", "POST", id + "/people", `{"username":"carol"}`},
		{"remove", "DELETE", id + "/people/" + base.bob.ID, ""},
	}

	// Every path with every method: no token, a session, an exchanged token from the portal.
	paths := []string{p, p + "/", p + id, p + id + "/", p + "/nothing", p + id + "/people", p + id + "/people/", p + id + "/people/" + base.bob.ID,
		p + id + "/people/" + base.bob.ID + "/more", p + id + "/more", p + "x", p + "//" + base.orders.ID, p + "/x/../" + base.orders.ID, "/", "/identity/v1", "/nothing"}
	for _, path := range paths {
		for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions} {
			s := r.open()
			r.send("no token", s, method, path, "", "", "")
			s = r.open()
			r.send("session", s, method, path, "", s.session(), "")
			s = r.open()
			r.send("exchanged", s, method, path, "", s.exchange(), testOrigin)
		}
	}

	// Each operation: its answer, and each check alone and before the next one.
	for _, c := range calls {
		do := func(name string, s *rowsRig, token, origin string) {
			r.send(c.name+": "+name, s, c.method, p+c.path, c.body, token, origin)
		}
		change := c.method != http.MethodGet
		ok := func(name string, mutate ...func(*rowsRig)) {
			s := r.open(mutate...)
			token, origin := s.session(), ""
			if change {
				token, origin = s.exchange(), testOrigin
			}
			do(name, s, token, origin)
		}
		ok("valid")
		ok("people not counted", func(s *rowsRig) { s.prov.fail["CountPeople"] = errors.New("slow") })
		ok("rules and bindings", func(s *rowsRig) {
			s.kube.bindings[s.orders.Name] = []Binding{{Kind: "ClusterRoleBinding", Name: "b"}, {Kind: "RoleBinding", Namespace: "a", Name: "c"}}
			s.prov.rules = []Rule{{Group: s.orders.Name, Provider: "sso", ProviderName: "SSO", Match: MatchExact, Decides: true,
				Conditions: []Condition{{Attribute: "department", Value: "orders"}}}}
		})
		ok("may not", func(s *rowsRig) { s.auth.all = true })
		ok("rights unknown", func(s *rowsRig) { s.auth.err = errors.New("no answer") })
		for _, m := range []string{"Groups", "Group", "Children", "People", "FindPerson", "PersonByID", "MemberOf", "Rules", "CreateGroup", "SetDescription", "DeleteGroup", "AddPerson", "RemovePerson"} {
			ok("provider fails "+m, func(s *rowsRig) { s.prov.fail[m] = ErrUnavailable })
			ok("provider unclear "+m, func(s *rowsRig) { s.prov.fail[m] = ErrOutcomeUnknown })
		}
		ok("record refused", func(s *rowsRig) { s.rec.failAllowed = true })
		ok("nothing configured nested", func(s *rowsRig) { s.prov.caps = Capabilities{} })

		s := r.open()
		do("no token and wrong origin", s, "", "https://other.example.com")
		do("session token", s, s.session(), testOrigin)
		do("wrong origin", s, s.exchange(), "https://other.example.com")
		do("no origin", s, s.exchange(), "")
		stale := s.iss.token(t, jwtutil.CreateTokenOptions{Username: "alice", Groups: []string{"/example-admins"}, Audience: []string{"krateo-groups"}})
		do("no second factor", s, stale, testOrigin)

		limited := r.open(func(s *rowsRig) {
			s.svc.Settings.ReadsPerMinute, s.svc.Settings.ChangesPerMinute = 1, 1
			s.auth.all = true
		})
		tok, origin := limited.session(), ""
		if change {
			tok, origin = limited.exchange(), testOrigin
		}
		do("one a minute: first", limited, tok, origin)
		do("one a minute: second", limited, tok, origin)
		do("one a minute: second, wrong origin", limited, tok, "https://other.example.com")

		if c.body != "" {
			for _, b := range [][2]string{{"empty object", `{}`}, {"other field", `{"other":1}`}, {"not JSON", `no`}, {"two documents", c.body + c.body},
				{"large", `{"description":"` + strings.Repeat("x", MaxBody) + `"}`}} {
				s := r.open()
				r.send(c.name+": "+b[0], s, c.method, p+c.path, b[1], s.exchange(), testOrigin)
				s = r.open()
				r.send(c.name+": "+b[0]+", no second factor", s, c.method, p+c.path, b[1],
					s.iss.token(t, jwtutil.CreateTokenOptions{Username: "alice", Audience: []string{"krateo-groups"}}), testOrigin)
			}
		}
	}

	// The refusals that need a group of their own.
	admins := func(s *rowsRig) { s.prov.add("/admins/inner") }
	adminsID := func(s *rowsRig) string { return "/" + s.prov.byName("/admins").ID }
	for _, c := range []struct {
		name, method, body string
		path               func(*rowsRig) string
		mutate             func(*rowsRig)
	}{
		{"list: bad limit", "GET", "", func(*rowsRig) string { return "?limit=0" }, nil},
		{"list: bad cursor", "GET", "", func(*rowsRig) string { return "?after=!" }, nil},
		{"list: one of two", "GET", "", func(*rowsRig) string { return "?limit=1" }, nil},
		{"people: bad limit", "GET", "", func(*rowsRig) string { return id + "/people?limit=0" }, nil},
		{"detail: unknown", "GET", "", func(*rowsRig) string { return "/nothing" }, nil},
		{"delete: no number", "DELETE", "", func(*rowsRig) string { return id }, nil},
		{"delete: people joined", "DELETE", "", func(*rowsRig) string { return id + "?people=0" }, nil},
		{"delete: in use", "DELETE", "", func(*rowsRig) string { return id + "?people=1" }, func(s *rowsRig) {
			s.kube.bindings[s.orders.Name] = []Binding{{Kind: "RoleBinding", Namespace: "a", Name: "b"}}
		}},
		{"create: taken", "POST", `{"name":"orders","parentId":"` + parent + `"}`, func(*rowsRig) string { return "" }, nil},
		{"create: bad name", "POST", `{"name":"Not A Name"}`, func(*rowsRig) string { return "" }, nil},
		{"create: no parent", "POST", `{"name":"billing","parentId":"nothing"}`, func(*rowsRig) string { return "" }, nil},
		{"create: protected", "POST", `{"name":"admins"}`, func(*rowsRig) string { return "" }, admins},
		{"describe: protected", "PATCH", `{"description":"x"}`, adminsID, admins},
		{"delete: protected", "DELETE", "", func(s *rowsRig) string { return adminsID(s) + "?people=0" }, admins},
		{"add: protected", "POST", `{"username":"carol"}`, func(s *rowsRig) string { return adminsID(s) + "/people" }, admins},
		{"remove: protected", "DELETE", "", func(s *rowsRig) string { return adminsID(s) + "/people/" + s.bob.ID }, admins},
		{"add: no such person", "POST", `{"username":"nobody"}`, func(*rowsRig) string { return id + "/people" }, nil},
		{"add: the account meant", "POST", `{"username":"carol","personId":"` + base.carol.ID + `"}`, func(*rowsRig) string { return id + "/people" }, nil},
		{"add: another account behind the username", "POST", `{"username":"carol","personId":"another"}`, func(*rowsRig) string { return id + "/people" }, nil},
		{"add: already a member", "POST", `{"username":"bob"}`, func(*rowsRig) string { return id + "/people" }, nil},
		{"remove: no such person", "DELETE", "", func(*rowsRig) string { return id + "/people/nobody" }, nil},
		{"remove: membership changed", "DELETE", "", func(s *rowsRig) string { return id + "/people/" + s.bob.ID }, func(s *rowsRig) {
			s.kube.memberships = []MembershipObject{{Namespace: "a", Name: "m"}}
			s.kube.fail["End"] = apierrors.NewConflict(schema.GroupResource{Resource: "groupmemberships"}, "m", errors.New("changed"))
		}},
	} {
		var mutate []func(*rowsRig)
		if c.mutate != nil {
			mutate = append(mutate, c.mutate)
		}
		s := r.open(mutate...)
		token, origin := s.session(), ""
		if c.method != http.MethodGet {
			token, origin = s.exchange(), testOrigin
		}
		r.send(c.name, s, c.method, p+c.path(s), c.body, token, origin)
	}

	// disabled-rows-begin
	// Disabled accounts, with the installation refusing to add them and without.
	for _, on := range []bool{false, true} {
		disabled := func(s *rowsRig) {
			s.svc.Settings.RefuseDisabled = on
			for _, x := range []Person{s.bob, s.carol} {
				x.Disabled = true
				s.prov.people[x.ID] = x
			}
		}
		name := fmt.Sprintf("disabled, refused=%v: ", on)
		s := r.open(disabled)
		r.send(name+"people", s, "GET", p+id+"/people", "", s.session(), "")
		for _, who := range []string{"carol", "bob"} {
			s = r.open(disabled)
			r.send(name+"add "+who, s, "POST", p+id+"/people", `{"username":"`+who+`"}`, s.exchange(), testOrigin)
		}
	}
	// disabled-rows-end

	// Not configured, and no prefix.
	for _, path := range []string{p, p + id, p + id + "/people"} {
		r.n++
		w := httptest.NewRecorder()
		notConfigured{}.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://groups.test"+path, nil))
		fmt.Fprintf(&r.out, "== not configured | %s\nstatus %d\nbody %q\n", path, w.Code, w.Body.String())
		s := r.open(func(s *rowsRig) { s.svc.Settings.Prefix = "" })
		r.send("no prefix", s, "GET", path, "", s.session(), "")
	}

	if r.n < 500 {
		t.Fatalf("only %d rows", r.n)
	}
	t.Logf("%d rows", r.n)
	compareRows(t, r.out.String())
}
