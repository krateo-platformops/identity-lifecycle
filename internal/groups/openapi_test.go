package groups

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/krateo-platformops/identity-lifecycle/internal/openapi"
	"github.com/krateo-platformops/identity-lifecycle/internal/openapi/openapitest"
	"github.com/krateo-platformops/identity-lifecycle/internal/serve"
)

func loadDocument(t *testing.T, raw []byte) *openapitest.Doc {
	t.Helper()
	d, err := openapitest.Load(raw)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// recorder takes the service's routes in the mux's place.
type recorder struct{ routes []string }

func (r *recorder) HandleFunc(pattern string, _ func(http.ResponseWriter, *http.Request)) {
	r.routes = append(r.routes, pattern)
}

func routesUnder(t *testing.T, prefix string) []string {
	s := newRig(t).svc
	s.init()
	r := &recorder{}
	s.register(r, prefix)
	sort.Strings(r.routes)
	return r.routes
}

func none(t *testing.T, differences []string) {
	t.Helper()
	for _, d := range differences {
		t.Error(d)
	}
}

func TestOpenAPIRoutes(t *testing.T) {
	// The file is written with the default prefix; what is served carries the configured one.
	for _, prefix := range []string{documentPrefix, "/other/place/groups"} {
		routes := routesUnder(t, prefix)
		d := loadDocument(t, documentAt(prefix, "1.0.0"))
		none(t, d.CompareRoutes(routes))

		// Controls: each way of differing is found.
		if got := d.CompareRoutes(nil); len(got) == 0 {
			t.Error("an empty list of routes passed")
		}
		if got := d.CompareRoutes(append(slices.Clone(routes), "PUT "+prefix+"/{id}")); len(got) != 1 {
			t.Errorf("a route without an entry: %v", got)
		}
		changed := loadDocument(t, documentAt(prefix, "1.0.0"))
		delete(changed.Paths(), prefix+"/{id}/people/{personId}")
		if got := changed.CompareRoutes(routes); len(got) != 1 {
			t.Errorf("a removed entry: %v", got)
		}
		changed = loadDocument(t, documentAt(prefix, "1.0.0"))
		changed.Paths()[prefix+"/{id}/more"] = map[string]any{"get": map[string]any{}}
		if got := changed.CompareRoutes(routes); len(got) != 1 {
			t.Errorf("an entry without a route: %v", got)
		}
	}
	if s := newRig(t).svc; true {
		s.Settings.Prefix = ""
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, documentPrefix+OpenAPIName, nil))
		if w.Code != http.StatusNotFound {
			t.Errorf("without a prefix nothing is routed, got %d", w.Code)
		}
	}
}

// Every {name} of a path is a parameter, and the query parameters are those the handlers read.
func TestOpenAPIParameters(t *testing.T) {
	d := loadDocument(t, document)
	query := map[string]bool{}
	for path, item := range d.Paths() {
		declared := []string{}
		collect := func(v any) {
			list, _ := v.([]any)
			for _, p := range list {
				m := p.(map[string]any)
				switch m["in"] {
				case "path":
					declared = append(declared, m["name"].(string))
				case "query":
					query[m["name"].(string)] = true
				}
			}
		}
		for k, v := range item.(map[string]any) {
			if k == "parameters" {
				collect(v)
			} else {
				collect(v.(map[string]any)["parameters"])
			}
		}
		var want []string
		for _, m := range regexp.MustCompile(`\{([A-Za-z]+)\}`).FindAllStringSubmatch(path, -1) {
			want = append(want, m[1])
		}
		sort.Strings(want)
		sort.Strings(declared)
		if !slices.Equal(want, declared) {
			t.Errorf("%s: path parameters %v, declared %v", path, want, declared)
		}
	}
	source, err := os.ReadFile("handlers.go")
	if err != nil {
		t.Fatal(err)
	}
	read := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?:Query\(\)\.Get\(|intParam\(c\.r, )"([A-Za-z]+)"`).FindAllStringSubmatch(string(source), -1) {
		read[m[1]] = true
	}
	for n := range read {
		if !query[n] {
			t.Error("a query parameter the handlers read and the document lacks: " + n)
		}
	}
	for n := range query {
		if !read[n] {
			t.Error("a query parameter no handler reads: " + n)
		}
	}
	if len(read) == 0 {
		t.Error("no query parameter found in the handlers")
	}
}

func bindings() map[string]openapitest.Binding {
	return map[string]openapitest.Binding{
		"Group":            {Type: groupJSON{}},
		"GroupDetail":      {Type: detailJSON{}},
		"GroupList":        {Type: listJSON{}},
		"Top":              {Type: topJSON{}},
		"Can":              {Type: canJSON{}},
		"Rule":             {Type: ruleJSON{}},
		"SignInProvider":   {Type: providerJSON{}},
		"Condition":        {Type: conditionJSON{}},
		"BoundObject":      {Type: boundJSON{}},
		"Person":           {Type: personJSON{}},
		"PeopleList":       {Type: peopleJSON{}},
		"NewGroup":         {Type: createRequest{}, Request: true},
		"GroupDescription": {Type: describeRequest{}, Request: true},
		"NewMember":        {Type: addPersonRequest{}, Request: true},
		"Status":           {Type: serve.Status{}},
		"StatusDetails":    {Type: serve.StatusDetails{}},
		"Cause":            {Type: Cause{}},
	}
}

func enums() map[string][]string {
	allows := []string{allowRemovePeople, allowPeople, allowDescribe, allowDelete, allowCreateInside}
	var codes, reasons []string
	for _, s := range statusOf {
		codes = append(codes, strconv.Itoa(s.http))
		reasons = append(reasons, s.reason)
	}
	return map[string][]string{
		"Group.allows[]":       allows,
		"GroupDetail.allows[]": allows,
		"Can.reason":           {CodeFullNames},
		"Rule.match":           {MatchExact, MatchPattern, MatchEveryone, MatchOther},
		"Person.atNextSignIn":  {atStays, atRuleDecides},
		"Status.kind":          {"Status"},
		"Status.apiVersion":    {"v1"},
		"Status.status":        {"Failure"},
		"Status.code":          codes,
		"Status.reason":        reasons,
		"StatusDetails.kind":   {"groups"},
	}
}

func TestOpenAPITypes(t *testing.T) {
	d := loadDocument(t, document)
	none(t, d.CompareTypes(bindings()))
	none(t, d.CompareEnums(enums()))

	// Controls.
	changed := loadDocument(t, document)
	p := changed.Schemas()["Person"].(map[string]any)["properties"].(map[string]any)
	p["name"] = p["username"]
	delete(p, "username")
	if len(changed.CompareTypes(bindings())) == 0 {
		t.Error("a renamed field: no difference found")
	}
	changed = loadDocument(t, document)
	changed.Schemas()["PeopleList"].(map[string]any)["required"] = []any{"items", "next", "peopleMore", "total"}
	if len(changed.CompareTypes(bindings())) == 0 {
		t.Error("a changed required list: no difference found")
	}

	// Every code of a refusal is named somewhere, and only under its own status.
	named := map[string]bool{}
	for _, r := range d.Responses() {
		f := strings.Fields(r)
		description := d.Operation(f[0], f[1])["responses"].(map[string]any)[f[2]].(map[string]any)["description"].(string)
		for code, s := range statusOf {
			if regexp.MustCompile(`\b` + code + `\b`).MatchString(description) {
				named[code] = true
				if strconv.Itoa(s.http) != f[2] {
					t.Errorf("%s names %s, which is a %d", r, code, s.http)
				}
			}
		}
	}
	for code := range statusOf {
		// too_many_requests is said only as "Try again later"; the second factor's message is the marker.
		if !named[code] && code != CodeTooMany && code != CodeSecondFactor {
			t.Error("a code no response names: " + code)
		}
	}
}

// A seeded rig: a group with a person in it, and a person outside it.
type seeded struct {
	*rig
	group       *Group
	in, outside Person
}

func seed(t *testing.T) seeded {
	r := newRig(t)
	g := r.prov.add("/projects/orders", "Orders")
	in := r.prov.person("bob")
	r.prov.join(g, in)
	return seeded{rig: r, group: g, in: in, outside: r.prov.person("carol")}
}

type operation struct {
	method, template, path, body string
}

func operations(s seeded) map[string]operation {
	id := "/" + s.group.ID
	m := map[string]operation{}
	for name, o := range map[string]operation{
		"list":     {"GET", "", "", ""},
		"detail":   {"GET", "/{id}", id, ""},
		"people":   {"GET", "/{id}/people", id + "/people", ""},
		"create":   {"POST", "", "", `{"name":"billing","parentId":"` + s.group.ParentID + `","description":"Billing"}`},
		"describe": {"PATCH", "/{id}", id, `{"description":"new"}`},
		"delete":   {"DELETE", "/{id}", id + "?people=1", ""},
		"add":      {"POST", "/{id}/people", id + "/people", `{"username":"carol","personId":"` + s.outside.ID + `"}`},
		"remove":   {"DELETE", "/{id}/people/{personId}", id + "/people/" + s.in.ID, ""},
		"document": {"GET", OpenAPIName, OpenAPIName, ""},
	} {
		o.template = documentPrefix + o.template
		m[name] = o
	}
	return m
}

// send makes the call a browser page would: reads with the session's token, changes with the exchanged one.
func (s seeded) send(o operation) resp {
	path := strings.TrimPrefix(o.path, documentPrefix)
	if o.method == http.MethodGet {
		return s.do(o.method, path, o.body, s.session(), "")
	}
	return s.change(o.method, path, o.body)
}

// Every documented answer is one the service gives, fits its schema, and carries a code its
// description names.
func TestOpenAPIAnswers(t *testing.T) {
	d := loadDocument(t, document)
	seen := map[string]bool{}
	check := func(o operation, want int, w *httptest.ResponseRecorder) {
		t.Helper()
		if w.Code != want {
			t.Errorf("%s %s: %d, want %d: %s", o.method, o.path, w.Code, want, w.Body)
			return
		}
		if err := d.CheckAnswer(o.method, o.template, w.Code, w.Header().Get("Content-Type"), w.Body.Bytes()); err != nil {
			t.Error(err)
			return
		}
		key := o.method + " " + o.template + " " + strconv.Itoa(w.Code)
		seen[key] = true
		if w.Code < 400 || w.Code == http.StatusTooManyRequests {
			return
		}
		var st serve.Status
		if err := json.Unmarshal(w.Body.Bytes(), &st); err != nil {
			t.Fatal(err)
		}
		description := d.Operation(o.method, o.template)["responses"].(map[string]any)[strconv.Itoa(w.Code)].(map[string]any)["description"].(string)
		code, _, _ := strings.Cut(st.Message, ": ")
		if strings.HasPrefix(st.Message, "krateo:step-up-required ") {
			code = "step-up marker"
		}
		if !strings.Contains(description, code) {
			t.Errorf("%s: the code %q is not named in %q", key, code, description)
		}
	}

	// What every operation can answer.
	for name := range operations(seed(t)) {
		s := seed(t)
		o := operations(s)[name]
		path := strings.TrimPrefix(o.path, documentPrefix)
		check(o, 401, s.do(o.method, path, o.body, "", "").ResponseRecorder)

		s = seed(t)
		s.auth.all = true
		check(o, 403, s.send(operations(s)[name]).ResponseRecorder)

		s = seed(t)
		s.auth.err = errors.New("no answer")
		check(o, 503, s.send(operations(s)[name]).ResponseRecorder)

		s = seed(t)
		s.svc.Settings.ReadsPerMinute, s.svc.Settings.ChangesPerMinute = 1, 1
		s.svc.init()
		o = operations(s)[name]
		s.send(o)
		check(o, 429, s.send(o).ResponseRecorder)

		w := httptest.NewRecorder()
		notConfigured{}.ServeHTTP(w, httptest.NewRequest(o.method, documentPrefix+o.path, nil))
		check(o, 501, w)

		s = seed(t)
		want := map[string]int{"create": 201, "delete": 204, "remove": 204}[name]
		if want == 0 {
			want = 200
		}
		check(o, want, s.send(operations(s)[name]).ResponseRecorder)
	}

	// The answers of one operation or a few.
	one := func(name string, want int, prepare func(s seeded, o *operation)) {
		t.Helper()
		s := seed(t)
		o := operations(s)[name]
		prepare(s, &o)
		check(o, want, s.send(o).ResponseRecorder)
	}
	path := func(p string) func(seeded, *operation) {
		return func(_ seeded, o *operation) { o.path = p }
	}
	body := func(b string) func(seeded, *operation) {
		return func(_ seeded, o *operation) { o.body = b }
	}
	one("list", 400, path("?limit=0"))
	one("people", 400, func(s seeded, o *operation) { o.path += "?limit=0" })
	one("detail", 404, path("/nothing"))
	one("people", 404, path("/nothing/people"))
	one("describe", 404, path("/nothing"))
	one("delete", 404, path("/nothing?people=0"))
	one("add", 404, path("/nothing/people"))
	one("add", 404, body(`{"username":"nobody"}`))
	one("remove", 404, func(s seeded, o *operation) { o.path = "/" + s.group.ID + "/people/nobody" })
	one("create", 404, body(`{"name":"billing","parentId":"nothing"}`))
	for _, name := range []string{"create", "describe", "add"} {
		one(name, 400, body(`{"other":1}`))
	}
	one("delete", 400, func(s seeded, o *operation) { o.path = "/" + s.group.ID })
	one("add", 409, body(`{"username":"carol","personId":"another"}`))
	one("add", 409, func(s seeded, o *operation) {
		s.svc.Settings.RefuseDisabled = true
		p := s.outside
		p.Disabled = true
		s.prov.people[p.ID] = p
	})
	one("create", 409, func(s seeded, o *operation) { o.body = `{"name":"orders","parentId":"` + s.group.ParentID + `"}` })
	one("create", 422, body(`{"name":"Not A Name"}`))
	one("delete", 409, func(s seeded, o *operation) {
		s.kube.bindings[s.group.Name] = []Binding{{Kind: "RoleBinding", Namespace: "a", Name: "b"}}
	})
	one("remove", 409, func(s seeded, o *operation) {
		s.kube.memberships = []MembershipObject{{Namespace: "a", Name: "m"}}
		s.kube.fail["End"] = apierrors.NewConflict(schema.GroupResource{Resource: "groupmemberships"}, "m", errors.New("changed"))
	})
	for _, name := range []string{"create", "describe", "delete"} {
		one(name, 403, func(s seeded, o *operation) {
			g := s.prov.add("/admins/inner")
			switch name {
			case "create":
				o.body = `{"name":"billing","parentId":"` + g.ParentID + `"}`
			case "describe":
				o.path = "/" + g.ID
			case "delete":
				o.path = "/" + g.ID + "?people=0"
			}
		})
	}
	one("add", 403, func(s seeded, o *operation) { o.path = "/" + s.prov.add("/admins").ID + "/people" })
	one("remove", 403, func(s seeded, o *operation) { o.path = "/" + s.prov.add("/admins").ID + "/people/" + s.in.ID })
	one("create", 503, func(s seeded, o *operation) { s.prov.fail["CreateGroup"] = ErrOutcomeUnknown })
	one("create", 503, func(s seeded, o *operation) { s.rec.failAllowed = true })

	// An answer with everything it can hold.
	s := seed(t)
	s.kube.bindings[s.group.Name] = []Binding{{Kind: "ClusterRoleBinding", Name: "b"}, {Kind: "RoleBinding", Namespace: "a", Name: "c"}}
	s.prov.rules = []Rule{{Group: s.group.Name, Provider: "sso", ProviderName: "SSO", Match: MatchExact, Decides: true,
		Conditions: []Condition{{Attribute: "department", Value: "orders"}}}}
	for _, name := range []string{"detail", "list", "people"} {
		check(operations(s)[name], 200, s.send(operations(s)[name]).ResponseRecorder)
	}
	// The same with a disabled person in the group, and adding somebody who is in it already.
	p := s.in
	p.Disabled = true
	s.prov.people[p.ID] = p
	for name, want := range map[string]string{"people": `"disabled":true`, "add": `"alreadyMember":true`} {
		o := operations(s)[name]
		s.svc.Settings.RefuseDisabled = name == "people"
		if name == "add" {
			o.body = `{"username":"bob"}`
		}
		w := s.send(o).ResponseRecorder
		check(o, 200, w)
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("%s: no %s in %s", name, want, w.Body)
		}
	}

	for _, r := range d.Responses() {
		if !seen[r] {
			t.Error("documented, and no answer of the service was checked: " + r)
		}
	}
}

// Which fields of a request are required is asked of the handler.
func TestOpenAPIRequired(t *testing.T) {
	d := loadDocument(t, document)
	for schemaName, name := range map[string]string{"NewGroup": "create", "GroupDescription": "describe", "NewMember": "add"} {
		required := []string{}
		for _, r := range d.Schemas()[schemaName].(map[string]any)["required"].([]any) {
			required = append(required, r.(string))
		}
		whole := map[string]any{}
		s := seed(t)
		if err := json.Unmarshal([]byte(operations(s)[name].body), &whole); err != nil {
			t.Fatal(err)
		}
		if err := d.Check(schemaName, []byte(operations(s)[name].body), false); err != nil {
			t.Errorf("%s: the valid body does not fit: %v", schemaName, err)
		}
		for _, r := range required {
			if _, ok := whole[r]; !ok {
				t.Errorf("%s: the test's valid body has no %s", schemaName, r)
			}
		}
		for field := range whole {
			s := seed(t)
			o := operations(s)[name]
			b := map[string]any{}
			_ = json.Unmarshal([]byte(o.body), &b)
			delete(b, field)
			raw, _ := json.Marshal(b)
			o.body = string(raw)
			w := s.send(o)
			if refused := w.Code >= 400; refused != slices.Contains(required, field) {
				t.Errorf("%s: without %s: %d %s, required=%v", schemaName, field, w.Code, w.Body, slices.Contains(required, field))
			}
		}
	}
}

func TestOpenAPIServed(t *testing.T) {
	r := newRig(t)
	r.svc.Version = "9.8.7"
	w := r.get(OpenAPIName)
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/json" || w.Header().Get("Cache-Control") != "private, max-age=300" ||
		w.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("%d %v", w.Code, w.Header())
	}
	if !bytes.Equal(w.Body.Bytes(), documentAt(documentPrefix, "9.8.7")) || !bytes.Equal(documentAt(documentPrefix, "9.8.7"), openapi.WithVersion(document, "9.8.7")) {
		t.Fatal("with the default prefix, the file with the program's version")
	}
	if bytes.Contains(documentAt("/x/y", "1"), []byte(documentPrefix)) {
		t.Fatal("the default prefix is left in the document of another one")
	}
	// Reading the document takes nothing from a person's reads, and leaves no audit record.
	s := seed(t)
	s.svc.Settings.ReadsPerMinute = 1
	s.svc.init()
	if a, b := s.get(OpenAPIName), s.get(""); a.Code != 200 || b.Code != 200 {
		t.Fatalf("%d then %d", a.Code, b.Code)
	}
	if len(s.rec.entries) != 0 {
		t.Fatalf("audit records for reads: %v", s.rec.entries)
	}
}

func TestOpenAPIWords(t *testing.T) {
	none(t, loadDocument(t, document).Forbidden())
	d := loadDocument(t, document)
	d.Root()["info"].(map[string]any)["description"] = "A person has this many calls per minute."
	if len(d.Forbidden()) == 0 {
		t.Error("the check finds nothing")
	}
}
