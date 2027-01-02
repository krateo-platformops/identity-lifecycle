package people

import (
	"bytes"
	"context"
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
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/openapi/openapitest"
	"github.com/krateo-platformops/identity-lifecycle/internal/people/record"
	"github.com/krateo-platformops/identity-lifecycle/internal/serve"
)

// served is the document as the service writes it under p.
func served(t *testing.T, p, version string, deletion bool) []byte {
	t.Helper()
	raw, err := documentAt(p, version, deletion)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func loadDocument(t *testing.T, raw []byte) *openapitest.Doc {
	t.Helper()
	d, err := openapitest.Load(raw)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func none(t *testing.T, differences []string) {
	t.Helper()
	for _, d := range differences {
		t.Error(d)
	}
}

// recorder takes the service's routes in the mux's place.
type recorder struct{ routes []string }

func (r *recorder) HandleFunc(pattern string, _ func(http.ResponseWriter, *http.Request)) {
	r.routes = append(r.routes, pattern)
}

func routesUnder(t *testing.T, prefix string, deletion bool) []string {
	s := newApp(t).s
	s.Settings.AccountDeletion = deletion
	r := &recorder{}
	s.register(r, prefix)
	sort.Strings(r.routes)
	return r.routes
}

func TestOpenAPIRoutes(t *testing.T) {
	// The file is written with the default prefix; what is served carries the configured one, and only what is routed.
	for _, prefix := range []string{documentPrefix, "/other/place/people"} {
		for _, deletion := range []bool{true, false} {
			routes := routesUnder(t, prefix, deletion)
			d := loadDocument(t, served(t, prefix, "1.0.0", deletion))
			none(t, d.CompareRoutes(routes))

			// Controls: each way of differing is found.
			if got := d.CompareRoutes(nil); len(got) == 0 {
				t.Error("an empty list of routes passed")
			}
			if got := d.CompareRoutes(append(slices.Clone(routes), "PUT "+prefix+"/{id}")); len(got) != 1 {
				t.Errorf("a route without an entry: %v", got)
			}
			changed := loadDocument(t, served(t, prefix, "1.0.0", deletion))
			delete(changed.Paths(), prefix+"/{id}/deactivate")
			if got := changed.CompareRoutes(routes); len(got) != 1 {
				t.Errorf("a removed entry: %v", got)
			}
			changed = loadDocument(t, served(t, prefix, "1.0.0", deletion))
			changed.Paths()[prefix+"/{id}/more"] = map[string]any{"get": map[string]any{}}
			if got := changed.CompareRoutes(routes); len(got) != 1 {
				t.Errorf("an entry without a route: %v", got)
			}
		}
	}
	s := newApp(t).s
	s.Settings.Prefix = ""
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, documentPrefix+OpenAPIName, nil))
	if w.Code != http.StatusNotFound {
		t.Errorf("without a prefix nothing is routed, got %d", w.Code)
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
	source, err := os.ReadFile("service.go")
	if err != nil {
		t.Fatal(err)
	}
	read := map[string]bool{}
	for _, m := range regexp.MustCompile(`\bq\.Get\("([A-Za-z]+)"`).FindAllStringSubmatch(string(source), -1) {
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
		"PeopleList":    {Type: page{}},
		"PersonRow":     {Type: row{}},
		"Can":           {Type: page{}.Can},
		"Missing":       {Type: missing{}},
		"Blocked":       {Type: blocked{}},
		"Person":        {Type: person{}},
		"Lifecycle":     {Type: lifecycle{}},
		"Action":        {Type: action{}},
		"Change":        {Type: record.Change{}},
		"Left":          {Type: userlifecyclev1alpha1.Left{}},
		"Deletion":      {Type: record.Deletion{}},
		"ChangeRequest": {Type: changeRequest{}, Request: true},
		"Status":        {Type: serve.Status{}},
		"StatusDetails": {Type: serve.StatusDetails{}},
		"Cause":         {Type: serve.Cause{}},
	}
}

// codes are the codes the service answers with, each with its status. not_configured is declared and never answered.
func codes() map[string]int {
	out := map[string]int{}
	for c := range sentences {
		out[c] = (&Refusal{Code: c}).Status()
	}
	for c, s := range statuses {
		out[c] = s
	}
	for c, s := range gateStatuses {
		out[c] = s
	}
	delete(out, CodeNotConfigured)
	return out
}

func enums() map[string][]string {
	var answered, reasons []string
	for _, s := range codes() {
		answered = append(answered, strconv.Itoa(s))
		reasons = append(reasons, statusReasons[s])
	}
	var accounts []string
	for _, w := range accountWords {
		accounts = append(accounts, w)
	}
	kinds := []string{KindPerson, KindProtected, KindServiceAccount}
	return map[string][]string{
		"PersonRow.state":               record.States(),
		"PersonRow.kind":                kinds,
		"Missing.what":                  {"records", "accounts"},
		"Person.state":                  record.States(),
		"Person.kind":                   kinds,
		"Person.account":                accounts,
		"Person.signIn":                 {signInPossible, signInNone, signInUnknown},
		"Person.platformUsernameHolder": {nameOfPerson, nameOfAnother, nameOfNobody, nameUnknown},
		"Action.name":                   {record.ActionDeactivate, record.ActionReactivate, record.ActionRequestDeletion, record.ActionWithdrawDeletion},
		"Action.messageCode":            {codeReturnKeeps, codeRequestEnds, codeWithdrawKeeps},
		"Change.action":                 {record.ActionDeactivate, record.ActionReactivate},
		"Deletion.state":                record.DeletionStates(),
		"Left.reason":                   {userlifecyclev1alpha1.LeftShared, userlifecyclev1alpha1.LeftNotDeleted},
		"Status.kind":                   {"Status"},
		"Status.apiVersion":             {"v1"},
		"Status.status":                 {"Failure"},
		"Status.code":                   answered,
		"Status.reason":                 reasons,
		"StatusDetails.kind":            {resourcePeople},
	}
}

// wrongCodes are the codes of the document's descriptions that the service does not answer with that status, and the codes it
// has that no description names.
func wrongCodes(d *openapitest.Doc, have map[string]int) []string {
	var out []string
	named := map[string]bool{}
	word := regexp.MustCompile(`\b[a-z]+(?:_[a-z]+)+\b`)
	for _, r := range d.Responses() {
		f := strings.Fields(r)
		description := d.Operation(f[0], f[1])["responses"].(map[string]any)[f[2]].(map[string]any)["description"].(string)
		for _, code := range word.FindAllString(description, -1) {
			named[code] = true
			if strconv.Itoa(have[code]) != f[2] {
				out = append(out, r+" names "+code+", which is not a "+f[2])
			}
		}
	}
	for code := range have {
		// too_many_requests is said only as "Try again later".
		if !named[code] && code != CodeTooMany {
			out = append(out, "a code no response names: "+code)
		}
	}
	sort.Strings(out)
	return out
}

func TestOpenAPITypes(t *testing.T) {
	d := loadDocument(t, document)
	none(t, d.CompareTypes(bindings()))
	none(t, d.CompareEnums(enums()))
	none(t, wrongCodes(d, codes()))

	// Controls.
	changed := loadDocument(t, document)
	p := changed.Schemas()["Person"].(map[string]any)["properties"].(map[string]any)
	delete(p, "username")
	if len(changed.CompareTypes(bindings())) == 0 {
		t.Error("a missing field: no difference found")
	}
	changed = loadDocument(t, document)
	changed.Schemas()["PeopleList"].(map[string]any)["required"] = []any{"items", "next", "complete", "missing", "can"}
	if len(changed.CompareTypes(bindings())) == 0 {
		t.Error("a changed required list: no difference found")
	}
	changed = loadDocument(t, document)
	delete(changed.Schemas()["Change"].(map[string]any)["properties"].(map[string]any)["askedAt"].(map[string]any), "format")
	if len(changed.CompareTypes(bindings())) != 1 {
		t.Error("a time that is no time: no difference found")
	}
	have := codes()
	have[CodeLastAdministrator] = http.StatusForbidden
	if len(wrongCodes(d, have)) == 0 {
		t.Error("a code with another status: no difference found")
	}
	have = codes()
	have["a_new_code"] = http.StatusConflict
	if len(wrongCodes(d, have)) != 1 {
		t.Error("a code the document does not name: no difference found")
	}
}

// downTokens cannot check any token.
type downTokens struct{}

func (downTokens) Check(string, bool) (serve.Identity, error) {
	return serve.Identity{}, serve.ErrKeysUnavailable
}

type operation struct {
	method, template, path, token, body string
}

func operations() map[string]operation {
	m := map[string]operation{
		"list":     {"GET", "", "", "ada", ""},
		"get":      {"GET", "/{id}", "/j1", "ada", ""},
		"document": {"GET", OpenAPIName, OpenAPIName, "ada", ""},
	}
	for _, a := range []string{"deactivate", "reactivate", "request-deletion", "withdraw-deletion"} {
		m[a] = operation{"POST", "/{id}/" + a, "/j1/" + a, "ada", joBody}
	}
	for name, o := range m {
		o.template = documentPrefix + o.template
		m[name] = o
	}
	return m
}

// disabled is the application with a person whose access has ended, as the object says.
func disabled(t *testing.T, o *userlifecyclev1alpha1.UserLifecycle) *app {
	a := deletionApp(t, o)
	a.p.Accounts[2].Enabled = false
	return a
}

func (a *app) send(o operation) *httptest.ResponseRecorder {
	r := httptest.NewRequest(o.method, documentPrefix+strings.TrimPrefix(o.path, documentPrefix), strings.NewReader(o.body))
	if o.token != "" {
		r.Header.Set("Authorization", "Bearer "+o.token)
	}
	r.Header.Set("Origin", "https://portal.example.com")
	w := httptest.NewRecorder()
	a.h.ServeHTTP(w, r)
	return w
}

// Every documented answer is one the service gives, fits its schema, and carries a code its description names.
func TestOpenAPIAnswers(t *testing.T) {
	d := loadDocument(t, document)
	seen := map[string]bool{}
	check := func(a *app, o operation, want int) map[string]any {
		t.Helper()
		w := a.send(o)
		if w.Code != want {
			t.Errorf("%s %s: %d, want %d: %s", o.method, o.path, w.Code, want, w.Body)
			return nil
		}
		if err := d.CheckAnswer(o.method, o.template, w.Code, w.Header().Get("Content-Type"), w.Body.Bytes()); err != nil {
			t.Error(err)
			return nil
		}
		key := o.method + " " + o.template + " " + strconv.Itoa(w.Code)
		seen[key] = true
		body := map[string]any{}
		_ = json.Unmarshal(w.Body.Bytes(), &body)
		if w.Code < 400 || w.Code == http.StatusTooManyRequests {
			return body
		}
		code := reason(body)
		if code == "OutcomeUnknown" {
			code = CodeOutcomeUnknown
		}
		description := d.Operation(o.method, o.template)["responses"].(map[string]any)[strconv.Itoa(w.Code)].(map[string]any)["description"].(string)
		if !regexp.MustCompile(`\b` + regexp.QuoteMeta(code) + `\b`).MatchString(description) {
			t.Errorf("%s: the code %q is not named in %q", key, code, description)
		}
		return body
	}

	// What every operation can answer.
	for name, o := range operations() {
		change := o.method == http.MethodPost
		x := o
		x.token = ""
		check(deletionApp(t), x, 401)

		a := deletionApp(t)
		if change {
			a.denied["create/"+rightOf(name)] = true
		} else {
			a.denied["list/"], a.denied["get/"] = true, true
		}
		check(a, o, 403)

		a = deletionApp(t)
		a.s.Tokens = downTokens{}
		check(a, o, 503)

		a = deletionApp(t)
		a.s.reads, a.s.writes, a.s.docs = serve.NewLimiter(1, time.Now), serve.NewLimiter(1, time.Now), serve.NewLimiter(1, time.Now)
		a.h = a.s.Handler() // the routes hold the limiters
		a.send(o)
		check(a, o, 429)

		if change {
			// All three are named for 403, so the code each one gets is compared too.
			for token, code := range map[string]string{"agent": CodeHumanRequired, "bare": CodeGroupNames, "stale": CodeStepUp} {
				x = o
				x.token = token
				if got := check(deletionApp(t), x, 403); got != nil && reason(got) != code {
					t.Errorf("token %s: the code %q, want %q", token, reason(got), code)
				}
			}
			x = o
			x.body = `{}`
			check(deletionApp(t), x, 400)
			x.body, x.path = `{"username":"nobody"}`, "/nobody/"+name
			check(deletionApp(t), x, 404)
			x = o
			x.body = shownBody // there is no record, so what was shown is not there any more
			check(deletionApp(t), x, 409)
		}
	}
	ops := operations()
	with := func(name string, change func(*operation)) operation {
		o := ops[name]
		if change != nil {
			change(&o)
		}
		return o
	}
	body := func(b string) func(*operation) { return func(o *operation) { o.body = b } }

	// What goes well, and what does not have to be changed.
	check(deletionApp(t), ops["document"], 200)
	check(deletionApp(t), ops["deactivate"], 202)
	check(deletionApp(t, finished("jo.example")), with("deactivate", body(shownBody)), 200)
	check(disabled(t, finished("jo.example")), with("reactivate", body(shownBody)), 202)
	check(deletionApp(t, object("x", "jo.example", userlifecyclev1alpha1.StateActive)), with("reactivate", body(shownBody)), 200)
	check(deletionApp(t), ops["request-deletion"], 202)
	check(disabled(t, requested(nil)), with("request-deletion", body(shownBody)), 200)
	check(disabled(t, requested(nil)), with("withdraw-deletion", body(shownBody)), 202)
	check(deletionApp(t), ops["withdraw-deletion"], 200)

	// The other answers of a change.
	a := deletionApp(t)
	a.audit.down = true
	check(a, ops["deactivate"], 503)
	a = deletionApp(t)
	a.p.Fail["Members"] = errors.New("broken")
	check(a, ops["deactivate"], 503)
	a = deletionApp(t)
	a.g.Records = refusingWrites{a.g.Records}
	check(a, ops["request-deletion"], 503)
	a = deletionApp(t)
	a.g.Records = hanging{a.g.Records}
	a.s.ChangeTimeout = 200 * time.Millisecond
	check(a, ops["deactivate"], 503)
	check(deletionApp(t), with("deactivate", func(o *operation) { o.path, o.body = "/a1/deactivate", `{"username":"ada"}` }), 403)

	// The readings, with everything they can hold.
	check(deletionApp(t), with("list", func(o *operation) { o.path = "?limit=0" }), 400)
	check(deletionApp(t), with("get", func(o *operation) { o.path = "/nobody" }), 404)
	due := metav1.NewTime(time.Now().Add(time.Hour))
	full := requested(&userlifecyclev1alpha1.AccountDeletionStatus{State: userlifecyclev1alpha1.AccountDeletionWaiting, DueAt: &due})
	full.Status.AccessEndsBy = &due
	full.Status.Left = []userlifecyclev1alpha1.Left{{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "RoleBinding", Namespace: "a", Name: "b", Reason: userlifecyclev1alpha1.LeftShared}}
	left := 1
	full.Status.LeftTotal = &left
	a = disabled(t, full)
	if got := check(a, ops["get"], 200); got != nil && (got["change"] == nil || got["accountDeletion"] == nil || got["lifecycle"] == nil) {
		t.Errorf("the person is not the full one: %v", got)
	}
	check(a, ops["list"], 200)
	check(a, with("list", func(o *operation) { o.path = "?state=deactivated" }), 200)
	// A page with a next one, asked for by somebody who can change nothing.
	if got := check(deletionApp(t), with("list", func(o *operation) { o.path, o.token = "?limit=1", "jo" }), 200); got != nil && (got["next"] == nil || got["blocked"] == nil) {
		t.Errorf("no next and no blocked: %v", got)
	}
	a = deletionApp(t)
	a.call("ada", http.MethodPost, "/j1/deactivate", joBody)
	a.p.Fail["Search"], a.p.Fail["ByUsername"] = errors.New("down"), errors.New("down")
	if got := check(a, ops["list"], 200); got != nil && got["complete"] != false {
		t.Errorf("nothing is missing: %v", got)
	}
	a = deletionApp(t)
	a.g.Records = unreadable{a.g.Records}
	check(a, with("list", func(o *operation) { o.path = "?state=deactivated" }), 503)
	check(a, ops["get"], 200)

	for _, r := range d.Responses() {
		if !seen[r] {
			t.Error("documented, and no answer of the service was checked: " + r)
		}
	}
}

// lostAfterWrite is a store after whose write the account cannot be read any more.
type lostAfterWrite struct {
	record.Store
	lose func()
}

func (s lostAfterWrite) Create(ctx context.Context, username, by string) (record.Record, error) {
	out, err := s.Store.Create(ctx, username, by)
	s.lose()
	return out, err
}

// The change is made and the person cannot be read back: the answer still says what kind of account it is.
func TestTheKindOfAPersonWhoCannotBeReadBack(t *testing.T) {
	a := newApp(t)
	a.g.Records = lostAfterWrite{a.g.Records, func() { a.p.Fail["Account"] = errors.New("down") }}
	status, body := a.call("ada", http.MethodPost, "/j1/deactivate", joBody)
	if status != 202 || body["account"] != "unknown" || body["kind"] != KindPerson {
		t.Fatal(status, body)
	}
}

// Which fields of a request are required is asked of the handler.
func TestOpenAPIRequired(t *testing.T) {
	d := loadDocument(t, document)
	var required []string
	for _, r := range d.Schemas()["ChangeRequest"].(map[string]any)["required"].([]any) {
		required = append(required, r.(string))
	}
	if err := d.Check("ChangeRequest", []byte(shownBody), false); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"username", "uid", "generation"} {
		b := map[string]any{}
		if err := json.Unmarshal([]byte(shownBody), &b); err != nil {
			t.Fatal(err)
		}
		delete(b, field)
		raw, _ := json.Marshal(b)
		a := deletionApp(t)
		w := a.send(operation{method: http.MethodPost, path: "/j1/deactivate", token: "ada", body: string(raw)})
		// A body without uid or generation is read; that the person changed meanwhile is another answer.
		if bad := w.Code == http.StatusBadRequest; bad != slices.Contains(required, field) {
			t.Errorf("without %s: %d %s", field, w.Code, w.Body)
		}
	}
}

func TestOpenAPIServed(t *testing.T) {
	a := newApp(t)
	a.s.Version, a.s.Settings.AccountDeletion = "9.8.7", true
	a.h = a.s.Handler()
	o := operations()["document"]
	w := a.send(o)
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/json" || w.Header().Get("Cache-Control") != "private, max-age=300" ||
		w.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("%d %v", w.Code, w.Header())
	}
	want := bytes.Replace(document, []byte(`"0.0.0-unreleased"`), []byte(`"9.8.7"`), 1)
	if !bytes.Equal(w.Body.Bytes(), want) {
		t.Fatal("with the default prefix and the deletion, the file with the program's version")
	}
	for _, deletion := range []bool{true, false} {
		if bytes.Contains(served(t, "/x/y", "1", deletion), []byte(documentPrefix)) {
			t.Fatal("the default prefix is left in the document of another one")
		}
	}
	if !bytes.Contains(document, []byte(documentPrefix+requestDeletionPath)) || bytes.Contains(served(t, documentPrefix, "1", false), []byte(requestDeletionPath)) {
		t.Fatal("the request for deletion is in the document only where it is offered")
	}
	// Reading the document takes nothing from a person's reads, and leaves no audit record.
	a = newApp(t)
	a.s.reads, a.s.docs = serve.NewLimiter(1, time.Now), serve.NewLimiter(1, time.Now)
	a.h = a.s.Handler() // the routes hold the limiters
	if x, y := a.send(o), a.send(operations()["list"]); x.Code != 200 || y.Code != 200 {
		t.Fatalf("%d then %d", x.Code, y.Code)
	}
	if len(a.audit.intents)+len(a.audit.results)+len(a.audit.refused) != 0 {
		t.Fatalf("audit records for reads: %+v", a.audit)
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
