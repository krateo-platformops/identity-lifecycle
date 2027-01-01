package people

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	authorizationv1 "k8s.io/api/authorization/v1"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/people/record"
	"github.com/krateo-platformops/identity-lifecycle/internal/serve"
)

type fakeTokens map[string]serve.Identity

func (f fakeTokens) Check(bearer string, change bool) (serve.Identity, error) {
	id, ok := f[bearer]
	switch {
	case !ok:
		return serve.Identity{}, serve.ErrTokenInvalid
	case bearer == "agent":
		return id, serve.ErrNotHuman
	case bearer == "session" && change:
		return id, serve.ErrNotForUs
	}
	return id, nil
}

type trail struct {
	resultErr                 error // of the context the last result came with
	intents, results, refused []Entry
	down                      bool
}

func (a *trail) Intent(_ context.Context, e Entry) error {
	if a.down {
		return errors.New("down")
	}
	a.intents = append(a.intents, e)
	return nil
}
func (a *trail) Result(ctx context.Context, e Entry) {
	a.resultErr = ctx.Err()
	a.results = append(a.results, e)
}
func (a *trail) Refused(_ context.Context, e Entry) { a.refused = append(a.refused, e) }

type app struct {
	*world
	h      http.Handler
	audit  *trail
	s      *Service
	denied map[string]bool // verb/subresource the cluster does not allow
}

func newApp(t *testing.T) *app {
	t.Helper()
	w := newWorld(t)
	now := time.Now()
	// The class is the one the real check gives: whoever it accepts is a person.
	fresh := serve.Identity{Username: "ada", Class: serve.ClassHuman, Groups: []string{"/admins", serve.SecondFactorGroup}, AuthTime: now}
	stale := serve.Identity{Username: "ada", Class: serve.ClassHuman, Groups: []string{"/admins"}}
	bare := fresh
	bare.Groups = []string{"admins", serve.SecondFactorGroup}
	agent := fresh
	agent.Class = serve.ClassAgent
	a := &app{world: w, audit: &trail{}, denied: map[string]bool{}}
	s := &Service{
		Settings: Settings{Prefix: "/identity/v1/people", Origin: "https://portal.example.com", ACR: "gold"},
		Guard:    w.g,
		Tokens:   fakeTokens{"ada": fresh, "stale": stale, "bare": bare, "agent": agent, "session": fresh, "jo": {Username: "joexample", Class: serve.ClassHuman, Groups: fresh.Groups, AuthTime: now}},
		Allowed: func(_ context.Context, _ serve.Identity, what authorizationv1.ResourceAttributes) (bool, error) {
			return what.Group == "identity.krateo.io" && what.Resource == "people" && !a.denied[what.Verb+"/"+what.Subresource], nil
		},
		Audit: a.audit,
	}
	a.s, a.h = s, s.Handler()
	return a
}

func (a *app) call(token, method, path, body string) (int, map[string]any) {
	r := httptest.NewRequest(method, "/identity/v1/people"+path, strings.NewReader(body))
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	r.Header.Set("Origin", "https://portal.example.com")
	w := httptest.NewRecorder()
	a.h.ServeHTTP(w, r)
	out := map[string]any{}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func reason(body map[string]any) string {
	d, _ := body["details"].(map[string]any)
	c, _ := d["causes"].([]any)
	if len(c) == 0 {
		return ""
	}
	first, _ := c[0].(map[string]any)
	s, _ := first["reason"].(string)
	return s
}

// actions is the answer's buttons: name to the reason it is refused, empty when it is offered.
func actions(body map[string]any) map[string]string {
	out := map[string]string{}
	list, _ := body["actions"].([]any)
	for _, x := range list {
		m := x.(map[string]any)
		r, _ := m["reason"].(string)
		out[m["name"].(string)] = r
	}
	return out
}

const joBody = `{"username":"jo.example"}`

func TestPostGates(t *testing.T) {
	for _, c := range []struct {
		token, path, body, reason string
		status                    int
		deny                      string
	}{
		{"", "/j1/deactivate", joBody, CodeNotSignedIn, 401, ""},
		{"agent", "/j1/deactivate", joBody, CodeHumanRequired, 403, ""},
		{"session", "/j1/deactivate", joBody, CodeStepUp, 403, ""},
		{"stale", "/j1/deactivate", joBody, CodeStepUp, 403, ""},
		{"bare", "/j1/deactivate", joBody, CodeGroupNames, 403, ""},
		{"ada", "/j1/deactivate", joBody, CodeNotAdministrator, 403, "create/deactivate"},
		{"ada", "/j1/deactivate", `{"username":"jo.example","extra":1}`, CodeBadRequest, 400, ""},
		{"ada", "/j1/deactivate", `{}`, CodeBadRequest, 400, ""},
		{"ada", "/a1/deactivate", `{"username":"ada"}`, CodeOwnAccess, 403, ""},
		{"ada", "/e1/deactivate", `{"username":"sam.example"}`, CodeAccountProtected, 403, ""},
		{"ada", "/j1/reactivate", joBody, CodeNothingToBring, 409, ""},
	} {
		a := newApp(t)
		if c.deny != "" {
			a.denied[c.deny] = true
		}
		status, body := a.call(c.token, http.MethodPost, c.path, c.body)
		if status != c.status || reason(body) != c.reason {
			t.Errorf("%s %s %s: %d %q, want %d %q", c.token, c.path, c.body, status, reason(body), c.status, c.reason)
		}
		if len(a.objects(t)) != 0 || len(a.audit.intents) != 0 {
			t.Errorf("%s %s: written", c.token, c.path)
		}
	}
}

func TestPostOrigin(t *testing.T) {
	a := newApp(t)
	r := httptest.NewRequest(http.MethodPost, "/identity/v1/people/j1/deactivate", strings.NewReader(joBody))
	r.Header.Set("Authorization", "Bearer ada")
	r.Header.Set("Origin", "https://elsewhere.example.com")
	w := httptest.NewRecorder()
	a.h.ServeHTTP(w, r)
	if w.Code != 403 || !strings.Contains(w.Body.String(), CodeOrigin) || len(a.objects(t)) != 0 {
		t.Fatal(w.Code, w.Body)
	}
}

func TestPostDeactivate(t *testing.T) {
	a := newApp(t)
	status, body := a.call("ada", http.MethodPost, "/j1/deactivate", joBody)
	if status != 202 || body["state"] != "ending" || len(a.objects(t)) != 1 {
		t.Fatal(status, body)
	}
	if len(a.audit.intents) != 1 || len(a.audit.results) != 1 || a.audit.results[0].Status != 202 ||
		a.audit.results[0].RequestID != a.audit.intents[0].RequestID || a.audit.results[0].Subject.PlatformName != "joexample" {
		t.Errorf("trail %+v", a.audit)
	}
}

func TestPostWithoutAudit(t *testing.T) {
	a := newApp(t)
	a.audit.down = true
	status, body := a.call("ada", http.MethodPost, "/j1/deactivate", joBody)
	if status != 503 || reason(body) != CodeProviderDown || len(a.objects(t)) != 0 {
		t.Fatal(status, body)
	}
}

func rows(body map[string]any) map[string]map[string]any {
	out := map[string]map[string]any{}
	items, _ := body["items"].([]any)
	for _, i := range items {
		m, _ := i.(map[string]any)
		out[m["username"].(string)] = m
	}
	return out
}

func TestList(t *testing.T) {
	a := newApp(t)
	status, body := a.call("ada", http.MethodGet, "", "")
	got := rows(body)
	if status != 200 || body["complete"] != true || got["jo.example"]["state"] != "active" || got["sam.example"]["kind"] != KindProtected {
		t.Fatal(status, body)
	}
	if _, listed := got["renamed-tool"]; listed || body["blocked"] != nil {
		t.Error(body)
	}
	// Somebody who is no direct member reads, and is told why nothing can be changed.
	_, body = a.call("jo", http.MethodGet, "", "")
	if b, _ := body["blocked"].(map[string]any); b["code"] != CodeNotAdministrator || body["can"].(map[string]any)["deactivate"] != false {
		t.Error(body)
	}
	// A protected account that cannot be resolved blocks, and its name is not said.
	a = newApp(t)
	a.g.Config.ProtectedUsernames = []string{"secret.account"}
	_, body = a.call("ada", http.MethodGet, "", "")
	raw, _ := json.Marshal(body)
	if b, _ := body["blocked"].(map[string]any); b["code"] != CodeProtectionUnknown || strings.Contains(string(raw), "secret.account") {
		t.Error(string(raw))
	}
}

func TestListWithoutAccounts(t *testing.T) {
	a := newApp(t)
	a.call("ada", http.MethodPost, "/j1/deactivate", joBody)
	a.p.Fail["Search"], a.p.Fail["ByUsername"] = errors.New("down"), errors.New("down")
	status, body := a.call("ada", http.MethodGet, "", "")
	if status != 200 || body["complete"] != false || rows(body)["jo.example"]["state"] != "unknown" {
		t.Fatal(status, body)
	}
}

func TestDetail(t *testing.T) {
	a := newApp(t)
	status, body := a.call("ada", http.MethodGet, "/j1", "")
	if got := actions(body); status != 200 || body["account"] != "enabled" || got["deactivate"] != "" || got["reactivate"] != CodeNothingToBring {
		t.Fatal(status, body)
	}
	_, body = a.call("ada", http.MethodGet, "/a1", "")
	if actions(body)["deactivate"] != CodeOwnAccess {
		t.Error(body)
	}
	if status, body = a.call("ada", http.MethodGet, "/nobody", ""); status != 404 || reason(body) != CodePersonNotFound {
		t.Error(status, body)
	}
	a.call("ada", http.MethodPost, "/j1/deactivate", joBody)
	_, body = a.call("ada", http.MethodGet, "/j1", "")
	// Bringing back is offered while access is ending, and says what does not come back.
	got := actions(body)
	if reason, offered := got["reactivate"]; !offered || reason != "" || body["lifecycle"] == nil || body["pollAfterSeconds"] == nil {
		t.Error(body)
	}
	if raw, _ := json.Marshal(body["actions"]); !strings.Contains(string(raw), "stays removed") {
		t.Errorf("no word of what stays removed: %s", raw)
	}
	// A page translates the message by its fixed key; only the allowed action has one.
	if raw, _ := json.Marshal(body["actions"]); strings.Count(string(raw), `"messageCode":"removed_stays_removed"`) != 1 {
		t.Errorf("no fixed key for the message: %s", raw)
	}
	if _, has := actions(body)["deactivate"]; has {
		t.Error("an action that would change nothing is offered", body)
	}
}

// Asked for what the record already says, while the account says otherwise: nothing is written, and the answer carries
// what is true, so that nobody takes it for done.
func TestAlreadyAsAskedCarriesTheState(t *testing.T) {
	a := newApp(t)
	old := finished("jo.example")
	if err := a.client.Create(context.Background(), old); err != nil {
		t.Fatal(err)
	}
	status, body := a.call("ada", http.MethodPost, "/j1/deactivate",
		`{"username":"jo.example","uid":"`+string(old.UID)+`","generation":`+strconv.FormatInt(old.Generation, 10)+`}`)
	change, _ := body["change"].(map[string]any)
	if status != 200 || body["state"] != "needs_a_person" || change["code"] != "AccountEnabledElsewhere" || len(a.audit.intents) != 0 {
		t.Fatal(status, body)
	}
}

func TestAlreadyBackWithASwitchedOffAccount(t *testing.T) {
	a := newApp(t)
	o := object("back", "jo.example", userlifecyclev1alpha1.StateActive)
	if err := a.client.Create(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	a.p.Accounts[2].Enabled = false
	status, body := a.call("ada", http.MethodPost, "/j1/reactivate",
		`{"username":"jo.example","uid":"`+string(o.UID)+`","generation":`+strconv.FormatInt(o.Generation, 10)+`}`)
	if status != 200 || body["state"] != "blocked_elsewhere" {
		t.Fatal(status, body)
	}
}

// hanging is a store whose write never answers.
type hanging struct{ record.Store }

func (hanging) Create(ctx context.Context, _, _ string) (record.Record, error) {
	<-ctx.Done()
	return record.Record{}, ctx.Err()
}

// A write that runs out of time still gets its result recorded.
func TestResultAfterATimeout(t *testing.T) {
	a := newApp(t)
	a.g.Records = hanging{a.g.Records}
	a.s.ChangeTimeout = 200 * time.Millisecond
	status, body := a.call("ada", http.MethodPost, "/j1/deactivate", joBody)
	if status != 503 || reason(body) != "OutcomeUnknown" {
		t.Fatal(status, body)
	}
	if len(a.audit.results) != 1 || a.audit.results[0].Code != CodeOutcomeUnknown || a.audit.resultErr != nil {
		t.Fatal(a.audit.results, a.audit.resultErr)
	}
}

// Every answer is JSON that nothing keeps: the list holds names.
func TestAnswersAreNotStored(t *testing.T) {
	a := newApp(t)
	for _, c := range []struct{ token, method, path, body string }{
		{"ada", http.MethodGet, "", ""},
		{"ada", http.MethodGet, "/j1", ""},
		{"", http.MethodGet, "", ""},
		{"stale", http.MethodPost, "/j1/deactivate", joBody},
		{"ada", http.MethodPost, "/j1/deactivate", joBody},
	} {
		r := httptest.NewRequest(c.method, "/identity/v1/people"+c.path, strings.NewReader(c.body))
		if c.token != "" {
			r.Header.Set("Authorization", "Bearer "+c.token)
		}
		r.Header.Set("Origin", "https://portal.example.com")
		w := httptest.NewRecorder()
		a.h.ServeHTTP(w, r)
		if ct, cc := w.Header().Get("Content-Type"), w.Header().Get("Cache-Control"); !strings.HasPrefix(ct, "application/json") || cc != "no-store" {
			t.Errorf("%s %q as %q, %d: %q %q", c.method, c.path, c.token, w.Code, ct, cc)
		}
	}
}

// The page's buttons and what a change does with a switched-off account say the same.
func TestButtonsOfASwitchedOffAccount(t *testing.T) {
	a := newApp(t)
	a.p.Accounts[2].Enabled = false
	_, body := a.call("ada", http.MethodGet, "/j1", "")
	got := actions(body)
	if body["state"] != "blocked_elsewhere" || got["deactivate"] != "" || got["reactivate"] != CodeNothingToBring {
		t.Fatal(body)
	}
	if status, body := a.call("ada", http.MethodPost, "/j1/reactivate", joBody); status != 409 || reason(body) != CodeNothingToBring {
		t.Fatal(status, body)
	}
}
