package groups

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/plumbing/jwtutil"
)

func body(t *testing.T, w resp) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil {
		t.Fatalf("not JSON (%d): %s", w.Code, w.Body.String())
	}
	return m
}

// refused asserts a refusal: the status, the code at the start of the message and the Status shape.
func refused(t *testing.T, w resp, status int, code string) map[string]any {
	t.Helper()
	if w.Code != status {
		t.Fatalf("status %d, want %d: %s", w.Code, status, w.Body.String())
	}
	m := body(t, w)
	if m["kind"] != "Status" || m["apiVersion"] != "v1" || m["status"] != "Failure" || int(m["code"].(float64)) != status {
		t.Fatalf("not a Status: %v", m)
	}
	msg, _ := m["message"].(string)
	if code != CodeSecondFactor && !strings.HasPrefix(msg, code+": ") {
		t.Fatalf("message %q does not start with %q", msg, code)
	}
	d := m["details"].(map[string]any)
	if d["kind"] != "groups" {
		t.Fatalf("details.kind %v", d["kind"])
	}
	return m
}

func causesOf(m map[string]any) []map[string]any {
	var out []map[string]any
	if cs, ok := m["details"].(map[string]any)["causes"].([]any); ok {
		for _, c := range cs {
			out = append(out, c.(map[string]any))
		}
	}
	return out
}

// ---- tokens ----

func TestTokens(t *testing.T) {
	iss := newIssuer(t)
	other := newIssuer(t)
	c := iss.checker()
	now := time.Now()
	cases := []struct {
		name   string
		token  string
		change bool
		err    error
	}{
		{"session token reads", iss.token(t, jwtutil.CreateTokenOptions{Username: "alice"}), false, nil},
		{"our audience reads", iss.token(t, jwtutil.CreateTokenOptions{Username: "alice", Audience: []string{"krateo-groups"}}), false, nil},
		{"our audience changes", iss.token(t, jwtutil.CreateTokenOptions{Username: "alice", Audience: []string{"krateo-groups"}}), true, nil},
		{"session token cannot change", iss.token(t, jwtutil.CreateTokenOptions{Username: "alice"}), true, ErrTokenInvalid},
		{"another audience cannot read", iss.token(t, jwtutil.CreateTokenOptions{Username: "alice", Audience: []string{"other-service"}}), false, ErrTokenInvalid},
		{"another audience cannot change", iss.token(t, jwtutil.CreateTokenOptions{Username: "alice", Audience: []string{"other-service"}}), true, ErrTokenInvalid},
		{"act claim refused", iss.token(t, jwtutil.CreateTokenOptions{Username: "alice", Audience: []string{"krateo-groups"}, Act: &jwtutil.Actor{Sub: "agent-1", Principal: jwtutil.PrincipalAgent}}), true, ErrTokenInvalid},
		{"act claim refused for reading", iss.token(t, jwtutil.CreateTokenOptions{Username: "alice", Act: &jwtutil.Actor{Sub: "agent-1", Principal: jwtutil.PrincipalAgent}}), false, ErrTokenInvalid},
		{"agent principal refused", iss.token(t, jwtutil.CreateTokenOptions{Username: "alice", Principal: jwtutil.PrincipalAgent}), false, ErrTokenInvalid},
		{"controller principal refused", iss.token(t, jwtutil.CreateTokenOptions{Username: "alice", Principal: jwtutil.PrincipalController}), false, ErrTokenInvalid},
		{"signed by another key", other.token(t, jwtutil.CreateTokenOptions{Username: "alice"}), false, ErrTokenInvalid},
		{"garbage", "not.a.token", false, ErrTokenInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := c.Check(tc.token, tc.change)
			if !errors.Is(err, tc.err) && !(tc.err == nil && err == nil) {
				t.Fatalf("got %v, want %v", err, tc.err)
			}
		})
	}
	t.Run("an old second factor is a valid token, the freshness is checked apart", func(t *testing.T) {
		tok := iss.token(t, jwtutil.CreateTokenOptions{Username: "alice", Groups: []string{"krateo:loa:2"}, Audience: []string{"krateo-groups"}, AuthTime: now.Add(-time.Hour), Duration: time.Hour})
		id, err := c.Check(tok, true)
		if err != nil {
			t.Fatal(err)
		}
		if freshSecondFactor(id, now) {
			t.Fatal("an auth_time an hour old counts as fresh")
		}
	})
	t.Run("the issuer must be ours", func(t *testing.T) {
		c2 := c
		c2.Issuer = "someone-else"
		if _, err := c2.Check(iss.token(t, jwtutil.CreateTokenOptions{Username: "alice"}), false); !errors.Is(err, ErrTokenInvalid) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("an unknown kid is a refusal, not an outage", func(t *testing.T) {
		c2 := c
		c2.Keys = failingKeys{err: jwtutil.ErrKeyNotPublished}
		if _, err := c2.Check(iss.token(t, jwtutil.CreateTokenOptions{Username: "alice"}), false); !errors.Is(err, ErrTokenInvalid) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("unreachable keys are an outage, not a refusal", func(t *testing.T) {
		c2 := c
		c2.Keys = failingKeys{err: fmt.Errorf("fetch: %w", jwtutil.ErrKeyUnavailable)}
		if _, err := c2.Check(iss.token(t, jwtutil.CreateTokenOptions{Username: "alice"}), false); !errors.Is(err, ErrKeysUnavailable) {
			t.Fatalf("got %v", err)
		}
	})
}

type failingKeys struct{ err error }

func (f failingKeys) PublicKey(string) (*rsaPublicKey, error) { return nil, f.err }

func TestFreshSecondFactor(t *testing.T) {
	now := time.Now()
	id := func(g string, age time.Duration) Identity {
		return Identity{Username: "alice", Groups: []string{g}, AuthTime: now.Add(-age)}
	}
	for name, tc := range map[string]struct {
		id   Identity
		want bool
	}{
		"fresh":                   {id("krateo:loa:2", time.Minute), true},
		"edge, inside the skew":   {id("krateo:loa:2", MaxAuthAge+Skew/2), true},
		"older than five minutes": {id("krateo:loa:2", MaxAuthAge+time.Minute), false},
		"from the future":         {id("krateo:loa:2", -time.Hour), false},
		"no group":                {id("x", time.Minute), false},
		"no auth_time":            {Identity{Username: "alice", Groups: []string{"krateo:loa:2"}}, false},
	} {
		if got := freshSecondFactor(tc.id, now); got != tc.want {
			t.Errorf("%s: got %v", name, got)
		}
	}
}

// ---- who may call ----

func TestRefusal_not_signed_in(t *testing.T) {
	r := newRig(t)
	for name, w := range map[string]resp{
		"no token":                    r.do("GET", "", "", "", ""),
		"garbage":                     r.do("GET", "", "", "nope", ""),
		"read, wrong audience":        r.do("GET", "", "", r.iss.token(t, jwtutil.CreateTokenOptions{Username: "alice", Audience: []string{"other"}, Principal: jwtutil.PrincipalHuman}), ""),
		"change with a session token": r.do("POST", "", `{"name":"x"}`, r.session(), testOrigin),
		"change, no token":            r.do("POST", "", `{"name":"x"}`, "", testOrigin),
	} {
		t.Run(name, func(t *testing.T) { refused(t, w, 401, CodeNotSignedIn) })
	}
}

// A person's token that was not made for this service is recorded with the person and the reason step_up_required, on a
// read (group.read) as on a change.
func TestRefusal_audience_mismatch_is_recorded(t *testing.T) {
	r := newRig(t)
	tok := r.iss.token(t, jwtutil.CreateTokenOptions{Username: "alice", Audience: []string{"other"}, Groups: []string{"/example-admins"}})
	for i, c := range []struct{ method, body, origin, action string }{
		{"GET", "", "", ActionRead},
		{"POST", `{"name":"x"}`, testOrigin, ActionCreate},
	} {
		refused(t, r.do(c.method, "", c.body, tok, c.origin), 401, CodeNotSignedIn)
		if len(r.rec.entries) != i+1 {
			t.Fatalf("records: %+v", r.rec.entries)
		}
		e := r.rec.entries[i]
		if e.Action != c.action || e.Phase != PhaseRefused || e.Actor.Username != "alice" || e.Reason != ReasonStepUpRequired {
			t.Fatalf("record: %+v", e)
		}
	}
}

// Refused reads are recorded at most refusedReadRecords times per person in an hour; the next hour they are recorded again.
// Refused changes are not bounded by it.
func TestRefusedReadRecordsAreBounded(t *testing.T) {
	r := newRig(t)
	r.auth.all = true
	for i := 0; i < refusedReadRecords+3; i++ {
		refused(t, r.get(""), 403, CodeNotAdministrator)
	}
	if len(r.rec.entries) != refusedReadRecords {
		t.Fatalf("%d records, want %d", len(r.rec.entries), refusedReadRecords)
	}
	refused(t, r.change("POST", "", `{"name":"x"}`), 403, CodeNotAdministrator)
	if len(r.rec.entries) != refusedReadRecords+1 {
		t.Fatalf("a refused change was not recorded: %d records", len(r.rec.entries))
	}
	r.now = r.now.Add(time.Hour)
	refused(t, r.get(""), 403, CodeNotAdministrator)
	if len(r.rec.entries) != refusedReadRecords+2 {
		t.Fatalf("not recorded again after an hour: %d records", len(r.rec.entries))
	}
}

// A read that fails for another reason than a refusal of access leaves no record.
func TestReadsThatAreNotRefusalsOfAccessLeaveNoRecord(t *testing.T) {
	r := newRig(t)
	refused(t, r.get("?limit=0"), 400, CodeBadRequest)
	refused(t, r.get("/nobody"), 404, CodeNotFound)
	refused(t, r.do("GET", "", "", "", ""), 401, CodeNotSignedIn)
	refused(t, r.do("GET", "", "", "nope", ""), 401, CodeNotSignedIn)
	r.auth.err = errors.New("apiserver down")
	refused(t, r.get(""), 503, CodeUnavailable)
	if len(r.rec.entries) != 0 {
		t.Fatalf("records: %+v", r.rec.entries)
	}
}

func TestRefusal_provider_unavailable_keys(t *testing.T) {
	r := newRig(t)
	c := r.iss.checker()
	c.Keys = failingKeys{err: fmt.Errorf("fetch: %w", jwtutil.ErrKeyUnavailable)}
	r.svc.Tokens = c
	w := r.do("GET", "", "", r.session(), "")
	refused(t, w, 503, CodeUnavailable)
	if w.Header().Get("Retry-After") == "" {
		t.Fatal("no Retry-After")
	}
}

func TestRefusal_wrong_origin(t *testing.T) {
	r := newRig(t)
	for name, origin := range map[string]string{"none": "", "other": "https://evil.example.com", "prefix": testOrigin + ".evil.example.com", "http": "http://portal.example.com"} {
		t.Run(name, func(t *testing.T) {
			refused(t, r.do("POST", "", `{"name":"x"}`, r.exchange(), origin), 403, CodeWrongOrigin)
		})
	}
	if len(r.prov.groups) != 0 {
		t.Fatal("a refused change changed something")
	}
}

func TestRefusal_not_an_administrator(t *testing.T) {
	t.Run("read", func(t *testing.T) {
		r := newRig(t)
		r.auth.all = true
		refused(t, r.get(""), 403, CodeNotAdministrator)
	})
	t.Run("each change right is needed", func(t *testing.T) {
		g := newRig(t).prov.add("/x")
		_ = g
		for _, tc := range []struct {
			right        Right
			method, path string
			body         string
		}{
			{RightCreateGroup, "POST", "", `{"name":"a"}`},
			{RightUpdateGroup, "PATCH", "/g1", `{"description":"d"}`},
			{RightDeleteGroup, "DELETE", "/g1?people=0", ""},
			{RightAddPerson, "POST", "/g1/people", `{"username":"bob"}`},
			{RightRemovePerson, "DELETE", "/g1/people/u1", ""},
		} {
			r := newRig(t)
			r.prov.add("/x")
			r.auth.deny[tc.right] = true
			refused(t, r.change(tc.method, tc.path, tc.body), 403, CodeNotAdministrator)
		}
	})
	t.Run("the rights check is asked with the token's username and groups", func(t *testing.T) {
		r := newRig(t)
		r.get("")
		if len(r.auth.asks) == 0 || r.auth.asks[0].Username != "alice" || r.auth.asks[0].Groups[0] != "/example-admins" {
			t.Fatalf("%+v", r.auth.asks)
		}
	})
	t.Run("an unanswered rights check is an outage, not a refusal of the rights", func(t *testing.T) {
		r := newRig(t)
		r.auth.err = errors.New("apiserver down")
		refused(t, r.get(""), 503, CodeUnavailable)
	})
}

func TestRefusal_second_factor_needed(t *testing.T) {
	r := newRig(t)
	r.prov.add("/x")
	mk := func(o jwtutil.CreateTokenOptions) string {
		o.Username, o.Audience, o.Duration = "alice", []string{"krateo-groups"}, 5*time.Minute
		return r.iss.token(t, o)
	}
	for name, tok := range map[string]string{
		"no second-factor group":   mk(jwtutil.CreateTokenOptions{Groups: []string{"/example-admins"}, AuthTime: time.Now()}),
		"group, auth_time too old": mk(jwtutil.CreateTokenOptions{Groups: []string{"/example-admins", "krateo:loa:2"}, AuthTime: time.Now().Add(-10 * time.Minute)}),
		"group, no auth_time":      mk(jwtutil.CreateTokenOptions{Groups: []string{"/example-admins", "krateo:loa:2"}}),
	} {
		t.Run(name, func(t *testing.T) {
			m := refused(t, r.do("DELETE", "/g1?people=0", "", tok, testOrigin), 403, CodeSecondFactor)
			want := "krateo:step-up-required acr=gold capability=identity.groups.change; Changing groups needs a fresh second factor"
			if m["message"] != want {
				t.Fatalf("message %q", m["message"])
			}
		})
	}
	if len(r.prov.groups) != 1 {
		t.Fatal("a refused change changed something")
	}
}

func TestRefusal_too_many_requests(t *testing.T) {
	r := newRig(t)
	r.svc.Settings.ReadsPerMinute = 2
	r.get("")
	r.get("")
	w := r.get("")
	refused(t, w, 429, CodeTooMany)
	if w.Header().Get("Retry-After") == "" {
		t.Fatal("no Retry-After")
	}
}

func TestRefusal_not_configured(t *testing.T) {
	w := resp{httptestRecorder()}
	notConfigured{}.ServeHTTP(w, httpRequest("GET", "/"))
	refused(t, w, 501, CodeNotConfigured)
}

func TestNothingRoutedWithoutPrefix(t *testing.T) {
	r := newRig(t)
	r.svc.Settings.Prefix = ""
	if w := r.get(""); w.Code != 404 {
		t.Fatalf("%d", w.Code)
	}
}

// ---- reading ----

func TestList(t *testing.T) {
	r := newRig(t)
	r.prov.add("/projects")
	r.prov.add("/projects/orders-team", "Orders")
	r.prov.add("/projects/billing")
	r.prov.add("/admins")
	r.prov.add("/tenants")
	alice := r.prov.person("alice")
	r.prov.join(r.prov.byName("/projects/orders-team"), alice)
	r.kube.declared.AddGroup("/tenants")
	r.kube.bindings["/projects/orders-team"] = []Binding{{Kind: "ClusterRoleBinding", Name: "orders"}}

	m := body(t, r.get("?limit=200"))
	items := m["items"].([]any)
	var names []string
	for _, i := range items {
		names = append(names, i.(map[string]any)["name"].(string))
	}
	want := []string{"/admins", "/projects", "/projects/billing", "/projects/orders-team", "/tenants"}
	if strings.Join(names, ",") != strings.Join(want, ",") {
		t.Fatalf("order %v", names)
	}
	if m["next"] != "" || m["nested"] != true || m["effectiveWithinSeconds"].(float64) != 3600 || m["nameRule"] != DefaultNameRule {
		t.Fatalf("%v", m)
	}
	if m["can"].(map[string]any)["change"] != true || m["top"].(map[string]any)["create"] != true {
		t.Fatalf("%v", m)
	}
	by := map[string]map[string]any{}
	for _, i := range items {
		g := i.(map[string]any)
		by[g["name"].(string)] = g
	}
	o := by["/projects/orders-team"]
	if o["people"].(float64) != 1 || o["bindings"].(float64) != 1 || o["description"] != "Orders" || o["parentId"] != by["/projects"]["id"] {
		t.Fatalf("%v", o)
	}
	if by["/projects/billing"]["description"] != "" {
		t.Fatal("a group without a description must say so with an empty one")
	}
	if by["/projects"]["parentId"] != "" {
		t.Fatal("top level parentId")
	}
	if fmt.Sprint(by["/admins"]["allows"]) != "[]" || by["/admins"]["protected"] != true {
		t.Fatalf("protected: %v", by["/admins"])
	}
	if fmt.Sprint(by["/tenants"]["allows"]) != "[people createInside]" || by["/tenants"]["fromInstallation"] != true {
		t.Fatalf("installation: %v", by["/tenants"])
	}
	if fmt.Sprint(by["/projects"]["allows"]) != "[people describe delete createInside]" {
		t.Fatalf("plain: %v", by["/projects"]["allows"])
	}
}

// A group without a description says so with "", in every answer that shows a group; only a provider that keeps no
// descriptions leaves the key out. A page offers to write the first description by this difference.
func TestDescriptionKey(t *testing.T) {
	r := newRig(t)
	bare, named := r.prov.add("/bare"), r.prov.add("/named", "Orders")
	check := func(what string, m map[string]any, there bool, want string) {
		t.Helper()
		got, has := m["description"]
		if has != there || (there && got != want) {
			t.Errorf("%s: description %v (there: %v), want %q (there: %v)", what, got, has, want, there)
		}
	}
	both := func(there bool) {
		t.Helper()
		for _, i := range body(t, r.get("?limit=200"))["items"].([]any) {
			g := i.(map[string]any)
			check("list "+g["name"].(string), g, there, map[string]string{"/named": "Orders"}[g["name"].(string)])
		}
		check("detail of /bare", body(t, r.get("/"+bare.ID)), there, "")
		check("detail of /named", body(t, r.get("/"+named.ID)), there, "Orders")
	}
	both(true)
	check("cleared", body(t, r.change("PATCH", "/"+named.ID, `{"description":""}`)), true, "")
	check("written", body(t, r.change("PATCH", "/"+named.ID, `{"description":"Orders"}`)), true, "Orders")
	check("created", body(t, r.change("POST", "", `{"name":"new"}`)), true, "")
	r.prov.caps.Descriptions = false
	both(false)
}

func TestListPaging(t *testing.T) {
	r := newRig(t)
	for i := 0; i < 5; i++ {
		r.prov.add(fmt.Sprintf("/g%d", i))
	}
	m := body(t, r.get("?limit=2"))
	if len(m["items"].([]any)) != 2 || m["next"] == "" {
		t.Fatalf("%v", m)
	}
	seen := 2
	for m["next"] != "" {
		m = body(t, r.get("?limit=2&after="+m["next"].(string)))
		seen += len(m["items"].([]any))
	}
	if seen != 5 {
		t.Fatalf("saw %d", seen)
	}
	for _, q := range []string{"?limit=0", "?limit=501", "?limit=x", "?after=***"} {
		refused(t, r.get(q), 400, CodeBadRequest)
	}
}

func TestPeopleCounts(t *testing.T) {
	r := newRig(t)
	g := r.prov.add("/big")
	for i := 0; i < 150; i++ {
		r.prov.join(g, r.prov.person(fmt.Sprintf("user%d", i)))
	}
	items := body(t, r.get("?limit=10"))["items"].([]any)
	it := items[0].(map[string]any)
	if it["people"].(float64) != 100 || it["peopleMore"] != true {
		t.Fatalf("list count: %v", it)
	}
	d := body(t, r.get("/"+g.ID))
	if d["people"].(float64) != 150 || d["peopleMore"] != false {
		t.Fatalf("detail count: %v", d)
	}
	r.prov.fail["CountPeople"] = errors.New("slow")
	d = body(t, r.get("/"+g.ID))
	if _, has := d["people"]; has {
		t.Fatal("a count that did not finish must be absent")
	}
}

func TestDetail(t *testing.T) {
	r := newRig(t)
	g := r.prov.add("/projects/orders-team")
	r.kube.bindings["/projects/orders-team"] = []Binding{{Kind: "RoleBinding", Namespace: "ns1", Name: "rb"}}
	r.prov.rules = []Rule{
		{Group: "/projects/orders-team", Provider: "corp", ProviderName: "Corporate", Match: MatchExact, Decides: true,
			Conditions: []Condition{{"dept", "orders"}, {"region", "eu"}}},
		{Group: "/other", Provider: "corp"},
	}
	d := body(t, r.get("/"+g.ID))
	rules := d["rules"].([]any)
	if len(rules) != 1 {
		t.Fatalf("%v", rules)
	}
	rule := rules[0].(map[string]any)
	if len(rule["conditions"].([]any)) != 2 || rule["match"] != "exact" || rule["decides"] != true || rule["provider"].(map[string]any)["displayName"] != "Corporate" {
		t.Fatalf("%v", rule)
	}
	b := d["boundTo"].([]any)[0].(map[string]any)
	if b["kind"] != "RoleBinding" || b["name"] != "rb" || b["namespace"] != "ns1" {
		t.Fatalf("%v", b)
	}
	if d["can"].(map[string]any)["change"] != true {
		t.Fatal("can")
	}
	refused(t, r.get("/nope"), 404, CodeNotFound)
}

func TestPeopleList(t *testing.T) {
	r := newRig(t)
	g := r.prov.add("/projects")
	by := r.prov.person("bob")
	cy := r.prov.person("carol")
	dy := r.prov.person("dave")
	for _, p := range []Person{by, cy, dy} {
		r.prov.join(g, p)
	}
	r.prov.rules = []Rule{{Group: "/projects", Provider: "corp", Match: MatchEveryone, Decides: true}}
	r.prov.linked["corp"] = map[string]bool{cy.ID: true}
	r.kube.declared.AddMembership("/projects", "dave")

	m := body(t, r.get("/"+g.ID+"/people"))
	items := map[string]map[string]any{}
	for _, i := range m["items"].([]any) {
		p := i.(map[string]any)
		items[p["username"].(string)] = p
		if _, has := p["email"]; has {
			t.Fatal("an e-mail address in the answer")
		}
	}
	if items["bob"]["atNextSignIn"] != "stays" || items["carol"]["atNextSignIn"] != "ruleDecides" {
		t.Fatalf("%v", items)
	}
	if items["dave"]["removable"] != false || items["bob"]["removable"] != true || m["total"].(float64) != 3 {
		t.Fatalf("%v", m)
	}
	t.Run("an incomplete list of the provider's users says ruleDecides", func(t *testing.T) {
		r.prov.linkedIn = true
		m := body(t, r.get("/"+g.ID+"/people"))
		for _, i := range m["items"].([]any) {
			if i.(map[string]any)["atNextSignIn"] != "ruleDecides" {
				t.Fatalf("%v", i)
			}
		}
	})
	t.Run("paging", func(t *testing.T) {
		m := body(t, r.get("/"+g.ID+"/people?limit=2"))
		if len(m["items"].([]any)) != 2 || m["next"] == "" {
			t.Fatalf("%v", m)
		}
	})
	refused(t, r.get("/"+g.ID+"/people?limit=0"), 400, CodeBadRequest)
	refused(t, r.get("/nope/people"), 404, CodeNotFound)
}

func TestFailClosedOnReads(t *testing.T) {
	r := newRig(t)
	g := r.prov.add("/x")
	for name, set := range map[string]func(){
		"provider groups": func() { r.prov.fail["Groups"] = ErrUnavailable },
		"bindings":        func() { r.kube.fail["Bindings"] = errors.New("x") },
		"declared":        func() { r.kube.fail["Declared"] = errors.New("x") },
		"rules (detail)":  func() { r.prov.fail["Rules"] = errors.New("x") },
	} {
		t.Run(name, func(t *testing.T) {
			r.prov.fail, r.kube.fail = map[string]error{}, map[string]error{}
			set()
			path := ""
			if name == "rules (detail)" {
				path = "/" + g.ID
			}
			refused(t, r.get(path), 503, CodeUnavailable)
		})
	}
}
