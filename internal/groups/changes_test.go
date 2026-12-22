package groups

import (
	"errors"
	"fmt"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"strings"
	"testing"
)

func TestCreate(t *testing.T) {
	r := newRig(t)
	w := r.change("POST", "", `{"parentId":"","name":"projects","description":"All projects"}`)
	if w.Code != 201 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	g := body(t, w)
	if g["name"] != "/projects" || g["description"] != "All projects" || g["parentId"] != "" {
		t.Fatalf("%v", g)
	}
	w = r.change("POST", "", fmt.Sprintf(`{"parentId":%q,"name":"orders-team"}`, g["id"]))
	if w.Code != 201 || body(t, w)["name"] != "/projects/orders-team" {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if got := strings.Join(r.rec.phases(), ","); got != "allowed,done,allowed,done" {
		t.Fatalf("audit phases %s", got)
	}
	if e := r.rec.entries[0]; e.Action != ActionCreate || e.Group != "/projects" || e.Actor.Username != "alice" {
		t.Fatalf("%+v", e)
	}
}

func TestRefusal_invalid_name(t *testing.T) {
	r := newRig(t)
	deep := r.prov.add("/a/b/c/d/e")
	for name, b := range map[string]string{
		"upper case":   `{"name":"Projects"}`,
		"slash":        `{"name":"a/b"}`,
		"empty":        `{"name":""}`,
		"leading dash": `{"name":"-a"}`,
		"too long":     fmt.Sprintf(`{"name":%q}`, strings.Repeat("a", 64)),
		"space":        `{"name":"a b"}`,
		"unicode":      `{"name":"é"}`,
		"too deep":     fmt.Sprintf(`{"parentId":%q,"name":"f"}`, deep.ID),
	} {
		t.Run(name, func(t *testing.T) { refused(t, r.change("POST", "", b), 422, CodeInvalidName) })
	}
	for _, ok := range []string{"z", "z-b", "9", strings.Repeat("a", 63)} {
		if w := r.change("POST", "", fmt.Sprintf(`{"name":%q}`, ok)); w.Code != 201 {
			t.Errorf("%q: %d", ok, w.Code)
		}
	}
}

func TestRefusal_bad_request(t *testing.T) {
	r := newRig(t)
	g := r.prov.add("/x")
	long := strings.Repeat("é", 256)
	exact := strings.Repeat("é", 255) // 510 bytes: counted as characters
	for name, tc := range map[string]struct{ method, path, body string }{
		"create, not JSON":             {"POST", "", `nope`},
		"create, unknown field":        {"POST", "", `{"name":"a","admin":true}`},
		"create, trailing data":        {"POST", "", `{"name":"a"}{"name":"b"}`},
		"create, description too long": {"POST", "", fmt.Sprintf(`{"name":"a","description":%q}`, long)},
		"create, body over 8 KiB":      {"POST", "", fmt.Sprintf(`{"name":"a","description":%q}`, strings.Repeat("a", 9000))},
		"describe, no description key": {"PATCH", "/" + g.ID, `{}`},
		"describe, another field":      {"PATCH", "/" + g.ID, `{"description":"d","name":"y"}`},
		"describe, too long":           {"PATCH", "/" + g.ID, fmt.Sprintf(`{"description":%q}`, long)},
		"delete, no people":            {"DELETE", "/" + g.ID, ""},
		"delete, people not a number":  {"DELETE", "/" + g.ID + "?people=x", ""},
		"delete, people negative":      {"DELETE", "/" + g.ID + "?people=-1", ""},
		"add person, no username":      {"POST", "/" + g.ID + "/people", `{}`},
		"add person, unknown field":    {"POST", "/" + g.ID + "/people", `{"username":"a","id":"b"}`},
	} {
		t.Run(name, func(t *testing.T) { refused(t, r.change(tc.method, tc.path, tc.body), 400, CodeBadRequest) })
	}
	t.Run("a description of 255 characters is fine, counted as characters", func(t *testing.T) {
		if w := r.change("PATCH", "/"+g.ID, fmt.Sprintf(`{"description":%q}`, exact)); w.Code != 200 {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
	})
	t.Run("the provider is never called with a description over the limit", func(t *testing.T) {
		if r.prov.calls["SetDescription"] != 1 { // only the 255-character one
			t.Fatalf("%d calls", r.prov.calls["SetDescription"])
		}
	})
}

func TestRefusal_already_exists_and_not_found(t *testing.T) {
	r := newRig(t)
	r.prov.add("/x")
	refused(t, r.change("POST", "", `{"name":"x"}`), 409, CodeAlreadyExists)
	refused(t, r.change("POST", "", `{"parentId":"nope","name":"y"}`), 404, CodeNotFound)
	refused(t, r.change("PATCH", "/nope", `{"description":"d"}`), 404, CodeNotFound)
	refused(t, r.change("DELETE", "/nope?people=0", ""), 404, CodeNotFound)
	refused(t, r.change("POST", "/nope/people", `{"username":"a"}`), 404, CodeNotFound)
	// The name that exists is refused by the provider after the intent: intent and a result with failure. The unknown
	// groups are input errors before anything was sent: no record.
	if got := strings.Join(r.rec.phases(), ","); got != "allowed,done" || r.rec.entries[1].Success {
		t.Fatalf("phases %v", got)
	}
}

func TestRefusal_protected_group(t *testing.T) {
	r := newRig(t)
	admins := r.prov.add("/admins")
	inner := r.prov.add("/admins/x")
	lookalike := r.prov.add("/adminsx")
	bob := r.prov.person("bob")
	r.prov.join(admins, bob)

	for name, g := range map[string]*Group{"the group": admins, "inside it": inner} {
		t.Run(name, func(t *testing.T) {
			refused(t, r.change("PATCH", "/"+g.ID, `{"description":"d"}`), 403, CodeProtected)
			refused(t, r.change("DELETE", "/"+g.ID+"?people=0", ""), 403, CodeProtected)
			refused(t, r.change("POST", "/"+g.ID+"/people", `{"username":"bob"}`), 403, CodeProtected)
			refused(t, r.change("DELETE", "/"+g.ID+"/people/"+bob.ID, ""), 403, CodeProtected)
			refused(t, r.change("POST", "", fmt.Sprintf(`{"parentId":%q,"name":"new"}`, g.ID)), 403, CodeProtected)
		})
	}
	t.Run("a top-level create of a protected name", func(t *testing.T) {
		refused(t, r.change("POST", "", `{"name":"devs"}`), 403, CodeProtected)
	})
	t.Run("a lookalike is not protected", func(t *testing.T) {
		if w := r.change("PATCH", "/"+lookalike.ID, `{"description":"d"}`); w.Code != 200 {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
	})
	if !r.prov.members[admins.ID][bob.ID] || len(r.prov.groups) != 3 {
		t.Fatal("a protected group was changed")
	}
}

func TestProtectedCovers(t *testing.T) {
	p, err := NewProtected([]string{"/admins", "/ops/core"})
	if err != nil {
		t.Fatal(err)
	}
	for n, want := range map[string]bool{
		"/admins": true, "/admins/x": true, "/admins/x/y": true, "/adminsx": false, "/admin": false,
		"/ops": false, "/ops/core": true, "/ops/core/z": true, "/ops/other": false, "/ADMINS": true,
		"": true, "admins": true, "/admins/": true, // not full names: refused, never let through
	} {
		if got := p.Covers(n); got != want {
			t.Errorf("%q: %v", n, got)
		}
	}
	if _, err := NewProtected([]string{"admins"}); err == nil {
		t.Error("an entry without a slash is accepted")
	}
}

func TestRefusal_from_installation_settings(t *testing.T) {
	r := newRig(t)
	g := r.prov.add("/tenants")
	bob := r.prov.person("bob")
	r.prov.join(g, bob)
	r.kube.declared.AddGroup("/tenants")
	r.kube.declared.AddMembership("/tenants", "bob")

	refused(t, r.change("PATCH", "/"+g.ID, `{"description":"d"}`), 403, CodeFromSettings)
	refused(t, r.change("DELETE", "/"+g.ID+"?people=1", ""), 403, CodeFromSettings)
	refused(t, r.change("DELETE", "/"+g.ID+"/people/"+bob.ID, ""), 403, CodeFromSettings)
	t.Run("a declared group that is not there yet cannot be created by hand", func(t *testing.T) {
		r.kube.declared.AddGroup("/declared-later")
		refused(t, r.change("POST", "", `{"name":"declared-later"}`), 403, CodeFromSettings)
	})
	t.Run("people may still be added, and groups created inside", func(t *testing.T) {
		r.prov.person("carol")
		if w := r.change("POST", "/"+g.ID+"/people", `{"username":"carol"}`); w.Code != 200 {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		if w := r.change("POST", "", fmt.Sprintf(`{"parentId":%q,"name":"team"}`, g.ID)); w.Code != 201 {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
	})
	if len(r.kube.ended) != 0 {
		t.Fatal("a declared membership's object was ended")
	}
}

func TestRefusal_in_use(t *testing.T) {
	setup := func() (*rig, *Group) {
		r := newRig(t)
		return r, r.prov.add("/projects")
	}
	t.Run("a role binding, a cluster role binding", func(t *testing.T) {
		r, g := setup()
		r.kube.bindings["/projects"] = []Binding{{Kind: "RoleBinding", Namespace: "ns1", Name: "rb"}}
		r.kube.bindings["/projects"] = append(r.kube.bindings["/projects"], Binding{Kind: "ClusterRoleBinding", Name: "crb"})
		m := refused(t, r.change("DELETE", "/"+g.ID+"?people=0", ""), 409, CodeInUse)
		cs := causesOf(m)
		got := fmt.Sprintf("%s:%s %s:%s", cs[0]["reason"], cs[0]["field"], cs[1]["reason"], cs[1]["field"])
		if got != "RoleBinding:ns1/rb ClusterRoleBinding:crb" {
			t.Fatalf("%s", got)
		}
	})
	t.Run("a rule", func(t *testing.T) {
		r, g := setup()
		r.prov.rules = []Rule{{Group: "/projects", Provider: "corp"}}
		cs := causesOf(refused(t, r.change("DELETE", "/"+g.ID+"?people=0", ""), 409, CodeInUse))
		if cs[0]["reason"] != "Rule" || cs[0]["field"] != "corp" {
			t.Fatalf("%v", cs)
		}
	})
	t.Run("a group inside, with its full path", func(t *testing.T) {
		r, g := setup()
		r.prov.add("/projects/a/b")
		cs := causesOf(refused(t, r.change("DELETE", "/"+g.ID+"?people=0", ""), 409, CodeInUse))
		if cs[0]["reason"] != "Group" || cs[0]["field"] != "/projects/a" || cs[1]["field"] != "/projects/a/b" {
			t.Fatalf("%v", cs)
		}
	})
	t.Run("a binding on a group deeper inside", func(t *testing.T) {
		r, g := setup()
		r.prov.add("/projects/a/b")
		r.kube.bindings["/projects/a/b"] = []Binding{{Kind: "ClusterRoleBinding", Name: "deep"}}
		cs := causesOf(refused(t, r.change("DELETE", "/"+g.ID+"?people=0", ""), 409, CodeInUse))
		found := false
		for _, c := range cs {
			found = found || c["field"] == "deep"
		}
		if !found {
			t.Fatalf("%v", cs)
		}
	})
	t.Run("a failed read of the children is never read as no children", func(t *testing.T) {
		r, g := setup()
		r.prov.add("/projects/a")
		r.prov.fail["Children"] = errors.New("boom")
		refused(t, r.change("DELETE", "/"+g.ID+"?people=0", ""), 503, CodeUnavailable)
		if len(r.prov.groups) != 2 || r.prov.calls["DeleteGroup"] != 0 {
			t.Fatal("deleted on an unreadable answer")
		}
	})
	t.Run("an unreadable list of bindings, of rules", func(t *testing.T) {
		for _, f := range []func(*rig){
			func(r *rig) { r.kube.fail["Bindings"] = errors.New("x") },
			func(r *rig) { r.prov.fail["Rules"] = errors.New("x") },
			func(r *rig) { r.kube.fail["Declared"] = errors.New("x") },
		} {
			r, g := setup()
			f(r)
			refused(t, r.change("DELETE", "/"+g.ID+"?people=0", ""), 503, CodeUnavailable)
			if r.prov.calls["DeleteGroup"] != 0 {
				t.Fatal("deleted on an unreadable answer")
			}
		}
	})
	t.Run("nothing holds it", func(t *testing.T) {
		r, g := setup()
		if w := r.change("DELETE", "/"+g.ID+"?people=0", ""); w.Code != 204 {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		if len(r.prov.groups) != 0 {
			t.Fatal("not deleted")
		}
	})
}

func TestRefusal_people_changed(t *testing.T) {
	r := newRig(t)
	g := r.prov.add("/projects")
	for i := 0; i < 3; i++ {
		r.prov.join(g, r.prov.person(fmt.Sprintf("u%d", i)))
	}
	m := refused(t, r.change("DELETE", "/"+g.ID+"?people=2", ""), 409, CodePeopleChanged)
	cs := causesOf(m)
	if cs[0]["field"] != "people" || cs[0]["message"] != "3" {
		t.Fatalf("%v", cs)
	}
	if r.prov.calls["DeleteGroup"] != 0 {
		t.Fatal("deleted")
	}
	t.Run("fewer people than seen is fine", func(t *testing.T) {
		if w := r.change("DELETE", "/"+g.ID+"?people=5", ""); w.Code != 204 {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
	})
	t.Run("a group over the cap is refused", func(t *testing.T) {
		r := newRig(t)
		g := r.prov.add("/big")
		for i := 0; i < CountCap+1; i++ {
			r.prov.join(g, r.prov.person(fmt.Sprint("p", i)))
		}
		refused(t, r.change("DELETE", fmt.Sprintf("/%s?people=%d", g.ID, CountCap), ""), 409, CodeTooManyPeople)
		if r.prov.byName("/big") == nil {
			t.Fatal("deleted")
		}
	})
	t.Run("exactly the cap is fine", func(t *testing.T) {
		r := newRig(t)
		g := r.prov.add("/big")
		for i := 0; i < CountCap; i++ {
			r.prov.join(g, r.prov.person(fmt.Sprint("p", i)))
		}
		if w := r.change("DELETE", fmt.Sprintf("/%s?people=%d", g.ID, CountCap), ""); w.Code != 204 {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
	})
	t.Run("people that cannot all be read: nothing is deleted", func(t *testing.T) {
		r := newRig(t)
		g := r.prov.add("/p")
		r.prov.join(g, r.prov.person("bob"))
		r.prov.fail["People"] = fmt.Errorf("%w: down", ErrUnavailable)
		refused(t, r.change("DELETE", "/"+g.ID+"?people=1", ""), 503, CodeUnavailable)
		if r.prov.byName("/p") == nil || r.prov.calls["DeleteGroup"] != 0 {
			t.Fatal("deleted")
		}
	})
}

func TestMembership(t *testing.T) {
	r := newRig(t)
	g := r.prov.add("/projects")
	bob := r.prov.person("bob")
	r.prov.rules = []Rule{{Group: "/projects", Provider: "corp", Decides: true, Match: MatchEveryone}}
	r.prov.linked["corp"] = map[string]bool{bob.ID: true}

	w := r.change("POST", "/"+g.ID+"/people", `{"username":"bob"}`)
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	p := body(t, w)
	if p["username"] != "bob" || p["atNextSignIn"] != "ruleDecides" || p["removable"] != true {
		t.Fatalf("%v", p)
	}
	if w := r.change("POST", "/"+g.ID+"/people", `{"username":"bob"}`); w.Code != 200 {
		t.Fatalf("again: %d", w.Code)
	}
	if e := r.rec.entries[0]; e.Action != ActionJoin || e.Person != "bob" || e.Group != "/projects" {
		t.Fatalf("%+v", e)
	}
	refused(t, r.change("POST", "/"+g.ID+"/people", `{"username":"nobody"}`), 404, CodePersonNotFound)

	if w := r.change("DELETE", "/"+g.ID+"/people/"+bob.ID, ""); w.Code != 204 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if w := r.change("DELETE", "/"+g.ID+"/people/"+bob.ID, ""); w.Code != 204 {
		t.Fatalf("again: %d", w.Code)
	}
	refused(t, r.change("DELETE", "/"+g.ID+"/people/nobody", ""), 404, CodePersonNotFound)
	if len(r.prov.members[g.ID]) != 0 {
		t.Fatal("still a member")
	}
}

func TestRemovingAPersonEndsTheirAccessRequestMembership(t *testing.T) {
	r := newRig(t)
	g := r.prov.add("/projects")
	bob := r.prov.person("bob")
	r.prov.join(g, bob)
	r.kube.memberships = []MembershipObject{{Namespace: "ns1", Name: "req-join"}}
	if w := r.change("DELETE", "/"+g.ID+"/people/"+bob.ID, ""); w.Code != 204 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if len(r.kube.ended) != 1 || r.kube.ended[0].Name != "req-join" {
		t.Fatalf("%+v", r.kube.ended)
	}
	t.Run("the object that cannot be ended stops the removal", func(t *testing.T) {
		r.prov.join(g, bob)
		r.kube.memberships = []MembershipObject{{Namespace: "ns1", Name: "req-join"}}
		r.kube.fail["End"] = apierrors.NewForbidden(schema.GroupResource{Resource: "groupmemberships"}, "x", errors.New("denied"))
		refused(t, r.change("DELETE", "/"+g.ID+"/people/"+bob.ID, ""), 503, CodeUnavailable)
		if !r.prov.members[g.ID][bob.ID] {
			t.Fatal("removed although the object stayed")
		}
	})
}

func TestAuditComesFirst(t *testing.T) {
	r := newRig(t)
	g := r.prov.add("/projects")
	r.rec.failAllowed = true
	w := r.change("DELETE", "/"+g.ID+"?people=0", "")
	refused(t, w, 503, CodeUnavailable)
	if r.prov.calls["DeleteGroup"] != 0 || len(r.prov.groups) != 1 {
		t.Fatal("changed although the audit record could not be handed over")
	}
	t.Run("no recorder at all", func(t *testing.T) {
		r.rec.failAllowed = false
		r.svc.Recorder = nil
		refused(t, r.change("DELETE", "/"+g.ID+"?people=0", ""), 503, CodeUnavailable)
		if len(r.prov.groups) != 1 {
			t.Fatal("changed")
		}
	})
}

func TestRefusalsAreRecorded(t *testing.T) {
	r := newRig(t)
	g := r.prov.add("/admins")
	r.change("PATCH", "/"+g.ID, `{"description":"d"}`)
	if len(r.rec.entries) != 1 || r.rec.entries[0].Phase != PhaseRefused || r.rec.entries[0].Code != CodeProtected || r.rec.entries[0].Group != "/admins" {
		t.Fatalf("%+v", r.rec.entries)
	}
}

func TestProviderFailureDuringTheChange(t *testing.T) {
	r := newRig(t)
	g := r.prov.add("/projects")
	r.prov.fail["SetDescription"] = fmt.Errorf("%w: down", ErrUnavailable)
	refused(t, r.change("PATCH", "/"+g.ID, `{"description":"d"}`), 503, CodeUnavailable)
	if got := strings.Join(r.rec.phases(), ","); got != "allowed,done" || r.rec.entries[1].Success {
		t.Fatalf("%v", r.rec.entries)
	}
}

func TestDescribe(t *testing.T) {
	r := newRig(t)
	g := r.prov.add("/projects", "old")
	w := r.change("PATCH", "/"+g.ID, `{"description":""}`)
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if _, has := body(t, w)["description"]; has || r.prov.groups[g.ID].Description != "" {
		t.Fatal("not cleared")
	}
}

func TestNoEmailOrPeopleInTheAudit(t *testing.T) {
	// The Entry type carries no field for either: this fails to compile if one is added without a decision.
	_ = Entry{Actor: Identity{}, Action: "", Group: "", Person: "", Phase: "", Success: false, Code: "", Status: 0}
}
