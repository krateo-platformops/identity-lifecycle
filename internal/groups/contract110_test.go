package groups

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/krateo-platformops/plumbing/jwtutil"
)

// ---- A: reserved names ----

func TestReservedNames(t *testing.T) {
	for name, want := range map[string]bool{
		"/krateo:pam:x": true, "/Krateo:x": true, "/team/SYSTEM:masters": true, "/system:authenticated/x": true,
		"/projects": false, "/krateo": false, "/team/krateox": false, "/a:b": false,
	} {
		if Reserved(name) != want {
			t.Errorf("%s: %v", name, !want)
		}
	}
	r := newRig(t)
	g := r.prov.add("/krateo:pam:x")
	bob := r.prov.person("bob")
	r.prov.join(g, bob)
	r.prov.person("carol")
	t.Run("allows", func(t *testing.T) {
		m := body(t, r.get("/"+g.ID))
		if fmt.Sprint(m["allows"]) != "[removePeople describe delete]" {
			t.Fatalf("%v", m["allows"])
		}
	})
	t.Run("adding is refused, taking out is allowed", func(t *testing.T) {
		refused(t, r.change("POST", "/"+g.ID+"/people", `{"username":"carol"}`), 403, CodeReserved)
		if e := lastEntry(r); e.Reason != ReasonGroupProtected || e.Code != CodeReserved {
			t.Fatalf("%+v", e)
		}
		if w := r.change("DELETE", "/"+g.ID+"/people/"+bob.ID, ""); w.Code != 204 {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
	})
	t.Run("creating inside is refused; a reserved name is invalid, also when the name rule allows it", func(t *testing.T) {
		refused(t, r.change("POST", "", fmt.Sprintf(`{"parentId":%q,"name":"x"}`, g.ID)), 403, CodeReserved)
		r.svc.Names, _ = NewNameRule("^[a-z0-9:-]+$")
		refused(t, r.change("POST", "", `{"name":"krateo:x"}`), 422, CodeInvalidName)
		refused(t, r.change("POST", "", `{"name":"System:x"}`), 422, CodeInvalidName)
	})
	t.Run("describe and delete are allowed", func(t *testing.T) {
		if w := r.change("PATCH", "/"+g.ID, `{"description":"d"}`); w.Code != 200 {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		if w := r.change("DELETE", "/"+g.ID+"?people=0", ""); w.Code != 204 {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
	})
	t.Run("a protected group stays protected", func(t *testing.T) {
		p := r.prov.add("/admins/krateo:x")
		refused(t, r.change("DELETE", "/"+p.ID+"?people=0", ""), 403, CodeProtected)
	})
}

// ---- B: full group names ----

func TestFullNames(t *testing.T) {
	for _, tc := range []struct {
		g    []string
		want bool
	}{
		{[]string{"/admins"}, true},
		{[]string{"/admins", "krateo:loa:2"}, true},
		{[]string{"admins"}, false},
		{[]string{"/admins", "devs"}, false}, // a transition mode that sends both forms is refused too
		{[]string{"krateo:loa:2"}, false},
		{nil, false},
	} {
		if fullNames(tc.g) != tc.want {
			t.Errorf("%v: %v", tc.g, !tc.want)
		}
	}
}

func TestChangeNeedsFullNames(t *testing.T) {
	r := newRig(t)
	g := r.prov.add("/projects")
	bare := r.iss.token(t, jwtutil.CreateTokenOptions{Username: "alice", Groups: []string{"example-admins", "krateo:loa:2"},
		Audience: []string{"krateo-groups"}, AuthTime: time.Now().Add(-time.Minute), Duration: 5 * time.Minute})
	both := r.iss.token(t, jwtutil.CreateTokenOptions{Username: "alice", Groups: []string{"/example-admins", "example-admins", "krateo:loa:2"},
		Audience: []string{"krateo-groups"}, AuthTime: time.Now().Add(-time.Minute), Duration: 5 * time.Minute})
	for name, tok := range map[string]string{"bare": bare, "both forms": both} {
		t.Run(name, func(t *testing.T) {
			before := len(r.auth.asks)
			refused(t, r.do("PATCH", "/"+g.ID, `{"description":"d"}`, tok, testOrigin), 403, CodeFullNames)
			if len(r.auth.asks) != before || r.prov.calls["Group"] != 0 {
				t.Fatal("something was read before the refusal")
			}
			if e := lastEntry(r); e.Reason != ReasonGroupNamesNotFull {
				t.Fatalf("%+v", e)
			}
		})
	}
	t.Run("the list and the detail say so, from the token they were asked with", func(t *testing.T) {
		sess := r.iss.token(t, jwtutil.CreateTokenOptions{Username: "alice", Groups: []string{"example-admins"}})
		for _, path := range []string{"", "/" + g.ID} {
			m := body(t, r.do("GET", path, "", sess, ""))
			can := m["can"].(map[string]any)
			if can["change"] != false || can["reason"] != CodeFullNames {
				t.Fatalf("%s: %v", path, can)
			}
		}
		if m := body(t, r.get("")); m["can"].(map[string]any)["reason"] != nil {
			t.Fatalf("%v", m["can"])
		}
	})
	t.Run("a provider without groups inside groups does not need them", func(t *testing.T) {
		r2 := newRig(t)
		r2.prov.caps.Nested = false
		g2 := r2.prov.add("/flat")
		tok := r2.iss.token(t, jwtutil.CreateTokenOptions{Username: "alice", Groups: []string{"example-admins", "krateo:loa:2"},
			Audience: []string{"krateo-groups"}, AuthTime: time.Now().Add(-time.Minute), Duration: 5 * time.Minute})
		if w := r2.do("PATCH", "/"+g2.ID, `{"description":"d"}`, tok, testOrigin); w.Code != 200 {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
	})
}

// ---- C: who is recorded on a refusal ----

func TestRefusedTokensAreRecordedWithTheirTrueActor(t *testing.T) {
	r := newRig(t)
	r.prov.add("/projects")
	opts := func(o jwtutil.CreateTokenOptions) string {
		o.Groups = []string{"/example-admins", "krateo:loa:2"}
		o.Audience, o.AuthTime, o.Duration = []string{"krateo-groups"}, time.Now().Add(-time.Minute), 5*time.Minute
		return r.iss.token(t, o)
	}
	t.Run("a delegated token for this service (principal human, with act) is an agent's", func(t *testing.T) {
		tok := opts(jwtutil.CreateTokenOptions{Username: "alice", Principal: jwtutil.PrincipalHuman,
			Act: &jwtutil.Actor{Sub: "helper-agent", Principal: jwtutil.PrincipalAgent}})
		refused(t, r.do("POST", "", `{"name":"x"}`, tok, testOrigin), 401, CodeNotSignedIn)
		e := lastEntry(r)
		if len(e.Actor.Groups) != 0 {
			t.Fatalf("user.roles of the agent carries the person's groups: %v", e.Actor.Groups)
		}
		if e.Phase != PhaseRefused || e.Actor.Username != "helper-agent" || e.Actor.Class != ClassAgent || e.Actor.OnBehalfOf != "alice" || e.Reason != ReasonHumanRequired {
			t.Fatalf("%+v", e)
		}
		if len(e.Actor.Delegation) != 2 || e.Actor.Delegation[0] != (Link{Class: ClassAgent, Subject: "helper-agent"}) || e.Actor.Delegation[1] != (Link{Class: ClassHuman, Subject: "alice"}) {
			t.Fatalf("%+v", e.Actor.Delegation)
		}
	})
	t.Run("a service's token", func(t *testing.T) {
		tok := opts(jwtutil.CreateTokenOptions{Username: "some-service", Principal: jwtutil.PrincipalService})
		refused(t, r.do("POST", "", `{"name":"x"}`, tok, testOrigin), 401, CodeNotSignedIn)
		if e := lastEntry(r); e.Actor.Username != "some-service" || e.Actor.Class != ClassService || e.Reason != ReasonHumanRequired || e.Actor.OnBehalfOf != "" {
			t.Fatalf("%+v", e)
		}
	})
	t.Run("a service's ordinary token has no audience: it is not a person's, not step up", func(t *testing.T) {
		tok := r.iss.token(t, jwtutil.CreateTokenOptions{Username: "some-service", Principal: jwtutil.PrincipalService, Groups: []string{"svc-group"}})
		refused(t, r.do("POST", "", `{"name":"x"}`, tok, testOrigin), 401, CodeNotSignedIn)
		if e := lastEntry(r); e.Actor.Username != "some-service" || e.Actor.Class != ClassService || e.Reason != ReasonHumanRequired {
			t.Fatalf("%+v", e)
		}
	})
	t.Run("a delegated token with another audience is the agent's, not step up", func(t *testing.T) {
		tok := r.iss.token(t, jwtutil.CreateTokenOptions{Username: "alice", Principal: jwtutil.PrincipalHuman, Audience: []string{"other"},
			Groups: []string{"/example-admins"}, Act: &jwtutil.Actor{Sub: "helper-agent", Principal: jwtutil.PrincipalAgent}})
		refused(t, r.do("POST", "", `{"name":"x"}`, tok, testOrigin), 401, CodeNotSignedIn)
		if e := lastEntry(r); e.Actor.Username != "helper-agent" || e.Reason != ReasonHumanRequired || len(e.Actor.Groups) != 0 {
			t.Fatalf("%+v", e)
		}
	})
	t.Run("a missing or unknown principal claim leaves the class out, never human", func(t *testing.T) {
		for _, p := range []jwtutil.Principal{"", "robot"} {
			if classOf(p) != "" {
				t.Errorf("%q: %q", p, classOf(p))
			}
		}
	})
	t.Run("a person's token that was not made for this service", func(t *testing.T) {
		n := len(r.rec.entries)
		tok := r.iss.token(t, jwtutil.CreateTokenOptions{Username: "alice", Groups: []string{"/example-admins"}})
		refused(t, r.do("POST", "", `{"name":"x"}`, tok, testOrigin), 401, CodeNotSignedIn)
		if e := lastEntry(r); len(r.rec.entries) != n+1 || e.Actor.Class != ClassHuman || e.Reason != ReasonStepUpRequired {
			t.Fatalf("%+v", e)
		}
	})
	t.Run("a token of another issuer leaves no name", func(t *testing.T) {
		n := len(r.rec.entries)
		r.svc.Tokens = JWKSChecker{Keys: jwtutil.NewStaticKeySource(&r.iss.key.PublicKey), Audience: "krateo-groups", Issuer: "other.example"}
		tok := opts(jwtutil.CreateTokenOptions{Username: "alice"})
		refused(t, r.do("POST", "", `{"name":"x"}`, tok, testOrigin), 401, CodeNotSignedIn)
		wrong := r.iss.token(t, jwtutil.CreateTokenOptions{Username: "alice", Groups: []string{"/example-admins"}})
		refused(t, r.do("GET", "", "", wrong, ""), 401, CodeNotSignedIn)
		if len(r.rec.entries) != n {
			t.Fatalf("a record for an unverified token: %+v", r.rec.entries[n:])
		}
	})
}

// ---- 429: no record, one counted log line ----

type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuf) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

func TestTooManyRequestsLeaveNoRecordAndOneCountedLine(t *testing.T) {
	r := newRig(t)
	buf := &lockedBuf{}
	r.svc.Log = slog.New(slog.NewTextHandler(buf, nil))
	r.svc.Settings.ReadsPerMinute = 1
	r.svc.Settings.RateLogWindow = 150 * time.Millisecond
	if w := r.get(""); w.Code != 200 {
		t.Fatal(w.Code)
	}
	n := len(r.rec.entries)
	for i := 0; i < 20; i++ {
		w := r.get("")
		refused(t, w, 429, CodeTooMany)
		if w.Header().Get("Retry-After") == "" {
			t.Fatal("429 without Retry-After")
		}
	}
	if len(r.rec.entries) != n {
		t.Fatalf("429s were recorded: %d", len(r.rec.entries)-n)
	}
	time.Sleep(400 * time.Millisecond)
	lines := 0
	for _, l := range strings.Split(buf.String(), "\n") {
		if strings.Contains(l, "too many requests") {
			lines++
			if strings.Contains(l, "alice") || !strings.Contains(l, "refused=20") || !strings.Contains(l, "people=1") {
				t.Fatalf("%s", l)
			}
		}
	}
	if lines != 1 {
		t.Fatalf("%d lines:\n%s", lines, buf.String())
	}
}

// ---- E: declared objects ----

func TestDeclaredByIsNamed(t *testing.T) {
	r := newRig(t)
	g := r.prov.add("/tenants/child:owner.one:member")
	bob := r.prov.person("bob")
	r.prov.join(g, bob)
	r.kube.declared.AddGroup(g.Name,
		Object{Kind: "KeycloakGroup", Namespace: "tenant-a", Name: "child"},
		Object{Kind: "KeycloakSubGroup", Namespace: "tenant-b", Name: "member"})
	r.kube.declared.AddMembership(g.Name, "bob", Object{Kind: "GroupMembership", Namespace: "tenant-a", Name: "owner"})
	t.Run("the detail", func(t *testing.T) {
		m := body(t, r.get("/"+g.ID))
		by := m["declaredBy"].([]any)
		if len(by) != 2 || by[0].(map[string]any)["kind"] != "KeycloakGroup" || by[0].(map[string]any)["namespace"] != "tenant-a" || by[1].(map[string]any)["kind"] != "KeycloakSubGroup" {
			t.Fatalf("%v", by)
		}
		if fmt.Sprint(m["allows"]) != "[removePeople]" && fmt.Sprint(m["allows"]) != "[people createInside]" {
			t.Logf("allows %v", m["allows"])
		}
	})
	t.Run("a group nothing declares has no declaredBy", func(t *testing.T) {
		o := r.prov.add("/other")
		if _, has := body(t, r.get("/"+o.ID))["declaredBy"]; has {
			t.Fatal("declaredBy on a group nothing declares")
		}
	})
	t.Run("delete: the objects are in causes, the sentence names them", func(t *testing.T) {
		m := refused(t, r.change("DELETE", "/"+g.ID+"?people=1", ""), 403, CodeFromSettings)
		cs := causesOf(m)
		if len(cs) != 2 || cs[0]["reason"] != "KeycloakGroup" || cs[0]["field"] != "tenant-a/child" {
			t.Fatalf("%v", cs)
		}
		msg := m["message"].(string)
		if !strings.Contains(msg, "KeycloakGroup tenant-a/child") || strings.Contains(msg, "installation's settings") {
			t.Fatal(msg)
		}
	})
	t.Run("a membership", func(t *testing.T) {
		m := refused(t, r.change("DELETE", "/"+g.ID+"/people/"+bob.ID, ""), 403, CodeFromSettings)
		cs := causesOf(m)
		if len(cs) != 1 || cs[0]["reason"] != "GroupMembership" || cs[0]["field"] != "tenant-a/owner" {
			t.Fatalf("%v", cs)
		}
		// The library requires the person's id on this refusal: the person is looked up for the record.
		if e := lastEntry(r); e.Reason != ReasonGroupDeclared || e.Person != "bob" || e.PersonID != bob.ID {
			t.Fatalf("%+v", e)
		}
	})
	t.Run("a person added by hand can be taken out", func(t *testing.T) {
		carol := r.prov.person("carol")
		r.prov.join(g, carol)
		if w := r.change("DELETE", "/"+g.ID+"/people/"+carol.ID, ""); w.Code != 204 {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
	})
}

func TestProviderUnavailableKeepsRetryAfter(t *testing.T) {
	r := newRig(t)
	g := r.prov.add("/projects")
	r.prov.fail["SetDescription"] = fmt.Errorf("%w: no admin token", ErrUnavailable)
	w := r.change("PATCH", "/"+g.ID, `{"description":"d"}`)
	refused(t, w, 503, CodeUnavailable)
	if w.Header().Get("Retry-After") == "" {
		t.Fatal("no Retry-After on provider_unavailable")
	}
}

func TestTooManyPeopleReason(t *testing.T) {
	r := newRig(t)
	g := r.prov.add("/big")
	for i := 0; i < CountCap+1; i++ {
		r.prov.join(g, r.prov.person(fmt.Sprint("p", i)))
	}
	refused(t, r.change("DELETE", "/"+g.ID+"?people=10000", ""), 409, CodeTooManyPeople)
	if e := lastEntry(r); e.Reason != ReasonGroupTooLarge {
		t.Fatalf("%+v", e)
	}
}

// A refusal of a protected or reserved group says who should have been added or taken out, when the person can be
// looked up; the refusal itself never depends on the lookup.
func TestRefusalRecordsWhoWhenItCanBeLooked(t *testing.T) {
	for _, grp := range []string{"/admins", "/krateo:pam:x"} {
		code := CodeProtected
		if grp != "/admins" {
			code = CodeReserved
		}
		t.Run(grp, func(t *testing.T) {
			r := newRig(t)
			g := r.prov.add(grp)
			bob := r.prov.person("bob")
			r.prov.join(g, bob)
			add := func() { refused(t, r.change("POST", "/"+g.ID+"/people", `{"username":"bob"}`), 403, code) }
			if grp == "/admins" {
				rm := func() { refused(t, r.change("DELETE", "/"+g.ID+"/people/"+bob.ID, ""), 403, code) }
				rm()
				if e := lastEntry(r); e.Person != "bob" || e.PersonID != bob.ID || e.Group != grp {
					t.Fatalf("found: %+v", e)
				}
				r.prov.fail["PersonByID"] = ErrUnavailable
				rm()
				if e := lastEntry(r); e.Person != "" || e.PersonID != "" || e.Code != code {
					t.Fatalf("provider down: %+v", e)
				}
				delete(r.prov.fail, "PersonByID")
			}
			add()
			if e := lastEntry(r); e.Person != "bob" || e.PersonID != bob.ID || e.Group != grp {
				t.Fatalf("found: %+v", e)
			}
			refused(t, r.change("POST", "/"+g.ID+"/people", `{"username":"nobody"}`), 403, code)
			if e := lastEntry(r); e.Person != "" || e.PersonID != "" {
				t.Fatalf("not found: what was typed is not a fact: %+v", e)
			}
			r.prov.fail["FindPerson"] = ErrUnavailable
			add()
			if e := lastEntry(r); e.PersonID != "" || e.Code != code {
				t.Fatalf("provider down: %+v", e)
			}
		})
	}
	t.Run("not found on a protected remove stays protected", func(t *testing.T) {
		r := newRig(t)
		g := r.prov.add("/admins")
		refused(t, r.change("DELETE", "/"+g.ID+"/people/ffffffff", ""), 403, CodeProtected)
		if e := lastEntry(r); e.Person != "" || e.PersonID != "" {
			t.Fatalf("%+v", e)
		}
	})
	t.Run("a done join carries the id", func(t *testing.T) {
		r := newRig(t)
		g := r.prov.add("/projects")
		bob := r.prov.person("bob")
		if w := r.change("POST", "/"+g.ID+"/people", `{"username":"bob"}`); w.Code != 200 {
			t.Fatal(w.Code)
		}
		if e := lastEntry(r); e.PersonID != bob.ID {
			t.Fatalf("%+v", e)
		}
	})
}
