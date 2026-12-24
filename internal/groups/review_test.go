package groups

import (
	"context"
	"errors"
	"fmt"
	"go.opentelemetry.io/otel/baggage"
	"go.opentelemetry.io/otel/trace"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
)

func TestBareBindingNameIsNotTheGroups(t *testing.T) {
	r := newRig(t)
	g := r.prov.add("/projects")
	r.kube.bindings["projects"] = []Binding{{Kind: "RoleBinding", Namespace: "ns1", Name: "rb"}}
	if w := r.change("DELETE", "/"+g.ID+"?people=0", ""); w.Code != 200 && w.Code != 204 {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
}

func TestIDsAreChecked(t *testing.T) {
	for _, id := range []string{"..", ".", "a%2Fb", "a.b", strings.Repeat("a", 65), "a b"} {
		if ValidID(id) {
			t.Errorf("%q accepted", id)
		}
	}
	if !ValidID("0b9c1e5a-1111-4222-8333-abcdefabcdef") {
		t.Error("uuid refused")
	}
	r := newRig(t)
	g := r.prov.add("/projects")
	refused(t, r.get("/a.b"), 404, CodeNotFound)
	refused(t, r.change("DELETE", "/"+g.ID+"/people/a.b", ""), 404, CodePersonNotFound)
	if r.prov.calls["PersonByID"] != 0 {
		t.Fatalf("the provider was asked: %v", r.prov.calls)
	}
}

type wrongID struct{ *fakeProvider }

func (w wrongID) Group(ctx context.Context, id string) (Group, error) {
	g, err := w.fakeProvider.Group(ctx, id)
	g.ID = "other"
	return g, err
}

func TestAnswerForAnotherIDIsNotTrusted(t *testing.T) {
	r := newRig(t)
	g := r.prov.add("/projects")
	r.svc.Provider = wrongID{r.prov}
	refused(t, r.get("/"+g.ID), 503, CodeUnavailable)
}

func TestPersonWithoutUsernameIsNotTrusted(t *testing.T) {
	r := newRig(t)
	g := r.prov.add("/projects")
	p := r.prov.person("bob")
	r.prov.people[p.ID] = Person{ID: p.ID}
	r.prov.join(g, r.prov.people[p.ID])
	w := r.change("DELETE", "/"+g.ID+"/people/"+p.ID, "")
	if w.Code != 503 {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
}

func TestUnderstoodOrNotRuleBlocksDeletion(t *testing.T) {
	r := newRig(t)
	g := r.prov.add("/projects")
	r.prov.rules = []Rule{{Group: "/projects", Provider: "corp", Match: MatchOther}}
	cs := causesOf(refused(t, r.change("DELETE", "/"+g.ID+"?people=0", ""), 409, CodeInUse))
	if len(cs) != 1 || cs[0]["reason"] != "Rule" || cs[0]["message"] != "a rule of another kind" {
		t.Fatalf("%v", cs)
	}
}

func TestRuleCauseNamesTheConditions(t *testing.T) {
	r := newRig(t)
	g := r.prov.add("/projects")
	r.prov.rules = []Rule{{Group: "/projects", Provider: "corp", Match: MatchExact,
		Conditions: []Condition{{Attribute: "department", Value: "orders"}, {Attribute: "region", Value: "eu"}}}}
	cs := causesOf(refused(t, r.change("DELETE", "/"+g.ID+"?people=0", ""), 409, CodeInUse))
	if m := cs[0]["message"].(string); m != "department = orders and region = eu" {
		t.Fatal(m)
	}
}

func TestPeopleLimit(t *testing.T) {
	r := newRig(t)
	g := r.prov.add("/projects")
	if w := r.get("/" + g.ID + "/people?limit=500"); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	refused(t, r.get("/"+g.ID+"/people?limit=501"), 400, CodeBadRequest)
	refused(t, r.get("/"+g.ID+"/people?limit=0"), 400, CodeBadRequest)
}

func TestUnclearOutcomeIsSaidSo(t *testing.T) {
	r := newRig(t)
	g := r.prov.add("/projects")
	r.prov.fail["SetDescription"] = fmt.Errorf("%w: %w: reset", ErrUnavailable, ErrOutcomeUnknown)
	w := r.change("PATCH", "/"+g.ID, `{"description":"d"}`)
	m := refused(t, w, 503, CodeOutcomeUnknown)
	if w.Header().Get("Retry-After") != "" {
		t.Fatal("outcome_unknown carries Retry-After: nobody knows that trying again in 5 seconds is right")
	}
	cs := causesOf(m)
	if len(cs) == 0 || cs[0]["reason"] != "OutcomeUnknown" {
		t.Fatalf("%v", m)
	}
	if e := r.rec.entries[len(r.rec.entries)-1]; e.Phase != PhaseDone || e.Success || !e.Unknown {
		t.Fatalf("%+v", e)
	}
}

type ctxProv struct {
	*fakeProvider
	seen error
}

func (c *ctxProv) SetDescription(ctx context.Context, id, d string) error {
	c.seen = ctx.Err()
	if _, ok := ctx.Deadline(); !ok {
		return errors.New("no deadline")
	}
	return c.fakeProvider.SetDescription(ctx, id, d)
}

func TestChangeSurvivesACancelledRequest(t *testing.T) {
	r := newRig(t)
	g := r.prov.add("/projects")
	cp := &ctxProv{fakeProvider: r.prov}
	r.svc.Provider = cp
	ctx, cancel := context.WithCancel(context.Background())
	req := httptest.NewRequest("PATCH", "/identity/v1/groups/"+g.ID, strings.NewReader(`{"description":"d"}`))
	req = req.WithContext(ctx)
	req.Header.Set("Authorization", "Bearer "+r.exchange())
	req.Header.Set("Origin", testOrigin)
	req.Header.Set("Content-Type", "application/json")
	cancel()
	w := httptest.NewRecorder()
	r.svc.Handler().ServeHTTP(w, req)
	if cp.seen != nil {
		t.Fatalf("the change ran on a cancelled context: %v (status %d)", cp.seen, w.Code)
	}
	if r.prov.groups[g.ID].Description != "d" {
		t.Fatalf("not changed: %d %s", w.Code, w.Body.String())
	}
	_ = time.Second
}

func TestRealmFiltersWhatIsDeclared(t *testing.T) {
	other := kog(kogGroupKind, "g-other", map[string]any{"name": "team-a", "realm": "other"}, false)
	mine := kog(kogGroupKind, "g-mine", map[string]any{"name": "team-b", "realm": "example"}, false)
	m := gm("gm-other", "/team-a", "alice", true)
	m.Spec.IdentityProvider.Realm = "other"
	m2 := gm("gm-mine", "/team-b", "alice", true)
	m2.Spec.IdentityProvider.Realm = "example"
	req := gm("req-other", "/team-a", "alice", false)
	req.Spec.IdentityProvider.Realm = "other"
	c := newClusterOn(t, other, mine, m, m2, req)
	c.Realm = "example"
	d, err := c.Declared(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if d.HasGroup("/team-a") || !d.HasGroup("/team-b") {
		t.Errorf("groups: a=%v b=%v", d.HasGroup("/team-a"), d.HasGroup("/team-b"))
	}
	if d.HasMembership("/team-a", "alice") || !d.HasMembership("/team-b", "alice") {
		t.Error("memberships")
	}
	ms, _ := c.Memberships(context.Background(), "/team-a", "alice")
	if len(ms) != 0 {
		t.Errorf("another realm's membership would be ended: %+v", ms)
	}
}

func TestBareLegacyGroupName(t *testing.T) {
	resolved := gm("a", "team", "alice", true)
	resolved.Status.GroupPath = "/tenants/team"
	loose := gm("b", "other", "bob", true)
	c := newClusterOn(t, resolved, loose)
	d, _ := c.Declared(context.Background())
	if !d.HasMembership("/tenants/team", "alice") || d.HasMembership("/elsewhere/team", "alice") {
		t.Error("resolved by status.groupPath")
	}
	if !d.HasMembership("/x/other", "bob") || !d.HasMembership("/y/other", "bob") || d.HasMembership("/x/another", "bob") {
		t.Error("unresolved counts for every group with that last part")
	}
	var _ = groupmembershipv1alpha1.GroupMembershipKind
}

func TestUsernamesAreComparedWithoutCase(t *testing.T) {
	c := newClusterOn(t, gm("a", "/tenants", "Alice", true), gm("b", "/tenants", "Bob", false))
	d, _ := c.Declared(context.Background())
	if !d.HasMembership("/tenants", "alice") {
		t.Error("declared")
	}
	ms, _ := c.Memberships(context.Background(), "/tenants", "bob")
	if len(ms) != 1 {
		t.Errorf("%+v", ms)
	}
}

func TestParseProtected(t *testing.T) {
	if l, err := parseProtected(`["/admins","/devs"]`); err != nil || len(l) != 2 {
		t.Fatal(l, err)
	}
	if l, _ := parseProtected(""); len(l) != 0 {
		t.Fatal("empty")
	}
	if _, err := parseProtected(`["/a",""]`); err == nil {
		t.Fatal("blank entry")
	}
	if _, err := parseProtected("/admins,/devs"); err == nil {
		t.Fatal("not JSON")
	}
}

func TestNotUnknownWhenNothingWasSent(t *testing.T) {
	r := newRig(t)
	g := r.prov.add("/projects")
	r.prov.fail["SetDescription"] = fmt.Errorf("%w: PUT answered 403", ErrUnavailable)
	m := refused(t, r.change("PATCH", "/"+g.ID, `{"description":"d"}`), 503, CodeUnavailable)
	if len(causesOf(m)) != 0 || strings.Contains(m["message"].(string), "may or may not") {
		t.Fatalf("%v", m)
	}
	if e := r.rec.entries[len(r.rec.entries)-1]; e.Success || e.Unknown {
		t.Fatalf("%+v", e)
	}
}

// End succeeds and RemovePerson then fails: half done, and a repeated call finishes the job.
func TestHalfDoneRemovalIsRetryable(t *testing.T) {
	r := newRig(t)
	g := r.prov.add("/projects")
	p := r.prov.person("bob")
	r.prov.join(g, p)
	r.kube.memberships = []MembershipObject{{Name: "req-join", Namespace: "ns1"}}
	r.prov.fail["RemovePerson"] = fmt.Errorf("%w: PUT answered 500", ErrUnavailable)
	unknownBody(t, r.change("DELETE", "/"+g.ID+"/people/"+p.ID, ""))
	if len(r.kube.memberships) != 0 {
		t.Fatal("the object was not ended")
	}
	delete(r.prov.fail, "RemovePerson")
	if w := r.change("DELETE", "/"+g.ID+"/people/"+p.ID, ""); w.Code != 204 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if r.prov.members[g.ID][p.ID] {
		t.Fatal("still a member")
	}
}

func TestTraceContextIsTakenOverAndBaggageIgnored(t *testing.T) {
	req := httptest.NewRequest("GET", "/x", nil)
	req.Header.Set("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	req.Header.Set("baggage", "session.id=abc")
	sc := trace.SpanContextFromContext(traced(req))
	if sc.TraceID().String() != "4bf92f3577b34da6a3ce929d0e0e4736" || !sc.IsRemote() {
		t.Fatalf("%v", sc)
	}
	if bg := baggage.FromContext(traced(req)); bg.Len() != 0 {
		t.Fatalf("baggage taken over: %v", bg)
	}
}

// ---- "nothing was changed" is said only when nothing was ----

func lastEntry(r *rig) Entry { return r.rec.entries[len(r.rec.entries)-1] }

func unknownBody(t *testing.T, w resp) {
	t.Helper()
	m := refused(t, w, 503, CodeOutcomeUnknown)
	if w.Header().Get("Retry-After") != "" {
		t.Fatal("Retry-After on outcome_unknown")
	}
	if cs := causesOf(m); len(cs) == 0 || cs[0]["reason"] != "OutcomeUnknown" {
		t.Fatalf("not OutcomeUnknown: %v", m)
	}
}

func TestRemovalAfterAnEndedObjectIsUnknown(t *testing.T) {
	setup := func() (*rig, *Group, Person) {
		r := newRig(t)
		g := r.prov.add("/projects")
		p := r.prov.person("bob")
		r.prov.join(g, p)
		r.kube.memberships = []MembershipObject{{Namespace: "ns1", Name: "one"}, {Namespace: "ns1", Name: "two"}}
		return r, g, p
	}
	t.Run("the second End fails", func(t *testing.T) {
		r, g, p := setup()
		r.kube.fail["End"], r.kube.endFailAt = apierrors.NewBadRequest("no"), 2
		unknownBody(t, r.change("DELETE", "/"+g.ID+"/people/"+p.ID, ""))
		if e := lastEntry(r); !e.Unknown || e.Success {
			t.Fatalf("%+v", e)
		}
	})
	t.Run("RemovePerson refused (403) after an End, then the repeat finishes", func(t *testing.T) {
		r, g, p := setup()
		r.prov.fail["RemovePerson"] = fmt.Errorf("%w: DELETE answered 403", ErrUnavailable)
		unknownBody(t, r.change("DELETE", "/"+g.ID+"/people/"+p.ID, ""))
		if e := lastEntry(r); !e.Unknown || e.Success {
			t.Fatalf("%+v", e)
		}
		delete(r.prov.fail, "RemovePerson")
		if w := r.change("DELETE", "/"+g.ID+"/people/"+p.ID, ""); w.Code != 204 {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		if r.prov.members[g.ID][p.ID] || len(r.kube.memberships) != 0 {
			t.Fatal("not finished")
		}
	})
	t.Run("the first End refused (403): nothing was changed", func(t *testing.T) {
		r, g, p := setup()
		r.kube.fail["End"], r.kube.endFailAt = apierrors.NewForbidden(schema.GroupResource{Resource: "groupmemberships"}, "one", errors.New("no")), 1
		m := refused(t, r.change("DELETE", "/"+g.ID+"/people/"+p.ID, ""), 503, CodeUnavailable)
		if len(causesOf(m)) != 0 {
			t.Fatalf("%v", m)
		}
		if e := lastEntry(r); e.Unknown || e.Success {
			t.Fatalf("%+v", e)
		}
	})
	t.Run("the first End answered 500 or timed out: unknown", func(t *testing.T) {
		for _, err := range []error{apierrors.NewInternalError(errors.New("x")), context.DeadlineExceeded} {
			r, g, p := setup()
			r.kube.fail["End"], r.kube.endFailAt = err, 1
			unknownBody(t, r.change("DELETE", "/"+g.ID+"/people/"+p.ID, ""))
		}
	})
	t.Run("RemovePerson fails with nothing ended: plain", func(t *testing.T) {
		r, g, p := setup()
		r.kube.memberships = nil
		r.prov.fail["RemovePerson"] = fmt.Errorf("%w: no admin token", ErrUnavailable)
		m := refused(t, r.change("DELETE", "/"+g.ID+"/people/"+p.ID, ""), 503, CodeUnavailable)
		if len(causesOf(m)) != 0 || lastEntry(r).Unknown {
			t.Fatalf("%v", m)
		}
	})
}

// A membership that carries only the account id is the person's under the name the provider reports (status.username); until the
// provider has reported it, it declares no name and is not listed under any.
func TestAMembershipByAccountIDIsDeclaredUnderTheReportedName(t *testing.T) {
	byID := gm("by-id", "/tenants", "alice", true)
	byID.Spec.Username, byID.Spec.AccountID, byID.Status.Username = "", "id-1", "alice"
	unknown := gm("by-id-unknown", "/tenants", "bob", true)
	unknown.Spec.Username, unknown.Spec.AccountID = "", "id-2"
	loose := gm("by-id-not-helm", "/tenants", "carol", false) // the removal's own kind of object, by account id, with no name yet
	loose.Spec.Username, loose.Spec.AccountID = "", "id-3"
	c := newClusterOn(t, byID, unknown, loose)
	d, _ := c.Declared(context.Background())
	if !d.HasMembership("/tenants", "alice") {
		t.Error("the name the provider reports is the declared name")
	}
	if d.HasMembership("/tenants", "bob") || d.HasMembership("/tenants", "") {
		t.Error("an account id whose name is not known yet declares no name")
	}
	if ms := d.MembershipBy("/tenants", "alice"); len(ms) != 1 || ms[0].Name != "by-id" {
		t.Errorf("by: %+v", ms)
	}
	if ms := d.MembershipBy("/tenants", ""); len(ms) != 0 {
		t.Errorf("an empty name is nobody's: %+v", ms)
	}
	if ms, err := c.Memberships(context.Background(), "/tenants", ""); err != nil || len(ms) != 0 {
		t.Errorf("the removal for an empty name ends nothing: %+v %v", ms, err)
	}
}
