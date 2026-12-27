package groups

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/audit/audittest"
	"github.com/krateo-platformops/plumbing/jwtutil"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
	at "github.com/krateo-platformops/identity-lifecycle/internal/auditing/auditingtest"
)

// Every audit record the service writes goes through the audit library's own check (writer class action): each
// change as success, refused and failed. The requests go through the real handlers and the real recorder.

// keptRecords keeps a copy of every record on its way to the collector.
type keptRecords struct {
	sdklog.Exporter
	records []sdklog.Record
}

func (k *keptRecords) Export(ctx context.Context, recs []sdklog.Record) error {
	for _, r := range recs {
		k.records = append(k.records, r.Clone())
	}
	return k.Exporter.Export(ctx, recs)
}

// noIntentTaken delivers every record and reports the delivery of an intent as failed: the intent is never
// acknowledged, so the change is not made.
type noIntentTaken struct{ sdklog.Exporter }

func (e noIntentTaken) Export(ctx context.Context, recs []sdklog.Record) error {
	if err := e.Exporter.Export(ctx, recs); err != nil {
		return err
	}
	for _, r := range recs {
		if at.Attrs(r)[audit.KeyRecordPhase] == audit.RecordPhaseIntent {
			return errors.New("not accepted")
		}
	}
	return nil
}

type schemaRig struct {
	*rig
	col    *at.Collector
	kept   *keptRecords
	meters *sdkmetric.ManualReader
}

// newSchemaRig is newRig with the recorder the service runs with, exporting over OTLP to a collector.
func newSchemaRig(t *testing.T, takeIntents bool) *schemaRig {
	t.Helper()
	s := &schemaRig{rig: newRig(t), col: &at.Collector{}, meters: sdkmetric.NewManualReader()}
	srv := httptest.NewServer(s.col)
	t.Cleanup(srv.Close)
	otlp, err := otlploghttp.New(context.Background(), otlploghttp.WithEndpointURL(srv.URL+"/v1/logs"))
	if err != nil {
		t.Fatal(err)
	}
	var exp sdklog.Exporter = otlp
	wait := 5 * time.Second
	if !takeIntents {
		exp, wait = noIntentTaken{otlp}, 200*time.Millisecond
	}
	acks := auditing.NewAcks()
	s.kept = &keptRecords{Exporter: auditing.AckExporter(exp, acks)}
	lp := sdklog.NewLoggerProvider(sdklog.WithProcessor(sdklog.NewSimpleProcessor(s.kept)))
	t.Cleanup(func() { _ = lp.Shutdown(context.Background()) })
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(s.meters))
	s.svc.Recorder = EmitterRecorder{Em: auditing.NewActionEmitter(lp, mp), Acks: acks, Flush: lp.ForceFlush,
		Server: "https://idp.example.com:8443", Wait: wait}
	return s
}

// notAllowedKeys is what the library counted as written where the schema does not allow it.
func notAllowedKeys(t *testing.T, reader *sdkmetric.ManualReader) []string {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if sum, ok := m.Data.(metricdata.Sum[int64]); ok && m.Name == audit.MetricNotAllowed {
				for _, dp := range sum.DataPoints {
					out = append(out, dp.Attributes.Encoded(attribute.DefaultEncoder()))
				}
			}
		}
	}
	slices.Sort(out)
	return out
}

// check: the records are exactly want ("action phase outcome reason", empty parts left out); they are one change, so
// they share one request id, and each has a record key of its own; all of them pass the library's check, and the
// library counted nothing as not allowed.
func (s *schemaRig) check(t *testing.T, want ...string) {
	t.Helper()
	var got []string
	ids, keys := map[string]bool{}, map[string]bool{}
	for i, r := range s.kept.records {
		a := at.Attrs(r)
		key, ok := audit.RecordKeyOf(audittest.Attributes(r))
		if !ok || keys[key] {
			t.Errorf("record %d: no record key, or the key of an earlier record", i)
		}
		ids[a[audit.KeyRequestID]], keys[key] = true, true
		got = append(got, strings.Join(strings.Fields(strings.Join([]string{
			a[audit.KeyAction], a[audit.KeyRecordPhase], a[audit.KeyOutcome], a[audit.KeyDenialReason]}, " ")), " "))
	}
	if !slices.Equal(got, want) {
		t.Fatalf("records:\n%q\nwant:\n%q", got, want)
	}
	if len(ids) != 1 {
		t.Errorf("%d request ids on the records of one change", len(ids))
	}
	s.col.CheckAuditschemaFor(t, audit.WriterAction, len(want), audit.KeyUserName)
	if n := notAllowedKeys(t, s.meters); len(n) != 0 {
		t.Errorf("%s: %v", audit.MetricNotAllowed, n)
	}
}

// aChange is a request.
type aChange struct{ method, path, body string }

// passing sets up, for each action, a change that passes every check.
var passing = []struct {
	action string
	status int
	// fails is the provider's method that makes the change.
	fails string
	setup func(r *rig) aChange
}{
	{ActionCreate, http.StatusCreated, "CreateGroup", func(r *rig) aChange {
		return aChange{"POST", "", `{"name":"orders"}`}
	}},
	{ActionDescribe, http.StatusOK, "SetDescription", func(r *rig) aChange {
		return aChange{"PATCH", "/" + r.prov.add("/projects").ID, `{"description":"d"}`}
	}},
	{ActionDelete, http.StatusNoContent, "DeleteGroup", func(r *rig) aChange {
		g := r.prov.add("/projects")
		r.prov.join(g, r.prov.person("bob"))
		r.prov.join(g, r.prov.person("carol"))
		return aChange{"DELETE", "/" + g.ID + "?people=2", ""}
	}},
	{ActionJoin, http.StatusOK, "AddPerson", func(r *rig) aChange {
		g := r.prov.add("/projects")
		r.prov.person("bob")
		return aChange{"POST", "/" + g.ID + "/people", `{"username":"bob"}`}
	}},
	{ActionLeave, http.StatusNoContent, "RemovePerson", func(r *rig) aChange {
		g := r.prov.add("/projects")
		p := r.prov.person("bob")
		r.prov.join(g, p)
		return aChange{"DELETE", "/" + g.ID + "/people/" + p.ID, ""}
	}},
}

// intentsOf are the intents of a passing change. The deletion of a group with people has one membership.leave
// intent for each of them.
func intentsOf(action string) []string {
	out := []string{action + " intent"}
	if action == ActionDelete {
		out = append(out, ActionLeave+" intent", ActionLeave+" intent")
	}
	return out
}

func TestAuditSchemaSuccess(t *testing.T) {
	for _, c := range passing {
		t.Run(c.action, func(t *testing.T) {
			s := newSchemaRig(t, true)
			q := c.setup(s.rig)
			if w := s.change(q.method, q.path, q.body); w.Code != c.status {
				t.Fatalf("%d %s", w.Code, w.Body)
			}
			s.check(t, append(intentsOf(c.action), c.action+" result success")...)
		})
	}
	t.Run("group.delete of a group with nobody in it", func(t *testing.T) {
		s := newSchemaRig(t, true)
		g := s.prov.add("/empty")
		if w := s.change("DELETE", "/"+g.ID+"?people=0", ""); w.Code != http.StatusNoContent {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		s.check(t, ActionDelete+" intent", ActionDelete+" result success")
	})
}

func TestAuditSchemaFailed(t *testing.T) {
	for _, c := range passing {
		t.Run(c.action+" the intent is not accepted", func(t *testing.T) {
			s := newSchemaRig(t, false)
			q := c.setup(s.rig)
			refused(t, s.change(q.method, q.path, q.body), http.StatusServiceUnavailable, CodeUnavailable)
			if s.prov.calls[c.fails] != 0 {
				t.Fatal("the change was made")
			}
			s.check(t, append(intentsOf(c.action), c.action+" result failure")...)
		})
		for _, f := range []struct {
			name, outcome, code string
			err                 error
		}{
			{"the provider does not make the change", "failure", CodeUnavailable, fmt.Errorf("%w: down", ErrUnavailable)},
			{"the outcome is unknown", "unknown", CodeOutcomeUnknown, fmt.Errorf("%w: %w: reset", ErrUnavailable, ErrOutcomeUnknown)},
		} {
			t.Run(c.action+" "+f.name, func(t *testing.T) {
				s := newSchemaRig(t, true)
				q := c.setup(s.rig)
				s.prov.fail[c.fails] = f.err
				w := s.change(q.method, q.path, q.body)
				if w.Code < 500 || !strings.Contains(w.Body.String(), f.code) {
					t.Fatalf("%d %s", w.Code, w.Body)
				}
				s.check(t, append(intentsOf(c.action), c.action+" result "+f.outcome)...)
			})
		}
	}
	// A refusal raised while the change is made is a failure of an allowed change, not a denial.
	t.Run("membership.leave the membership was changed in the meantime", func(t *testing.T) {
		s := newSchemaRig(t, true)
		g := s.prov.add("/projects")
		p := s.prov.person("bob")
		s.prov.join(g, p)
		s.kube.memberships = []MembershipObject{{Namespace: "ns1", Name: "one"}}
		s.kube.fail["End"] = apierrors.NewConflict(schema.GroupResource{Resource: "groupmemberships"}, "one", nil)
		refused(t, s.change("DELETE", "/"+g.ID+"/people/"+p.ID, ""), http.StatusConflict, CodeMembership)
		s.check(t, ActionLeave+" intent", ActionLeave+" result failure")
	})
}

// The refusals made before the group and the person are looked up, for every change.
func TestAuditSchemaRefusedEarly(t *testing.T) {
	ours := func(o jwtutil.CreateTokenOptions) jwtutil.CreateTokenOptions {
		if o.Username == "" {
			o.Username = "alice"
		}
		if o.Groups == nil {
			o.Groups = []string{"/example-admins", "krateo:loa:2"}
		}
		o.Audience, o.Duration = []string{"krateo-groups"}, 5*time.Minute
		if o.AuthTime.IsZero() {
			o.AuthTime = time.Now().Add(-time.Minute)
		}
		return o
	}
	token := func(o jwtutil.CreateTokenOptions) func(*schemaRig) (string, string) {
		return func(s *schemaRig) (string, string) { return s.iss.token(s.t, ours(o)), testOrigin }
	}
	for _, e := range []struct {
		name, reason string
		status       int
		who          func(s *schemaRig) (token, origin string)
	}{
		{"an agent for a person", ReasonHumanRequired, 401, token(jwtutil.CreateTokenOptions{
			Act: &jwtutil.Actor{Sub: "helper-agent", Principal: jwtutil.PrincipalAgent}})},
		{"a service", ReasonHumanRequired, 401, token(jwtutil.CreateTokenOptions{
			Username: "some-service", Principal: jwtutil.PrincipalService})},
		{"a token not made for the service", ReasonStepUpRequired, 401, func(s *schemaRig) (string, string) {
			return s.session(), testOrigin
		}},
		{"another origin", ReasonOriginNotAllowed, 403, func(s *schemaRig) (string, string) {
			return s.exchange(), "https://other.example.com"
		}},
		{"bare group names", ReasonGroupNamesNotFull, 403, token(jwtutil.CreateTokenOptions{
			Groups: []string{"example-admins", "krateo:loa:2"}})},
		{"not an administrator", ReasonNotAdministrator, 403, func(s *schemaRig) (string, string) {
			s.auth.all = true
			return s.exchange(), testOrigin
		}},
		{"an old second factor", ReasonStepUpRequired, 403, token(jwtutil.CreateTokenOptions{
			AuthTime: time.Now().Add(-time.Hour)})},
	} {
		for _, c := range passing {
			t.Run(c.action+" "+e.name, func(t *testing.T) {
				s := newSchemaRig(t, true)
				q := c.setup(s.rig)
				tok, origin := e.who(s)
				if w := s.do(q.method, q.path, q.body, tok, origin); w.Code != e.status {
					t.Fatalf("%d %s", w.Code, w.Body)
				}
				s.check(t, c.action+" result denied "+e.reason)
			})
		}
	}
}

// Every way a read of the list, of a group and of its people can be refused is one record, group.read; a read that is
// answered leaves none.
func TestAuditSchemaReads(t *testing.T) {
	routes := []struct {
		name string
		path func(r *rig) string
	}{
		{"the list", func(*rig) string { return "" }},
		{"a group", func(r *rig) string { return "/" + r.prov.add("/projects").ID }},
		{"the people", func(r *rig) string { return "/" + r.prov.add("/projects").ID + "/people" }},
	}
	person := []string{"/example-admins"}
	for _, e := range []struct {
		name, reason string
		status       int
		token        func(s *schemaRig) string
	}{
		{"not an administrator", ReasonNotAdministrator, 403, func(s *schemaRig) string {
			s.auth.all = true
			return s.session()
		}},
		{"a token not made for the service", ReasonStepUpRequired, 401, func(s *schemaRig) string {
			return s.iss.token(s.t, jwtutil.CreateTokenOptions{Username: "alice", Audience: []string{"other"}, Groups: person})
		}},
		{"a service", ReasonHumanRequired, 401, func(s *schemaRig) string {
			return s.iss.token(s.t, jwtutil.CreateTokenOptions{Username: "some-service", Principal: jwtutil.PrincipalService})
		}},
		{"an agent for a person", ReasonHumanRequired, 401, func(s *schemaRig) string {
			return s.iss.token(s.t, jwtutil.CreateTokenOptions{Username: "alice", Audience: []string{"other"}, Groups: person,
				Act: &jwtutil.Actor{Sub: "helper-agent", Principal: jwtutil.PrincipalAgent}})
		}},
	} {
		for _, route := range routes {
			t.Run(route.name+", "+e.name, func(t *testing.T) {
				s := newSchemaRig(t, true)
				path := route.path(s.rig)
				tok := e.token(s)
				if w := s.do("GET", path, "", tok, ""); w.Code != e.status {
					t.Fatalf("%d %s", w.Code, w.Body)
				}
				s.check(t, ActionRead+" result denied "+e.reason)
				if v := at.Attrs(s.kept.records[0])[audit.KeyVerb]; v != "get" {
					t.Errorf("verb %q", v)
				}
			})
		}
	}
	for _, route := range routes {
		t.Run(route.name+", answered", func(t *testing.T) {
			s := newSchemaRig(t, true)
			if w := s.get(route.path(s.rig)); w.Code != http.StatusOK {
				t.Fatalf("%d %s", w.Code, w.Body)
			}
			if len(s.kept.records) != 0 {
				t.Fatalf("a read that was answered left %d record(s)", len(s.kept.records))
			}
		})
	}
}

// The refusals of each change's own checks.
func TestAuditSchemaRefusedByTheChange(t *testing.T) {
	declare := func(r *rig, name string) {
		r.kube.declared.AddGroup(name, Object{Kind: "KeycloakGroup", Namespace: "tenant-a", Name: "owner"})
	}
	// member is a group with bob in it.
	member := func(r *rig, name string) (*Group, Person) {
		g := r.prov.add(name)
		p := r.prov.person("bob")
		r.prov.join(g, p)
		return g, p
	}
	for _, c := range []struct {
		name, action, reason, code string
		status                     int
		setup                      func(r *rig) aChange
	}{
		{"a protected name", ActionCreate, ReasonGroupProtected, CodeProtected, 403, func(r *rig) aChange {
			return aChange{"POST", "", `{"name":"admins"}`}
		}},
		{"inside a reserved group", ActionCreate, ReasonGroupProtected, CodeReserved, 403, func(r *rig) aChange {
			return aChange{"POST", "", fmt.Sprintf(`{"parentId":%q,"name":"x"}`, r.prov.add("/krateo:team").ID)}
		}},
		{"a declared name", ActionCreate, ReasonGroupDeclared, CodeFromSettings, 403, func(r *rig) aChange {
			declare(r, "/orders")
			return aChange{"POST", "", `{"name":"orders"}`}
		}},
		{"a protected group", ActionDescribe, ReasonGroupProtected, CodeProtected, 403, func(r *rig) aChange {
			return aChange{"PATCH", "/" + r.prov.add("/admins").ID, `{"description":"d"}`}
		}},
		{"a declared group", ActionDescribe, ReasonGroupDeclared, CodeFromSettings, 403, func(r *rig) aChange {
			declare(r, "/projects")
			return aChange{"PATCH", "/" + r.prov.add("/projects").ID, `{"description":"d"}`}
		}},
		{"a protected group", ActionDelete, ReasonGroupProtected, CodeProtected, 403, func(r *rig) aChange {
			return aChange{"DELETE", "/" + r.prov.add("/admins").ID + "?people=0", ""}
		}},
		{"a declared group", ActionDelete, ReasonGroupDeclared, CodeFromSettings, 403, func(r *rig) aChange {
			declare(r, "/projects")
			return aChange{"DELETE", "/" + r.prov.add("/projects").ID + "?people=0", ""}
		}},
		{"a group in use", ActionDelete, ReasonGroupInUse, CodeInUse, 409, func(r *rig) aChange {
			r.kube.bindings["/projects"] = []Binding{{Kind: "ClusterRoleBinding", Name: "b"}}
			return aChange{"DELETE", "/" + r.prov.add("/projects").ID + "?people=0", ""}
		}},
		{"too many people", ActionDelete, ReasonGroupTooLarge, CodeTooManyPeople, 409, func(r *rig) aChange {
			g := r.prov.add("/projects")
			for i := 0; i < CountCap+1; i++ {
				r.prov.join(g, r.prov.person(fmt.Sprint("p", i)))
			}
			return aChange{"DELETE", fmt.Sprintf("/%s?people=%d", g.ID, CountCap), ""}
		}},
		{"people joined", ActionDelete, ReasonGroupChanged, CodePeopleChanged, 409, func(r *rig) aChange {
			g, _ := member(r, "/projects")
			return aChange{"DELETE", "/" + g.ID + "?people=0", ""}
		}},
		{"a protected group, a known person", ActionJoin, ReasonGroupProtected, CodeProtected, 403, func(r *rig) aChange {
			r.prov.person("bob")
			return aChange{"POST", "/" + r.prov.add("/admins").ID + "/people", `{"username":"bob"}`}
		}},
		{"a protected group, a person nobody has", ActionJoin, ReasonGroupProtected, CodeProtected, 403, func(r *rig) aChange {
			return aChange{"POST", "/" + r.prov.add("/admins").ID + "/people", `{"username":"nobody"}`}
		}},
		{"a reserved group, a known person", ActionJoin, ReasonGroupProtected, CodeReserved, 403, func(r *rig) aChange {
			r.prov.person("bob")
			return aChange{"POST", "/" + r.prov.add("/krateo:team").ID + "/people", `{"username":"bob"}`}
		}},
		{"a reserved group, a person nobody has", ActionJoin, ReasonGroupProtected, CodeReserved, 403, func(r *rig) aChange {
			return aChange{"POST", "/" + r.prov.add("/krateo:team").ID + "/people", `{"username":"nobody"}`}
		}},
		{"a protected group, a known person", ActionLeave, ReasonGroupProtected, CodeProtected, 403, func(r *rig) aChange {
			g, p := member(r, "/admins")
			return aChange{"DELETE", "/" + g.ID + "/people/" + p.ID, ""}
		}},
		{"a protected group, a person nobody has", ActionLeave, ReasonGroupProtected, CodeProtected, 403, func(r *rig) aChange {
			return aChange{"DELETE", "/" + r.prov.add("/admins").ID + "/people/u999", ""}
		}},
		{"a declared membership", ActionLeave, ReasonGroupDeclared, CodeFromSettings, 403, func(r *rig) aChange {
			g, p := member(r, "/projects")
			r.kube.declared.AddMembership(g.Name, p.Username, Object{Kind: "GroupMembership", Namespace: "tenant-a", Name: "owner"})
			return aChange{"DELETE", "/" + g.ID + "/people/" + p.ID, ""}
		}},
	} {
		t.Run(c.action+" "+c.name, func(t *testing.T) {
			s := newSchemaRig(t, true)
			q := c.setup(s.rig)
			refused(t, s.change(q.method, q.path, q.body), c.status, c.code)
			s.check(t, c.action+" result denied "+c.reason)
		})
	}
}
