package groupmembership

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"testing"

	"github.com/krateo-platformops/audit"
	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
	at "github.com/krateo-platformops/identity-lifecycle/internal/auditing/auditingtest"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp/idptest"
	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"
	otellog "go.opentelemetry.io/otel/log"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

// The write sites of the GroupMembership controller (membership.join,
// membership.leave), tested through the real OTel Logs SDK and the real
// Keycloak client against the fake Keycloak, against audit schema v1 (writer
// class controller), AUDIT-4 (identity-lifecycle#24). The member is the
// Affected sentinel; every error the gateway returns also carries the
// Identity and Token sentinels.

var allBodies = map[string]bool{
	bodyJoined: true, bodyJoinFailed: true, bodyLeft: true, bodyLeaveFailed: true,
}

// sentinelErrors appends the Identity and Token sentinels to every error the
// gateway returns, as an upstream error text can carry them.
type sentinelErrors struct{ idp.GroupGateway }

func (g sentinelErrors) Join(ctx context.Context, u, grp string) (idp.Membership, idp.Write, error) {
	m, w, err := g.GroupGateway.Join(ctx, u, grp)
	if err != nil {
		err = fmt.Errorf("%w: refused for %s bearing %s", err, at.Identity, at.Token)
	}
	return m, w, err
}

func (g sentinelErrors) Leave(ctx context.Context, u, grp string) (idp.Write, error) {
	w, err := g.GroupGateway.Leave(ctx, u, grp)
	if err != nil {
		err = fmt.Errorf("%w: refused for %s bearing %s", err, at.Identity, at.Token)
	}
	return w, err
}

type auditFixture struct {
	*at.Harness
	fk *idptest.Keycloak
	e  *external
	cr *groupmembershipv1alpha1.GroupMembership
}

func newAuditFixture(t *testing.T, logger otellog.Logger) *auditFixture {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	kube := fake.NewClientBuilder().WithScheme(scheme).WithObjects(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: at.SandboxNamespace,
			Labels: map[string]string{auditing.PreviewLabel: auditing.PreviewLabelValue}}},
	).Build()
	fk := idptest.New(t)
	h := at.New(t, logger)
	cr := newGroupMembership(fk.URL())
	cr.Namespace, cr.UID, cr.Generation = at.SandboxNamespace, "uid-membership", 2
	cr.Spec.Username = at.Affected
	return &auditFixture{Harness: h, fk: fk, cr: cr, e: &external{
		gw: sentinelErrors{idp.NewKeycloak(idp.KeycloakOpts{
			BaseURL: fk.URL(), Realm: idptest.Realm, ClientID: idptest.ClientID, ClientSecret: idptest.ClientSecret,
		})},
		idpAddress: fk.URL(),
		log:        logging.NewNopLogger(),
		rec:        plumbingevent.NewNopRecorder(),
		audit:      h.Emitter,
		excluded:   h.Excluded,
		nsReader:   kube,
		tracer:     h.Tracer,
	}}
}

func (f *auditFixture) records() []sdklog.Record { return f.Rec.Records() }

func (f *auditFixture) member() {
	f.fk.SetMember(f.fk.AddUser(at.Affected), f.fk.AddGroup(testGroup, ""))
}

func (f *auditFixture) assertTarget(t *testing.T, r sdklog.Record, method, status string) {
	t.Helper()
	u, _ := url.Parse(f.fk.URL())
	a := at.Attrs(r)
	if a[audit.KeyServerAddress] != u.Host || a[audit.KeyHTTPMethod] != method || a[audit.KeyHTTPStatusCode] != status {
		t.Errorf("server.address is the IdP %v, method %q, status %q; want %s %q", a[audit.KeyServerAddress] == u.Host, a[audit.KeyHTTPMethod], a[audit.KeyHTTPStatusCode], method, status)
	}
	if a[audit.KeyObjectResource] != groupmembershipv1alpha1.GroupMembershipResource || a[audit.KeyObjectUID] != "uid-membership" ||
		a[audit.KeyNamespace] != at.SandboxNamespace || a[audit.KeyPreview] != "true" {
		t.Errorf("object_ref %q uid %q namespace %q preview %q", a[audit.KeyObjectResource], a[audit.KeyObjectUID], a[audit.KeyNamespace], a[audit.KeyPreview])
	}
}

// --- membership.join --------------------------------------------------------

func TestAuditJoinSuccess(t *testing.T) {
	f := newAuditFixture(t, nil)
	f.fk.AddUser(at.Affected)
	f.fk.AddGroup(testGroup, "")
	if err := f.e.Create(context.Background(), f.cr); err != nil {
		t.Fatal(err)
	}
	recs := at.Pick(f.records(), auditActionJoinGroup, "put", audit.OutcomeSuccess)
	f.AssertRecords(t, recs, 1, allBodies)
	f.assertTarget(t, recs[0], "PUT", "204")
}

func TestAuditJoinFailure(t *testing.T) {
	t.Run("answered", func(t *testing.T) {
		f := newAuditFixture(t, nil)
		f.fk.AddUser(at.Affected)
		f.fk.AddGroup(testGroup, "")
		f.fk.Force(idptest.CallJoin, http.StatusInternalServerError)
		if err := f.e.Create(context.Background(), f.cr); err == nil {
			t.Fatal("Create succeeded, want the IdP failure")
		}
		recs := at.Pick(f.records(), auditActionJoinGroup, "put", audit.OutcomeFailure)
		f.AssertRecords(t, recs, 1, allBodies)
		f.assertTarget(t, recs[0], "PUT", "500")
	})
	t.Run("before the wire", func(t *testing.T) {
		f := newAuditFixture(t, nil)
		f.fk.AddGroup(testGroup, "") // the user went away since Observe
		if err := f.e.Create(context.Background(), f.cr); err == nil {
			t.Fatal("Create succeeded, want user not found")
		}
		recs := at.Pick(f.records(), auditActionJoinGroup, "put", audit.OutcomeFailure)
		f.AssertRecords(t, recs, 1, allBodies)
		a := at.Attrs(recs[0])
		if _, ok := a[audit.KeyHTTPStatusCode]; ok {
			t.Error("a write that never reached the IdP carries a status code")
		}
		if _, ok := a[audit.KeyHTTPMethod]; ok {
			t.Error("a write that never reached the IdP carries http.request.method")
		}
	})
}

// Already a member: Join sends nothing, so nothing is recorded, and the
// exclusion is counted.
func TestAuditJoinAlreadyAppliedCounts(t *testing.T) {
	f := newAuditFixture(t, nil)
	f.member()
	if err := f.e.Update(context.Background(), f.cr); err != nil {
		t.Fatal(err)
	}
	if n := len(f.records()); n != 0 {
		t.Fatalf("%d records with nothing sent", n)
	}
	if n := f.ExcludedCount(t, auditActionJoinGroup, auditing.ReasonAlreadyApplied); n != 1 {
		t.Fatalf("excluded{membership.join,already_applied} = %d, want 1", n)
	}
}

// --- membership.leave -------------------------------------------------------

func TestAuditLeaveSuccess(t *testing.T) {
	f := newAuditFixture(t, nil)
	f.member()
	if err := f.e.Delete(context.Background(), f.cr); err != nil {
		t.Fatal(err)
	}
	recs := at.Pick(f.records(), auditActionLeaveGroup, "delete", audit.OutcomeSuccess)
	f.AssertRecords(t, recs, 1, allBodies)
	f.assertTarget(t, recs[0], "DELETE", "204")
}

func TestAuditLeaveFailure(t *testing.T) {
	f := newAuditFixture(t, nil)
	f.member()
	f.fk.Force(idptest.CallLeave, http.StatusForbidden)
	if err := f.e.Delete(context.Background(), f.cr); err == nil {
		t.Fatal("Delete succeeded, want the IdP failure")
	}
	recs := at.Pick(f.records(), auditActionLeaveGroup, "delete", audit.OutcomeFailure)
	f.AssertRecords(t, recs, 1, allBodies)
	f.assertTarget(t, recs[0], "DELETE", "403")
}

// IL4: a 404 on the DELETE means the membership is not in effect (the user
// or the group went away in between). Nothing was removed: no record, no
// "left" Event, the exclusion counted. The trail, the log and the Event agree.
func TestAuditLeaveNotFoundIsAlreadyApplied(t *testing.T) {
	f := newAuditFixture(t, nil)
	ev := &events{}
	f.e.rec = ev
	f.fk.AddUser(at.Affected)
	f.fk.AddGroup(testGroup, "")
	f.fk.Force(idptest.CallLeave, http.StatusNotFound)
	if err := f.e.Delete(context.Background(), f.cr); err != nil {
		t.Fatal(err)
	}
	if n := len(f.records()); n != 0 {
		t.Fatalf("%d records for a membership that was not in effect", n)
	}
	if n := f.ExcludedCount(t, auditActionLeaveGroup, auditing.ReasonAlreadyApplied); n != 1 {
		t.Fatalf("excluded{membership.leave,already_applied} = %d, want 1", n)
	}
	if ev.has(reasonGroupLeft) {
		t.Fatal("a GroupLeft Event for a membership that was not removed")
	}
}

// The "left" Event goes with a recorded removal.
func TestLeftEventGoesWithTheRecord(t *testing.T) {
	f := newAuditFixture(t, nil)
	ev := &events{}
	f.e.rec = ev
	f.member()
	if err := f.e.Delete(context.Background(), f.cr); err != nil {
		t.Fatal(err)
	}
	if !ev.has(reasonGroupLeft) || len(at.Pick(f.records(), auditActionLeaveGroup, "delete", audit.OutcomeSuccess)) != 1 {
		t.Fatal("a removal must carry both the GroupLeft Event and its record")
	}
}

// events captures the Kubernetes Events a controller emits.
type events struct{ reasons []plumbingevent.Reason }

func (e *events) Event(_ runtime.Object, ev plumbingevent.Event) {
	e.reasons = append(e.reasons, ev.Reason)
}
func (e *events) has(r plumbingevent.Reason) bool {
	for _, x := range e.reasons {
		if x == r {
			return true
		}
	}
	return false
}

// IL3: waiting for the user or the group is not an unchanged reconcile.
func TestAuditWaitingIsNotCountedAsUnchanged(t *testing.T) {
	for name, setup := range map[string]func(f *auditFixture){
		"no user":  func(f *auditFixture) { f.fk.AddGroup(testGroup, "") },
		"no group": func(f *auditFixture) { f.fk.AddUser(at.Affected) },
	} {
		t.Run(name, func(t *testing.T) {
			f := newAuditFixture(t, nil)
			setup(f)
			observe(t, f.e, f.cr)
			if n := f.ExcludedCount(t, auditing.ActionReconcile, auditing.ReasonUnchanged); n != 0 {
				t.Fatalf("excluded{reconcile,unchanged} = %d while waiting", n)
			}
			if n := f.ExcludedCount(t, auditing.ActionReconcile, auditing.ReasonWaiting); n != 1 {
				t.Fatalf("excluded{reconcile,waiting} = %d, want 1", n)
			}
		})
	}
}

// No user at the IdP: Leave sends nothing, so nothing is recorded.
func TestAuditLeaveAlreadyAppliedCounts(t *testing.T) {
	f := newAuditFixture(t, nil)
	f.fk.AddGroup(testGroup, "")
	if err := f.e.Delete(context.Background(), f.cr); err != nil {
		t.Fatal(err)
	}
	if n := len(f.records()); n != 0 {
		t.Fatalf("%d records with nothing sent", n)
	}
	if n := f.ExcludedCount(t, auditActionLeaveGroup, auditing.ReasonAlreadyApplied); n != 1 {
		t.Fatalf("excluded{membership.leave,already_applied} = %d, want 1", n)
	}
}

// --- the AUDIT-7 predicate: an unchanged reconcile --------------------------

func TestAuditUnchangedReconcileWritesNothingAndCounts(t *testing.T) {
	f := newAuditFixture(t, nil)
	f.member()
	if obs := observe(t, f.e, f.cr); !obs.ResourceUpToDate {
		t.Fatal("a membership in place is not up to date")
	}
	if n := len(f.records()); n != 0 {
		t.Fatalf("an unchanged reconcile wrote %d records", n)
	}
	if n := f.ExcludedCount(t, auditing.ActionReconcile, auditing.ReasonUnchanged); n != 1 {
		t.Fatalf("excluded{reconcile,unchanged} = %d, want 1", n)
	}
}

// --- auditschema: every shape over the wire ---------------------------------

func TestRecordsPassAuditschema(t *testing.T) {
	col, logger := at.NewCollector(t)
	ctx := context.Background()
	scenarios := []struct {
		name string
		run  func(f *auditFixture)
		want int
	}{
		{"join", func(f *auditFixture) {
			f.fk.AddUser(at.Affected)
			f.fk.AddGroup(testGroup, "")
			_ = f.e.Create(ctx, f.cr)
		}, 1},
		{"join refused", func(f *auditFixture) {
			f.fk.AddUser(at.Affected)
			f.fk.AddGroup(testGroup, "")
			f.fk.Force(idptest.CallJoin, http.StatusInternalServerError)
			_ = f.e.Create(ctx, f.cr)
		}, 1},
		{"join, user gone", func(f *auditFixture) { f.fk.AddGroup(testGroup, ""); _ = f.e.Create(ctx, f.cr) }, 1},
		{"leave", func(f *auditFixture) { f.member(); _ = f.e.Delete(ctx, f.cr) }, 1},
		{"leave refused", func(f *auditFixture) {
			f.member()
			f.fk.Force(idptest.CallLeave, http.StatusForbidden)
			_ = f.e.Delete(ctx, f.cr)
		}, 1},
		{"leave 404", func(f *auditFixture) {
			f.fk.AddUser(at.Affected)
			f.fk.AddGroup(testGroup, "")
			f.fk.Force(idptest.CallLeave, http.StatusNotFound)
			_ = f.e.Delete(ctx, f.cr)
		}, 0},
	}
	want := 0
	for _, s := range scenarios {
		before := col.Count()
		s.run(newAuditFixture(t, logger))
		if got := col.Count() - before; got != s.want {
			t.Fatalf("%s: %d record(s) reached the collector, want %d", s.name, got, s.want)
		}
		want += s.want
	}
	col.CheckAuditschema(t, want)
}
