package groupmembership

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/audit/audittest"
	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
	at "github.com/krateo-platformops/identity-lifecycle/internal/auditing/auditingtest"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"
	otellog "go.opentelemetry.io/otel/log"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

// The write sites of the GroupMembership controller (membership.join,
// membership.leave), tested through the real OTel Logs SDK against audit schema
// v1 (writer class controller), AUDIT-4 (identity-lifecycle#24). The member is
// the Affected sentinel; every error the apiserver returns also carries the
// Identity and Token sentinels.

var allBodies = map[string]bool{
	bodyJoined: true, bodyJoinFailed: true, bodyLeft: true, bodyLeaveFailed: true,
}

type auditFixture struct {
	*at.Harness
	kube client.Client
	e    *external
	cr   *groupmembershipv1alpha1.GroupMembership
}

// newAuditFixture builds an external whose apiserver refuses the writes named in fail.
func newAuditFixture(t *testing.T, logger otellog.Logger, fail map[string]bool, objs ...client.Object) *auditFixture {
	t.Helper()
	h := at.New(t, logger)
	cr := newGroupMembership("http://unused")
	cr.Namespace, cr.UID, cr.Generation = at.SandboxNamespace, "uid-membership", 2
	cr.Spec.Username = at.Affected

	sandbox := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: at.SandboxNamespace,
		Labels: map[string]string{auditing.PreviewLabel: auditing.PreviewLabelValue}}}
	kube := newKubeWith(t, interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, o ...client.CreateOption) error {
			if fail["create"] {
				return fmt.Errorf("refused for %s bearing %s", at.Identity, at.Token)
			}
			if obj.GetUID() == "" {
				obj.SetUID(types.UID("uid-" + obj.GetName())) // an API server gives the object it creates a uid; a refused create (above) makes none
			}
			return c.Create(ctx, obj, o...)
		},
		Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, o ...client.DeleteOption) error {
			if fail["delete"] {
				return fmt.Errorf("refused for %s bearing %s", at.Identity, at.Token)
			}
			return c.Delete(ctx, obj, o...)
		},
	}, append(objs, sandbox)...)
	return &auditFixture{Harness: h, kube: kube, cr: cr, e: &external{
		kube: kube, nsReader: kube, opts: testOpts(),
		log: logging.NewNopLogger(), rec: plumbingevent.NewNopRecorder(),
		audit: h.Emitter, excluded: h.Excluded, tracer: h.Tracer,
	}}
}

func (f *auditFixture) records() []sdklog.Record { return f.Rec.Records() }

func (f *auditFixture) assertTarget(t *testing.T, r sdklog.Record, method string) {
	t.Helper()
	a := at.Attrs(r)
	if a[audit.KeyHTTPMethod] != method {
		t.Errorf("method %q, want %s", a[audit.KeyHTTPMethod], method)
	}
	// A Kubernetes write: the KeycloakUserGroupMembership in object_ref, in the
	// preview sandbox the namespace is labelled as, and the GroupMembership
	// reconciled in cause_ref at its generation.
	if a[audit.KeyObjectResource] != "keycloakusergroupmemberships" || a[audit.KeyObjectKind] != "KeycloakUserGroupMembership" ||
		a[audit.KeyObjectAPIGroup] != "keycloak.ogen.krateo.io" || a[audit.KeyObjectName] != f.cr.Name || a[audit.KeyNamespace] != at.SandboxNamespace {
		t.Errorf("object_ref %v", a)
	}
	if a[audit.KeyPreview] != "true" {
		t.Errorf("preview %q, want true (the namespace is the sandbox)", a[audit.KeyPreview])
	}
	if a[audit.KeyCauseResource] != groupmembershipv1alpha1.GroupMembershipResource || a[audit.KeyCauseUID] != "uid-membership" ||
		a[audit.KeyCauseNamespace] != at.SandboxNamespace || a[audit.KeyCauseGeneration] != "2" {
		t.Errorf("cause_ref %q uid %q namespace %q generation %q", a[audit.KeyCauseResource], a[audit.KeyCauseUID], a[audit.KeyCauseNamespace], a[audit.KeyCauseGeneration])
	}
	if a[audit.KeyMembershipGroup] != testGroup {
		t.Errorf("membership.group %q, want the full path %q", a[audit.KeyMembershipGroup], testGroup)
	}
	// The only gap a membership.leave marks is who caused it (acted_by_name); a valid group and a known origin leave none.
	if v, ok := a[audit.KeyIncomplete]; ok && !(method == "DELETE" && v == "acted_by_name") {
		t.Errorf("a valid membership.group left a gap marker: %q", v)
	}
	if _, ok := a[audit.KeyServerAddress]; ok {
		t.Error("a Kubernetes write carries server.address (the KOG writes to the identity provider, not this controller)")
	}
}

func (f *auditFixture) settle(t *testing.T) {
	t.Helper()
	if _, err := f.e.Observe(context.Background(), f.cr); err != nil {
		t.Fatal(err)
	}
}

// leaveGaps are the gaps of a membership.leave this controller writes: who caused the membership to end is not known to it, and the record
// says so (marker acted_by_name; v0.34.0). That is intended and no finding: every other gap fails.
var leaveGaps = audittest.AllowIncomplete(audit.KeyActedByName)

// --- membership.join --------------------------------------------------------

func TestAuditJoinSuccess(t *testing.T) {
	f := newAuditFixture(t, nil, nil)
	f.settle(t)
	if err := f.e.Create(context.Background(), f.cr); err != nil {
		t.Fatal(err)
	}
	recs := at.Pick(f.records(), auditActionJoinGroup, "create", audit.OutcomeSuccess)
	f.AssertRecords(t, recs, 1, allBodies)
	f.assertTarget(t, recs[0], "POST")
}

func TestAuditJoinFailure(t *testing.T) {
	f := newAuditFixture(t, nil, map[string]bool{"create": true})
	f.settle(t)
	if err := f.e.Create(context.Background(), f.cr); err == nil {
		t.Fatal("Create succeeded, want the apiserver failure")
	}
	recs := at.Pick(f.records(), auditActionJoinGroup, "create", audit.OutcomeFailure)
	f.AssertRecords(t, recs, 1, allBodies)
	f.assertTarget(t, recs[0], "POST")
	if v, ok := at.Attrs(recs[0])[audit.KeyObjectUID]; ok {
		t.Errorf("a refused create made no object, and the record names a uid %q", v)
	}
}

// stubResolver resolves every bare name to path (found false when path is empty).
type stubResolver struct{ path string }

func (r stubResolver) ResolveGroupPath(context.Context, string) (string, bool, error) {
	return r.path, r.path != "", nil
}

// A group given by bare name is recorded under the path it resolved to
// (status.groupPath), never under the bare name.
func TestAuditJoinOfABareGroupUsesTheResolvedPath(t *testing.T) {
	f := newAuditFixture(t, nil, nil)
	f.cr.Spec.Group = "team-a"
	f.e.resolver = func(context.Context) (idp.GroupResolver, error) { return stubResolver{"/tenants/team-a"}, nil }
	f.settle(t)
	if f.cr.Status.GroupPath != "/tenants/team-a" {
		t.Fatalf("control: status.groupPath %q", f.cr.Status.GroupPath)
	}
	// The status the reconciler hands to Create need not carry what Observe set:
	// the path the controller resolved is on the object it creates.
	f.cr.Status.GroupPath = ""
	if err := f.e.Create(context.Background(), f.cr); err != nil {
		t.Fatal(err)
	}
	recs := at.Pick(f.records(), auditActionJoinGroup, "create", audit.OutcomeSuccess)
	f.AssertRecords(t, recs, 1, allBodies)
	a := at.Attrs(recs[0])
	if a[audit.KeyMembershipGroup] != "/tenants/team-a" {
		t.Errorf("membership.group %q, want the resolved path", a[audit.KeyMembershipGroup])
	}
	if _, ok := a[audit.KeyIncomplete]; ok {
		t.Errorf("gap marker %q on a valid path", a[audit.KeyIncomplete])
	}
}

// The path of a group with another name is not taken for the group that was asked for: nothing is requested.
func TestABareGroupAnsweredWithAnotherGroup(t *testing.T) {
	f := newAuditFixture(t, nil, nil)
	f.cr.Spec.Group = "team-a"
	f.e.resolver = func(context.Context) (idp.GroupResolver, error) { return stubResolver{"/tenants/team-b"}, nil }
	_, err := f.e.Observe(context.Background(), f.cr)
	if err == nil || !strings.Contains(err.Error(), "another name") {
		t.Fatalf("error %v, want one that says the group has another name", err)
	}
	if f.cr.Status.GroupPath != "" || f.e.path != "" {
		t.Errorf("the path was taken: status %q, kept %q", f.cr.Status.GroupPath, f.e.path)
	}
}

// A leave of a bare-named group reads the path recorded on the object
// (status.groupPath, from the KOG object), not the name and not the IdP.
func TestAuditLeaveOfABareGroupUsesTheRecordedPath(t *testing.T) {
	f := newAuditFixture(t, nil, nil)
	f.cr.Spec.Group = "team-a"
	f2 := newAuditFixture(t, nil, nil, memberKOG(&auditFixture{cr: f.cr}, true))
	f2.cr.Spec.Group = "team-a"
	f2.settle(t)
	if f2.cr.Status.GroupPath != testGroup {
		t.Fatalf("control: status.groupPath %q, want %q", f2.cr.Status.GroupPath, testGroup)
	}
	if err := f2.e.Delete(context.Background(), f2.cr); err != nil {
		t.Fatal(err)
	}
	recs := at.Pick(f2.records(), auditActionLeaveGroup, "delete", audit.OutcomeSuccess)
	f2.AssertRecords(t, recs, 1, allBodies, leaveGaps)
	if got := at.Attrs(recs[0])[audit.KeyMembershipGroup]; got != testGroup {
		t.Errorf("membership.group %q, want the recorded path %q", got, testGroup)
	}
}

// membershipGroup never invents a path: a bare name with no resolved path is handed over as it is, the library leaves the key out and the
// record names the gap (marker membership_group).
func TestMembershipGroupUnresolvedIsHandedOverAndMarked(t *testing.T) {
	cases := map[string]struct{ spec, status, object, want string }{
		"spec path wins":         {"/tenants/team-a", "/other/path", "", "/tenants/team-a"},
		"bare name, status path": {"team-a", "/tenants/team-a", "", "/tenants/team-a"},
		"bare name, object path": {"team-a", "", "/tenants/team-a", "/tenants/team-a"},
		"bare name, unresolved":  {"team-a", "", "", "team-a"},
		"bare name, bare status": {"team-a", "team-a", "team-a", "team-a"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			cr := newGroupMembership("http://unused")
			cr.Spec.Group, cr.Status.GroupPath = c.spec, c.status
			kog := ownedKOG(cr, c.object)
			if got := membershipGroup(cr, kog); got != c.want {
				t.Fatalf("membershipGroup = %q, want %q", got, c.want)
			}
		})
	}
	f := newAuditFixture(t, nil, nil)
	f.settle(t)
	f.cr.Spec.Group, f.cr.Status.GroupPath = "team-a", ""
	f.e.path = "team-a"
	if err := f.e.Create(context.Background(), f.cr); err != nil {
		t.Fatal(err)
	}
	recs := at.Pick(f.records(), auditActionJoinGroup, "create", audit.OutcomeSuccess)
	f.AssertRecords(t, recs, 1, allBodies)
	a := at.Attrs(recs[0])
	if v, ok := a[audit.KeyMembershipGroup]; ok {
		t.Errorf("membership.group %q written for an unresolved group", v)
	}
	if v := a[audit.KeyIncomplete]; !strings.Contains(v, "membership_group") {
		t.Errorf("a group that is not a path must be marked membership_group: %q", v)
	}
}

// A membership that was in effect when the object is created (the upgrade of a
// GroupMembership written by the previous release) is not a join: nothing is
// recorded, and the exclusion is counted.
func TestAuditHandOverOfAMemberIsNotAJoin(t *testing.T) {
	f := newAuditFixture(t, nil, nil)
	f.cr.Status.Phase, f.cr.Status.Member = groupmembershipv1alpha1.PhaseMember, boolp(true)
	f.settle(t)
	if err := f.e.Create(context.Background(), f.cr); err != nil {
		t.Fatal(err)
	}
	if n := len(f.records()); n != 0 {
		t.Fatalf("%d records for a hand-over", n)
	}
	if n := f.ExcludedCount(t, auditActionJoinGroup, auditing.ReasonAlreadyApplied); n != 1 {
		t.Fatalf("excluded{membership.join,already_applied} = %d, want 1", n)
	}
}

// --- membership.leave -------------------------------------------------------

func memberKOG(f *auditFixture, member bool) *unstructured.Unstructured {
	kog := ownedKOG(f.cr, testGroup)
	kog.SetUID("uid-kog-ada") // the object as the API server holds it
	status := map[string]any{"member": member, "userId": "0b7c1d2e-0000-4000-8000-000000000001"}
	if !member {
		status["reason"] = "user not found in realm r: alice"
	}
	_ = unstructured.SetNestedMap(kog.Object, status, "status")
	return kog
}

func TestAuditLeaveSuccess(t *testing.T) {
	f := newAuditFixture(t, nil, nil)
	f2 := newAuditFixture(t, nil, nil, memberKOG(f, true))
	f2.settle(t)
	if err := f2.e.Delete(context.Background(), f2.cr); err != nil {
		t.Fatal(err)
	}
	recs := at.Pick(f2.records(), auditActionLeaveGroup, "delete", audit.OutcomeSuccess)
	f2.AssertRecords(t, recs, 1, allBodies, leaveGaps)
	f2.assertTarget(t, recs[0], "DELETE")
	// The leave carries the person's id (the KOG object's status.userId); the join may not have it and is not marked.
	if got := at.Attrs(recs[0])[audit.KeyAffectedUserUID]; got != "0b7c1d2e-0000-4000-8000-000000000001" {
		t.Fatalf("affected_user.uid = %q", got)
	}
}

func TestAuditLeaveFailure(t *testing.T) {
	f := newAuditFixture(t, nil, nil)
	f2 := newAuditFixture(t, nil, map[string]bool{"delete": true}, memberKOG(f, true))
	f2.settle(t)
	if err := f2.e.Delete(context.Background(), f2.cr); err == nil {
		t.Fatal("Delete succeeded, want the apiserver failure")
	}
	recs := at.Pick(f2.records(), auditActionLeaveGroup, "delete", audit.OutcomeFailure)
	f2.AssertRecords(t, recs, 1, allBodies, leaveGaps)
	f2.assertTarget(t, recs[0], "DELETE")
}

// A membership the KOG reports not in effect (the user or the group is missing)
// is not removed by the delete: no record, no "left" Event, the exclusion
// counted. The trail, the log and the Event agree.
func TestAuditLeaveOfANonMemberIsAlreadyApplied(t *testing.T) {
	f := newAuditFixture(t, nil, nil)
	f2 := newAuditFixture(t, nil, nil, memberKOG(f, false))
	ev := &events{}
	f2.e.rec = ev
	f2.settle(t)
	if err := f2.e.Delete(context.Background(), f2.cr); err != nil {
		t.Fatal(err)
	}
	if n := len(f2.records()); n != 0 {
		t.Fatalf("%d records for a membership that was not in effect", n)
	}
	if n := f2.ExcludedCount(t, auditActionLeaveGroup, auditing.ReasonAlreadyApplied); n != 1 {
		t.Fatalf("excluded{membership.leave,already_applied} = %d, want 1", n)
	}
	if ev.has(reasonGroupLeft) {
		t.Fatal("a GroupLeft Event for a membership that was not removed")
	}
}

// An object the KOG has not reported on is not deleted: no record, no Event, no
// exclusion counted (nothing was decided). Controls: reported objects, member
// true and false, are gone after the same Delete.
func TestAuditLeaveHeldUntilTheKOGReports(t *testing.T) {
	f := newAuditFixture(t, nil, nil)
	ev := &events{}
	held := newAuditFixture(t, nil, nil, ownedKOG(f.cr, testGroup))
	held.e.rec = ev
	held.settle(t)
	if err := held.e.Delete(context.Background(), held.cr); err == nil {
		t.Fatal("Delete succeeded on an object the KOG has not reported on")
	}
	if !kogExists(t, held.kube, held.cr) {
		t.Fatal("the unreported object was deleted")
	}
	if n := len(held.records()); n != 0 || ev.has(reasonGroupLeft) {
		t.Fatalf("a held leave wrote %d records / a GroupLeft Event", n)
	}
	if n := held.ExcludedCount(t, auditActionLeaveGroup, auditing.ReasonAlreadyApplied); n != 0 {
		t.Fatalf("excluded{membership.leave,already_applied} = %d for a held leave", n)
	}
	for _, member := range []bool{true, false} {
		r := newAuditFixture(t, nil, nil, memberKOG(f, member))
		r.settle(t)
		if err := r.e.Delete(context.Background(), r.cr); err != nil {
			t.Fatal(err)
		}
		if kogExists(t, r.kube, r.cr) {
			t.Fatalf("a reported object (member=%v) must be deleted", member)
		}
		want := 1
		if !member {
			want = 0
		}
		if n := len(at.Pick(r.records(), auditActionLeaveGroup, "delete", audit.OutcomeSuccess)); n != want {
			t.Fatalf("member=%v: %d leave records, want %d", member, n, want)
		}
	}
}

// The "left" Event goes with a recorded removal.
func TestLeftEventGoesWithTheRecord(t *testing.T) {
	f := newAuditFixture(t, nil, nil)
	f2 := newAuditFixture(t, nil, nil, memberKOG(f, true))
	ev := &events{}
	f2.e.rec = ev
	f2.settle(t)
	if err := f2.e.Delete(context.Background(), f2.cr); err != nil {
		t.Fatal(err)
	}
	if !ev.has(reasonGroupLeft) || len(at.Pick(f2.records(), auditActionLeaveGroup, "delete", audit.OutcomeSuccess)) != 1 {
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
	for name, reason := range map[string]string{
		"no user":  "user not found in realm r: alice",
		"no group": "group not found in realm r: /org-a/dev",
	} {
		t.Run(name, func(t *testing.T) {
			f := newAuditFixture(t, nil, nil)
			kog := ownedKOG(f.cr, testGroup)
			_ = unstructured.SetNestedMap(kog.Object, map[string]any{"member": false, "reason": reason}, "status")
			f2 := newAuditFixture(t, nil, nil, kog)
			observe(t, f2.e, f2.cr)
			if n := f2.ExcludedCount(t, auditing.ActionReconcile, auditing.ReasonUnchanged); n != 0 {
				t.Fatalf("excluded{reconcile,unchanged} = %d while waiting", n)
			}
			if n := f2.ExcludedCount(t, auditing.ActionReconcile, auditing.ReasonWaiting); n != 1 {
				t.Fatalf("excluded{reconcile,waiting} = %d, want 1", n)
			}
		})
	}
}

// --- the AUDIT-7 predicate: an unchanged reconcile --------------------------

func TestAuditUnchangedReconcileWritesNothingAndCounts(t *testing.T) {
	f := newAuditFixture(t, nil, nil)
	f2 := newAuditFixture(t, nil, nil, memberKOG(f, true))
	if obs := observe(t, f2.e, f2.cr); !obs.ResourceUpToDate {
		t.Fatal("a membership in place is not up to date")
	}
	if n := len(f2.records()); n != 0 {
		t.Fatalf("an unchanged reconcile wrote %d records", n)
	}
	if n := f2.ExcludedCount(t, auditing.ActionReconcile, auditing.ReasonUnchanged); n != 1 {
		t.Fatalf("excluded{reconcile,unchanged} = %d, want 1", n)
	}
}

// --- auditschema: every shape over the wire ---------------------------------

func TestRecordsPassAuditschema(t *testing.T) {
	col, logger := at.NewCollector(t)
	ctx := context.Background()
	scenarios := []struct {
		name string
		run  func() *auditFixture
		do   func(f *auditFixture)
		want int
	}{
		{"join", func() *auditFixture { return newAuditFixture(t, logger, nil) },
			func(f *auditFixture) { f.settle(t); _ = f.e.Create(ctx, f.cr) }, 1},
		{"join refused", func() *auditFixture { return newAuditFixture(t, logger, map[string]bool{"create": true}) },
			func(f *auditFixture) { f.settle(t); _ = f.e.Create(ctx, f.cr) }, 1},
		{"leave", func() *auditFixture {
			return newAuditFixture(t, logger, nil, memberKOG(newAuditFixture(t, nil, nil), true))
		},
			func(f *auditFixture) { f.settle(t); _ = f.e.Delete(ctx, f.cr) }, 1},
		{"leave refused", func() *auditFixture {
			return newAuditFixture(t, logger, map[string]bool{"delete": true}, memberKOG(newAuditFixture(t, nil, nil), true))
		}, func(f *auditFixture) { f.settle(t); _ = f.e.Delete(ctx, f.cr) }, 1},
		{"join by account id (name not known yet)", func() *auditFixture { return byIDFixture(newAuditFixture(t, logger, nil)) },
			func(f *auditFixture) { f.settle(t); _ = f.e.Create(ctx, f.cr) }, 1},
		{"leave by account id", func() *auditFixture {
			f0 := newAuditFixture(t, nil, nil)
			f0.cr.Spec.Username, f0.cr.Spec.AccountID = "", acct
			k := memberKOG(f0, true)
			_ = unstructured.SetNestedMap(k.Object, map[string]any{"member": true, "userId": acct, "username": "alice"}, "status")
			return byIDFixture(newAuditFixture(t, logger, nil, k))
		}, func(f *auditFixture) { f.settle(t); _ = f.e.Delete(ctx, f.cr) }, 1},
		{"leave of a non-member", func() *auditFixture {
			return newAuditFixture(t, logger, nil, memberKOG(newAuditFixture(t, nil, nil), false))
		}, func(f *auditFixture) { f.settle(t); _ = f.e.Delete(ctx, f.cr) }, 0},
	}
	want := 0
	for _, s := range scenarios {
		before := col.Count()
		f := s.run()
		s.do(f)
		f.AssertAllAllowed(t)
		if got := col.Count() - before; got != s.want {
			t.Fatalf("%s: %d record(s) reached the collector, want %d", s.name, got, s.want)
		}
		want += s.want
	}
	col.CheckAuditschema(t, want)
}

// byIDFixture makes the fixture's membership one by account id.
func byIDFixture(f *auditFixture) *auditFixture {
	f.cr.Spec.Username, f.cr.Spec.AccountID = "", acct
	return f
}
