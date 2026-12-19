package groupmembership

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/krateo-platformops/audit"
	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
	at "github.com/krateo-platformops/identity-lifecycle/internal/auditing/auditingtest"
	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"
	otellog "go.opentelemetry.io/otel/log"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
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
		t.Errorf("membership.group %q, want the full path %q (the record names the group itself)", a[audit.KeyMembershipGroup], testGroup)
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
}

// krateo.audit.membership.group is identity-bearing (audit schema, identity: true): it is on the audit
// record, and on no span (the audit table is its only home). The control is the record itself.
func TestMembershipGroupStaysOffTheSpans(t *testing.T) {
	f := newAuditFixture(t, nil, nil)
	f.settle(t)
	ctx, span := f.Tracer.Start(context.Background(), "test")
	if err := f.e.Create(ctx, f.cr); err != nil {
		t.Fatal(err)
	}
	span.End()
	recs := at.Pick(f.records(), auditActionJoinGroup, "create", audit.OutcomeSuccess)
	f.AssertRecords(t, recs, 1, allBodies)
	if got := at.Attrs(recs[0])[audit.KeyMembershipGroup]; got != testGroup {
		t.Fatalf("control: the record carries membership.group %q, want %q", got, testGroup)
	}
	spans := f.Spans.Ended()
	if len(spans) == 0 {
		t.Fatal("control: no span ended, the check below would prove nothing")
	}
	for _, sp := range spans {
		for _, kv := range sp.Attributes() {
			if string(kv.Key) == audit.KeyMembershipGroup || strings.Contains(kv.Value.Emit(), testGroup) {
				t.Errorf("span %q carries %s = %q (identity: true, audit table only)", sp.Name(), kv.Key, kv.Value.Emit())
			}
		}
		for _, ev := range sp.Events() {
			for _, kv := range ev.Attributes {
				if string(kv.Key) == audit.KeyMembershipGroup || strings.Contains(kv.Value.Emit(), testGroup) {
					t.Errorf("span %q event %q carries %s", sp.Name(), ev.Name, kv.Key)
				}
			}
		}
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
	_ = unstructured.SetNestedMap(kog.Object, map[string]any{"member": member}, "status")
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
	f2.AssertRecords(t, recs, 1, allBodies)
	f2.assertTarget(t, recs[0], "DELETE")
}

func TestAuditLeaveFailure(t *testing.T) {
	f := newAuditFixture(t, nil, nil)
	f2 := newAuditFixture(t, nil, map[string]bool{"delete": true}, memberKOG(f, true))
	f2.settle(t)
	if err := f2.e.Delete(context.Background(), f2.cr); err == nil {
		t.Fatal("Delete succeeded, want the apiserver failure")
	}
	recs := at.Pick(f2.records(), auditActionLeaveGroup, "delete", audit.OutcomeFailure)
	f2.AssertRecords(t, recs, 1, allBodies)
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
		{"leave of a non-member", func() *auditFixture {
			return newAuditFixture(t, logger, nil, memberKOG(newAuditFixture(t, nil, nil), false))
		}, func(f *auditFixture) { f.settle(t); _ = f.e.Delete(ctx, f.cr) }, 0},
	}
	want := 0
	for _, s := range scenarios {
		before := col.Count()
		f := s.run()
		s.do(f)
		if got := col.Count() - before; got != s.want {
			t.Fatalf("%s: %d record(s) reached the collector, want %d", s.name, got, s.want)
		}
		want += s.want
	}
	col.CheckAuditschema(t, want)
}
