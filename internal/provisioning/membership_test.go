package provisioning

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/audit/audittest"
	otelattr "go.opentelemetry.io/otel/attribute"

	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
	at "github.com/krateo-platformops/identity-lifecycle/internal/auditing/auditingtest"
)

// The records that tie a GroupMembership to the invitation or request that made it.

var cause = audit.CauseRef{
	Group: "identity.krateo.io", Version: "v1alpha1", Resource: "accountinvitations",
	Namespace: at.SandboxNamespace, Name: "inv-1", UID: "uid-invitation", Generation: 3,
}

type memFixture struct {
	*at.Harness
	kube  client.Client
	steps *Steps
	req   Request
	ctx   context.Context
	end   func()
}

// memberships builds the fixture: the fake API server, with the namespace labelled as the preview sandbox, whose create and delete answer
// as the funcs say (nil: as the fake does).
func memberships(t *testing.T, create, del func(error) error, objs ...client.Object) *memFixture {
	t.Helper()
	h := at.New(t, nil)
	sch := runtime.NewScheme()
	if err := corev1.AddToScheme(sch); err != nil {
		t.Fatal(err)
	}
	if err := groupmembershipv1alpha1.SchemeBuilder.AddToScheme(sch); err != nil {
		t.Fatal(err)
	}
	sandbox := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: at.SandboxNamespace, Labels: map[string]string{auditing.PreviewLabel: auditing.PreviewLabelValue}}}
	kube := fake.NewClientBuilder().WithScheme(sch).WithObjects(append(objs, sandbox)...).WithInterceptorFuncs(interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, o ...client.CreateOption) error {
			if create != nil {
				if err := create(nil); err != nil {
					obj.SetUID("") // a refused create made no object: it has no uid
					return err
				}
			}
			if obj.GetUID() == "" {
				obj.SetUID(types.UID("uid-" + obj.GetName())) // a real API server gives every object it creates a uid, and the record of the create carries it
			}
			return c.Create(ctx, obj, o...)
		},
		Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, o ...client.DeleteOption) error {
			if del != nil {
				if err := del(nil); err != nil {
					return err
				}
			}
			return c.Delete(ctx, obj, o...)
		},
	}).Build()
	ctx, span := h.Tracer.Start(context.Background(), "test")
	return &memFixture{Harness: h, kube: kube, ctx: ctx, end: func() { span.End() }, req: Request{Cause: cause, Origin: OriginInvitation, Username: at.Affected},
		steps: &Steps{Kube: kube, Reader: kube, Audit: h.Emitter, Excluded: h.Excluded}}
}

func wantMembership(group string) *groupmembershipv1alpha1.GroupMembership {
	spec := groupmembershipv1alpha1.GroupMembershipSpec{Username: at.Affected, Group: group}
	spec.IdentityProvider.Realm = "krateo"
	gm := NewMembership(at.SandboxNamespace, "ada-join", spec)
	return gm
}

var memberBodies = map[string]bool{BodyMembershipObjectCreated: true, BodyMembershipObjectCreateFailed: true, BodyMembershipObjectDeleted: true, BodyMembershipObjectDeleteFailed: true}

func refused(_ string) func(error) error {
	return func(error) error {
		return kerrors.NewForbidden(schema.GroupResource{Group: "identity.krateo.io", Resource: "groupmemberships"}, "ada-join", fmt.Errorf("refused for %s bearing %s", at.Identity, at.Token))
	}
}

func TestJoinRecordsTheCreateWithTheInvitationAsCause(t *testing.T) {
	f := memberships(t, nil, nil)
	got, err := f.steps.Join(f.ctx, f.req, wantMembership("/tenants"))
	f.end()
	if err != nil || !got.Created {
		t.Fatalf("created %v, error %v", got.Created, err)
	}
	recs := f.Rec.Records()
	f.AssertRecords(t, recs, 1, memberBodies)
	a := at.Attrs(recs[0])
	held := got.Membership
	for k, want := range map[string]string{
		audit.KeyAction: "membership.request", audit.KeyVerb: "create", audit.KeyHTTPMethod: "POST", audit.KeyOutcome: audit.OutcomeSuccess,
		audit.KeyObjectResource: "groupmemberships", audit.KeyObjectKind: "GroupMembership", audit.KeyObjectAPIGroup: "identity.krateo.io",
		audit.KeyObjectName: "ada-join", audit.KeyNamespace: at.SandboxNamespace, audit.KeyObjectUID: string(held.UID), audit.KeyPreview: "true",
		audit.KeyCauseResource: "accountinvitations", audit.KeyCauseUID: "uid-invitation", audit.KeyCauseName: "inv-1", audit.KeyCauseGeneration: "3",
		audit.KeyMembershipGroup: "/tenants",
		// The invitation stands behind the object: origin, reference by group, resource and uid, name and namespace for an invitation.
		audit.KeyMembershipOrigin: "invitation", audit.KeyMembershipOriginRefAPIGroup: "identity.krateo.io",
		audit.KeyMembershipOriginRefResource: "accountinvitations", audit.KeyMembershipOriginRefUID: "uid-invitation",
		audit.KeyMembershipOriginRefName: "inv-1", audit.KeyMembershipOriginRefNamespace: at.SandboxNamespace,
	} {
		if a[k] != want {
			t.Errorf("%s = %q, want %q", k, a[k], want)
		}
	}
	if _, ok := a[audit.KeyErrorType]; ok {
		t.Errorf("error.type on a success")
	}
	if a[audit.KeyObjectResourceVersion] == "" {
		t.Errorf("the record does not carry the resourceVersion the API server answered")
	}
	if recs[0].Body().AsString() != BodyMembershipObjectCreated {
		t.Errorf("body %q", recs[0].Body().AsString())
	}
}

// A group that is a name and not a path is handed over as it is: the library leaves the key out and the record names the gap
// (marker membership_group), so that audit.Check answers "incomplete" and not "missing". Nothing turns a name into a path.
func TestJoinHandsOverABareNameAndTheRecordNamesTheGap(t *testing.T) {
	f := memberships(t, nil, nil)
	if _, err := f.steps.Join(f.ctx, f.req, wantMembership("tenants")); err != nil {
		t.Fatal(err)
	}
	f.end()
	recs := f.Rec.Records()
	if len(recs) != 1 {
		t.Fatalf("%d records", len(recs))
	}
	a := at.Attrs(recs[0])
	if v, ok := a[audit.KeyMembershipGroup]; ok {
		t.Fatalf("a name became the membership group %q", v)
	}
	if !strings.Contains(a[audit.KeyIncomplete], "membership_group") {
		t.Fatalf("the gap is not named: %s = %q", audit.KeyIncomplete, a[audit.KeyIncomplete])
	}
	if !hasViolation(audittest.Attributes(recs[0]), audit.KeyMembershipGroup, audit.ReasonIncomplete) {
		t.Fatalf("audit.Check does not answer incomplete for the group: %v", audit.Check(audit.WriterController, audittest.Attributes(recs[0])))
	}
	// Nothing but the group is wrong with the record.
	audittest.AssertConformant(t, audit.WriterController, recs[0], audittest.AllowIncomplete(audit.KeyMembershipGroup))
}

func hasViolation(attrs []otelattr.KeyValue, key string, reason audit.Reason) bool {
	for _, v := range audit.Check(audit.WriterController, attrs) {
		if v.Key == key && v.Reason == reason {
			return true
		}
	}
	return false
}

// An access request is the origin: the reference names the group, resource and uid, and never the request's name or namespace.
func TestAccessRequestOriginCarriesNoName(t *testing.T) {
	f := memberships(t, nil, nil)
	f.req.Origin = OriginAccessRequest
	f.req.Cause = audit.CauseRef{Group: "access.krateo.io", Version: "v1alpha1", Resource: "accessrequests", Namespace: at.SandboxNamespace,
		Name: "request-1", UID: "uid-request", Generation: 1}
	if _, err := f.steps.Join(f.ctx, f.req, wantMembership("/tenants")); err != nil {
		t.Fatal(err)
	}
	f.end()
	recs := f.Rec.Records()
	f.AssertRecords(t, recs, 1, memberBodies)
	a := at.Attrs(recs[0])
	for k, want := range map[string]string{audit.KeyMembershipOrigin: "access_request", audit.KeyMembershipOriginRefAPIGroup: "access.krateo.io",
		audit.KeyMembershipOriginRefResource: "accessrequests", audit.KeyMembershipOriginRefUID: "uid-request"} {
		if a[k] != want {
			t.Errorf("%s = %q, want %q", k, a[k], want)
		}
	}
	for _, k := range []string{audit.KeyMembershipOriginRefName, audit.KeyMembershipOriginRefNamespace} {
		if v, ok := a[k]; ok {
			t.Errorf("%s = %q on an access request", k, v)
		}
	}
}

// Without an origin the record would not be valid (no mark excuses it on these two actions): the step says so in the test and never writes
// "direct" in its place.
func TestARequestWithoutAnOriginIsNeverDirect(t *testing.T) {
	f := memberships(t, nil, nil)
	f.req.Origin = ""
	if _, err := f.steps.Join(f.ctx, f.req, wantMembership("/tenants")); err != nil {
		t.Fatal(err)
	}
	f.end()
	recs := f.Rec.Records()
	if v, ok := at.Attrs(recs[0])[audit.KeyMembershipOrigin]; ok {
		t.Fatalf("origin %q written without an origin", v)
	}
	if !hasViolation(audittest.Attributes(recs[0]), audit.KeyMembershipOrigin, audit.ReasonMissing) {
		t.Fatalf("Check does not call the missing origin missing: %v", audit.Check(audit.WriterController, audittest.Attributes(recs[0])))
	}
}

// Every failed request or withdraw carries error.type, from the library's closed list and never from the error's text.
func TestAFailedRequestAndWithdrawCarryAnErrorType(t *testing.T) {
	gr := schema.GroupResource{Group: "identity.krateo.io", Resource: "groupmemberships"}
	for name, c := range map[string]struct {
		err  error
		want string
	}{
		"forbidden":   {kerrors.NewForbidden(gr, "x", fmt.Errorf("text %s", at.Identity)), audit.ErrorTypeDelegatedRefused},
		"invalid":     {kerrors.NewBadRequest("text " + at.Identity), audit.ErrorTypeDelegatedRefused},
		"too many":    {kerrors.NewTooManyRequests("text", 1), audit.ErrorTypeRateLimited},
		"server":      {kerrors.NewInternalError(fmt.Errorf("text %s", at.Identity)), audit.ErrorTypeDelegatedFailed},
		"unavailable": {kerrors.NewServiceUnavailable("text"), audit.ErrorTypeDelegatedFailed},
		"timeout":     {context.DeadlineExceeded, audit.ErrorTypeNoAnswer},
		"other":       {fmt.Errorf("text %s", at.Identity), audit.ErrorTypeOther},
	} {
		t.Run(name, func(t *testing.T) {
			f := memberships(t, func(error) error { return c.err }, nil)
			_, _ = f.steps.Join(f.ctx, f.req, wantMembership("/tenants"))
			f.end()
			recs := f.Rec.Records()
			f.AssertRecords(t, recs, 1, memberBodies)
			a := at.Attrs(recs[0])
			if a[audit.KeyErrorType] != c.want {
				t.Fatalf("error.type = %q, want %q", a[audit.KeyErrorType], c.want)
			}
			if !slices.Contains(audit.ErrorTypes(), a[audit.KeyErrorType]) {
				t.Fatalf("error.type %q is not on the library's list", a[audit.KeyErrorType])
			}
		})
	}
	// The withdraw too.
	there := wantMembership("/tenants")
	there.UID = "uid-there"
	g := memberships(t, nil, refused("delete"), there)
	_ = g.steps.Leave(g.ctx, g.req, there)
	g.end()
	recs := g.Rec.Records()
	g.AssertRecords(t, recs, 1, memberBodies)
	if v := at.Attrs(recs[0])[audit.KeyErrorType]; v != audit.ErrorTypeDelegatedRefused {
		t.Fatalf("error.type = %q on a refused withdraw", v)
	}
}

// The object is there already: nothing is sent and nothing is recorded; a create that finds it there since the read is counted as excluded.
func TestJoinRecordsNothingWhenTheObjectIsThereAlready(t *testing.T) {
	f := memberships(t, nil, nil, wantMembership("/tenants"))
	got, err := f.steps.Join(f.ctx, f.req, wantMembership("/tenants"))
	f.end()
	if err != nil || got.Created {
		t.Fatalf("created %v, error %v", got.Created, err)
	}
	if n := len(f.Rec.Records()); n != 0 {
		t.Fatalf("%d record(s) for a membership that was there", n)
	}
	// The same call, with the object appearing between the read and the create: the create says it is there.
	g := memberships(t, func(error) error {
		return kerrors.NewAlreadyExists(schema.GroupResource{Group: "identity.krateo.io", Resource: "groupmemberships"}, "ada-join")
	}, nil)
	_, _ = g.steps.Join(g.ctx, g.req, wantMembership("/tenants")) // the second read finds nothing in this fake: an error is expected and not the point
	g.end()
	if n := len(g.Rec.Records()); n != 0 {
		t.Fatalf("%d record(s) for a create that found the object", n)
	}
	if n := g.ExcludedCount(t, ActionMembershipRequest, auditing.ReasonAlreadyApplied); n != 1 {
		t.Fatalf("excluded{membership.join,already_applied} = %d, want 1", n)
	}
}

// A refused create is recorded as a failure with the status the API server answered, and no text of its error reaches the record.
func TestJoinRecordsARefusedCreate(t *testing.T) {
	f := memberships(t, refused("create"), nil)
	_, err := f.steps.Join(f.ctx, f.req, wantMembership("/tenants"))
	f.end()
	if err == nil {
		t.Fatal("a refused create must be an error")
	}
	recs := f.Rec.Records()
	f.AssertRecords(t, recs, 1, memberBodies)
	a := at.Attrs(recs[0])
	if a[audit.KeyOutcome] != audit.OutcomeFailure || a[audit.KeyHTTPStatusCode] != "403" || a[audit.KeyAction] != "membership.request" {
		t.Fatalf("outcome %q, status %q, action %q", a[audit.KeyOutcome], a[audit.KeyHTTPStatusCode], a[audit.KeyAction])
	}
	if recs[0].Body().AsString() != BodyMembershipObjectCreateFailed {
		t.Fatalf("body %q", recs[0].Body().AsString())
	}
	if strings.Contains(fmt.Sprint(a), "refused for") {
		t.Fatal("the text of the error reached the record")
	}
	if v, ok := a[audit.KeyObjectUID]; ok {
		t.Fatalf("a refused create made no object, and the record names a uid %q", v)
	}
}

func TestLeaveRecordsTheDelete(t *testing.T) {
	gm := wantMembership("/tenants")
	gm.UID = "uid-gm"
	f := memberships(t, nil, nil, gm)
	held := &groupmembershipv1alpha1.GroupMembership{}
	if err := f.kube.Get(f.ctx, client.ObjectKeyFromObject(gm), held); err != nil {
		t.Fatal(err)
	}
	if err := f.steps.Leave(f.ctx, f.req, held); err != nil {
		t.Fatal(err)
	}
	f.end()
	recs := f.Rec.Records()
	f.AssertRecords(t, recs, 1, memberBodies)
	a := at.Attrs(recs[0])
	for k, want := range map[string]string{
		audit.KeyAction: "membership.withdraw", audit.KeyVerb: "delete", audit.KeyHTTPMethod: "DELETE", audit.KeyOutcome: audit.OutcomeSuccess,
		audit.KeyObjectUID: "uid-gm", audit.KeyObjectName: "ada-join", audit.KeyCauseUID: "uid-invitation", audit.KeyMembershipGroup: "/tenants",
	} {
		if a[k] != want {
			t.Errorf("%s = %q, want %q", k, a[k], want)
		}
	}
	if err := f.kube.Get(f.ctx, client.ObjectKeyFromObject(gm), &groupmembershipv1alpha1.GroupMembership{}); !kerrors.IsNotFound(err) {
		t.Fatalf("the object is still there: %v", err)
	}
}

// Something that is gone already: nothing is recorded, it is counted as excluded, and it is no error. A refused delete is recorded.
func TestLeaveOfWhatIsGoneAndRefused(t *testing.T) {
	gone := wantMembership("/tenants")
	gone.UID = "uid-gone"
	f := memberships(t, nil, nil)
	if err := f.steps.Leave(f.ctx, f.req, gone); err != nil {
		t.Fatalf("a delete of what is gone must not be an error: %v", err)
	}
	f.end()
	if n := len(f.Rec.Records()); n != 0 {
		t.Fatalf("%d record(s) for a delete of what was gone", n)
	}
	if n := f.ExcludedCount(t, ActionMembershipWithdraw, auditing.ReasonAlreadyApplied); n != 1 {
		t.Fatalf("excluded{membership.leave,already_applied} = %d, want 1", n)
	}

	there := wantMembership("/tenants")
	there.UID = "uid-there"
	g := memberships(t, nil, refused("delete"), there)
	if err := g.steps.Leave(g.ctx, g.req, there); err == nil {
		t.Fatal("a refused delete must be an error")
	}
	g.end()
	recs := g.Rec.Records()
	g.AssertRecords(t, recs, 1, memberBodies)
	a := at.Attrs(recs[0])
	if a[audit.KeyOutcome] != audit.OutcomeFailure || a[audit.KeyHTTPStatusCode] != "403" || recs[0].Body().AsString() != BodyMembershipObjectDeleteFailed {
		t.Fatalf("outcome %q, status %q, body %q", a[audit.KeyOutcome], a[audit.KeyHTTPStatusCode], recs[0].Body().AsString())
	}
}

// Without an emitter (the audit plane is off) nothing is recorded and nothing fails.
func TestMembershipStepsWorkWithoutAnEmitter(t *testing.T) {
	f := memberships(t, nil, nil)
	f.steps.Audit = nil
	if _, err := f.steps.Join(f.ctx, f.req, wantMembership("/tenants")); err != nil {
		t.Fatal(err)
	}
	f.end()
	if n := len(f.Rec.Records()); n != 0 {
		t.Fatalf("%d records", n)
	}
}

// The records of a request and a withdraw as the controller really makes them, with made-up names, for the owners of the audit library
// (AUDIT_SAMPLES_FILE; without it the test only checks that the records conform).
func TestMembershipSamples(t *testing.T) {
	cases := []struct {
		label  string
		origin string
		cause  audit.CauseRef
		del    bool
		fail   func(error) error
	}{
		{"membership.request, invitation, success", OriginInvitation, cause, false, nil},
		{"membership.request, access request, success", OriginAccessRequest, audit.CauseRef{Group: "identity.krateo.io", Version: "v1alpha1",
			Resource: "accessrequests", Namespace: at.SandboxNamespace, Name: "request-ada", UID: "uid-request-ada", Generation: 1}, false, nil},
		{"membership.request, invitation, failure (refused 403)", OriginInvitation, cause, false, refused("create")},
		{"membership.withdraw, invitation, success", OriginInvitation, cause, true, nil},
	}
	for _, c := range cases {
		t.Run(c.label, func(t *testing.T) {
			var f *memFixture
			gm := wantMembership("/tenants/team-a")
			gm.Spec.Username = "ada.example"
			if c.del {
				gm.UID = "uid-gm-ada" // only an object that exists has a uid: not on a create, and a refused create least of all
			}
			if c.del {
				f = memberships(t, nil, nil, gm)
			} else {
				f = memberships(t, c.fail, nil)
			}
			f.req.Origin, f.req.Cause = c.origin, c.cause
			f.req.Username = "ada.example"
			if c.del {
				held := &groupmembershipv1alpha1.GroupMembership{}
				if err := f.kube.Get(f.ctx, client.ObjectKeyFromObject(gm), held); err != nil {
					t.Fatal(err)
				}
				_ = f.steps.Leave(f.ctx, f.req, held)
			} else {
				_, _ = f.steps.Join(f.ctx, f.req, gm)
			}
			f.end()
			recs := f.Rec.Records()
			if len(recs) != 1 {
				t.Fatalf("%d records", len(recs))
			}
			audittest.AssertConformant(t, audit.WriterController, recs[0])
			at.Sample(t, c.label, recs[0])
		})
	}
}
