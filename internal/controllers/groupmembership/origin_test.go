package groupmembership

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/audit/audittest"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
	at "github.com/krateo-platformops/identity-lifecycle/internal/auditing/auditingtest"
	corev1 "k8s.io/api/core/v1"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	accountinvitationv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accountinvitation/v1alpha1"
	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/accessrequest"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/accountinvitation"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

const (
	originNS    = "tenants-ns"
	originGroup = "/tenants"
)

func originScheme(t *testing.T, withKinds bool) *runtime.Scheme {
	t.Helper()
	s := testScheme(t)
	if withKinds {
		if err := accountinvitationv1alpha1.SchemeBuilder.AddToScheme(s); err != nil {
			t.Fatal(err)
		}
		if err := accessrequestv1alpha1.SchemeBuilder.AddToScheme(s); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func originObjects() []client.Object {
	return []client.Object{
		&accountinvitationv1alpha1.AccountInvitation{
			ObjectMeta: metav1.ObjectMeta{Name: "ada", Namespace: originNS, UID: "inv-uid"},
			Spec:       accountinvitationv1alpha1.AccountInvitationSpec{Username: "ada", Groups: []string{"/org-a/dev", originGroup}},
		},
		&accessrequestv1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{Name: "ar-1", Namespace: originNS, UID: "req-uid"},
			Spec:       accessrequestv1alpha1.AccessRequestSpec{Username: "bob"},
		},
	}
}

func originMembership(user, group string, ann map[string]string) *groupmembershipv1alpha1.GroupMembership {
	return &groupmembershipv1alpha1.GroupMembership{
		ObjectMeta: metav1.ObjectMeta{Name: "gm", Namespace: originNS, Annotations: ann},
		Spec:       groupmembershipv1alpha1.GroupMembershipSpec{Username: user, Group: group},
	}
}

func TestOriginIsKnownOnlyAfterTheClaimIsChecked(t *testing.T) {
	inv := map[string]string{accountinvitation.AnnotationInvitation: "ada", accountinvitation.AnnotationInvitationUID: "inv-uid"}
	req := map[string]string{accessrequest.AnnotationAccessRequest: "ar-1", accessrequest.AnnotationAccessRequestUID: "req-uid"}
	with := func(m map[string]string, k, v string) map[string]string {
		o := map[string]string{}
		for a, b := range m {
			o[a] = b
		}
		o[k] = v
		return o
	}
	wantInv := origin{Kind: originInvitation, APIGroup: "identity.krateo.io", Resource: "accountinvitations", UID: "inv-uid", Name: "ada"}
	wantReq := origin{Kind: originAccessRequest, APIGroup: "identity.krateo.io", Resource: "accessrequests", UID: "req-uid"}
	byStatus := originMembership("ada", "dev", inv)
	byStatus.Status.GroupPath = "/org-a/dev"

	cases := map[string]struct {
		gm        *groupmembershipv1alpha1.GroupMembership
		want      origin
		known     bool
		noRequest bool // the request controller is off: no request group
	}{
		"no annotation of ours is direct":                {gm: originMembership("carl", originGroup, nil), want: origin{Kind: originDirect}, known: true},
		"other annotations only are direct":              {gm: originMembership("carl", originGroup, map[string]string{"x": "y"}), want: origin{Kind: originDirect}, known: true},
		"an invitation that fits":                        {gm: originMembership("ada", "/org-a/dev", inv), want: wantInv, known: true},
		"a request that fits, without its name":          {gm: originMembership("bob", originGroup, req), want: wantReq, known: true},
		"an invitation's uid, another username":          {gm: originMembership("someone-else", "/org-a/dev", inv)},
		"a request's uid, another username":              {gm: originMembership("someone-else", originGroup, req)},
		"an invitation, but a group it does not ask for": {gm: originMembership("ada", "/other", inv)},
		"an invitation, group by the status path":        {gm: byStatus, want: wantInv, known: true},
		"an invitation, a bare group not resolved":       {gm: originMembership("ada", "dev", inv)},
		"a request, but not the request group":           {gm: originMembership("bob", "/org-a/dev", req)},
		"the uid of another object of that name":         {gm: originMembership("ada", "/org-a/dev", with(inv, accountinvitation.AnnotationInvitationUID, "older"))},
		"a request uid that differs":                     {gm: originMembership("bob", originGroup, with(req, accessrequest.AnnotationAccessRequestUID, "older"))},
		"the invitation is gone":                         {gm: originMembership("ada", "/org-a/dev", with(inv, accountinvitation.AnnotationInvitation, "withdrawn"))},
		"the request is gone":                            {gm: originMembership("bob", originGroup, with(req, accessrequest.AnnotationAccessRequest, "deleted"))},
		"a request name without uid (older)":             {gm: originMembership("bob", originGroup, map[string]string{accessrequest.AnnotationAccessRequest: "ar-1"})},
		"an invitation name without uid":                 {gm: originMembership("ada", "/org-a/dev", map[string]string{accountinvitation.AnnotationInvitation: "ada"})},
		"a uid without the name":                         {gm: originMembership("ada", "/org-a/dev", map[string]string{accountinvitation.AnnotationInvitationUID: "inv-uid"})},
		"both claims":                                    {gm: originMembership("ada", "/org-a/dev", with(inv, accessrequest.AnnotationAccessRequestUID, "req-uid"))},
		"adopted, never direct":                          {gm: originMembership("carl", originGroup, map[string]string{accessrequest.AnnotationAdopted: originGroup})},
		"a request, the request controller is off":       {gm: originMembership("bob", originGroup, req), noRequest: true},
		"no username at all":                             {gm: originMembership("", originGroup, req)},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			kube := fake.NewClientBuilder().WithScheme(originScheme(t, true)).WithObjects(originObjects()...).Build()
			e := &external{nsReader: kube, requestGroup: originGroup}
			if c.noRequest {
				e.requestGroup = ""
			}
			got, known := e.originOf(context.Background(), c.gm)
			if known != c.known || got != c.want {
				t.Fatalf("origin %+v known=%v, want %+v known=%v", got, known, c.want, c.known)
			}
		})
	}
}

func TestOriginIsNotKnownWhenTheClaimCannotBeRead(t *testing.T) {
	inv := map[string]string{accountinvitation.AnnotationInvitation: "ada", accountinvitation.AnnotationInvitationUID: "inv-uid"}
	req := map[string]string{accessrequest.AnnotationAccessRequest: "ar-1", accessrequest.AnnotationAccessRequestUID: "req-uid"}
	refuse := interceptor.Funcs{Get: func(context.Context, client.WithWatch, client.ObjectKey, client.Object, ...client.GetOption) error {
		return errors.New("forbidden")
	}}
	refused := func() client.Reader {
		return fake.NewClientBuilder().WithScheme(originScheme(t, true)).WithObjects(originObjects()...).WithInterceptorFuncs(refuse).Build()
	}
	notServed := func() client.Reader { return fake.NewClientBuilder().WithScheme(originScheme(t, false)).Build() }
	for name, c := range map[string]struct {
		kube client.Reader
		gm   *groupmembershipv1alpha1.GroupMembership
	}{
		"the read is refused (invitation)":    {refused(), originMembership("ada", "/org-a/dev", inv)},
		"the read is refused (request)":       {refused(), originMembership("bob", originGroup, req)},
		"the kind is not served (invitation)": {notServed(), originMembership("ada", "/org-a/dev", inv)},
		"the kind is not served (request)":    {notServed(), originMembership("bob", originGroup, req)},
		"no reader":                           {nil, originMembership("ada", "/org-a/dev", inv)},
	} {
		t.Run(name, func(t *testing.T) {
			e := &external{requestGroup: originGroup, nsReader: c.kube}
			if got, known := e.originOf(context.Background(), c.gm); known || got != (origin{}) {
				t.Fatalf("origin %+v known=%v, want not known", got, known)
			}
		})
	}
	// Nothing is read for a membership with no claim: the kind need not be served.
	e := &external{nsReader: notServed()}
	if got, known := e.originOf(context.Background(), originMembership("carl", originGroup, nil)); !known || got.Kind != originDirect {
		t.Fatalf("no claim must be direct without a read, got %+v %v", got, known)
	}
}

// --- the origin on the records of a join and a leave -------------------------

// originFixture is an audit fixture whose membership claims the invitation `ada` (and whose reader holds it), under the claim given.
func originFixture(t *testing.T, claimUID string, objs ...client.Object) *auditFixture {
	t.Helper()
	f := newAuditFixture(t, nil, nil, objs...)
	f.cr.Spec.Username = at.Affected
	f.cr.Annotations = map[string]string{accountinvitation.AnnotationInvitation: "ada", accountinvitation.AnnotationInvitationUID: claimUID}
	sandbox := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: at.SandboxNamespace,
		Labels: map[string]string{auditing.PreviewLabel: auditing.PreviewLabelValue}}}
	inv := &accountinvitationv1alpha1.AccountInvitation{
		ObjectMeta: metav1.ObjectMeta{Name: "ada", Namespace: at.SandboxNamespace, UID: "inv-uid"},
		Spec:       accountinvitationv1alpha1.AccountInvitationSpec{Username: at.Affected, Groups: []string{testGroup}},
	}
	s := originScheme(t, true)
	if err := corev1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	f.e.nsReader = fake.NewClientBuilder().WithScheme(s).WithObjects(sandbox, inv).Build()
	return f
}

// An invitation that was read and fits is the origin of the join: the record names it, by group, resource, uid and (for an invitation) name
// and namespace. The record conforms.
func TestJoinRecordNamesTheInvitationThatWasRead(t *testing.T) {
	f := originFixture(t, "inv-uid")
	f.settle(t)
	if err := f.e.Create(context.Background(), f.cr); err != nil {
		t.Fatal(err)
	}
	recs := at.Pick(f.records(), auditActionJoinGroup, "create", audit.OutcomeSuccess)
	f.AssertRecords(t, recs, 1, allBodies)
	a := at.Attrs(recs[0])
	if a[audit.KeyObjectUID] == "" {
		t.Error("membership.join: the API server's answer to the create gives the uid, and the record carries it")
	}
	for k, want := range map[string]string{audit.KeyMembershipOrigin: "invitation", audit.KeyMembershipOriginRefAPIGroup: "identity.krateo.io",
		audit.KeyMembershipOriginRefResource: "accountinvitations", audit.KeyMembershipOriginRefUID: "inv-uid",
		audit.KeyMembershipOriginRefName: "ada", audit.KeyMembershipOriginRefNamespace: at.SandboxNamespace} {
		if a[k] != want {
			t.Errorf("%s = %q, want %q", k, a[k], want)
		}
	}
}

// A claim that does not hold (the uid is not the invitation's) is NOT written: no origin key, no reference, and the record names the gap
// (marker membership_origin). The claimed uid reaches no attribute. Check says incomplete, nothing else.
func TestJoinRecordLeavesOutAClaimThatDoesNotHold(t *testing.T) {
	f := originFixture(t, "other-uid")
	f.settle(t)
	if err := f.e.Create(context.Background(), f.cr); err != nil {
		t.Fatal(err)
	}
	recs := at.Pick(f.records(), auditActionJoinGroup, "create", audit.OutcomeSuccess)
	f.AssertRecords(t, recs, 1, allBodies, audittest.AllowIncomplete(audit.KeyMembershipOrigin))
	a := at.Attrs(recs[0])
	for _, k := range []string{audit.KeyMembershipOrigin, audit.KeyMembershipOriginRefAPIGroup, audit.KeyMembershipOriginRefResource,
		audit.KeyMembershipOriginRefUID, audit.KeyMembershipOriginRefName, audit.KeyMembershipOriginRefNamespace} {
		if v, ok := a[k]; ok {
			t.Errorf("%s = %q written for a claim that does not hold", k, v)
		}
	}
	if v := a[audit.KeyIncomplete]; v != "membership_origin" {
		t.Errorf("%s = %q, want membership_origin", audit.KeyIncomplete, v)
	}
	for k, v := range a {
		if strings.Contains(v, "other-uid") {
			t.Errorf("the claimed uid reached %s", k)
		}
	}
}

// A leave: the same rules, and the only other gap is the one the controller has by design (who caused the end).
func TestLeaveRecordCarriesTheOriginAndMarksWhoCausedIt(t *testing.T) {
	f0 := newAuditFixture(t, nil, nil)
	f := originFixture(t, "inv-uid", memberKOG(f0, true))
	f.settle(t)
	if err := f.e.Delete(context.Background(), f.cr); err != nil {
		t.Fatal(err)
	}
	recs := at.Pick(f.records(), auditActionLeaveGroup, "delete", audit.OutcomeSuccess)
	f.AssertRecords(t, recs, 1, allBodies, leaveGaps)
	a := at.Attrs(recs[0])
	if a[audit.KeyMembershipOrigin] != "invitation" || a[audit.KeyMembershipOriginRefUID] != "inv-uid" {
		t.Errorf("origin %q uid %q", a[audit.KeyMembershipOrigin], a[audit.KeyMembershipOriginRefUID])
	}
	if a[audit.KeyIncomplete] != "acted_by_name" {
		t.Errorf("%s = %q, want acted_by_name and nothing else", audit.KeyIncomplete, a[audit.KeyIncomplete])
	}
}

// The records of a join and a leave as the controller really makes them, with made-up names, for the owners of the audit library
// (AUDIT_SAMPLES_FILE; without it the test only checks that the records conform).
func TestMembershipSamples(t *testing.T) {
	f0 := newAuditFixture(t, nil, nil)
	f := originFixture(t, "inv-uid", memberKOG(f0, true))
	f.settle(t)
	if err := f.e.Delete(context.Background(), f.cr); err != nil {
		t.Fatal(err)
	}
	recs := at.Pick(f.records(), auditActionLeaveGroup, "delete", audit.OutcomeSuccess)
	f.AssertRecords(t, recs, 1, allBodies, leaveGaps)
	if a := at.Attrs(recs[0]); a[audit.KeyObjectUID] != "uid-kog-ada" {
		t.Errorf("membership.leave: object_ref.uid %q, want the uid of the object as it was read", a[audit.KeyObjectUID])
	}
	at.Sample(t, "membership.leave, invitation origin, success", recs[0])

	g := originFixture(t, "other-uid")
	g.settle(t)
	_ = g.e.Create(context.Background(), g.cr)
	joins := at.Pick(g.records(), auditActionJoinGroup, "create", audit.OutcomeSuccess)
	if len(joins) != 1 {
		t.Fatalf("%d join records", len(joins))
	}
	at.Sample(t, "membership.join, claim that does not hold (origin left out)", joins[0])
}
