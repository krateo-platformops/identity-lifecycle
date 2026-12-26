package groupmembership

import (
	"context"
	"slices"
	"strings"
	"testing"

	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/krateo-platformops/audit"
	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	at "github.com/krateo-platformops/identity-lifecycle/internal/auditing/auditingtest"
	"github.com/krateo-platformops/identity-lifecycle/internal/provisioning"
)

const acct = "9a8b7c6d-0000-4000-8000-0000000000aa"

func byAccountID() *groupmembershipv1alpha1.GroupMembership {
	cr := newGroupMembership("http://unused")
	cr.Spec.Username, cr.Spec.AccountID = "", acct
	cr.Labels = nil
	return cr
}

// The object of a membership by id names the person by the id only, and one by name is exactly what it was.
func TestTheObjectNamesThePersonByExactlyOneOfThem(t *testing.T) {
	spec := func(cr *groupmembershipv1alpha1.GroupMembership) map[string]any {
		m, _, _ := unstructured.NestedMap(buildKOG(cr, testOpts(), testGroup).Object, "spec")
		return m
	}
	byName := spec(newGroupMembership("http://unused"))
	if len(byName) != 4 || byName["username"] != testUser {
		t.Fatalf("by name: %v", byName)
	}
	if _, ok := byName["accountId"]; ok {
		t.Fatal("a membership by name must not carry accountId")
	}
	byID := spec(byAccountID())
	if byID["accountId"] != acct {
		t.Fatalf("by id: %v", byID)
	}
	if _, ok := byID["username"]; ok {
		t.Fatalf("a membership by id must not carry a username: %v", byID)
	}
}

// With a provider that has the field, the object is created with the id and nothing else names the person.
func TestCreateByAccountID(t *testing.T) {
	cr := byAccountID()
	_, kube, e := newExternal(t)
	_ = observe(t, e, cr)
	if err := e.Create(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	u := getKOG(t, kube, cr)
	if accountIDOf(u) != acct {
		t.Fatalf("spec.accountId %q", accountIDOf(u))
	}
	if _, found, _ := unstructured.NestedString(u.Object, "spec", "username"); found {
		t.Fatal("no username may be written")
	}
}

// A provider whose CRD has no spec.accountId prunes it; the create is refused with a clear error and nothing is made,
// whether or not that CRD also requires spec.username.
func TestProviderWithoutAccountIDIsRefused(t *testing.T) {
	type create = func(context.Context, client.WithWatch, client.Object, ...client.CreateOption) error
	prune := func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
		if u, ok := obj.(*unstructured.Unstructured); ok {
			unstructured.RemoveNestedField(u.Object, "spec", "accountId")
		}
		return c.Create(ctx, obj, opts...)
	}
	pruneAndRequire := func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
		if u, ok := obj.(*unstructured.Unstructured); ok {
			unstructured.RemoveNestedField(u.Object, "spec", "accountId")
			if _, found, _ := unstructured.NestedString(u.Object, "spec", "username"); !found {
				return kerrors.NewInvalid(schema.GroupKind{Group: "keycloak.ogen.krateo.io", Kind: "KeycloakUserGroupMembership"}, u.GetName(),
					field.ErrorList{field.Required(field.NewPath("spec", "username"), "")})
			}
		}
		return c.Create(ctx, obj, opts...)
	}
	for name, fn := range map[string]create{
		"the field is pruned":                  prune,
		"pruned, and the username is required": pruneAndRequire,
	} {
		t.Run(name, func(t *testing.T) {
			cr := byAccountID()
			_, kube, e := newExternal(t)
			e.kube = interceptor.NewClient(kube.(client.WithWatch), interceptor.Funcs{Create: fn})
			_ = observe(t, e, cr)
			err := e.Create(context.Background(), cr)
			if err == nil || !strings.Contains(err.Error(), "spec.accountId") || strings.Contains(err.Error(), "cannot create") {
				t.Fatalf("want the clear error naming spec.accountId, got %v", err)
			}
			if cr.GetCondition(groupmembershipv1alpha1.TypeAdmitted).Status == metav1.ConditionFalse {
				t.Fatal("this is not an admission refusal to retry as one")
			}
			u := newKOG(testOpts())
			u.SetName(cr.Name)
			u.SetNamespace(cr.Namespace)
			if kerr := kube.Get(context.Background(), client.ObjectKeyFromObject(u), u); !kerrors.IsNotFound(kerr) {
				t.Fatalf("nothing may be created: %v", kerr)
			}
		})
	}
}

// An existing object that does not carry the id is an error to observe, never a silent pass; deleting still works.
func TestExistingObjectWithoutTheAccountIDIsAnError(t *testing.T) {
	cr := byAccountID()
	kog := ownedKOG(cr, testGroup)
	unstructured.RemoveNestedField(kog.Object, "spec", "accountId")
	_, _, e := newExternal(t, kog)
	if _, err := e.Observe(context.Background(), cr); err == nil || !strings.Contains(err.Error(), "accountId") {
		t.Fatalf("want an error naming accountId, got %v", err)
	}
}

// The name is what the provider reports: it follows a rename; unknown it is said so, never made up.
func TestStatusUsernameFollowsTheProviderAndIsNeverInvented(t *testing.T) {
	cr := byAccountID()
	kog := ownedKOG(cr, testGroup)
	_ = unstructured.SetNestedMap(kog.Object, map[string]any{"member": false, "userId": acct, "reason": "user not found"}, "status")
	_, kube, e := newExternal(t, kog)
	_ = observe(t, e, cr)
	if cr.Status.Username != "" {
		t.Fatalf("username %q before anybody reported it", cr.Status.Username)
	}
	msg := cr.GetCondition("Ready").Message
	if !strings.Contains(msg, acct) || !strings.Contains(msg, "no account with id") || strings.Contains(msg, "user \"\"") {
		t.Fatalf("unknown id: %q", msg)
	}
	// An account that exists, joined, called alice.
	setKOGStatus(t, kube, cr, map[string]any{"member": true, "userId": acct, kogStatusNamePath[1]: "alice"})
	_ = observe(t, e, cr)
	if cr.Status.Username != "alice" || !strings.Contains(cr.GetCondition("Ready").Message, `user "alice" is a member`) {
		t.Fatalf("username %q: %s", cr.Status.Username, cr.GetCondition("Ready").Message)
	}
	// Renamed.
	setKOGStatus(t, kube, cr, map[string]any{"member": true, "userId": acct, kogStatusNamePath[1]: "alice.smith"})
	_ = observe(t, e, cr)
	if cr.Status.Username != "alice.smith" || cr.Status.UserID != acct {
		t.Fatalf("after the rename: %q %q", cr.Status.Username, cr.Status.UserID)
	}
	// Known but not a member yet and the id is in no message while the name is not known: the account is named by its id.
	cr2 := byAccountID()
	kog2 := ownedKOG(cr2, testGroup)
	_ = unstructured.SetNestedMap(kog2.Object, map[string]any{"member": false, "userId": acct}, "status")
	_, _, e2 := newExternal(t, kog2)
	_ = observe(t, e2, cr2)
	if m := cr2.GetCondition("Ready").Message; !strings.Contains(m, "its name is not known yet") {
		t.Fatalf("%q", m)
	}
}

// A membership by name reports its own name, and says what it always said.
func TestStatusUsernameOfAMembershipByName(t *testing.T) {
	cr := newGroupMembership("http://unused")
	kog := ownedKOG(cr, testGroup)
	_ = unstructured.SetNestedMap(kog.Object, map[string]any{"member": true, "userId": acct}, "status")
	_, _, e := newExternal(t, kog)
	_ = observe(t, e, cr)
	if cr.Status.Username != testUser || cr.GetCondition("Ready").Message != `user "alice" is a member of group "/org-a/dev"` {
		t.Fatalf("%q %q", cr.Status.Username, cr.GetCondition("Ready").Message)
	}
}

// The labels follow the name the provider reports, and nothing is promised while it is unknown.
func TestUserLabelFollowsTheReportedName(t *testing.T) {
	cr := byAccountID()
	_, kube, e := newExternal(t)
	c := &connector{kube: kube, opts: e.opts, log: e.log, rec: e.rec}
	if err := kube.Create(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	if err := c.ensureUserLabel(context.Background(), cr); err != nil || len(cr.Labels) != 0 {
		t.Fatalf("name unknown: err %v labels %v", err, cr.Labels)
	}
	cr.Status.Username = "alice"
	if err := c.ensureUserLabel(context.Background(), cr); err != nil || cr.Labels[userlifecyclev1alpha1.UserLabel] != "alice" {
		t.Fatalf("err %v labels %v", err, cr.Labels)
	}
	cr.Status.Username = "alice.smith"
	got := cr.Labels[userlifecyclev1alpha1.UserLabel]
	if err := c.ensureUserLabel(context.Background(), cr); err != nil || cr.Labels[userlifecyclev1alpha1.UserLabel] == got ||
		!slices.Contains(userlifecyclev1alpha1.LabelForms("alice.smith"), cr.Labels[userlifecyclev1alpha1.UserLabel]) ||
		cr.Annotations[userlifecyclev1alpha1.UsernameAnnotation] != "alice.smith" {
		t.Fatalf("after the rename: err %v labels %v annotations %v", err, cr.Labels, cr.Annotations)
	}
}

// The audit record: the affected user is the reported name or absent, never a placeholder; the id is the account id on
// the join and on the leave.
func TestAuditByAccountID(t *testing.T) {
	f := newAuditFixture(t, nil, nil)
	f.cr.Spec.Username, f.cr.Spec.AccountID = "", acct
	f.settle(t)
	if err := f.e.Create(context.Background(), f.cr); err != nil {
		t.Fatal(err)
	}
	recs := at.Pick(f.records(), auditActionJoinGroup, "create", audit.OutcomeSuccess)
	if len(recs) != 1 {
		t.Fatalf("%d join records", len(recs))
	}
	a := at.Attrs(recs[0])
	if v, ok := a[audit.KeyAffectedUser]; ok {
		t.Fatalf("affected_user.name %q while the name is not known: the key must be absent", v)
	}
	if a[audit.KeyAffectedUserUID] != acct {
		t.Fatalf("affected_user.uid %q, want the account id", a[audit.KeyAffectedUserUID])
	}
	if _, ok := a[audit.KeyIncomplete]; ok {
		t.Fatalf("an unknown name must not make the record incomplete: %q", a[audit.KeyIncomplete])
	}
	// The leave, with the name now known.
	f.cr.Status.Username = at.Affected
	kog := getKOG(t, f.kube, f.cr)
	_ = unstructured.SetNestedMap(kog.Object, map[string]any{"member": true, "userId": acct}, "status")
	if err := f.kube.Update(context.Background(), kog); err != nil {
		t.Fatal(err)
	}
	f.settle(t)
	f.cr.Status.Username = at.Affected
	if err := f.e.Delete(context.Background(), f.cr); err != nil {
		t.Fatal(err)
	}
	recs = at.Pick(f.records(), auditActionLeaveGroup, "delete", audit.OutcomeSuccess)
	f.AssertRecords(t, recs, 1, allBodies, leaveGaps)
	a = at.Attrs(recs[0])
	if len(a) == 0 || a[audit.KeyAffectedUserUID] != acct {
		t.Fatalf("leave: %v", a)
	}
}

// A request for a membership by name is never answered by one by id, nor the reverse.
func TestSameMembershipTellsNameAndIDApart(t *testing.T) {
	name := newGroupMembership("http://unused").Spec
	id := byAccountID().Spec
	if provisioning.SameMembership(name, id) || provisioning.SameMembership(id, name) {
		t.Fatal("a membership by name and one by id are two memberships")
	}
	if !provisioning.SameMembership(id, id) {
		t.Fatal("the same id is the same membership")
	}
}

func TestDeclaredUsername(t *testing.T) {
	cr := byAccountID()
	if cr.DeclaredUsername() != "" {
		t.Fatal("no name known")
	}
	cr.Status.Username = "bob"
	if cr.DeclaredUsername() != "bob" {
		t.Fatal("the reported name")
	}
	cr.Spec.Username = "carol"
	if cr.DeclaredUsername() != "carol" {
		t.Fatal("spec.username wins")
	}
}
