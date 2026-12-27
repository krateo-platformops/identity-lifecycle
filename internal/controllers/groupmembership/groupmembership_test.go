package groupmembership

import (
	"context"
	"errors"
	"strings"
	"testing"

	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp/idptest"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/option"
	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"
	"github.com/krateo-platformops/provider-runtime/pkg/reconciler"
	"github.com/krateo-platformops/provider-runtime/pkg/reconciler/reconcilertest"
	corev1 "k8s.io/api/core/v1"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

const (
	testUser  = "alice"
	testGroup = "/org-a/dev"
	testNS    = "tenant-acme"
	bareName  = "child:team:member"
)

func testOpts() *option.GroupMembershipOptions {
	o := OptionsFromEnv()
	o.KOGConfigurationName, o.KOGConfigurationNamespace = "keycloak-admin", "krateo-system"
	return o
}

func testScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := groupmembershipv1alpha1.SchemeBuilder.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	return scheme
}

func newGroupMembership(baseURL string) *groupmembershipv1alpha1.GroupMembership {
	return &groupmembershipv1alpha1.GroupMembership{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "alice-acme-member",
			Namespace: testNS,
			UID:       "uid-membership",
			Labels:    map[string]string{userlifecyclev1alpha1.UserLabel: testUser},
		},
		Spec: groupmembershipv1alpha1.GroupMembershipSpec{
			Username: testUser,
			Group:    testGroup,
			IdentityProvider: groupmembershipv1alpha1.GroupMembershipIdentityProvider{
				Type:     "keycloak",
				BaseURL:  baseURL,
				Realm:    idptest.Realm,
				ClientID: idptest.ClientID,
				ClientSecretRef: &commonv1.SecretKeySelector{
					Name:      "keycloak-client",
					Namespace: "krateo-system",
					Key:       "clientSecret",
				},
			},
		},
	}
}

// newExternal is an external over a fake API server, the fake Keycloak (for the
// bare-name lookup) and the objects given.
func newExternal(t *testing.T, objs ...client.Object) (*idptest.Keycloak, client.Client, *external) {
	t.Helper()
	fk := idptest.New(t)
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "keycloak-client", Namespace: "krateo-system"},
		Data:       map[string][]byte{"clientSecret": []byte(idptest.ClientSecret)},
	}
	kube := fake.NewClientBuilder().WithScheme(testScheme(t)).WithStatusSubresource(&groupmembershipv1alpha1.GroupMembership{}).WithObjects(append(objs, secret)...).Build()
	c := &connector{kube: kube, nsReader: kube, opts: testOpts(), log: logging.NewNopLogger(), rec: plumbingevent.NewNopRecorder()}
	e := &external{
		kube: kube, nsReader: kube, opts: c.opts, log: c.log, rec: c.rec,
		resolver: func(ctx context.Context) (idp.GroupResolver, error) {
			return c.resolver(ctx, newGroupMembership(fk.URL()))
		},
	}
	return fk, kube, e
}

// wantSaid: Ready names what a person has to act on.
func wantSaid(t *testing.T, cr *groupmembershipv1alpha1.GroupMembership, words ...string) {
	t.Helper()
	msg := cr.GetCondition(commonv1.TypeReady).Message
	for _, w := range words {
		if !strings.Contains(msg, w) {
			t.Fatalf("Ready must say %q: %q", w, msg)
		}
	}
}

// A client secret without a value: Ready names the Secret and the key.
func TestSecretWithoutAValueIsNamedOnReady(t *testing.T) {
	fk, kube, e := newExternal(t)
	cr := newGroupMembership(fk.URL())
	cr.Spec.Group = bareName
	ref := cr.Spec.IdentityProvider.ClientSecretRef
	secret := &corev1.Secret{}
	if err := kube.Get(context.Background(), types.NamespacedName{Namespace: ref.Namespace, Name: ref.Name}, secret); err != nil {
		t.Fatal(err)
	}
	secret.Data = nil
	if err := kube.Update(context.Background(), secret); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Observe(context.Background(), cr); err == nil {
		t.Fatal("a secret without a value must be an error")
	}
	wantSaid(t, cr, ref.Namespace+"/"+ref.Name, ref.Key)
}

// observe runs Observe through provider-runtime's Ready-contract assertion:
// every successful Observe must set Ready.
func observe(t *testing.T, e *external, cr *groupmembershipv1alpha1.GroupMembership) reconciler.ExternalObservation {
	t.Helper()
	obs, err := reconcilertest.AssertObserveSetsReady(t, context.Background(), e, cr)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	return obs
}

func wantReady(t *testing.T, cr *groupmembershipv1alpha1.GroupMembership, status metav1.ConditionStatus, reason commonv1.ConditionReason) {
	t.Helper()
	c := cr.GetCondition(commonv1.TypeReady)
	if c.Status != status || c.Reason != reason {
		t.Fatalf("want Ready %s/%s, got %s/%s %q", status, reason, c.Status, c.Reason, c.Message)
	}
}

func getKOG(t *testing.T, kube client.Reader, cr *groupmembershipv1alpha1.GroupMembership) *unstructured.Unstructured {
	t.Helper()
	u := newKOG(testOpts())
	if err := kube.Get(context.Background(), types.NamespacedName{Namespace: cr.Namespace, Name: cr.Name}, u); err != nil {
		t.Fatalf("get the KOG object: %v", err)
	}
	return u
}

// setKOGStatus plays the KOG: it reports what it observed in Keycloak.
func setKOGStatus(t *testing.T, kube client.Client, cr *groupmembershipv1alpha1.GroupMembership, status map[string]any) {
	t.Helper()
	u := getKOG(t, kube, cr)
	if err := unstructured.SetNestedMap(u.Object, status, "status"); err != nil {
		t.Fatal(err)
	}
	if err := kube.Update(context.Background(), u); err != nil {
		t.Fatal(err)
	}
}

// ownedKOG is the object of cr as the controller creates it.
func ownedKOG(cr *groupmembershipv1alpha1.GroupMembership, path string) *unstructured.Unstructured {
	return buildKOG(cr, testOpts(), path)
}

// 1. The object the controller creates: a path as given, the realm of the
// identity provider, the configuration it names, owned by the GroupMembership,
// and no deletion-policy annotation (which would orphan the membership).
func TestCreateBuildsTheKOGObject(t *testing.T) {
	_, kube, e := newExternal(t)
	cr := newGroupMembership("http://unused")

	obs := observe(t, e, cr)
	if obs.ResourceExists {
		t.Fatalf("no object yet: the membership must not exist, got %+v", obs)
	}
	if cr.Status.Phase != groupmembershipv1alpha1.PhasePending {
		t.Fatalf("want phase Pending, got %s", cr.Status.Phase)
	}
	wantReady(t, cr, metav1.ConditionFalse, groupmembershipv1alpha1.ReasonNotMember)
	if err := e.Create(context.Background(), cr); err != nil {
		t.Fatal(err)
	}

	u := getKOG(t, kube, cr)
	if u.GetAPIVersion() != "keycloak.ogen.krateo.io/v1" || u.GetKind() != "KeycloakUserGroupMembership" {
		t.Fatalf("kind %s %s", u.GetAPIVersion(), u.GetKind())
	}
	if u.GetNamespace() != testNS || u.GetName() != cr.Name {
		t.Fatalf("the object must be in the namespace of the GroupMembership and carry its name, got %s/%s", u.GetNamespace(), u.GetName())
	}
	for k, want := range map[string]string{
		"realm": idptest.Realm, "username": testUser, "group": testGroup,
	} {
		if got, _, _ := unstructured.NestedString(u.Object, "spec", k); got != want {
			t.Errorf("spec.%s = %q, want %q", k, got, want)
		}
	}
	if n, _, _ := unstructured.NestedString(u.Object, "spec", "configurationRef", "name"); n != "keycloak-admin" {
		t.Errorf("configurationRef.name = %q", n)
	}
	if n, _, _ := unstructured.NestedString(u.Object, "spec", "configurationRef", "namespace"); n != "krateo-system" {
		t.Errorf("configurationRef.namespace = %q", n)
	}
	if !ours(u, cr) {
		t.Fatal("the object must be owned by the GroupMembership")
	}
	if refs := u.GetOwnerReferences(); len(refs) != 1 || refs[0].Controller == nil || !*refs[0].Controller {
		t.Fatalf("want one controller ownerReference, got %+v", refs)
	}
	if _, ok := u.GetAnnotations()["krateo.io/deletion-policy"]; ok {
		t.Fatal("a deletion-policy annotation would orphan the membership on delete")
	}
}

// The kind and group are configurable, as the KOG's resourceGroup and kind are.
func TestKindAndGroupAreConfigurable(t *testing.T) {
	o := testOpts()
	o.KOGGroup, o.KOGVersion, o.KOGKind = "kc.example.org", "v2", "Membership"
	cr := newGroupMembership("http://unused")
	u := buildKOG(cr, o, testGroup)
	if u.GetAPIVersion() != "kc.example.org/v2" || u.GetKind() != "Membership" {
		t.Fatalf("got %s %s", u.GetAPIVersion(), u.GetKind())
	}
	if kogResource(o) != "memberships" {
		t.Fatalf("resource %q", kogResource(o))
	}
}

// 2. The status follows the KOG's.
func TestStatusFollowsTheKOG(t *testing.T) {
	cases := []struct {
		name   string
		status map[string]any
		phase  string
		ready  metav1.ConditionStatus
		reason commonv1.ConditionReason
		member *bool
	}{
		{"member", map[string]any{"member": true, "userId": "u1", "groupId": "g1", "reason": ""},
			groupmembershipv1alpha1.PhaseMember, metav1.ConditionTrue, commonv1.ReasonAvailable, boolp(true)},
		{"not a member, nothing missing", map[string]any{"member": false, "userId": "u1", "groupId": "g1", "reason": ""},
			groupmembershipv1alpha1.PhasePending, metav1.ConditionFalse, groupmembershipv1alpha1.ReasonNotMember, boolp(false)},
		{"user missing", map[string]any{"member": false, "reason": "user not found in realm r: alice"},
			groupmembershipv1alpha1.PhaseWaitingForUser, metav1.ConditionFalse, groupmembershipv1alpha1.ReasonUserNotFound, boolp(false)},
		{"another account holds the name", map[string]any{"member": false, "reason": "user id mismatch in realm r: alice"},
			groupmembershipv1alpha1.PhaseWaitingForUser, metav1.ConditionFalse, groupmembershipv1alpha1.ReasonUserIDMismatch, boolp(false)},
		{"group missing", map[string]any{"member": false, "reason": "group not found in realm r: /org-a/dev"},
			groupmembershipv1alpha1.PhaseWaitingForGroup, metav1.ConditionFalse, groupmembershipv1alpha1.ReasonGroupNotFound, boolp(false)},
		{"not observed yet", nil,
			groupmembershipv1alpha1.PhasePending, metav1.ConditionFalse, groupmembershipv1alpha1.ReasonNotMember, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cr := newGroupMembership("http://unused")
			kog := ownedKOG(cr, testGroup)
			if c.status != nil {
				_ = unstructured.SetNestedMap(kog.Object, c.status, "status")
			}
			_, _, e := newExternal(t, kog)
			obs := observe(t, e, cr)
			if !obs.ResourceExists || !obs.ResourceUpToDate {
				t.Fatalf("an existing object is up to date (nothing in it is ever updated), got %+v", obs)
			}
			if cr.Status.Phase != c.phase {
				t.Fatalf("phase %q, want %q", cr.Status.Phase, c.phase)
			}
			wantReady(t, cr, c.ready, c.reason)
			if (c.member == nil) != (cr.Status.Member == nil) || (c.member != nil && *c.member != *cr.Status.Member) {
				t.Fatalf("member %v, want %v", cr.Status.Member, c.member)
			}
			if cr.Status.GroupPath != testGroup {
				t.Fatalf("groupPath %q", cr.Status.GroupPath)
			}
		})
	}
}

func boolp(b bool) *bool { return &b }

// 3. An object not made for this GroupMembership is never adopted, written or deleted.
func TestForeignObjectIsRefused(t *testing.T) {
	cr := newGroupMembership("http://unused")
	foreign := ownedKOG(cr, testGroup)
	foreign.SetOwnerReferences(nil)
	_, kube, e := newExternal(t, foreign)
	if _, err := e.Observe(context.Background(), cr); err == nil {
		t.Fatal("an object with this name that this GroupMembership did not create must be an error")
	}
	wantSaid(t, cr, testOpts().KOGKind, cr.Namespace+"/"+cr.Name)
	if err := e.Delete(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	if err := kube.Get(context.Background(), client.ObjectKeyFromObject(foreign), newKOG(testOpts())); err != nil {
		t.Fatalf("the foreign object must survive a Delete: %v", err)
	}
}

// 4. A bare name is resolved to the path of the one group that has it, top-level or not.
func TestBareNameResolvesToItsPath(t *testing.T) {
	t.Run("top-level", func(t *testing.T) {
		fk, kube, e := newExternal(t)
		fk.AddGroup(bareName, "")
		cr := newGroupMembership(fk.URL())
		cr.Spec.Group = bareName
		_ = observe(t, e, cr)
		if err := e.Create(context.Background(), cr); err != nil {
			t.Fatal(err)
		}
		if g, _, _ := unstructured.NestedString(getKOG(t, kube, cr).Object, "spec", "group"); g != "/"+bareName {
			t.Fatalf("group %q", g)
		}
	})
	t.Run("subgroup: the lookup a bare name always had", func(t *testing.T) {
		fk, kube, e := newExternal(t)
		fk.AddGroup(bareName, fk.AddGroup("tenants", ""))
		cr := newGroupMembership(fk.URL())
		cr.Spec.Group = bareName
		_ = observe(t, e, cr)
		if err := e.Create(context.Background(), cr); err != nil {
			t.Fatal(err)
		}
		if g, _, _ := unstructured.NestedString(getKOG(t, kube, cr).Object, "spec", "group"); g != "/tenants/"+bareName {
			t.Fatalf("group %q", g)
		}
		if cr.Status.GroupPath != "/tenants/"+bareName {
			t.Fatalf("status.groupPath %q", cr.Status.GroupPath)
		}
	})
	t.Run("ambiguous is refused, as it always was", func(t *testing.T) {
		fk, _, e := newExternal(t)
		fk.AddGroup(bareName, fk.AddGroup("a", ""))
		fk.AddGroup(bareName, fk.AddGroup("b", ""))
		cr := newGroupMembership(fk.URL())
		cr.Spec.Group = bareName
		if _, err := e.Observe(context.Background(), cr); err == nil {
			t.Fatal("two groups with the name must be an error")
		}
		wantSaid(t, cr, bareName, "/a/"+bareName, "/b/"+bareName)
	})
	t.Run("missing is waited for, and no object is created", func(t *testing.T) {
		fk, kube, e := newExternal(t)
		cr := newGroupMembership(fk.URL())
		cr.Spec.Group = bareName
		obs := observe(t, e, cr)
		if !obs.ResourceExists || !obs.ResourceUpToDate {
			t.Fatalf("waiting is reported as existing and up to date (no Create), got %+v", obs)
		}
		if cr.Status.Phase != groupmembershipv1alpha1.PhaseWaitingForGroup {
			t.Fatalf("phase %q", cr.Status.Phase)
		}
		wantReady(t, cr, metav1.ConditionFalse, groupmembershipv1alpha1.ReasonGroupNotFound)
		if err := kube.Get(context.Background(), client.ObjectKeyFromObject(cr), newKOG(testOpts())); !kerrors.IsNotFound(err) {
			t.Fatalf("no object while the group does not exist: %v", err)
		}
	})
	t.Run("a path needs no lookup and no credential", func(t *testing.T) {
		fk, _, e := newExternal(t)
		e.resolver = func(context.Context) (idp.GroupResolver, error) {
			t.Fatal("a path must not be resolved")
			return nil, nil
		}
		cr := newGroupMembership(fk.URL())
		cr.Spec.IdentityProvider.BaseURL, cr.Spec.IdentityProvider.ClientID, cr.Spec.IdentityProvider.ClientSecretRef = "", "", nil
		_ = observe(t, e, cr)
		if fk.Calls(idptest.CallGroups) != 0 || fk.Calls(idptest.CallToken) != 0 {
			t.Fatal("a path must reach nothing at the identity provider")
		}
	})
}

// 5. Create never touches an existing object, and a path's two groups of one name stay apart.
func TestCreateIsIdempotentAndPathsAreVerbatim(t *testing.T) {
	_, kube, e := newExternal(t)
	cr := newGroupMembership("http://unused")
	cr.Spec.Group = "/org-b/dev"
	_ = observe(t, e, cr)
	if err := e.Create(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	if err := e.Create(context.Background(), cr); err != nil {
		t.Fatalf("a second create (the object appeared since Observe) is not an error: %v", err)
	}
	if g, _, _ := unstructured.NestedString(getKOG(t, kube, cr).Object, "spec", "group"); g != "/org-b/dev" {
		t.Fatalf("the path must be passed verbatim, got %q", g)
	}
}

// 6. A GroupMembership that is a member already (written by the previous release) keeps its status
// while the KOG reads it for the first time, and the hand-over is not a join.
func TestUpgradeKeepsMemberUntilTheKOGReports(t *testing.T) {
	_, _, e := newExternal(t)
	cr := newGroupMembership("http://unused")
	cr.Status.Phase, cr.Status.Member = groupmembershipv1alpha1.PhaseMember, boolp(true)

	obs := observe(t, e, cr)
	if obs.ResourceExists {
		t.Fatalf("no object yet: Create must run, got %+v", obs)
	}
	if cr.Status.Phase != groupmembershipv1alpha1.PhaseMember || cr.Status.Member == nil || !*cr.Status.Member {
		t.Fatalf("a member must stay Member through the hand-over, got %s %v", cr.Status.Phase, cr.Status.Member)
	}
	if err := e.Create(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	// The object exists, the KOG has not observed it: still Member.
	_ = observe(t, e, cr)
	if cr.Status.Phase != groupmembershipv1alpha1.PhaseMember {
		t.Fatalf("phase %q before the KOG reports", cr.Status.Phase)
	}
	wantReady(t, cr, metav1.ConditionTrue, commonv1.ReasonAvailable)
	// Once it reports otherwise, the status follows it.
	kog := getKOGFrom(t, e, cr)
	_ = unstructured.SetNestedMap(kog.Object, map[string]any{"member": false, "reason": ""}, "status")
	if err := e.kube.Update(context.Background(), kog); err != nil {
		t.Fatal(err)
	}
	_ = observe(t, e, cr)
	if cr.Status.Phase != groupmembershipv1alpha1.PhasePending {
		t.Fatalf("the KOG's answer wins once given, got %q", cr.Status.Phase)
	}
}

func getKOGFrom(t *testing.T, e *external, cr *groupmembershipv1alpha1.GroupMembership) *unstructured.Unstructured {
	return getKOG(t, e.kube, cr)
}

// 7. Delete removes the object (and so the membership); an object already leaving is left alone.
func TestDeleteRemovesTheObject(t *testing.T) {
	cr := newGroupMembership("http://unused")
	kog := ownedKOG(cr, testGroup)
	_ = unstructured.SetNestedMap(kog.Object, map[string]any{"member": true}, "status")
	_, kube, e := newExternal(t, kog)
	if _, err := e.Observe(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	if err := e.Delete(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	if err := kube.Get(context.Background(), client.ObjectKeyFromObject(kog), newKOG(testOpts())); !kerrors.IsNotFound(err) {
		t.Fatalf("the object must be deleted: %v", err)
	}
}

// kogExists reports whether the KOG object of cr is still there.
func kogExists(t *testing.T, kube client.Reader, cr *groupmembershipv1alpha1.GroupMembership) bool {
	t.Helper()
	err := kube.Get(context.Background(), types.NamespacedName{Namespace: cr.Namespace, Name: cr.Name}, newKOG(testOpts()))
	if err != nil && !kerrors.IsNotFound(err) {
		t.Fatal(err)
	}
	return err == nil
}

// 7b. The leave is held until the KOG has reported on the object: without its
// first report the object has no finalizer of the KOG's, and deleting it would
// release the GroupMembership with the user still in the group.
func TestDeleteWaitsForTheKOGsFirstReport(t *testing.T) {
	cr := newGroupMembership("http://unused")
	_, kube, e := newExternal(t, ownedKOG(cr, testGroup))
	if _, err := e.Observe(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	err := e.Delete(context.Background(), cr)
	if err == nil || !contains(err.Error(), "first report") {
		t.Fatalf("an unreported object must hold the leave, got %v", err)
	}
	if !kogExists(t, kube, cr) {
		t.Fatal("the unreported object must survive the held Delete")
	}
	if c := cr.GetCondition(commonv1.TypeReady); c.Status != metav1.ConditionFalse || c.Reason != commonv1.ReasonDeleting || !contains(c.Message, "first report") {
		t.Fatalf("Ready must say the leave is waiting, got %s/%s %q", c.Status, c.Reason, c.Message)
	}
	// Positive control: once the KOG reports, the same Delete goes through.
	setKOGStatus(t, kube, cr, map[string]any{"member": true})
	if _, err := e.Observe(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	if err := e.Delete(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	if kogExists(t, kube, cr) {
		t.Fatal("a reported object must be deleted")
	}
}

// 7c. The hand-over: a Member GroupMembership whose fresh object the KOG has
// not processed yet is not left to be deleted unprocessed.
func TestDeleteDuringTheHandOverIsHeld(t *testing.T) {
	_, kube, e := newExternal(t)
	cr := newGroupMembership("http://unused")
	cr.Status.Phase, cr.Status.Member = groupmembershipv1alpha1.PhaseMember, boolp(true)
	_ = observe(t, e, cr)
	if err := e.Create(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	now := metav1.Now()
	cr.SetDeletionTimestamp(&now)
	_ = observe(t, e, cr)
	if err := e.Delete(context.Background(), cr); err == nil {
		t.Fatal("the hand-over object has no report: the leave must be held")
	}
	if !kogExists(t, kube, cr) {
		t.Fatal("the fresh object must survive the held Delete")
	}
}

func TestDeleteWithoutAnObjectIsDone(t *testing.T) {
	_, _, e := newExternal(t)
	cr := newGroupMembership("http://unused")
	if _, err := e.Observe(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	if err := e.Delete(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
}

// newKubeWith is a fake API server with the interceptors and objects given.
func newKubeWith(t *testing.T, f interceptor.Funcs, objs ...client.Object) client.Client {
	t.Helper()
	return fake.NewClientBuilder().WithScheme(testScheme(t)).WithObjects(objs...).WithInterceptorFuncs(f).Build()
}

func TestSetupNeverStopsSilently(t *testing.T) {
	so := func(o *option.GroupMembershipOptions) option.SetupOptions {
		var s option.SetupOptions
		s.Controller.Logger = logging.NewNopLogger()
		s.GroupMembership = o
		return s
	}
	// Enabled without the configuration: a startup error naming both variables, not a quiet no-op.
	for _, o := range []*option.GroupMembershipOptions{
		{Enabled: true},
		{Enabled: true, KOGConfigurationName: "keycloak-admin"},
		{Enabled: true, KOGConfigurationNamespace: "krateo-system"},
	} {
		err := Setup(nil, so(o))
		if err == nil {
			t.Fatalf("Setup(%+v) = nil, want an error", o)
		}
		if got := err.Error(); !contains(got, EnvPrefix+"KOG_CONFIGURATION_NAME") || !contains(got, EnvPrefix+"KOG_CONFIGURATION_NAMESPACE") {
			t.Fatalf("the error does not name the settings: %v", err)
		}
	}
	// Explicitly disabled: nothing added, no error (the manager is never touched).
	if err := Setup(nil, so(&option.GroupMembershipOptions{})); err != nil {
		t.Fatalf("disabled Setup: %v", err)
	}
}

func contains(s, sub string) bool { return strings.Contains(s, sub) }

// A withdrawn adoption: a GroupMembership deleted before the KOG object was
// ever made (a non-member, never Member) is reported gone by Observe, which
// returns before the group is resolved, so Create is never reached and no KOG
// object exists. Positive control: the same GroupMembership not deleted does
// ask for the object.
func TestDeletedGroupMembershipWithoutObjectNeverCreatesOne(t *testing.T) {
	_, kube, e := newExternal(t)
	cr := newGroupMembership("http://unused")
	now := metav1.Now()
	cr.SetDeletionTimestamp(&now)
	obs := observe(t, e, cr)
	if obs.ResourceExists {
		t.Fatal("a deleted GroupMembership with no object is gone: Create is not asked for")
	}
	if kogExists(t, kube, cr) {
		t.Fatal("no KOG object may exist")
	}

	_, _, e2 := newExternal(t)
	live := newGroupMembership("http://unused")
	if obs := observe(t, e2, live); obs.ResourceExists {
		t.Fatal("control: a live one with no object asks for it to be created")
	}
}

type captureRecorder struct{ warnings int }

func (r *captureRecorder) Event(_ runtime.Object, e plumbingevent.Event) {
	if e.Type == plumbingevent.TypeWarning && e.Reason == reasonNotAdmitted {
		r.warnings++
	}
}

const denial = `namespace "tenant-x" is not admitted for this kind`

// A create the API server refuses at admission (Forbidden, or Invalid) is
// NotAdmitted: phase and the Admitted condition carry the server's words verbatim, one Warning
// event is raised, and the error is returned (retried with backoff). Controls:
// other errors are not NotAdmitted; once the create succeeds, a fresh
// observation is no longer NotAdmitted.
func TestCreateRefusedByAdmissionIsNotAdmitted(t *testing.T) {
	gr := schema.GroupResource{Group: "keycloak.ogen.krateo.io", Resource: "keycloakusergroupmemberships"}
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"forbidden", kerrors.NewForbidden(gr, "x", errors.New(denial)), true},
		{"invalid", kerrors.NewInvalid(schema.GroupKind{Group: gr.Group, Kind: "K"}, "x", field.ErrorList{field.Forbidden(field.NewPath("metadata", "namespace"), denial)}), true},
		{"server timeout (control)", kerrors.NewServerTimeout(gr, "create", 1), false},
		{"plain error (control)", errors.New("boom"), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, kube, e := newExternal(t)
			rec := &captureRecorder{}
			e.rec = rec
			var refuse = tc.err
			e.kube = interceptor.NewClient(kube.(client.WithWatch), interceptor.Funcs{
				Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
					if refuse != nil {
						return refuse
					}
					return c.Create(ctx, obj, opts...)
				},
			})
			cr := newGroupMembership("http://unused")
			if err := kube.Create(context.Background(), cr); err != nil {
				t.Fatal(err)
			}
			observe(t, e, cr)
			err := e.Create(context.Background(), cr)
			if err == nil {
				t.Fatal("a refused create must return its error so the reconciler retries")
			}
			c := cr.GetCondition(groupmembershipv1alpha1.TypeAdmitted)
			if got := c.Status == metav1.ConditionFalse && c.Reason == groupmembershipv1alpha1.ReasonNotAdmitted; got != tc.want {
				t.Fatalf("NotAdmitted = %v, want %v (%+v)", got, tc.want, c)
			}
			if tc.want {
				if cr.Status.Phase != groupmembershipv1alpha1.PhaseNotAdmitted || !strings.Contains(c.Message, denial) || rec.warnings != 1 {
					t.Fatalf("want phase NotAdmitted, the denial verbatim, one Warning: %q %q warnings=%d", cr.Status.Phase, c.Message, rec.warnings)
				}
			} else if rec.warnings != 0 || cr.Status.Phase == groupmembershipv1alpha1.PhaseNotAdmitted {
				t.Fatalf("not an admission refusal: got phase %q, warnings=%d", cr.Status.Phase, rec.warnings)
			}
			// Do exactly what provider-runtime does after a failed create: re-read the object
			// into the managed resource (UpdateCriticalAnnotations, api.go:45), set
			// Creating (Ready) and ReconcileError (Synced), and write the status.
			rt := &groupmembershipv1alpha1.GroupMembership{}
			if err := kube.Get(context.Background(), client.ObjectKeyFromObject(cr), rt); err != nil {
				t.Fatal(err)
			}
			rt.SetConditions(commonv1.Creating(), commonv1.ReconcileError(err))
			if err := kube.Status().Update(context.Background(), rt); err != nil {
				t.Fatal(err)
			}
			stored := &groupmembershipv1alpha1.GroupMembership{}
			if err := kube.Get(context.Background(), client.ObjectKeyFromObject(cr), stored); err != nil {
				t.Fatal(err)
			}
			sc := stored.GetCondition(groupmembershipv1alpha1.TypeAdmitted)
			if got := sc.Status == metav1.ConditionFalse && sc.Reason == groupmembershipv1alpha1.ReasonNotAdmitted; got != tc.want {
				t.Fatalf("stored NotAdmitted = %v, want %v (%+v)", got, tc.want, sc)
			}
			if tc.want && !strings.Contains(sc.Message, denial) {
				t.Fatalf("stored message must carry the denial verbatim: %q", sc.Message)
			}
			if got := stored.Status.Phase == groupmembershipv1alpha1.PhaseNotAdmitted; got != tc.want {
				t.Fatalf("stored phase NotAdmitted = %v, want %v", got, tc.want)
			}
			// Admitted since: the create succeeds and the next observation clears it.
			refuse = nil
			if err := e.Create(context.Background(), cr); err != nil {
				t.Fatal(err)
			}
			observe(t, e, cr)
			if c := cr.GetCondition(groupmembershipv1alpha1.TypeAdmitted); c.Status == metav1.ConditionFalse {
				t.Fatalf("a success must clear NotAdmitted: %+v", c)
			}
			if cr.Status.Phase == groupmembershipv1alpha1.PhaseNotAdmitted {
				t.Fatalf("phase still NotAdmitted after success")
			}
		})
	}
}
