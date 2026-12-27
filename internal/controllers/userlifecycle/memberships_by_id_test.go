package userlifecycle

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"
	rbacv1 "k8s.io/api/rbac/v1"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynfake "k8s.io/client-go/dynamic/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

// Memberships found by the id of the account (memberships_by_id.go).

const (
	idAlice = "aaaaaaaa-0000-4000-8000-000000000001" // alice.smith, the person who leaves
	idOther = "bbbbbbbb-0000-4000-8000-000000000002" // alicesmith, somebody else
)

// gm is a GroupMembership as the API server holds it. Empty values are left out.
type gm struct {
	name, ns, label, group          string
	username, accountID, expectedID string
	realm                           string
	statusUserID                    string
	observedAt                      *time.Time
	terminating                     bool // its deletion is in progress (the test sets deletionTimestamp)
}

func (g gm) object() *unstructured.Unstructured {
	gvk := groupmembershipv1alpha1.GroupMembershipGroupVersionKind
	group := g.group
	if group == "" {
		group = "/org-a/dev"
	}
	spec := map[string]interface{}{"group": group, "identityProvider": map[string]interface{}{"realm": g.realm}}
	for k, v := range map[string]string{"username": g.username, "accountId": g.accountID, "expectedUserId": g.expectedID} {
		if v != "" {
			spec[k] = v
		}
	}
	meta := map[string]interface{}{"name": g.name, "namespace": g.ns, "uid": g.ns + "-" + g.name}
	if g.label != "" {
		meta["labels"] = map[string]interface{}{userlifecyclev1alpha1.UserLabel: g.label}
	}
	o := map[string]interface{}{"apiVersion": gvk.GroupVersion().String(), "kind": gvk.Kind, "metadata": meta, "spec": spec}
	st := map[string]interface{}{}
	if g.statusUserID != "" {
		st["userId"] = g.statusUserID
	}
	if g.observedAt != nil {
		st["userIdObservedAt"] = g.observedAt.UTC().Format(time.RFC3339)
	}
	if len(st) > 0 {
		o["status"] = st
	}
	return &unstructured.Unstructured{Object: o}
}

type byIDFx struct {
	e   *external
	cr  *userlifecyclev1alpha1.UserLifecycle
	dyn *dynfake.FakeDynamicClient
}

var gmGVR = groupmembershipv1alpha1.GroupMembershipGroupVersionResource

func newByIDFx(t *testing.T, disabled time.Time, objs ...gm) *byIDFx {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := rbacv1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	var us []runtime.Object
	for _, o := range objs {
		us = append(us, o.object())
	}
	dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
		map[schema.GroupVersionResource]string{gmGVR: groupmembershipv1alpha1.GroupMembershipKind + "List"}, us...)
	kube := fake.NewClientBuilder().WithScheme(scheme).Build()
	e := &external{kube: kube, apiReader: kube, dyn: dyn, gw: idp.NopGateway{}, log: logging.NewNopLogger(), rec: plumbingevent.NewNopRecorder()}
	d := metav1.NewTime(disabled)
	cr := &userlifecyclev1alpha1.UserLifecycle{
		ObjectMeta: metav1.ObjectMeta{Name: "alice"},
		Spec: userlifecyclev1alpha1.UserLifecycleSpec{
			Username: "alice.smith", State: userlifecyclev1alpha1.StateDeactivated,
			IdentityResources: []userlifecyclev1alpha1.IdentityResourceRef{{Group: gmGVR.Group, Version: gmGVR.Version, Resource: gmGVR.Resource}},
			IdentityProvider:  &userlifecyclev1alpha1.IdentityProviderHook{Type: "keycloak", Realm: "realm-a"},
		},
		Status: userlifecyclev1alpha1.UserLifecycleStatus{AccountID: idAlice, AccountDisabledAt: &d},
	}
	return &byIDFx{e: e, cr: cr, dyn: dyn}
}

// found lists the grants the way the leaver does and answers the names of the memberships it would delete and the ones it waits for.
func (f *byIDFx) found(t *testing.T) (del []string, undecided []string) {
	t.Helper()
	g, err := f.e.listGrants(context.Background(), f.cr, []string{f.cr.Spec.Username})
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range g.identities {
		del = append(del, it.namespace+"/"+it.name)
	}
	sort.Strings(del)
	return del, g.undecided
}

func eq(t *testing.T, what string, got, want []string) {
	t.Helper()
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("%s: got %v, want %v", what, got, want)
	}
}

func (f *byIDFx) exists(t *testing.T, ns, name string) bool {
	_, err := f.dyn.Resource(gmGVR).Namespace(ns).Get(context.Background(), name, metav1.GetOptions{})
	if err != nil && !kerrors.IsNotFound(err) {
		t.Fatal(err)
	}
	return err == nil
}

// Declared ids decide alone, for and against; the label is a second way in, and never overrules a declared id.
func TestMembershipsByDeclaredID(t *testing.T) {
	long := time.Now().Add(-time.Hour)
	f := newByIDFx(t, long,
		gm{name: "by-id", ns: "t", realm: "realm-a", accountID: idAlice},                                       // no label at all: found by the id
		gm{name: "by-expected", ns: "t", realm: "realm-a", username: "alice.smith", expectedID: idAlice},       // declared, with a username
		gm{name: "label-only", ns: "t", realm: "realm-a", username: "alice.smith", label: "alice.smith"},       // names no id: the label
		gm{name: "foreign-id-same-label", ns: "t", realm: "realm-a", accountID: idOther, label: "alice.smith"}, // declared another id: never
		gm{name: "foreign-expected", ns: "t", realm: "realm-a", username: "alice.smith", expectedID: idOther, label: "alice.smith"},
		gm{name: "other-own", ns: "t", realm: "realm-a", username: "alicesmith", label: "alicesmith", expectedID: idOther}, // somebody else's own
		gm{name: "other-realm", ns: "t", realm: "realm-b", accountID: idAlice},                                             // the id is in another realm
	)
	del, undecided := f.found(t)
	eq(t, "deleted", del, []string{"t/by-expected", "t/by-id", "t/label-only"})
	eq(t, "undecided", undecided, nil)
}

// R7, both arms, through the whole deletion: the object of the account goes, the other account's own membership of the same group stays.
func TestTheLeaverRemovesTheAccountsMembershipAndLeavesTheOthers(t *testing.T) {
	f := newByIDFx(t, time.Now().Add(-time.Hour),
		gm{name: "alice-by-id", ns: "t", realm: "realm-a", accountID: idAlice},
		gm{name: "alicesmith-own", ns: "t", realm: "realm-a", username: "alicesmith", label: "alicesmith", statusUserID: idOther, expectedID: idOther},
		gm{name: "alicesmith-by-name", ns: "t", realm: "realm-a", username: "alicesmith", label: "alicesmith"},
	)
	if _, err := f.e.Observe(context.Background(), f.cr); err != nil {
		t.Fatal(err)
	}
	if err := f.e.Update(context.Background(), f.cr); err != nil {
		t.Fatal(err)
	}
	if f.exists(t, "t", "alice-by-id") {
		t.Error("the membership by the account's id must be deleted")
	}
	for _, n := range []string{"alicesmith-own", "alicesmith-by-name"} {
		if !f.exists(t, "t", n) {
			t.Errorf("%s is somebody else's and must stay", n)
		}
	}
	// control: a membership that names no id is found by its label
	g := gm{name: "alice-by-label", ns: "t", realm: "realm-a", username: "alice.smith", label: "alice.smith"}.object()
	if _, err := f.dyn.Resource(gmGVR).Namespace("t").Create(context.Background(), g, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if del, _ := f.found(t); strings.Join(del, ",") != "t/alice-by-label" {
		t.Errorf("control: the label path must still find its own object, got %v", del)
	}
}

// An observed id decides only with its time.
func TestObservedIDsAreUndecidedUntilTheyAreFresh(t *testing.T) {
	disabled := time.Now().Add(-time.Hour)
	before, after := disabled.Add(-10*time.Minute), disabled.Add(10*time.Minute)
	f := newByIDFx(t, disabled,
		gm{name: "same-id", ns: "t", realm: "realm-a", username: "alice.smith", statusUserID: idAlice},                                               // equal: theirs
		gm{name: "other-fresh", ns: "t", realm: "realm-a", username: "alice.smith", label: "alice.smith", statusUserID: idOther, observedAt: &after}, // somebody else's
		gm{name: "other-old", ns: "t", realm: "realm-a", username: "alice.smith", label: "alice.smith", statusUserID: idOther, observedAt: &before},  // undecided
		gm{name: "other-no-time", ns: "t", realm: "realm-a", username: "alice.smith", label: "alice.smith", statusUserID: idOther},                   // undecided
		gm{name: "no-id", ns: "t", realm: "realm-a", username: "alice.smith", label: "alice.smith"},                                                  // the label
	)
	del, undecided := f.found(t)
	eq(t, "deleted", del, []string{"t/no-id", "t/same-id"})
	if len(undecided) != 2 || !strings.Contains(strings.Join(undecided, " "), "t/other-old") || !strings.Contains(strings.Join(undecided, " "), "t/other-no-time") {
		t.Errorf("undecided: %v", undecided)
	}
	// Nothing is deleted for them, and GrantsRemoved says so and names them.
	if _, err := f.e.Observe(context.Background(), f.cr); err != nil {
		t.Fatal(err)
	}
	if err := f.e.Update(context.Background(), f.cr); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"other-fresh", "other-old", "other-no-time"} {
		if !f.exists(t, "t", n) {
			t.Errorf("%s must not be deleted", n)
		}
	}
	// It settles by itself at the next report: the id the provider now reports is the person's.
	o := gm{name: "other-old", ns: "t", realm: "realm-a", username: "alice.smith", label: "alice.smith", statusUserID: idAlice, observedAt: &after}.object()
	if _, err := f.dyn.Resource(gmGVR).Namespace("t").Update(context.Background(), o, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	del, _ = f.found(t)
	if !strings.Contains(strings.Join(del, ","), "t/other-old") {
		t.Errorf("after the report: %v", del)
	}
}

// The realm and the scope.
func TestRealmAndScope(t *testing.T) {
	f := newByIDFx(t, time.Now().Add(-time.Hour),
		gm{name: "no-realm", ns: "t", realm: "", accountID: idAlice},
		gm{name: "ok", ns: "t", realm: "realm-a", accountID: idAlice},
		gm{name: "elsewhere", ns: "u", realm: "realm-a", accountID: idAlice},
	)
	del, undecided := f.found(t)
	eq(t, "deleted", del, []string{"t/ok", "u/elsewhere"})
	if len(undecided) != 1 || !strings.Contains(undecided[0], "t/no-realm") {
		t.Errorf("an object whose realm cannot be told is undecided, got %v", undecided)
	}
	// Listed only for one namespace: the other is not looked at.
	f.cr.Spec.IdentityResources[0].Namespace = "t"
	del, _ = f.found(t)
	eq(t, "one namespace", del, []string{"t/ok"})
	// The kind is not in spec.identityResources and the search is not everywhere: nothing by id.
	f.cr.Spec.IdentityResources = nil
	del, undecided = f.found(t)
	eq(t, "not listed", del, nil)
	eq(t, "not listed, undecided", undecided, nil)
}

// No id of the account (never seen): nothing is matched by id, the label finds what it finds.
func TestNoAccountIDMatchesNothingByID(t *testing.T) {
	f := newByIDFx(t, time.Now().Add(-time.Hour),
		gm{name: "by-id", ns: "t", realm: "realm-a", accountID: idAlice},
		gm{name: "by-label", ns: "t", realm: "realm-a", username: "alice.smith", label: "alice.smith"},
	)
	f.cr.Status.AccountID = ""
	del, _ := f.found(t)
	eq(t, "deleted", del, []string{"t/by-label"})
}

// An object made after a list (the cache lagged) is found by the next pass.
func TestALaterObjectIsFoundByTheNextPass(t *testing.T) {
	f := newByIDFx(t, time.Now().Add(-time.Hour))
	if del, _ := f.found(t); len(del) != 0 {
		t.Fatalf("%v", del)
	}
	if _, err := f.dyn.Resource(gmGVR).Namespace("t").Create(context.Background(), gm{name: "late", ns: "t", realm: "realm-a", accountID: idAlice}.object(), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if del, _ := f.found(t); strings.Join(del, ",") != "t/late" {
		t.Fatalf("%v", del)
	}
}

// The account is gone at the provider: the id was pinned before, nothing is asked of anybody, the objects are found.
func TestAccountGoneAtTheProviderStillFindsTheMemberships(t *testing.T) {
	f := newByIDFx(t, time.Now().Add(-time.Hour), gm{name: "by-id", ns: "t", realm: "realm-a", accountID: idAlice})
	f.e.gw = idp.NopGateway{} // answers nothing about any account
	if del, _ := f.found(t); strings.Join(del, ",") != "t/by-id" {
		t.Fatalf("%v", del)
	}
}

// Other people's objects never hold a leave back: undecided needs a link to the person.
func TestOtherPeoplesObjectsAreNeverUndecided(t *testing.T) {
	disabled := time.Now().Add(-time.Hour)
	old := disabled.Add(-time.Hour)
	var objs []gm
	for i := 0; i < 200; i++ {
		objs = append(objs, gm{name: fmt.Sprintf("other-%d", i), ns: "t", realm: "realm-a", username: fmt.Sprintf("person%d", i), label: fmt.Sprintf("person%d", i), statusUserID: idOther, observedAt: &old})
	}
	objs = append(objs,
		gm{name: "other-no-time", ns: "t", realm: "realm-a", username: "somebody", statusUserID: idOther},
		gm{name: "other-no-realm", ns: "t", realm: "", username: "somebody-else", statusUserID: idOther},
		gm{name: "mine", ns: "t", realm: "realm-a", accountID: idAlice},
	)
	f := newByIDFx(t, disabled, objs...)
	del, undecided := f.found(t)
	eq(t, "deleted", del, []string{"t/mine"})
	eq(t, "undecided", undecided, nil)
	g, err := f.e.listGrants(context.Background(), f.cr, []string{f.cr.Spec.Username})
	if err != nil {
		t.Fatal(err)
	}
	if n := g.count(); n != 1 {
		t.Errorf("only the person's own membership is a remaining grant, got %d", n)
	}

	// The same object with the leaver's name is undecided.
	f = newByIDFx(t, disabled, gm{name: "named", ns: "t", realm: "realm-a", username: "alice.smith", statusUserID: idOther, observedAt: &old})
	_, undecided = f.found(t)
	if len(undecided) != 1 || !strings.Contains(undecided[0], "t/named") {
		t.Errorf("an object with the leaver's name is undecided, got %v", undecided)
	}
	// A name the account had (the platform's confirmed names) is a link too.
	f = newByIDFx(t, disabled, gm{name: "old-name", ns: "t", realm: "realm-a", username: "asmith", statusUserID: idOther})
	f.cr.Status.PlatformUsernames = []string{"asmith"}
	if _, undecided = f.found(t); len(undecided) != 1 {
		t.Errorf("a confirmed platform name is a link, got %v", undecided)
	}
	// An object under the old name whose observed id equals the account's is the person's (a rename).
	f = newByIDFx(t, disabled, gm{name: "renamed", ns: "t", realm: "realm-a", username: "old.name", statusUserID: idAlice})
	if del, undecided = f.found(t); strings.Join(del, ",") != "t/renamed" || len(undecided) != 0 {
		t.Errorf("rename: %v %v", del, undecided)
	}
}

// An id read within the margin after the disabling is not taken for a later one.
func TestObservedWithinTheMarginIsNotLater(t *testing.T) {
	disabled := time.Now().Add(-time.Hour)
	soon, later := disabled.Add(observedMargin-time.Minute), disabled.Add(observedMargin+time.Minute)
	f := newByIDFx(t, disabled,
		gm{name: "soon", ns: "t", realm: "realm-a", username: "alice.smith", statusUserID: idOther, observedAt: &soon},
		gm{name: "later", ns: "t", realm: "realm-a", username: "alice.smith", statusUserID: idOther, observedAt: &later},
	)
	del, undecided := f.found(t)
	eq(t, "deleted", del, nil)
	if len(undecided) != 1 || !strings.Contains(undecided[0], "t/soon") {
		t.Errorf("only the one inside the margin waits, got %v", undecided)
	}
}

// The names the pass looks under only link an object to the person; an object found under a name of the identity-resource list
// is decided by the account's id like any other, and the name is never added to the list of platform grants. As in real life the
// platform's short form is in `search` and the spelling at the provider in `identity`; the other way round is tried too.
func TestAnObjectFoundUnderAnIdentityNameIsDecidedByTheID(t *testing.T) {
	for _, c := range []struct {
		name             string
		search, identity []string
	}{
		{"short form searched, provider spelling in identity", []string{"alicesmith"}, []string{"alice.smith"}},
		{"provider spelling searched, short form in identity", []string{"alice.smith"}, []string{"alicesmith"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newByIDFx(t, time.Now().Add(-time.Hour),
				gm{name: "other-declared", ns: "t", realm: "realm-a", username: "alice.smith", label: "alice.smith", expectedID: idOther},
				gm{name: "mine-declared", ns: "t", realm: "realm-a", username: "alice.smith", label: "alice.smith", expectedID: idAlice},
				gm{name: "mine-by-id", ns: "t", realm: "realm-a", accountID: idAlice},
			)
			n := personNames{search: slices.Clone(c.search), identity: c.identity, ok: true, determined: true}
			g, err := f.e.listGrantsOfPerson(context.Background(), f.cr, n)
			if err != nil {
				t.Fatal(err)
			}
			var del []string
			for _, it := range g.identities {
				del = append(del, it.namespace+"/"+it.name)
			}
			sort.Strings(del)
			eq(t, "deleted", del, []string{"t/mine-by-id", "t/mine-declared"})
			eq(t, "the list of platform grants is unchanged", n.search, c.search)
		})
	}
}
