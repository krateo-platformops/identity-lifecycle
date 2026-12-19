package accessrequest

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp/idptest"
	"github.com/krateo-platformops/provider-runtime/pkg/meta"
)

// adoptHarness is a harness whose stand-in GroupMembership controller leaves
// a created GroupMembership alone, so that what the adoption itself wrote is
// what the test reads, and whose realm has the join group.
type adoptHarness struct {
	*harness
	group string // id of the join group
}

func newAdoptHarness(t *testing.T, objs ...client.Object) *adoptHarness {
	t.Helper()
	h := newHarness(t, nil, objs)
	h.gmWaits("")
	h.c.opts.Namespace = testNamespace
	return &adoptHarness{harness: h, group: h.fk.AddGroup("tenants", "")}
}

// member makes a user of the realm a direct member of the join group.
func (h *adoptHarness) member(name string) {
	h.fk.SetMember(h.fk.AddUser(name), h.group)
}

func (h *adoptHarness) gms() map[string]groupmembershipv1alpha1.GroupMembership {
	h.t.Helper()
	l := &groupmembershipv1alpha1.GroupMembershipList{}
	if err := h.kube.List(context.Background(), l); err != nil {
		h.t.Fatal(err)
	}
	out := map[string]groupmembershipv1alpha1.GroupMembership{}
	for _, gm := range l.Items {
		out[gm.Name] = gm
	}
	return out
}

// forUser is the GroupMemberships whose spec is the user's.
func (h *adoptHarness) forUser(name string) []groupmembershipv1alpha1.GroupMembership {
	var out []groupmembershipv1alpha1.GroupMembership
	for _, gm := range h.gms() {
		if gm.Spec.Username == name {
			out = append(out, gm)
		}
	}
	return out
}

func existingGM(name, username string) *groupmembershipv1alpha1.GroupMembership {
	return &groupmembershipv1alpha1.GroupMembership{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: testNamespace},
		Spec: groupmembershipv1alpha1.GroupMembershipSpec{
			Username: username, Group: DefaultGroup,
			IdentityProvider: groupmembershipv1alpha1.GroupMembershipIdentityProvider{Realm: idptest.Realm},
		},
	}
}

func (h *adoptHarness) adopt() error {
	h.t.Helper()
	return h.c.adopt(context.Background())
}

func (h *adoptHarness) mustAdopt() {
	h.t.Helper()
	if err := h.adopt(); err != nil {
		h.t.Fatalf("adoption: %v", err)
	}
}

// A member with no GroupMembership gets one, which is what the previous
// release's membership was: Member already, resumed, unowned, labelled for the
// leaver, and counted as already applied; no membership is written.
func TestAdoptMemberWithoutGroupMembership(t *testing.T) {
	h := newAdoptHarness(t)
	h.member("ada")
	h.mustAdopt()

	gms := h.forUser("ada")
	if len(gms) != 1 {
		t.Fatalf("want one GroupMembership for ada, got %d", len(gms))
	}
	gm := gms[0]
	if gm.Name != adoptName(gm.Spec) || !strings.HasPrefix(gm.Name, "adopted-ada-") {
		t.Errorf("name %q", gm.Name)
	}
	if gm.Namespace != testNamespace || gm.Spec.Group != DefaultGroup || gm.Spec.IdentityProvider.Realm != idptest.Realm {
		t.Errorf("spec %+v in %s", gm.Spec, gm.Namespace)
	}
	if len(gm.OwnerReferences) != 0 {
		t.Errorf("an adopted membership is owned by nothing, got %v", gm.OwnerReferences)
	}
	if gm.Labels["identity.krateo.io/user"] != "ada" || gm.Annotations["identity.krateo.io/username"] != "ada" {
		t.Errorf("the leaver's label and annotation: %v %v", gm.Labels, gm.Annotations)
	}
	if gm.Annotations[AnnotationAdopted] != DefaultGroup {
		t.Errorf("adopted annotation: %v", gm.Annotations)
	}
	if meta.IsPaused(&gm) {
		t.Error("an adopted membership is resumed")
	}
	if gm.Status.Member == nil || !*gm.Status.Member || gm.Status.Phase != groupmembershipv1alpha1.PhaseMember {
		t.Errorf("status must say Member, the handover the GroupMembership controller counts as already applied: %+v", gm.Status)
	}
	if n := h.audit.ExcludedCount(t, auditing.ActionReconcile, auditing.ReasonAlreadyApplied); n != 1 {
		t.Errorf("excluded{reconcile,already_applied} = %d, want 1", n)
	}
	if h.fk.Calls(idptest.CallJoin)+h.fk.Calls(idptest.CallLeave) != 0 {
		t.Error("the adoption writes no membership")
	}

	// Idempotent: the next pass adopts nobody, and counts nothing.
	h.mustAdopt()
	if n := len(h.gms()); n != 1 {
		t.Fatalf("a second pass made %d GroupMemberships, want 1", n)
	}
	if n := h.audit.ExcludedCount(t, auditing.ActionReconcile, auditing.ReasonAlreadyApplied); n != 1 {
		t.Errorf("the second pass counted: %d", n)
	}
}

// A member that has a GroupMembership of the same spec, by whatever name (the
// one an approval made, or any other), is skipped; the one without is adopted.
func TestAdoptSkipsMemberWithEqualSpecGroupMembership(t *testing.T) {
	h := newAdoptHarness(t, existingGM("ar-grace-join", "grace"))
	h.member("grace")
	h.member("ada") // positive control
	h.mustAdopt()

	if got := h.forUser("grace"); len(got) != 1 || got[0].Name != "ar-grace-join" {
		t.Errorf("grace already has one, got %d", len(got))
	}
	if got := h.forUser("ada"); len(got) != 1 {
		t.Fatalf("control: ada is adopted, got %d", len(got))
	}
}

// The spec is what matches, not the name and not the group alone: another
// group or realm is another membership.
func TestAdoptMatchesBySpec(t *testing.T) {
	other := existingGM("elsewhere", "ada")
	other.Spec.Group = "/other"
	h := newAdoptHarness(t, other)
	h.member("ada")
	h.mustAdopt()
	if got := h.forUser("ada"); len(got) != 2 {
		t.Fatalf("a GroupMembership for another group is not this membership: %d", len(got))
	}
}

// A GroupMembership being deleted (the leaver) is a GroupMembership: its user
// is still a member until the KOG removes it, and is not adopted again.
func TestAdoptSkipsMemberWhoseGroupMembershipIsBeingDeleted(t *testing.T) {
	now := metav1.NewTime(time.Now())
	leaving := existingGM("ar-grace-join", "grace")
	leaving.DeletionTimestamp = &now
	leaving.Finalizers = []string{"test.example.invalid/hold"}
	h := newAdoptHarness(t, leaving)
	h.member("grace")
	h.member("ada") // positive control
	h.mustAdopt()

	if got := h.forUser("grace"); len(got) != 1 {
		t.Errorf("grace is leaving: not adopted again, got %d", len(got))
	}
	if got := h.forUser("ada"); len(got) != 1 {
		t.Fatalf("control: ada is adopted, got %d", len(got))
	}
}

// Once the KOG has removed the membership the GroupMembership goes, and the
// user, no longer a member, is not adopted: the leaver's end state holds.
func TestAdoptDoesNotReadoptAfterLeave(t *testing.T) {
	now := metav1.NewTime(time.Now())
	leaving := existingGM("ar-grace-join", "grace")
	leaving.DeletionTimestamp = &now
	leaving.Finalizers = []string{"test.example.invalid/hold"}
	h := newAdoptHarness(t, leaving)
	h.member("grace")
	h.member("ada") // positive control

	// The KOG removes the membership, then the GroupMembership is released.
	h.fk.RemoveMember(h.fk.UserID("grace"), h.group)
	leaving.Finalizers = nil
	if err := h.kube.Update(context.Background(), leaving); err != nil {
		t.Fatal(err)
	}
	h.mustAdopt()

	if got := h.forUser("grace"); len(got) != 0 {
		t.Errorf("grace left the group: not adopted, got %d", len(got))
	}
	if got := h.forUser("ada"); len(got) != 1 {
		t.Fatalf("control: ada is adopted, got %d", len(got))
	}
}

// A user of the realm who is not in the group is not adopted.
func TestAdoptSkipsNonMember(t *testing.T) {
	h := newAdoptHarness(t)
	h.fk.AddUser("outsider")
	other := h.fk.AddGroup("other", "")
	h.fk.SetMember(h.fk.AddUser("elsewhere"), other)
	h.member("ada") // positive control
	h.mustAdopt()

	gms := h.gms()
	for _, gm := range gms {
		if gm.Spec.Username != "ada" {
			t.Errorf("adopted %q, who is not a member of the group", gm.Spec.Username)
		}
	}
	if len(h.forUser("ada")) != 1 {
		t.Fatalf("control: ada is adopted, got %v", gms)
	}
}

// A group with more members than a page is read to its end.
func TestAdoptPaginates(t *testing.T) {
	h := newAdoptHarness(t)
	h.c.newMembers = func(o idp.KeycloakOpts) idp.GroupMemberReader {
		o.PageSize = 2
		return idp.NewKeycloak(o)
	}
	for i := 0; i < 5; i++ {
		h.member(fmt.Sprintf("user%d", i))
	}
	h.mustAdopt()
	if n := len(h.gms()); n != 5 {
		t.Fatalf("5 members over 3 pages: want 5 GroupMemberships, got %d", n)
	}
	if n := h.fk.Calls(idptest.CallGroupMembers); n != 3 {
		t.Errorf("members were read in %d requests, want 3", n)
	}
}

// failingCreate fails the creation of the GroupMembership of one user.
type failingCreate struct {
	client.Client
	username string
}

func (f failingCreate) Create(ctx context.Context, obj client.Object, opts ...client.CreateOption) error {
	if gm, ok := obj.(*groupmembershipv1alpha1.GroupMembership); ok && gm.Spec.Username == f.username {
		return errors.New("injected: create refused")
	}
	return f.Client.Create(ctx, obj, opts...)
}

// One member's failure is reported and does not stop the others; the next
// pass, with the failure gone, adopts them.
func TestAdoptOneFailureDoesNotBlockTheOthers(t *testing.T) {
	h := newAdoptHarness(t)
	h.member("alpha")
	h.member("bravo")
	h.member("charlie")
	good := h.c.kube
	h.c.kube = failingCreate{Client: good, username: "bravo"}

	err := h.adopt()
	if err == nil || !strings.Contains(err.Error(), `"bravo"`) {
		t.Fatalf("the failing user is reported, got %v", err)
	}
	if len(h.forUser("alpha")) != 1 || len(h.forUser("charlie")) != 1 {
		t.Fatalf("the others are adopted: %v", h.gms())
	}
	if len(h.forUser("bravo")) != 0 {
		t.Fatal("the failing user has none yet")
	}

	h.c.kube = good
	h.mustAdopt()
	if len(h.forUser("bravo")) != 1 || len(h.gms()) != 3 {
		t.Fatalf("the retry adopts bravo and nobody twice: %v", h.gms())
	}
}

// An adoption that stopped after the creation (still paused, no status) is
// finished by the next pass when the user is still a member. When the user is
// not, it never took effect: it is deleted, never resumed (a resumed
// GroupMembership of a non-member would make the KOG add the user back).
func TestAdoptFinishesAnInterruptedAdoption(t *testing.T) {
	stopped := func(name, user string) *groupmembershipv1alpha1.GroupMembership {
		gm := existingGM(name, user)
		gm.Annotations = map[string]string{AnnotationAdopted: DefaultGroup, meta.AnnotationKeyReconciliationPaused: "true"}
		return gm
	}
	h := newAdoptHarness(t, stopped("adopted-ada", "ada"), stopped("adopted-gone", "gone"))
	h.member("ada")
	h.fk.AddUser("gone") // not a member any more
	h.mustAdopt()

	ada, ok := h.gms()["adopted-ada"]
	if !ok || meta.IsPaused(&ada) || ada.Status.Member == nil || !*ada.Status.Member || ada.Status.Phase != groupmembershipv1alpha1.PhaseMember {
		t.Errorf("a member's interrupted adoption is finished: %v %+v", ada.Annotations, ada.Status)
	}
	if _, ok := h.gms()["adopted-gone"]; ok {
		t.Error("a non-member's interrupted adoption is withdrawn, not resumed")
	}
	if len(h.gms()) != 1 {
		t.Errorf("no further GroupMembership: %v", h.gms())
	}
}

// flipping removes a user from the group once the members have been read, as
// an administrator could between the list and the confirmation.
type flipping struct {
	idp.GroupMemberReader
	flip func()
}

func (f flipping) GroupMembers(ctx context.Context, path string) ([]string, bool, error) {
	m, found, err := f.GroupMemberReader.GroupMembers(ctx, path)
	f.flip()
	return m, found, err
}

// A member who leaves the group between the list and the confirmation is not
// adopted: nothing is left behind for the KOG to write; the other is.
func TestAdoptWithdrawsAMemberWhoLeftBeforeConfirmation(t *testing.T) {
	h := newAdoptHarness(t)
	h.member("alpha")
	h.member("bravo")
	h.c.newMembers = func(o idp.KeycloakOpts) idp.GroupMemberReader {
		return flipping{GroupMemberReader: idp.NewKeycloak(o), flip: func() { h.fk.RemoveMember(h.fk.UserID("bravo"), h.group) }}
	}
	h.mustAdopt()
	if got := h.forUser("bravo"); len(got) != 0 {
		t.Fatalf("bravo left the group before the confirmation: no GroupMembership, got %d", len(got))
	}
	if got := h.forUser("alpha"); len(got) != 0 {
		// alpha is read as a member and confirmed? the flip only removes bravo
		if len(got) != 1 || got[0].Status.Member == nil || !*got[0].Status.Member {
			t.Fatalf("control: alpha is adopted as Member, got %+v", got)
		}
	} else {
		t.Fatal("control: alpha is adopted")
	}
}

// With no group there is nothing to adopt, and no error to retry loudly.
func TestAdoptWithoutTheGroup(t *testing.T) {
	h := newHarness(t, nil, nil)
	h.gmWaits("")
	h.c.opts.Namespace = testNamespace
	h.fk.AddUser("ada")
	if err := h.c.adopt(context.Background()); err != nil {
		t.Fatal(err)
	}
	l := &groupmembershipv1alpha1.GroupMembershipList{}
	if err := h.kube.List(context.Background(), l); err != nil || len(l.Items) != 0 {
		t.Fatalf("%v %v", l.Items, err)
	}
	// A refused read is an error, and writes nothing.
	h.fk.AddGroup("tenants", "")
	h.fk.Force(idptest.CallGroupMembers, 403)
	if err := h.c.adopt(context.Background()); err == nil {
		t.Fatal("a refused read of the members is an error")
	}
}

var dns1123 = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)

// An adopted name is a valid DNS-1123 label for any username, distinct for
// usernames that read alike, and the same for the same one.
func TestAdoptName(t *testing.T) {
	spec := func(u string) groupmembershipv1alpha1.GroupMembershipSpec {
		return groupmembershipv1alpha1.GroupMembershipSpec{Username: u, Group: DefaultGroup,
			IdentityProvider: groupmembershipv1alpha1.GroupMembershipIdentityProvider{Realm: "r"}}
	}
	seen := map[string]string{}
	for _, u := range []string{"ada", "Ada", "ada.lovelace", "ada_lovelace", "ada-lovelace", "_ada_", "...", "ü", "a@b.c", strings.Repeat("x", 300), strings.Repeat("x", 301)} {
		n := adoptName(spec(u))
		if !dns1123.MatchString(n) || len(n) > 63 {
			t.Errorf("%q -> %q is not a DNS-1123 label", u, n)
		}
		if n != adoptName(spec(u)) {
			t.Errorf("%q: the name is not deterministic", u)
		}
		if prev, ok := seen[n]; ok {
			t.Errorf("%q and %q share the name %q", prev, u, n)
		}
		seen[n] = u
	}
}

// A membership already asserted by a GroupMembership of ANOTHER namespace (the
// realm chart's, a tenant's) is not adopted: two GroupMemberships of one pair
// would be two owners of it. A legacy bare-name one covers it too, by its
// resolved status.groupPath, or, unresolved, by being the one segment of the
// top-level join group. Uncovered members of the same pass are adopted.
func TestAdoptSkipsMembersCoveredInOtherNamespaces(t *testing.T) {
	elsewhere := existingGM("chart-grace", "grace")
	elsewhere.Namespace = "other-namespace"

	resolved := existingGM("legacy-resolved", "heidi")
	resolved.Namespace = "other-namespace"
	resolved.Spec.Group = "tenants-legacy-name"
	resolved.Status.GroupPath = DefaultGroup

	unresolved := existingGM("legacy-unresolved", "ivan")
	unresolved.Namespace = "other-namespace"
	unresolved.Spec.Group = "tenants"

	otherName := existingGM("legacy-other", "judy") // a bare name that is not the join group
	otherName.Namespace = "other-namespace"
	otherName.Spec.Group = "something-else"

	h := newAdoptHarness(t, elsewhere, resolved, unresolved, otherName)
	for _, u := range []string{"grace", "heidi", "ivan", "judy", "ada"} {
		h.member(u)
	}
	h.mustAdopt()

	ours := func(u string) int {
		n := 0
		for _, gm := range h.forUser(u) {
			if gm.Namespace == testNamespace {
				n++
			}
		}
		return n
	}
	for _, u := range []string{"grace", "heidi", "ivan"} {
		if ours(u) != 0 {
			t.Errorf("%s is covered by a GroupMembership elsewhere: not adopted", u)
		}
	}
	for _, u := range []string{"judy", "ada"} { // a bare name that covers nothing of ours; the uncovered control
		if ours(u) != 1 {
			t.Errorf("%s is not covered: adopted once, got %d", u, ours(u))
		}
	}
}
