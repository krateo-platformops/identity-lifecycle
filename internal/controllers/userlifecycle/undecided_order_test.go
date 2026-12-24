package userlifecycle

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	at "github.com/krateo-platformops/identity-lifecycle/internal/auditing/auditingtest"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/authn"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynfake "k8s.io/client-go/dynamic/fake"
)

// Grants that came back are access the person has now, and waiting does not end it: that is said first, and it names the memberships
// that are not decided as well. Undecided alone is said as such; once it is decided the verdict is the one the grants give.
func TestGrantsThatCameBackAreSaidBeforeUndecidedMemberships(t *testing.T) {
	st := endState{
		names:    personNames{ok: true, search: []string{"alice"}},
		username: "alice",
		came:     []grantRef{{kind: "RoleBinding", namespace: "owned", name: "generated", created: time.Unix(1, 0)}},
		look:     DefaultSecondLook,
	}
	st.undecided = []string{"t/one (observed earlier)", "t/two (observed earlier)"}
	v := decide(st)
	if v.reason != userlifecyclev1alpha1.ReasonLimited || !strings.Contains(v.message, "; 2 more GroupMembership(s) are not decided yet") {
		t.Fatalf("both: %s (%s), want %s naming the 2 undecided", v.reason, v.message, userlifecyclev1alpha1.ReasonLimited)
	}
	st.undecided = nil
	if v := decide(st); v.reason != userlifecyclev1alpha1.ReasonLimited || strings.Contains(v.message, "not decided yet") {
		t.Fatalf("came back alone: %s (%s)", v.reason, v.message)
	}
	st.came, st.undecided = nil, []string{"t/one (observed earlier)"}
	if v := decide(st); v.reason != userlifecyclev1alpha1.ReasonMembershipUndecided || !strings.Contains(v.message, "these are not deleted yet") {
		t.Fatalf("undecided alone: %s (%s)", v.reason, v.message)
	}
	st.came = []grantRef{{kind: "RoleBinding", namespace: "owned", name: "generated"}}
	st.unmarked = []string{"owned"}
	if v := decide(st); v.reason != userlifecyclev1alpha1.ReasonMarkMissing {
		t.Fatalf("an unmarked namespace is said before both: %s", v.reason)
	}
}

// --- what a pass writes while memberships are undecided -----------------------

// membershipsFx is an end-of-access fixture whose person has memberships, found by the account id, in the fake dynamic client.
func membershipsFx(t *testing.T, objs ...gm) (*endFx, *fakeNames) {
	t.Helper()
	names := &fakeNames{answers: map[string]authn.Verdict{}}
	x := newEndFx(t, fullEnd(), func(cr *userlifecyclev1alpha1.UserLifecycle) {
		cr.Status.AccountID = idAlice
		cr.Spec.IdentityProvider.Realm = "realm-a"
		over := metav1.NewTime(time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC))
		cr.Status.AccountDisabledAt = &over
	})
	x.e.names, x.e.answers = names, &nameAnswers{}
	var us []runtime.Object
	for _, o := range objs {
		u := o.object()
		if o.terminating {
			now := metav1.NewTime(time.Date(2026, 12, 1, 8, 30, 0, 0, time.UTC))
			u.SetDeletionTimestamp(&now)
			u.SetFinalizers([]string{"example.com/adapter"})
		}
		us = append(us, u)
	}
	x.e.dyn = dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
		map[schema.GroupVersionResource]string{gmGVR: groupmembershipv1alpha1.GroupMembershipKind + "List"}, us...)
	return x, names
}

// found is what a listing of the person's grants holds now, for the message of a failed test.
func (x *endFx) found(t *testing.T) string {
	t.Helper()
	cr, _ := x.get(t)
	g, err := x.e.listGrantsOfPerson(context.Background(), cr, personNames{ok: true, search: []string{at.Affected}})
	return fmt.Sprintf("roleBindings %d, clusterRoleBindings %d, identities %+v, undecided %v, toDelete %d, err %v", len(g.roleBindings), len(g.clusterRoleBindings), g.identities, g.undecided, g.toDelete(), err)
}

func (x *endFx) deletesOfMemberships() int {
	n := 0
	for _, a := range x.e.dyn.(*dynfake.FakeDynamicClient).Actions() {
		if a.GetVerb() == "delete" && a.GetResource() == gmGVR {
			n++
		}
	}
	return n
}

// Only undecided memberships: nothing is deleted, so no deletion is committed (the time does not move) and authn is not asked again at
// every pass.
func TestOnlyUndecidedMembershipsWriteNoDeletionTimeAndAskNothingAnew(t *testing.T) {
	x, names := membershipsFx(t, gm{name: "old", ns: "t", realm: "realm-a", username: at.Affected, label: at.Affected, statusUserID: idOther})
	x.pass(t)                // the grants the fixture starts with are deleted here, and their time written
	for i := 0; i < 2; i++ { // the second look of what was deleted, and the answers it asks for
		x.clk.Advance(time.Minute)
		x.pass(t)
	}
	settled, _ := x.get(t)
	asked := len(names.asked)
	for i := 0; i < 3; i++ {
		x.clk.Advance(time.Minute)
		x.pass(t)
	}
	cr, _ := x.get(t)
	if !cr.Status.LastGrantDeletedAt.Equal(settled.Status.LastGrantDeletedAt) {
		t.Fatalf("lastGrantDeletedAt moved from %v to %v with only an undecided membership left (%s)", settled.Status.LastGrantDeletedAt, cr.Status.LastGrantDeletedAt, x.found(t))
	}
	if len(names.asked) != asked {
		t.Fatalf("authn was asked %d time(s) up to the second pass and %d in all", asked, len(names.asked))
	}
	if c := cr.GetCondition(userlifecyclev1alpha1.TypeGrantsRemoved); c.Reason != userlifecyclev1alpha1.ReasonMembershipUndecided {
		t.Fatalf("GrantsRemoved %s/%s (%s)", c.Status, c.Reason, c.Message)
	}
	if n := x.deletesOfMemberships(); n != 0 {
		t.Fatalf("%d membership(s) deleted", n)
	}
}

// Undecided together with a clear binding: the binding is deleted, the time is written once, the undecided one stays.
func TestAClearBindingIsDeletedAndTheUndecidedMembershipStays(t *testing.T) {
	x, _ := membershipsFx(t, gm{name: "old", ns: "t", realm: "realm-a", username: at.Affected, label: at.Affected, statusUserID: idOther})
	x.makeBinding(t, "owned")
	x.pass(t)
	if x.hasBinding(t, "owned", "generated") {
		t.Fatal("the clear binding was not deleted")
	}
	first, _ := x.get(t)
	if first.Status.LastGrantDeletedAt == nil {
		t.Fatal("the deletion was not committed")
	}
	x.clk.Advance(time.Minute)
	x.passes(t, 2)
	later, _ := x.get(t)
	if !later.Status.LastGrantDeletedAt.Equal(first.Status.LastGrantDeletedAt) {
		t.Fatalf("lastGrantDeletedAt moved from %v to %v with nothing left to delete", first.Status.LastGrantDeletedAt, later.Status.LastGrantDeletedAt)
	}
	if _, err := x.e.dyn.Resource(gmGVR).Namespace("t").Get(context.Background(), "old", metav1.GetOptions{}); err != nil {
		t.Fatalf("the undecided membership is gone: %v", err)
	}
	if n := x.deletesOfMemberships(); n != 0 {
		t.Fatalf("%d membership(s) deleted", n)
	}
}

// A membership whose deletion is in progress is not deleted again, and does not make the pass write a deletion time or ask authn anew.
func TestAMembershipThatIsBeingDeletedIsNotAboutToBeDeleted(t *testing.T) {
	x, names := membershipsFx(t, gm{name: "going", ns: "t", realm: "realm-a", accountID: idAlice, terminating: true})
	x.pass(t)                // the grants the fixture starts with are deleted here, and their time written
	for i := 0; i < 2; i++ { // the second look of what was deleted, and the answers it asks for
		x.clk.Advance(time.Minute)
		x.pass(t)
	}
	settled, _ := x.get(t)
	asked := len(names.asked)
	for i := 0; i < 3; i++ {
		x.clk.Advance(time.Minute)
		x.pass(t)
	}
	cr, _ := x.get(t)
	if !cr.Status.LastGrantDeletedAt.Equal(settled.Status.LastGrantDeletedAt) {
		t.Fatalf("lastGrantDeletedAt moved from %v to %v with only a membership that is being deleted (%s)", settled.Status.LastGrantDeletedAt, cr.Status.LastGrantDeletedAt, x.found(t))
	}
	if len(names.asked) != asked {
		t.Fatalf("authn was asked %d time(s) up to the second pass and %d in all", asked, len(names.asked))
	}
	if n := x.deletesOfMemberships(); n != 0 {
		t.Fatalf("%d delete(s) of a membership that is already being deleted", n)
	}
}
