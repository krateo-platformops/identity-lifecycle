package userlifecycle

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	at "github.com/krateo-platformops/identity-lifecycle/internal/auditing/auditingtest"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/authn"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/option"
)

// Guarantees of the end of access: each test asserts the correct behaviour, so it fails when the guarantee does not hold.

// guarToTrue runs passes, 11 seconds apart, until GrantsRemoved is True; it is a precondition of the tests that need that state.
func (x *endFx) guarToTrue(t *testing.T) {
	t.Helper()
	for i := 0; i < 6; i++ {
		x.clk.Advance(11 * time.Second)
		x.pass(t)
		if s, _ := x.cond(t); s == "True" {
			return
		}
	}
	s, r := x.cond(t)
	t.Fatalf("SETUP: GrantsRemoved did not become True (%s/%s)", s, r)
}

// guarRemoveGrants deletes every binding that names the person.
func (x *endFx) guarRemoveGrants(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	named := func(subjects []rbacv1.Subject) bool {
		for _, s := range subjects {
			if s.Kind == rbacv1.UserKind && s.Name == at.Affected {
				return true
			}
		}
		return false
	}
	rbs := &rbacv1.RoleBindingList{}
	if err := x.e.kube.List(ctx, rbs); err != nil {
		t.Fatal(err)
	}
	for i := range rbs.Items {
		if named(rbs.Items[i].Subjects) {
			if err := x.e.kube.Delete(ctx, &rbs.Items[i]); err != nil {
				t.Fatal(err)
			}
		}
	}
	crbs := &rbacv1.ClusterRoleBindingList{}
	if err := x.e.kube.List(ctx, crbs); err != nil {
		t.Fatal(err)
	}
	for i := range crbs.Items {
		if named(crbs.Items[i].Subjects) {
			if err := x.e.kube.Delete(ctx, &crbs.Items[i]); err != nil {
				t.Fatal(err)
			}
		}
	}
	if n := x.bindingsOfPerson(t); n != 0 {
		t.Fatalf("SETUP: %d bindings of the person are left", n)
	}
}

// --- 1: the account is enabled again at the provider -------------------------------------------------

// guarEnabledAgain: the controller disabled the account (accountDisabledAt is recorded), the window is over, GrantsRemoved is True; then the
// account is enabled again by somebody, and Disable fails at every pass.
func guarEnabledAgain(t *testing.T) (*endFx, *scriptGateway) {
	t.Helper()
	ul := fullEnd()
	ul.SessionLifetimeSeconds, ul.SessionEndMarginSeconds = 3600, 900
	x := newEndFx(t, ul, func(cr *userlifecyclev1alpha1.UserLifecycle) {
		cr.Status.DeactivatedAt, cr.Status.AccountDisabledSeenAt = nil, nil
	})
	gw := x.e.gw.(*scriptGateway)
	gw.disabled = false
	x.pass(t) // the controller disables the account and notes the time
	gw.disabled = true
	x.passes(t, 2)
	if cr, _ := x.get(t); cr.Status.AccountDisabledAt == nil {
		t.Fatal("SETUP: accountDisabledAt was not recorded")
	}
	x.clk.Advance(11 * time.Minute) // the window is over
	x.guarToTrue(t)
	gw.disabled, gw.disableErr = false, errors.New("identity provider unreachable")
	return x, gw
}

// 1a: once the account is enabled again, and the pass cannot disable it, the end of access is not done.
func TestEndGuarantee_1a_GrantsRemovedNotTrueWhileTheAccountIsEnabled(t *testing.T) {
	x, _ := guarEnabledAgain(t)
	for i := 1; i <= 5; i++ {
		x.clk.Advance(time.Minute)
		x.pass(t)
		if s, r := x.cond(t); s == "True" {
			t.Fatalf("pass %d after the account was enabled again: GrantsRemoved is True/%s although the account is enabled at the provider and Disable fails at every pass", i, r)
		}
	}
}

// 1a (second part): accessEndsBy says when the sessions end because the account was disabled: nil while it is not disabled.
func TestEndGuarantee_1a_AccessEndsByIsNilWhileTheAccountIsEnabled(t *testing.T) {
	x, _ := guarEnabledAgain(t)
	x.clk.Advance(time.Minute)
	x.pass(t)
	cr, _ := x.get(t)
	if cr.Status.AccessEndsBy != nil {
		t.Fatalf("status.accessEndsBy is %v while the account is enabled at the provider (accountDisabledAt %v)", cr.Status.AccessEndsBy, cr.Status.AccountDisabledAt)
	}
}

// 1b: a first deactivation whose Disable never works: no binding, no namespace, nothing to find. The window of ten minutes ends and
// GrantsRemoved is never True, because the account is still enabled.
func TestEndGuarantee_1b_NeverTrueWhenDisableAlwaysFails(t *testing.T) {
	x := newEndFx(t, fullEnd(), func(cr *userlifecyclev1alpha1.UserLifecycle) {
		cr.Status.DeactivatedAt, cr.Status.AccountDisabledSeenAt = nil, nil
	})
	gw := x.e.gw.(*scriptGateway)
	gw.disabled, gw.disableErr = false, errors.New("identity provider unreachable")
	x.guarRemoveGrants(t)
	if err := x.e.kube.Delete(context.Background(), x.ns(t, "owned")); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 16; i++ { // 16 minutes
		x.clk.Advance(time.Minute)
		x.pass(t)
		if s, r := x.cond(t); s == "True" {
			t.Fatalf("minute %d: GrantsRemoved is True/%s, and the account was never disabled (Disable fails at every pass)", i, r)
		}
	}
	if cr, _ := x.get(t); cr.Status.AccountDisabledAt != nil {
		t.Fatal("SETUP: Disable was supposed to fail")
	}
}

// --- 2: the status of the object in hand is written over a newer one ---------------------------------

// guarStale reads the object, lets "another writer" change the stored object with mutate, runs Observe and Update on the stale copy, as the
// runtime does, and then writes the stale copy's status as provider-runtime v1.8.2 does after Update (Status().Update, with the Update error
// or not: it writes the status in both cases). It returns the result of that last write.
func guarStale(t *testing.T, x *endFx, mutate func(fresh *userlifecyclev1alpha1.UserLifecycle)) error {
	t.Helper()
	ctx := context.Background()
	x.passes(t, 2)
	x.makeBinding(t, "owned") // something to delete
	x.clk.Advance(time.Minute)
	stale, err := x.get(t)
	if err != nil {
		t.Fatal(err)
	}
	fresh, _ := x.get(t)
	mutate(fresh)
	if err := x.e.kube.Update(ctx, fresh); err != nil { // the spec part of the change
		t.Fatalf("SETUP: the other writer failed: %v", err)
	}
	fresh, _ = x.get(t)
	mutate(fresh)
	if err := x.e.kube.Status().Update(ctx, fresh); err != nil { // the status part of the change
		t.Fatalf("SETUP: the other writer's status write failed: %v", err)
	}
	e := *x.e
	e.previews = nil
	obs, err := e.Observe(ctx, stale)
	if err != nil {
		t.Fatalf("SETUP: Observe: %v", err)
	}
	if obs.ResourceUpToDate {
		t.Fatal("SETUP: the stale pass finds nothing to do")
	}
	if err := e.Update(ctx, stale); err != nil {
		t.Logf("Update of the stale pass returned: %v", err)
	}
	return x.e.kube.Status().Update(ctx, stale)
}

// 2a: another writer set accountDisabledAt after the read. The write after the pass must not lose it: it is a conflict.
func TestEndGuarantee_2a_StaleStatusDoesNotLoseANewerAccountDisabledAt(t *testing.T) {
	x := newEndFx(t, fullEnd())
	newer := metav1.NewTime(x.clk.Now().Add(-time.Second))
	werr := guarStale(t, x, func(fresh *userlifecyclev1alpha1.UserLifecycle) {
		fresh.Status.AccountDisabledAt = &newer
	})
	cr, _ := x.get(t)
	if cr.Status.AccountDisabledAt == nil || !cr.Status.AccountDisabledAt.Time.Equal(newer.Time) {
		t.Fatalf("the newer status.accountDisabledAt (%v) was lost: stored %v; the status write of the stale object returned %v (a conflict is the correct result)",
			newer.Time, cr.Status.AccountDisabledAt, werr)
	}
	if werr != nil && !apierrors.IsConflict(werr) {
		t.Fatalf("the status write returned %v, want success or a conflict", werr)
	}
}

// 2b: the object was changed to Active after the read: no grant is deleted by the stale pass.
func TestEndGuarantee_2b_StaleDeactivatedPassDeletesNothingOnceActive(t *testing.T) {
	x := newEndFx(t, fullEnd())
	guarStale(t, x, func(fresh *userlifecyclev1alpha1.UserLifecycle) {
		fresh.Spec.State = userlifecyclev1alpha1.StateActive
	})
	// the binding made by the helper is the only one of the person there was to delete
	if x.hasBinding(t, "owned", "generated") {
		return
	}
	t.Fatalf("the grant was deleted by a pass that read the person as Deactivated, after spec.state was changed to Active in the store (calls: %v)", x.calls)
}

// --- 3: the second look after a restart --------------------------------------------------------------

// 3a: a deletion long ago is persisted; later a pass sets a mark again (Working is stored); the controller restarts two seconds later:
// the policies have had no time to answer the mark, so the next pass is not True.
func TestEndGuarantee_3a_RestartAfterAMarkIsSetAgainIsNotTrue(t *testing.T) {
	x := newEndFx(t, fullEnd())
	x.pass(t)
	x.guarToTrue(t)
	if cr, _ := x.get(t); cr.Status.LastGrantDeletedAt == nil {
		t.Fatal("SETUP: lastGrantDeletedAt not persisted")
	}
	x.clk.Advance(time.Hour)
	ns := x.ns(t, "owned")
	if err := x.e.kube.Patch(context.Background(), ns, patchOf(ns, map[string]any{markLabel: nil}, nil)); err != nil { // the mark is taken off
		t.Fatal(err)
	}
	x.pass(t) // a pass sets it again
	if !x.marked(t, "owned") {
		t.Fatal("SETUP: the pass did not set the mark")
	}
	x.wantCond(t, "False", "Working")                          // stored
	x.e.deletions, x.e.back = &deletionClock{}, &passCounter{} // a restart
	x.clk.Advance(2 * time.Second)
	x.pass(t)
	if s, r := x.cond(t); s == "True" {
		t.Fatalf("GrantsRemoved is True/%s two seconds after a pass set the mark and the controller restarted (the stored condition was Working)", r)
	}
}

// 3b: the stored condition is MarkMissing and the mark is on the namespace (the pass died between the mark and its status); after a
// restart, with the window over, the first pass is not True: nobody has waited for the policies.
func TestEndGuarantee_3b_RestartAfterAMarkWasSetBeforeTheStatusIsNotTrue(t *testing.T) {
	x := newEndFx(t, fullEnd())
	x.guarRemoveGrants(t)
	x.failPatch = true
	x.pass(t)
	x.wantCond(t, "False", "MarkMissing") // stored
	x.failPatch = false
	if err := x.e.kube.Patch(context.Background(), x.ns(t, "owned"), patchOf(x.ns(t, "owned"), map[string]any{markLabel: markValue}, nil)); err != nil { // set, status lost
		t.Fatal(err)
	}
	x.e.deletions, x.e.back = &deletionClock{}, &passCounter{} // a restart
	x.clk.Advance(2 * time.Second)
	x.pass(t)
	if s, r := x.cond(t); s == "True" {
		t.Fatalf("GrantsRemoved is True/%s at the first pass after a restart, with the mark set by a pass whose status was lost", r)
	}
}

// --- 4: a quiet pass writes nothing ------------------------------------------------------------------

func guarStatusMap(t *testing.T, x *endFx) map[string]any {
	t.Helper()
	cr, err := x.get(t)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(cr.Status)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func guarDiff(path string, a, b any, out *[]string) {
	switch av := a.(type) {
	case map[string]any:
		bv, ok := b.(map[string]any)
		if !ok {
			*out = append(*out, fmt.Sprintf("%s: %v -> %v", path, a, b))
			return
		}
		keys := map[string]bool{}
		for k := range av {
			keys[k] = true
		}
		for k := range bv {
			keys[k] = true
		}
		var sorted []string
		for k := range keys {
			sorted = append(sorted, k)
		}
		sort.Strings(sorted)
		for _, k := range sorted {
			guarDiff(path+"."+k, av[k], bv[k], out)
		}
	case []any:
		bv, ok := b.([]any)
		if !ok || len(av) != len(bv) {
			*out = append(*out, fmt.Sprintf("%s: %v -> %v", path, a, b))
			return
		}
		for i := range av {
			guarDiff(fmt.Sprintf("%s[%d]", path, i), av[i], bv[i], out)
		}
	default:
		if !reflect.DeepEqual(a, b) {
			*out = append(*out, fmt.Sprintf("%s: %v -> %v", path, a, b))
		}
	}
}

// guarQuiet runs two passes a few seconds apart on a steady object and fails when the stored status differs.
func guarQuiet(t *testing.T, x *endFx) {
	t.Helper()
	x.passes(t, 4)
	x.clk.Advance(5 * time.Second)
	x.pass(t)
	first := guarStatusMap(t, x)
	x.clk.Advance(5 * time.Second)
	x.pass(t)
	second := guarStatusMap(t, x)
	var diff []string
	guarDiff("status", first, second, &diff)
	if len(diff) > 0 {
		t.Fatalf("two passes five seconds apart, nothing changed, authn's answer from memory: the stored status differs in %d field(s):\n  %s", len(diff), strings.Join(diff, "\n  "))
	}
}

func guarNamesFx(t *testing.T, ul *option.UserLifecycleOptions, change ...func(*userlifecyclev1alpha1.UserLifecycle)) *endFx {
	t.Helper()
	x := newEndFx(t, ul, change...)
	x.e.gw = &accountGateway{scriptGateway: x.e.gw.(*scriptGateway), acc: idp.Account{Found: true, ID: "id-1", Issuer: testIssuer}}
	x.e.names, x.e.answers = &fakeNames{answers: map[string]authn.Verdict{}}, &nameAnswers{}
	return x
}

// 4a: inside the sign-in window.
func TestEndGuarantee_4a_QuietPassesInsideTheWindowWriteTheSameStatus(t *testing.T) {
	x := guarNamesFx(t, fullEnd(), func(cr *userlifecyclev1alpha1.UserLifecycle) {
		cr.Status.DeactivatedAt, cr.Status.AccountDisabledSeenAt = nil, nil
	})
	guarQuiet(t, x)
}

// 4b: after the window, with a binding that names the person and somebody else, and sharedBindings=report.
func TestEndGuarantee_4b_QuietPassesWithASharedBindingWriteTheSameStatus(t *testing.T) {
	ul := fullEnd()
	ul.SharedBindings = option.SharedReport
	x := guarNamesFx(t, ul)
	// authn confirms the name, so the namespace that carries it is marked and the shared binding is what remains.
	x.e.names.(*fakeNames).answers[at.Affected] = claimedBy(authn.ClaimedByYou)
	shared := userBinding("shared", at.Affected)
	shared.Subjects = append(shared.Subjects, rbacv1.Subject{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: "a-colleague"})
	x.bind(t, shared, "owned")
	// Let the second look pass first: the reason and the message change rightly until the condition is the steady one.
	steady := false
	for i := 0; i < 8 && !steady; i++ {
		x.clk.Advance(11 * time.Second)
		x.pass(t)
		s, r := x.cond(t)
		steady = s == "False" && r == string(userlifecyclev1alpha1.ReasonSharedBindings)
	}
	if !steady {
		s, r := x.cond(t)
		t.Fatalf("SETUP: GrantsRemoved did not settle on SharedBindings (%s/%s)", s, r)
	}
	guarQuiet(t, x)
	if !x.hasBinding(t, "owned", "shared") {
		t.Fatal("SETUP: the shared binding was deleted")
	}
}
