package userlifecycle

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"

	"github.com/krateo-platformops/provider-runtime/pkg/reconciler"
	"github.com/krateo-platformops/provider-runtime/pkg/resource"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
)

// countedLogout disables and signs out, and counts the sign-outs.
func countedLogout() (*flakyLogout, func() int) {
	g := &flakyLogout{logoutCalls: 1} // past the failure of the type
	return g, func() int { return g.logoutCalls - 1 }
}

// The sign-out is sent once although a later write of the same pass, or of the next, meets a conflict.
func TestSignOutOnceWhenADeletionConflicts(t *testing.T) {
	says := map[string]string{"conflict": "409 Conflict", "control": "500 InternalError"}
	for name, answer := range map[string]error{
		"conflict": apierrors.NewConflict(rbacv1.Resource("rolebindings"), "x", nil),
		"control":  apierrors.NewInternalError(context.Canceled),
	} {
		t.Run(name, func(t *testing.T) {
			gw, signOuts := countedLogout()
			f := newReconcileFixture(t, gw, &interceptor.Funcs{Delete: func(context.Context, client.WithWatch, client.Object, ...client.DeleteOption) error {
				return answer
			}}, deactivated())
			for i := 1; i <= 3; i++ {
				f.pass(t)
				cr, err := f.get(t)
				if err != nil {
					t.Fatal(err)
				}
				raw, _ := json.Marshal(cr.Status)
				t.Logf("after pass %d: %d sign-outs; stored status %s", i, signOuts(), raw)
				// The status of the pass is written, also when the failure is a conflict: about a binding, not about this object.
				if c := cr.GetCondition(commonv1.TypeSynced); c.Status != metav1.ConditionFalse || !strings.Contains(c.Message, says[name]) {
					t.Errorf("pass %d: Synced %+v, want False with %q", i, c, says[name])
				}
			}
			if signOuts() != 1 {
				t.Errorf("%d sign-outs, want 1", signOuts())
			}
		})
	}
}

// The next pass starts from the object as it was between the disable and the end of the first pass.
func TestSignOutOnceWhenAPassStartsFromAnOlderObject(t *testing.T) {
	gw, signOuts := countedLogout()
	f := newReconcileFixture(t, gw, nil, deactivated())
	live := f.e.kube.(client.WithWatch)
	var older *userlifecyclev1alpha1.UserLifecycle
	f.e.kube = interceptor.NewClient(live, interceptor.Funcs{SubResourcePatch: func(ctx context.Context, c client.Client, sub string, obj client.Object, p client.Patch, o ...client.SubResourcePatchOption) error {
		err := c.SubResource(sub).Patch(ctx, obj, p, o...)
		if err == nil && older == nil {
			older = &userlifecyclev1alpha1.UserLifecycle{}
			if gerr := live.Get(ctx, f.key, older); gerr != nil {
				t.Error(gerr)
			}
		}
		return err
	}})
	serve := false
	cached := interceptor.NewClient(live, interceptor.Funcs{Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, o ...client.GetOption) error {
		if cr, ok := obj.(*userlifecyclev1alpha1.UserLifecycle); ok && serve {
			serve = false
			older.DeepCopyInto(cr)
			return nil
		}
		return c.Get(ctx, key, obj, o...)
	}})
	f.r = reconciler.NewReconciler(stubMgr{c: cached, s: live.Scheme()},
		resource.ManagedKind(userlifecyclev1alpha1.UserLifecycleGroupVersionKind),
		reconciler.WithExternalConnecter(freshConnector{f.e}))
	f.pass(t)
	if older == nil || signOuts() != 1 || older.Status.SessionsLoggedOutAt != nil {
		t.Fatalf("the first pass: %d sign-outs, older %+v", signOuts(), older)
	}
	serve = true
	f.pass(t)
	if signOuts() != 1 {
		t.Errorf("%d sign-outs, want 1", signOuts())
	}
	// A conflict about the object itself ends the pass without a failure.
	cr, err := f.get(t)
	if err != nil {
		t.Fatal(err)
	}
	if c := cr.GetCondition(commonv1.TypeSynced); c.Status == metav1.ConditionFalse {
		t.Errorf("Synced %+v", c)
	}
}

// Another writer changes the object after the sign-out, so that the status of the pass is not saved.
func TestSignOutOnceWhenTheStatusOfThePassIsNotSaved(t *testing.T) {
	gw, signOuts := countedLogout()
	var f *reconcileFixture
	changed := false
	f = newReconcileFixture(t, gw, &interceptor.Funcs{Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, o ...client.DeleteOption) error {
		if !changed {
			changed = true
			cr, err := f.get(t)
			if err != nil {
				return err
			}
			cr.Annotations = map[string]string{"example.com/changed": "yes"}
			if err := c.Update(ctx, cr); err != nil {
				return err
			}
		}
		return c.Delete(ctx, obj, o...)
	}}, deactivated())
	f.pass(t)
	f.pass(t)
	if !changed || signOuts() != 1 {
		t.Errorf("object changed %v; %d sign-outs, want 1", changed, signOuts())
	}
}

// An account enabled by hand is disabled again and signed out again, once.
func TestSignOutAgainAfterTheAccountWasEnabledByHand(t *testing.T) {
	gw, signOuts := countedLogout()
	f := newReconcileFixture(t, gw, nil, deactivated())
	for round := 1; round <= 3; round++ {
		for range 3 {
			f.pass(t)
		}
		if signOuts() != round || !gw.disabled {
			t.Fatalf("round %d: %d sign-outs, disabled %v", round, signOuts(), gw.disabled)
		}
		gw.disabled = false
	}
}

// A conflict on a binding beside another failure: the status of the pass is written and names both.
func TestStatusNamesAConflictAndAnotherFailure(t *testing.T) {
	gw, _ := countedLogout()
	f := newReconcileFixture(t, gw, &interceptor.Funcs{Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, o ...client.DeleteOption) error {
		switch {
		case obj.GetName() == "grant-b":
			return apierrors.NewConflict(rbacv1.Resource("rolebindings"), "grant-b", errors.New("changed"))
		case obj.GetName() == "cluster-grant":
			return apierrors.NewInternalError(context.Canceled)
		}
		return c.Delete(ctx, obj, o...)
	}}, deactivated())
	f.pass(t)
	cr, err := f.get(t)
	if err != nil {
		t.Fatal(err)
	}
	synced := cr.GetCondition(commonv1.TypeSynced)
	if synced.Status != metav1.ConditionFalse || !strings.Contains(synced.Message, "500 InternalError") || !strings.Contains(synced.Message, "409 Conflict") {
		t.Errorf("Synced %+v", synced)
	}
}

// sessionsOpen is an account whose sessions are read as open while open is true.
type sessionsOpen struct {
	*flakyLogout
	open bool
}

func (g *sessionsOpen) AccountState(ctx context.Context, u string, sessions bool) (idp.State, error) {
	state, err := g.flakyLogout.AccountState(ctx, u, sessions)
	if sessions && g.open {
		state.Sessions = 1
	}
	return state, err
}

// The read before the sign-out: what it says about other things than the sign-out, or that it fails, does not put the sign-out off.
func TestSignOutIsNotPutOff(t *testing.T) {
	for name, c := range map[string]struct {
		readFails, signedOutBefore bool
	}{
		"the object changes before the sign-out":            {},
		"sessions open again, the object changes meanwhile": {signedOutBefore: true},
		"the read fails": {readFails: true},
	} {
		t.Run(name, func(t *testing.T) {
			counted, signOuts := countedLogout()
			counted.disabled = true // disabled already: the sign-out is the first write of the pass
			gw := &sessionsOpen{flakyLogout: counted}
			f := newReconcileFixture(t, gw, nil, deactivated())
			want := 1
			if c.signedOutBefore {
				f.pass(t)
				gw.open, want = true, 2
			}
			before, err := f.get(t)
			if err != nil {
				t.Fatal(err)
			}
			live := f.e.kube.(client.WithWatch)
			reads := 0
			f.e.apiReader = interceptor.NewClient(live, interceptor.Funcs{Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, o ...client.GetOption) error {
				if _, ok := obj.(*userlifecyclev1alpha1.UserLifecycle); ok {
					reads++
					if c.readFails {
						return apierrors.NewInternalError(context.Canceled)
					}
					if reads == 1 {
						cr, err := f.get(t)
						if err != nil {
							return err
						}
						cr.Annotations = map[string]string{"example.com/changed": "yes"}
						if err := live.Update(ctx, cr); err != nil {
							return err
						}
					}
				}
				return cl.Get(ctx, key, obj, o...)
			}})
			time.Sleep(1100 * time.Millisecond) // stored times are whole seconds
			f.pass(t)
			if signOuts() != want {
				t.Fatalf("%d sign-outs, want %d (%d reads)", signOuts(), want, reads)
			}
			stored, err := f.get(t)
			if err != nil {
				t.Fatal(err)
			}
			at := stored.Status.SessionsLoggedOutAt
			if at == nil || at.Equal(before.Status.SessionsLoggedOutAt) {
				t.Errorf("the time of the sign-out is not stored: %v", at)
			}
		})
	}
}

// On a newer object the sign-out is recorded only while it is the same deactivation.
func TestSignOutRecordedOnANewerObject(t *testing.T) {
	at := metav1.NewTime(time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC))
	for name, c := range map[string]struct {
		change func(*userlifecyclev1alpha1.UserLifecycle)
		want   bool
	}{
		"same deactivation": {func(*userlifecyclev1alpha1.UserLifecycle) {}, true},
		"disabled later": {func(cr *userlifecyclev1alpha1.UserLifecycle) {
			cr.Status.AccountDisabledAt = &metav1.Time{Time: at.Add(time.Minute)}
		}, false},
		"another account": {func(cr *userlifecyclev1alpha1.UserLifecycle) { cr.Status.AccountID = "another" }, false},
	} {
		t.Run(name, func(t *testing.T) {
			gw, _ := countedLogout()
			f := newReconcileFixture(t, gw, nil, deactivated())
			inHand, err := f.get(t)
			if err != nil {
				t.Fatal(err)
			}
			inHand.Status.AccountID = "this"
			newer := inHand.DeepCopy()
			newer.Status.AccountID = "this"
			c.change(newer)
			if err := f.e.kube.Status().Update(t.Context(), newer); err != nil {
				t.Fatal(err)
			}
			inHand.Status.SessionsLoggedOutAt = &at
			if err := f.e.commitSignedOut(t.Context(), inHand); !apierrors.IsConflict(err) {
				t.Errorf("the pass goes on: %v", err)
			}
			stored, err := f.get(t)
			if err != nil {
				t.Fatal(err)
			}
			if got := stored.Status.SessionsLoggedOutAt != nil; got != c.want {
				t.Errorf("recorded %v, want %v", got, c.want)
			}
		})
	}
}

// The time of the sign-out cannot be stored: the person is signed out and the grants are taken away in the same pass, and the failure is said.
func TestGrantsGoWhenTheSignOutCannotBeRecorded(t *testing.T) {
	gw, signOuts := countedLogout()
	gw.disabled = true // disabled already: the time of the sign-out is the first write of the pass
	refused := 0
	f := newReconcileFixture(t, gw, &interceptor.Funcs{SubResourcePatch: func(ctx context.Context, c client.Client, sub string, obj client.Object, p client.Patch, o ...client.SubResourcePatchOption) error {
		if body, _ := p.Data(obj); refused == 0 && strings.Contains(string(body), "sessionsLoggedOutAt") {
			refused++
			return apierrors.NewInternalError(context.Canceled)
		}
		return c.SubResource(sub).Patch(ctx, obj, p, o...)
	}}, deactivated())
	count := func() int {
		bindings := &rbacv1.RoleBindingList{}
		if err := f.e.kube.List(t.Context(), bindings); err != nil {
			t.Fatal(err)
		}
		return len(bindings.Items)
	}
	before := count()
	f.pass(t)
	if refused != 1 || signOuts() != 1 || before == 0 || count() >= before {
		t.Errorf("%d refused writes, %d sign-outs, %d bindings before and %d after", refused, signOuts(), before, count())
	}
	cr, err := f.get(t)
	if err != nil {
		t.Fatal(err)
	}
	synced := cr.GetCondition(commonv1.TypeSynced)
	if synced.Status != metav1.ConditionFalse || !strings.Contains(synced.Message, "cannot record the sign-out") || cr.Status.SessionsLoggedOutAt == nil {
		t.Errorf("Synced %+v, signed out at %v", synced, cr.Status.SessionsLoggedOutAt)
	}
	f.pass(t)
	if signOuts() != 1 {
		t.Errorf("%d sign-outs, want 1", signOuts())
	}
}
