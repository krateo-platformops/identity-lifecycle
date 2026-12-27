package userlifecycle

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
)

// A return to Active ends a deactivation, also while the address is not listed.

// roundTrip is Active and Deactivated again, both while the address is not listed, then listed. between runs while Active.
func roundTrip(t *testing.T, e *external, f *reconcileFixture, between func()) {
	t.Helper()
	e.notListed = refusal(t)
	f.setState(t, userlifecyclev1alpha1.StateActive)
	f.passes(t, 2)
	if between != nil {
		between()
	}
	f.setState(t, userlifecyclev1alpha1.StateDeactivated)
	f.passes(t, 2)
	e.notListed = nil
}

func TestRemovedGroupsAfterARoundTripWhileNotListed(t *testing.T) {
	gw := newGroupGateway("/a")
	x := newRemovedFx(t, gw, nil)
	x.passes(t, 4)
	expectList(t, x.list(t), "Kept", "", "/a+")
	first := x.list(t).Items[0].NotedAt

	x.now = x.now.Add(time.Hour)
	roundTrip(t, x.e, x.reconcileFixture, func() {
		gw.add("/a")
		gw.add("/b") // given back by an administrator, with a group that was not there before
	})
	x.passes(t, 4)
	r := x.list(t)
	expectList(t, r, "Kept", "", "/a+", "/b+")
	for _, i := range r.Items {
		if !first.Before(&i.NotedAt) {
			t.Fatalf("%s keeps the date of the deactivation that is over: %v", i.Path, i.NotedAt)
		}
	}
}

func TestBegunDeletionAfterARoundTripWhileNotListed(t *testing.T) {
	f := newDelFx(t, delPeriod)
	f.ended(t)
	f.clk.Advance(delPeriod + 2*time.Hour)
	f.gw.err = errors.New("the provider is down")
	f.passes(t, 2) // the intent is recorded and the call fails
	if d := f.del(t); d == nil || d.IntentRecordedAt == nil || len(f.sink.events) != 1 {
		t.Fatalf("the control: %+v, %d intent records", d, len(f.sink.events))
	}
	tried := len(f.gw.deleted)
	f.gw.err = nil

	roundTrip(t, f.e, f.reconcileFixture, nil)
	until := func() {
		t.Helper()
		for i := 0; i < 30; i++ {
			f.pass(t)
			if st, _ := f.cond(t); st == "True" {
				f.passes(t, 2)
				return
			}
			f.clk.Advance(time.Minute)
		}
		t.Fatal("GrantsRemoved did not become True")
	}
	until()
	d := f.del(t)
	if len(f.gw.deleted) != tried || d == nil || d.IntentRecordedAt != nil || d.DueAt == nil || !d.DueAt.After(f.clk.Now().Add(delPeriod/2)) {
		t.Fatalf("a new period is expected: %d calls, %+v", len(f.gw.deleted)-tried, d)
	}
	f.clk.Advance(delPeriod + 25*time.Hour)
	f.passes(t, 4)
	if d := f.del(t); d.State != userlifecyclev1alpha1.AccountDeletionDeleted || len(f.sink.events) != 2 {
		t.Fatalf("after the new period: %+v, %d intent records", d, len(f.sink.events))
	}
}

// A person invited again under the name of a deleted account is deactivated like anybody.
func TestDeletedAccountRoundTripWhileNotListed(t *testing.T) {
	gw := newGroupGateway("/a")
	x := newRemovedFx(t, gw, nil)
	cr := x.passes(t, 4)
	cr.Status.Phase = userlifecyclev1alpha1.PhaseDeprovisioned
	cr.Status.AccountDeletion = &userlifecyclev1alpha1.AccountDeletionStatus{State: userlifecyclev1alpha1.AccountDeletionDeleted}
	cr.Status.RemovedGroups = nil
	if err := x.e.kube.Status().Update(t.Context(), cr); err != nil {
		t.Fatal(err)
	}
	gw.accountID = "dddddddd-0000-4000-8000-000000000004"
	gw.groups = nil
	gw.add("/z")

	gw.disables = nil
	roundTrip(t, x.e, x.reconcileFixture, func() { gw.disabled = false })
	x.passes(t, 5)
	cr = x.passes(t, 1)
	if !gw.disabled || cr.Status.AccountID != gw.accountID || cr.Status.AccountDeletion != nil {
		t.Fatalf("the new account is not deactivated: disabled %v, status %+v", gw.disabled, cr.Status)
	}
	if !slices.Equal(gw.disables, []string{gw.accountID}) || cr.Status.Phase != userlifecyclev1alpha1.PhaseDeprovisioned {
		t.Fatalf("disables %q, phase %q", gw.disables, cr.Status.Phase)
	}
	expectList(t, x.list(t), "Kept", "", "/z+")
}

func TestAlwaysActiveAndNotListedGetsNoMark(t *testing.T) {
	cr := deactivated()
	cr.Spec.State = userlifecyclev1alpha1.StateActive
	f := newReconcileFixture(t, newEnableGateway(), nil, cr)
	f.e.notListed = refusal(t)
	f.passes(t, 3)
	got, err := f.get(t)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status.GroupRemovalBegun != nil || got.GetCondition(commonv1.TypeReady).Reason != userlifecyclev1alpha1.ReasonIdentityProviderNotListed {
		t.Fatalf("mark %v, Ready %+v", got.Status.GroupRemovalBegun, got.GetCondition(commonv1.TypeReady))
	}
}

// Set to Active while not listed and listed again while still Active: the state of a plain return to Active.
func TestReturnToActiveAcrossAnAddressNotListedEndsAsAPlainOne(t *testing.T) {
	plain := func(cr *userlifecyclev1alpha1.UserLifecycle) userlifecyclev1alpha1.UserLifecycleStatus {
		st := *cr.Status.DeepCopy()
		for i := range st.Conditions {
			st.Conditions[i].LastTransitionTime = metav1.Time{}
		}
		slices.SortFunc(st.Conditions, func(a, b commonv1.Condition) int { return strings.Compare(string(a.Type), string(b.Type)) })
		return st
	}
	for name, start := range map[string]func(*testing.T) (*external, *reconcileFixture){
		"a disabled account": func(t *testing.T) (*external, *reconcileFixture) {
			f := deactivatedOnce(t, newEnableGateway())
			return f.e, f
		},
		"a deleted account": func(t *testing.T) (*external, *reconcileFixture) {
			f := newDelFx(t, 30*24*time.Hour, alreadyDeleted)
			f.gw.done = true
			f.passes(t, 2)
			return f.e, f.reconcileFixture
		},
	} {
		t.Run(name, func(t *testing.T) {
			status := func(refused bool) userlifecyclev1alpha1.UserLifecycleStatus {
				e, f := start(t)
				if refused {
					e.notListed = refusal(t)
				}
				f.setState(t, userlifecyclev1alpha1.StateActive)
				f.passes(t, 3)
				e.notListed = nil
				f.passes(t, 5)
				cr, err := f.get(t)
				if err != nil {
					t.Fatal(err)
				}
				return plain(cr)
			}
			if want, got := status(false), status(true); !reflect.DeepEqual(want, got) {
				t.Fatalf("after a refusal: %+v\nplain: %+v", got, want)
			}
		})
	}
}
