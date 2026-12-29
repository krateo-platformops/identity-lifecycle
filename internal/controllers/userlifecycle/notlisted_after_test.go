package userlifecycle

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
)

// What a UserLifecycle keeps across a time in which its address was not listed.

// refusal is the error Connect hands the external when the hook is not listed.
func refusal(t *testing.T) error {
	t.Helper()
	_, err := (idp.AddressList{{BaseURL: "https://other.example.com"}}).Use(idp.AddressUse{BaseURL: testIdPURL})
	if !idp.IsNotListed(err) {
		t.Fatalf("not a refusal: %v", err)
	}
	return err
}

func TestFinishedEndAcrossAnAddressNotListed(t *testing.T) {
	f := newDelFx(t, 30*24*time.Hour)
	f.ended(t)
	f.passes(t, 2)
	before, err := f.get(t)
	if err != nil {
		t.Fatal(err)
	}
	if before.Status.DeprovisionedAt == nil || before.Status.AccessEndsBy == nil || before.Status.AccountDeletion == nil || before.Status.AccountDeletion.DueAt == nil {
		t.Fatalf("the control: the end is not finished: %+v", before.Status)
	}
	records := len(f.records())

	f.e.notListed = refusal(t)
	f.clk.Advance(time.Hour)
	f.passes(t, 2)
	held, _ := f.get(t)
	if held.Status.AccountDeletion != nil || held.Status.DeprovisionedAt != nil || held.Status.AccessEndsBy != nil || held.Status.Phase != userlifecyclev1alpha1.PhaseDeprovisioning {
		t.Fatalf("while not listed something reads as done or planned: %+v", held.Status)
	}

	f.clk.Advance(time.Hour)
	f.e.notListed = nil
	f.ended(t)
	f.passes(t, 2)
	after, _ := f.get(t)
	t.Logf("deprovisionedAt %v -> %v; accessEndsBy %v -> %v; accountDisabledAt %v -> %v; deletion due %v -> %v; audit records %d -> %d",
		before.Status.DeprovisionedAt, after.Status.DeprovisionedAt, before.Status.AccessEndsBy, after.Status.AccessEndsBy,
		before.Status.AccountDisabledAt, after.Status.AccountDisabledAt, before.Status.AccountDeletion.DueAt, after.Status.AccountDeletion.DueAt,
		records, len(f.records()))
	if !after.Status.AccountDisabledAt.Equal(before.Status.AccountDisabledAt) || !after.Status.AccessEndsBy.Equal(before.Status.AccessEndsBy) {
		t.Fatal("the record of the disabling and the time access ends by must stay")
	}
	// Both are counted again from the correction.
	if !after.Status.DeprovisionedAt.After(before.Status.DeprovisionedAt.Time) || !after.Status.AccountDeletion.DueAt.After(before.Status.AccountDeletion.DueAt.Time) {
		t.Fatal("deprovisionedAt and the date of the deletion are expected to be counted again")
	}
}

// besideReady is the status without the conditions a refusal may set.
func besideReady(cr *userlifecyclev1alpha1.UserLifecycle) *userlifecyclev1alpha1.UserLifecycleStatus {
	st := cr.Status.DeepCopy()
	st.Conditions = slices.DeleteFunc(st.Conditions, func(c commonv1.Condition) bool {
		return c.Type == commonv1.TypeReady || c.Type == commonv1.TypeSynced
	})
	return st
}

// alreadyDeleted is what the status of a person holds once the account is deleted.
func alreadyDeleted(cr *userlifecyclev1alpha1.UserLifecycle) {
	at := metav1.NewTime(time.Date(2026, 12, 1, 8, 30, 0, 0, time.UTC))
	cr.Status.Phase, cr.Status.DeprovisionedAt = userlifecyclev1alpha1.PhaseDeprovisioned, &at
	cr.Status.AccountDeletion = &userlifecyclev1alpha1.AccountDeletionStatus{State: userlifecyclev1alpha1.AccountDeletionDeleted, DeletedAt: &at}
	cr.SetConditions(commonv1.Condition{Type: userlifecyclev1alpha1.TypeGrantsRemoved, Status: metav1.ConditionTrue,
		Reason: "Removed", LastTransitionTime: at})
}

func TestDeletedAccountAcrossAnAddressNotListed(t *testing.T) {
	f := newDelFx(t, 30*24*time.Hour, alreadyDeleted)
	f.gw.done = true
	f.passes(t, 2)
	before, err := f.get(t)
	if err != nil {
		t.Fatal(err)
	}
	ready := before.GetCondition(commonv1.TypeReady)
	if ready.Status != metav1.ConditionTrue {
		t.Fatalf("the control: Ready %+v", ready)
	}

	f.e.notListed = refusal(t)
	f.clk.Advance(time.Hour)
	f.passes(t, 2)
	held, _ := f.get(t)
	if c := held.GetCondition(commonv1.TypeReady); c.Status != metav1.ConditionFalse || c.Reason != userlifecyclev1alpha1.ReasonIdentityProviderNotListed {
		t.Fatalf("Ready %+v", c)
	}
	if !reflect.DeepEqual(besideReady(before), besideReady(held)) {
		t.Fatalf("the refusal changed more than Ready: %+v, was %+v", held.Status, before.Status)
	}

	f.e.notListed = nil
	f.clk.Advance(time.Hour)
	f.passes(t, 3)
	after, _ := f.get(t)
	if c := after.GetCondition(commonv1.TypeReady); c.Status != ready.Status || c.Reason != ready.Reason || c.Message != ready.Message {
		t.Fatalf("Ready %+v, was %+v", c, ready)
	}
	if !reflect.DeepEqual(besideReady(before), besideReady(after)) {
		t.Fatalf("after the correction: %+v, was %+v", after.Status, before.Status)
	}
}

// The same through Connect: no Secret is read and nothing is sent for a deleted account either.
func TestDeletedAccountAcrossAnAddressNotListedReadsNothing(t *testing.T) {
	r := newListRig(t)
	cr := r.object(userlifecyclev1alpha1.StateDeactivated)
	alreadyDeleted(cr)
	cr.Spec.IdentityProvider.BaseURL += "/other"
	before := besideReady(cr)
	if _, err := r.pass(t, cr); err != nil {
		t.Fatal(err)
	}
	if r.secretReads != 0 || r.calls.Load() != 0 {
		t.Fatalf("Secret reads %d, calls %d", r.secretReads, r.calls.Load())
	}
	if !reflect.DeepEqual(before, besideReady(cr)) {
		t.Fatalf("the refusal changed more than Ready: %+v", cr.Status)
	}
}

// A deletion that was begun is finished after the correction, with the one intent record it has.
func TestBegunDeletionAcrossAnAddressNotListed(t *testing.T) {
	for _, state := range []string{userlifecyclev1alpha1.AccountDeletionBlocked, userlifecyclev1alpha1.AccountDeletionDeleting} {
		t.Run(state, func(t *testing.T) {
			f := newDelFx(t, delPeriod)
			f.ended(t)
			f.clk.Advance(delPeriod + 2*time.Hour)
			f.gw.err = errors.New("the provider is down")
			f.passes(t, 2) // the intent is recorded and the call fails
			before, err := f.get(t)
			if err != nil {
				t.Fatal(err)
			}
			d := before.Status.AccountDeletion
			if d == nil || d.IntentRecordedAt == nil || d.State == userlifecyclev1alpha1.AccountDeletionDeleted || len(f.sink.events) != 1 {
				t.Fatalf("the control: %+v, %d intent records", d, len(f.sink.events))
			}
			// Blocked is what a failed call leaves, Deleting what a stop between the intent and the answer leaves.
			d.State = state
			if err := f.e.kube.Status().Update(context.Background(), before); err != nil {
				t.Fatal(err)
			}
			before, _ = f.get(t)
			tried := len(f.gw.deleted)
			f.gw.err = nil

			f.e.notListed = refusal(t)
			f.clk.Advance(time.Hour)
			f.passes(t, 3)
			held, _ := f.get(t)
			if !reflect.DeepEqual(besideReady(before), besideReady(held)) || len(f.gw.deleted) != tried {
				t.Fatalf("while not listed: %d calls, %+v, was %+v", len(f.gw.deleted)-tried, held.Status, before.Status)
			}

			f.e.notListed = nil
			f.passes(t, 4)
			after, _ := f.get(t)
			got := after.Status.AccountDeletion
			if got == nil || got.State != userlifecyclev1alpha1.AccountDeletionDeleted || got.RequestID != before.Status.AccountDeletion.RequestID || len(f.sink.events) != 1 {
				t.Fatalf("after the correction: %+v, %d intent records", got, len(f.sink.events))
			}
			if after.Status.Phase != before.Status.Phase || !after.Status.DeprovisionedAt.Equal(before.Status.DeprovisionedAt) {
				t.Fatalf("phase %q, deprovisionedAt %v", after.Status.Phase, after.Status.DeprovisionedAt)
			}
		})
	}
}

func TestReactivationAcrossAnAddressNotListed(t *testing.T) {
	gw := newEnableGateway()
	f := deactivatedOnce(t, gw)
	f.e.notListed = refusal(t)
	f.passes(t, 3)
	f.setState(t, userlifecyclev1alpha1.StateActive)
	f.passes(t, 3)
	cr, _ := f.get(t)
	if gw.enables != 0 || cr.Status.AccountDisabledAt == nil {
		t.Fatalf("while not listed: %d enables, accountDisabledAt %v", gw.enables, cr.Status.AccountDisabledAt)
	}
	f.e.notListed = nil
	f.passes(t, 5)
	cr, _ = f.get(t)
	if gw.enables != 1 || cr.Status.AccountDisabledAt != nil || cr.Status.Phase != userlifecyclev1alpha1.PhaseActive {
		t.Fatalf("after the correction: %d enables, accountDisabledAt %v, phase %q", gw.enables, cr.Status.AccountDisabledAt, cr.Status.Phase)
	}
}
