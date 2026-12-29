package userlifecycle

import "testing"

// A deactivation that starts while the address is not listed has removed nothing: it gets its list of groups afterwards.
func TestRemovedGroupsListedAfterAnAddressNotListed(t *testing.T) {
	x := newRemovedFx(t, newGroupGateway("/devs"), nil)
	x.e.notListed = refusal(t)
	x.passes(t, 3)
	if r := x.list(t); r != nil {
		t.Fatalf("a list while not listed: %+v", r)
	}
	x.e.notListed = nil
	x.passes(t, 4)
	expectList(t, x.list(t), "Kept", "", "/devs+")
}

// Refused with the step off, the step switched on while still refused: the list is made once the address is listed.
func TestRemovedGroupsListedWhenTheStepIsSwitchedOnWhileNotListed(t *testing.T) {
	x := newRemovedFx(t, newGroupGateway("/devs"), nil)
	x.e.ul.ProviderGroups.Enabled = false
	x.e.notListed = refusal(t)
	x.passes(t, 3)
	x.e.ul.ProviderGroups.Enabled = true
	x.passes(t, 2)
	x.e.notListed = nil
	x.passes(t, 4)
	expectList(t, x.list(t), "Kept", "", "/devs+")
}

// Refused with the step off, then listed with the step still off: no mark and no list stay.
func TestNoMarkWithTheStepOffAfterAnAddressNotListed(t *testing.T) {
	x := newRemovedFx(t, newGroupGateway("/devs"), nil)
	x.e.ul.ProviderGroups.Enabled = false
	x.e.notListed = refusal(t)
	x.passes(t, 3)
	x.e.notListed = nil
	cr := x.passes(t, 4)
	if cr.Status.GroupRemovalBegun != nil || cr.Status.RemovedGroups != nil {
		t.Fatalf("mark %v, list %+v", cr.Status.GroupRemovalBegun, cr.Status.RemovedGroups)
	}
}
