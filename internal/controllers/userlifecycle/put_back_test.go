package userlifecycle

import (
	"testing"
	"time"
)

// A GroupMembership that has neither spec.username nor spec.accountId (it has no id any more) is never overlooked when the person leaves: its
// status.userId finds it with no label at all, and another account's is never taken for the person's.
func TestAMembershipWithoutItsAccountIDIsFoundByItsObservedID(t *testing.T) {
	long := time.Now().Add(-time.Hour)
	f := newByIDFx(t, long,
		gm{name: "noid-no-label", ns: "t", realm: "realm-a", statusUserID: idAlice},                       // neither name nor id declared, no label
		gm{name: "noid-labelled", ns: "t", realm: "realm-a", statusUserID: idAlice, label: "alice.smith"}, // the same, with the label
		gm{name: "noid-of-another", ns: "t", realm: "realm-a", statusUserID: idOther},                     // somebody else's: left alone
		gm{name: "noid-nothing-known", ns: "t", realm: "realm-a"},                                         // no id of any kind and no label: nothing to find it by
	)
	del, undecided := f.found(t)
	eq(t, "deleted", del, []string{"t/noid-labelled", "t/noid-no-label"})
	eq(t, "undecided", undecided, nil)
}
