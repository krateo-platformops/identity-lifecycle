package userlifecycle

import (
	"testing"
	"time"
)

const (
	groupMember = "/child:owner.one:member"
	groupAdmin  = "/child:owner.one:admin"
)

// One person with two GroupMemberships in one namespace, for two top-level groups: the search finds both, whether they are by username with the
// label or by account id with no label at all, and a second person with the same two groups is left alone.
func TestAPersonWithTwoMembershipsInOneNamespaceLosesBoth(t *testing.T) {
	long := time.Now().Add(-time.Hour)
	for name, objs := range map[string][]gm{
		"by username, with the label": {
			{name: "p-member", ns: "t", realm: "realm-a", group: groupMember, username: "alice.smith", label: "alice.smith", statusUserID: idAlice},
			{name: "p-admin", ns: "t", realm: "realm-a", group: groupAdmin, username: "alice.smith", label: "alice.smith", statusUserID: idAlice},
		},
		"by account id, without the label": {
			{name: "p-member", ns: "t", realm: "realm-a", group: groupMember, accountID: idAlice, statusUserID: idAlice},
			{name: "p-admin", ns: "t", realm: "realm-a", group: groupAdmin, accountID: idAlice, statusUserID: idAlice},
		},
	} {
		t.Run(name, func(t *testing.T) {
			// the second person: the same two groups, the same namespace, by username and by id
			others := []gm{
				{name: "q-member", ns: "t", realm: "realm-a", group: groupMember, username: "alicesmith", label: "alicesmith", statusUserID: idOther},
				{name: "q-admin", ns: "t", realm: "realm-a", group: groupAdmin, accountID: idOther, statusUserID: idOther},
			}
			f := newByIDFx(t, long, append(objs, others...)...)
			del, undecided := f.found(t)
			eq(t, "deleted", del, []string{"t/p-admin", "t/p-member"})
			eq(t, "undecided", undecided, nil)
		})
	}
}
