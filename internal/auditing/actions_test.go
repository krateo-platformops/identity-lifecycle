package auditing

import "testing"

// The names as they are stored and searched for. The audit library's check takes any action it knows, so a constant that stands for the
// wrong one would pass it.
func TestTheNamesOfTheActions(t *testing.T) {
	for _, c := range []struct{ got, want string }{
		{ActionAccessRequestExpire, "accessrequest.expire"},
		{ActionUserDelete, "user.delete"},
		{ActionUserDeletionRequest, "user.deletion_request"},
		{ActionUserDeletionWithdraw, "user.deletion_withdraw"},
		{ActionAccessRequestRetentionDelete, "accessrequest.retention_delete"},
		{ActionInvitationRetentionDelete, "accountinvitation.retention_delete"},
		{ActionUserLifecycleRetentionDelete, "userlifecycle.retention_delete"},
	} {
		if c.got != c.want {
			t.Errorf("%q, want %q", c.got, c.want)
		}
	}
}
