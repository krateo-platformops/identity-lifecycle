package auditing

import "github.com/krateo-platformops/audit"

// The audit actions of access that ends and of what is deleted, in ONE place: the audit library's constants. The one it does not declare is
// written out.
const (
	// ActionAccessRequestExpire: a request nobody decided expired (accessRequest.retention.undecidedAfter).
	ActionAccessRequestExpire = audit.ActionAccessRequestExpire
	// ActionUserDelete: the account of a person was deleted at the identity provider (an invitation withdrawn, or the end of
	// userLifecycle.accountDeletion.afterAccessEnded).
	ActionUserDelete = audit.ActionUserDelete
	// ActionUserDeletionRequest: an administrator asked for the end of a person's access and the deletion of the account.
	ActionUserDeletionRequest = audit.ActionUserDeletionRequest
	// ActionUserDeletionWithdraw: an administrator took that request back. The person's access stays ended.
	ActionUserDeletionWithdraw = audit.ActionUserDeletionWithdraw
	// ActionAccessRequestRetentionDelete: a decided access request was deleted (accessRequest.retention, or with the account it is about).
	// The library does not declare it.
	ActionAccessRequestRetentionDelete = "accessrequest.retention_delete"
	// ActionInvitationRetentionDelete: an AccountInvitation was deleted (after its period, accountInvitation.retention, or with the account
	// it is about).
	ActionInvitationRetentionDelete = audit.ActionAccountInvitationRetentionDelete
	// ActionUserLifecycleRetentionDelete: a UserLifecycle was deleted, the last of what named a deleted account.
	ActionUserLifecycleRetentionDelete = audit.ActionUserLifecycleRetentionDelete
)
