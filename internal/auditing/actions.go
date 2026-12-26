package auditing

// The names of the audit actions this repository writes that the audit library does not declare yet. ONE place: a rename is one line.
// When the library declares them (ActionAccessRequestExpire, ActionUserDelete) these become aliases of its constants.
const (
	// ActionAccessRequestExpire: a request nobody decided expired (accessRequest.retention.undecidedAfter).
	ActionAccessRequestExpire = "accessrequest.expire"
	// ActionUserDelete: the account of a person was deleted at the identity provider (an invitation withdrawn, or the end of
	// userLifecycle.accountDeletion.afterAccessEnded).
	ActionUserDelete = "user.delete"
)
