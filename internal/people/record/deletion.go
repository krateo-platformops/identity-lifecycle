package record

import (
	"maps"
	"slices"
	"time"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
)

// The words for where the deletion of an account stands. They are a contract: words are only ever added.
const (
	// DeletionAsked: requested, and no date is known yet.
	DeletionAsked    = "requested"
	DeletionWaiting  = "waiting"
	DeletionHeld     = "held"
	DeletionDeleting = "deleting"
	DeletionDeleted  = "deleted"
)

var deletionTexts = map[string]string{
	DeletionAsked:    "The deletion of the account is requested; the date is not known yet",
	DeletionWaiting:  "The account is going to be deleted",
	DeletionHeld:     "The account is not deleted for now",
	DeletionDeleting: "The account is being deleted; this cannot be taken back",
	DeletionDeleted:  "The account is deleted",
}

// DeletionStates are the words for where a deletion stands, for the OpenAPI document's test.
func DeletionStates() []string { return slices.Sorted(maps.Keys(deletionTexts)) }

// CodeDeletionPaused is the one code of a held deletion that is no reason of the controller.
const CodeDeletionPaused = userlifecyclev1alpha1.AccountDeletionPaused

// CodeAccountExistsAgain is the one code of a finished deletion: the account with the id of the deleted one is there again. The
// controller says so in status.usernameRetirement.
const CodeAccountExistsAgain = userlifecyclev1alpha1.ReasonRetirementAccountExists

// deletionCodeTexts say why a deletion is held, or what came after it, by the controller's reason.
var deletionCodeTexts = map[string]string{
	CodeDeletionPaused: "The deletion is paused on the cluster",
	userlifecyclev1alpha1.ReasonDeletionNoAuditPlane:       "Nothing is deleted while this installation writes no audit records",
	userlifecyclev1alpha1.ReasonDeletionNotOurs:            "The account was switched off at the identity provider, not from here: it is not deleted",
	userlifecyclev1alpha1.ReasonDeletionAccountEnabled:     "The account was switched on at the identity provider: it is not deleted",
	userlifecyclev1alpha1.ReasonDeletionNamesUnsettled:     notCertain,
	userlifecyclev1alpha1.ReasonDeletionDeclaredUser:       "The account is declared on the cluster and would be made again: take the declaration away first",
	userlifecyclev1alpha1.ReasonDeletionDeclaredUnreadable: "The accounts declared on the cluster cannot be read",
	userlifecyclev1alpha1.ReasonDeletionInvitation:         "An invitation would make the account again: withdraw it first",
	userlifecyclev1alpha1.ReasonDeletionRequest:            "An approved access request would make the account again",
	userlifecyclev1alpha1.ReasonDeletionRequestEnding:      "The access request that made the account is deleted first",
	userlifecyclev1alpha1.ReasonDeletionUnreadable:         "What could make the account again, or the account itself, cannot be read",
	userlifecyclev1alpha1.ReasonDeletionAuditUnconfirmed:   "The audit trail did not accept the record of the deletion; it is tried again",
	userlifecyclev1alpha1.ReasonDeletionNotListed:          "The list of blocked and deleted accounts has not confirmed the entry of the deletion yet; it is tried again",
	userlifecyclev1alpha1.ReasonDeletionFailed:             "The identity provider did not delete the account; it is tried again",
	userlifecyclev1alpha1.ReasonDeletionNoGateway:          "There is no identity provider that could delete the account",
	userlifecyclev1alpha1.ReasonDeletionLinked:             "The account is linked to an outside identity provider: it is not deleted, only switched off",
	userlifecyclev1alpha1.ReasonDeletionLinksUnreadable:    "Whether the account is linked to an outside identity provider cannot be read",
	userlifecyclev1alpha1.ReasonDeletionAccessNotEnded:     "Access has not ended yet",
	CodeAccountExistsAgain:                                 "The account was deleted and exists again: an administrator has to decide about it at the identity provider",
}

// A Deletion is where the deletion of a person's account stands.
type Deletion struct {
	// Requested: somebody asked for it. Without a request it is the installation's general period.
	Requested bool   `json:"requested"`
	State     string `json:"state"`
	Text      string `json:"text"`
	// DueAt is the date the controller shows; nothing is computed here.
	DueAt *time.Time `json:"dueAt,omitempty"`
	// Code says why it is held; of a deleted one, that the account exists again.
	Code string `json:"code,omitempty"`
}

// DeletionOf is nil when nothing is requested and nothing is scheduled for the person's own record.
func DeletionOf(m Match) *Deletion {
	if len(m.Records) != 1 || (m.Refusal != "" && m.Refusal != RefusalChangedMeanwhile) {
		return nil
	}
	r := m.Records[0]
	out := &Deletion{Requested: r.DeletionRequested, State: DeletionAsked}
	// The status may be about an earlier spec, as in ending; what is recorded stays true.
	current := r.State == userlifecyclev1alpha1.StateDeactivated && r.Status.GrantsRemovedObservedGeneration == r.Generation
	if d := r.Status.AccountDeletion; d != nil && (current || r.DeletionRecorded()) {
		out.DueAt = ptr(d.DueAt)
		switch d.State {
		case userlifecyclev1alpha1.AccountDeletionDeleted:
			out.State, out.DueAt = DeletionDeleted, nil
			if u := r.Status.UsernameRetirement; u != nil && u.Reason == CodeAccountExistsAgain {
				out.Code = CodeAccountExistsAgain
			}
		case userlifecyclev1alpha1.AccountDeletionDeleting:
			out.State = DeletionDeleting
		case userlifecyclev1alpha1.AccountDeletionPaused:
			out.State, out.Code = DeletionHeld, CodeDeletionPaused
		case userlifecyclev1alpha1.AccountDeletionBlocked:
			out.State, out.Code = DeletionHeld, d.Reason
		default:
			out.State = DeletionWaiting
		}
	} else if !r.DeletionRequested {
		return nil
	}
	if r.DeletionPaused && (out.State == DeletionAsked || out.State == DeletionWaiting) {
		out.State, out.Code = DeletionHeld, CodeDeletionPaused
	}
	out.Text = deletionTexts[out.State]
	if out.Code != "" {
		if out.Text = deletionCodeTexts[out.Code]; out.Text == "" {
			out.Text = out.Code
		}
	}
	return out
}
