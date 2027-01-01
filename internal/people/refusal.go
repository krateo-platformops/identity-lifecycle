package people

import (
	"errors"
	"net/http"
	"time"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/authn"
	"github.com/krateo-platformops/identity-lifecycle/internal/people/provider"
)

// The codes of a refusal. They are a contract with the page: codes are only ever added. The codes of a record that cannot be
// changed are those of package record.
const (
	CodeNotAdministrator  = "not_administrator"
	CodeOwnAccess         = "own_access"
	CodeAccountProtected  = "account_protected"
	CodeNotAPerson        = "subject_not_a_person"
	CodeLastAdministrator = "last_administrator"
	CodeProtectionUnknown = "protection_unknown"
	CodeRecordIncomplete  = "record_incomplete"
	CodeNothingToBring    = "nothing_to_bring_back"
	CodeAccountGone       = "account_gone"
	CodePersonNotFound    = "person_not_found"
	CodeProviderDown      = "provider_unavailable"
	CodeOutcomeUnknown    = "outcome_unknown"
	// CodeWriteRefused: the API server answered that it does not take the change.
	CodeWriteRefused = "write_refused"
	// The deletion of an account.
	CodeDeletionRequested = "deletion_requested"
	CodeDeletionRecorded  = "deletion_recorded"
	CodeAccountLinked     = "account_linked"
	CodeDisabledElsewhere = "disabled_elsewhere"
)

var sentences = map[string]string{
	CodeNotAdministrator:     "your account could not be found among the administrators: only direct members of the administrators group can change anything here",
	CodeOwnAccess:            "you cannot change your own access",
	CodeAccountProtected:     "this account is protected and cannot be changed here",
	CodeNotAPerson:           "this is a service account",
	CodeLastAdministrator:    "this is the last administrator who can sign in",
	CodeRecordIncomplete:     "the record of this person names no identity provider: the account would stay open",
	CodeNothingToBring:       "access was not ended from here: there is nothing to bring back",
	CodeAccountGone:          "the account does not exist any more",
	CodePersonNotFound:       "there is no such person",
	CodeProviderDown:         "accounts cannot be read right now; nothing was changed",
	CodeOutcomeUnknown:       "it is not known whether the change was written; look at the person again",
	CodeWriteRefused:         "the cluster did not accept the change; nothing was changed",
	CodeDeletionRequested:    "the deletion of this account is requested: withdraw the request first",
	CodeDeletionRecorded:     "the deletion of this account is recorded and cannot be taken back",
	CodeAccountLinked:        "this account is linked to an outside identity provider: it cannot be deleted from here, only its access can be ended",
	CodeDisabledElsewhere:    "this account was switched off at the identity provider, not from here: it is not deleted from here",
	"several_objects":        "more than one record is about this person",
	"record_elsewhere":       "the record of this person is about another directory",
	"record_other_account":   "the record of this person is about an earlier account with the same name",
	"record_without_account": "there was no account when the record with this name was made: it has to be deleted on the cluster first",
	"changed_meanwhile":      "something changed since you looked; look at the person again",
}

// The sentences of protection_unknown: one code, and the sentence says what could not be checked.
const (
	unknownProtected = "the protected accounts couldn't be checked; nothing was changed"
	unknownCount     = "the number of administrators couldn't be checked; nothing was changed"
	unknownWhose     = "whose account this is couldn't be checked; nothing was changed"
	unknownLinks     = "whether this account is linked to an outside identity provider couldn't be checked; nothing was changed"
	unknownRecords   = "the records couldn't be read; nothing was changed"
	unknownTurn      = "changes cannot be made safely right now; nothing was changed"
)

var statuses = map[string]int{
	CodeNotAdministrator:  http.StatusForbidden,
	CodeOwnAccess:         http.StatusForbidden,
	CodeAccountProtected:  http.StatusForbidden,
	CodeNotAPerson:        http.StatusForbidden,
	CodeProtectionUnknown: http.StatusServiceUnavailable,
	CodeProviderDown:      http.StatusServiceUnavailable,
	CodeOutcomeUnknown:    http.StatusServiceUnavailable,
	CodeWriteRefused:      http.StatusServiceUnavailable,
	CodePersonNotFound:    http.StatusNotFound,
}

// A Refusal is why nothing was changed (with outcome_unknown: why it is not known whether it was).
type Refusal struct {
	Code, Sentence string
	RetryAfter     time.Duration
	// Cause is for the service's log only: it may name accounts and settings that the answer must not. An error of the API server in
	// it has its public text (package record), never the server's own words. The audit record takes only a class from it.
	Cause error
}

// Error implements error.
func (r *Refusal) Error() string { return r.Code + ": " + r.Sentence }

// Unwrap gives the cause.
func (r *Refusal) Unwrap() error { return r.Cause }

// Status is the HTTP status of the refusal; every code not listed is a conflict.
func (r *Refusal) Status() int {
	if s, ok := statuses[r.Code]; ok {
		return s
	}
	return http.StatusConflict
}

// returnKeeps is what goes with the offer to bring somebody back; codeReturnKeeps is the fixed key a page translates it by.
const codeReturnKeeps = "removed_stays_removed"

// requestEnds goes with the offer to request the deletion; codeRequestEnds is its fixed key.
const codeRequestEnds = "ends_access_and_deletes"

const requestEnds = "The person's access ends now. The account is deleted later, on the date shown here, and the request can be " +
	"withdrawn until then. A withdrawal does not bring the person back."

// withdrawKeeps goes with the offer to withdraw the request; codeWithdrawKeeps is its fixed key.
const codeWithdrawKeeps = "access_stays_ended"

const withdrawKeeps = "The request is taken back. The person's access stays ended until an administrator brings them back."

const returnKeeps = "Bringing the person back enables the account. What was removed, or is being removed now, stays removed: " +
	"give back what they still need."

func refuse(code string) *Refusal { return &Refusal{Code: code, Sentence: sentences[code]} }

func refuseFor(code string, cause error) *Refusal {
	r := refuse(code)
	r.Cause = cause
	return r
}

func unknown(sentence string, cause error) *Refusal {
	return &Refusal{Code: CodeProtectionUnknown, Sentence: sentence, Cause: cause}
}

// unread is the refusal for a check that failed. When the identity provider or authn gave no answer, nobody was refused
// anything: provider_unavailable, which leaves no record of a denial. When there was an answer and it settles nothing:
// protection_unknown. The sentence says in both what could not be checked.
func unread(sentence string, cause error) *Refusal {
	r := unknown(sentence, cause)
	var p *provider.Unanswered
	var a *authn.Error
	switch {
	case errors.As(cause, &p):
		r.Code, r.RetryAfter = CodeProviderDown, p.RetryAfter
	case errors.As(cause, &a):
		r.RetryAfter = a.RetryAfter
		if a.Unanswered() {
			r.Code = CodeProviderDown
		}
	}
	return r
}

// down is provider_unavailable for a read the change cannot go on without.
func down(cause error) *Refusal {
	r := refuseFor(CodeProviderDown, cause)
	var p *provider.Unanswered
	if errors.As(cause, &p) {
		r.RetryAfter = p.RetryAfter
	}
	return r
}
