package people

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/krateo-platformops/audit"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
	"github.com/krateo-platformops/identity-lifecycle/internal/people/record"
)

// The audit records of the service (writer class action). A change leaves two records with ONE request id: the intent,
// written before and without an outcome, which the sink must ACCEPT before anything is written, and the result, with
// success, failure or unknown. A refusal is one result with outcome denied and a reason; what has no reason leaves no
// record. A record names who, whom (the provider's id when it is a UUID, and the name the platform answered: never a
// computed one), which change, the object written and the result.

// The reasons of the refusals. The codes of the page that are not here are failures or input errors and leave no record.
var denialReasons = map[string]string{
	CodeNotAdministrator:  audit.DenialReasonNotAdministrator,
	CodeOwnAccess:         audit.DenialReasonOwnAccess,
	CodeAccountProtected:  audit.DenialReasonAccountProtected,
	CodeNotAPerson:        audit.DenialReasonSubjectNotAPerson,
	CodeLastAdministrator: audit.DenialReasonLastAdministrator,
	CodeProtectionUnknown: audit.DenialReasonProtectionUnknown,
	CodeOrigin:            audit.DenialReasonOriginNotAllowed,
	CodeHumanRequired:     audit.DenialReasonHumanRequired,
	CodeStepUp:            audit.DenialReasonStepUpRequired,
	CodeGroupNames:        audit.DenialReasonGroupNamesNotFull,

	record.RefusalSeveralObjects:     audit.DenialReasonStateConflict,
	record.RefusalRecordElsewhere:    audit.DenialReasonStateConflict,
	record.RefusalRecordOtherAccount: audit.DenialReasonStateConflict,
	record.RefusalRecordNoAccount:    audit.DenialReasonStateConflict,
	record.RefusalChangedMeanwhile:   audit.DenialReasonStateConflict,
	CodeRecordIncomplete:             audit.DenialReasonStateConflict,
	CodeNothingToBring:               audit.DenialReasonStateConflict,
	CodeAccountGone:                  audit.DenialReasonStateConflict,
	CodeDeletionRequested:            audit.DenialReasonStateConflict,
	CodeDeletionRecorded:             audit.DenialReasonStateConflict,
	CodeAccountLinked:                audit.DenialReasonStateConflict,
	CodeDisabledElsewhere:            audit.DenialReasonStateConflict,
}

// accountIDOf is the id of an account as a record may carry it: a UUID, in lower case, or nothing. An account of an
// outside directory that is not imported has an id that contains a name (f:<directory>:<name>): it is left out and
// nothing is put in its place, so the library's check reports the id as missing. What stood in a request and is no id
// goes the same way.
func accountIDOf(id string) string {
	if id = strings.ToLower(id); audit.ValidUUID(id) {
		return id
	}
	return ""
}

// EmitterAuditor writes through the audit library's Emitter and waits for the exporter's acknowledgement of an intent.
type EmitterAuditor struct {
	Em    *audit.Emitter
	Acks  *auditing.Acks
	Flush func(context.Context) error
	// Server is the identity provider: server.address of a record that names no object.
	Server string
	// Realm is the configured realm of the identity provider, which the ids of the accounts belong to.
	Realm string
	Log   *slog.Logger
	// Wait is how long an intent may take to be accepted; 0 is 10 seconds.
	Wait time.Duration
}

var errNotAccepted = errors.New("people: the audit trail did not accept the record")

func (a EmitterAuditor) event(e Entry) audit.Event {
	action, verb := audit.ActionUserRead, "get"
	switch e.Action {
	case record.ActionDeactivate:
		action, verb = audit.ActionUserDeactivate, "patch"
	case record.ActionReactivate:
		action, verb = audit.ActionUserReactivate, "patch"
	case record.ActionRequestDeletion:
		action, verb = auditing.ActionUserDeletionRequest, "patch"
	case record.ActionWithdrawDeletion:
		action, verb = auditing.ActionUserDeletionWithdraw, "patch"
	}
	if e.Subject.New {
		verb = "create"
	}
	ev := audit.Event{
		UserName:        e.Actor.Username,
		ActorClass:      audit.Class(e.Actor.Class),
		Action:          action,
		Verb:            verb,
		RequestID:       e.RequestID,
		AffectedUser:    e.Subject.PlatformName,
		AffectedUserUID: accountIDOf(e.Subject.ID),
	}
	// The person affected is not written with the actor's own name: the library's check refuses such a record.
	if ev.AffectedUser == ev.UserName {
		ev.AffectedUser = ""
	}
	if e.Subject.Record != "" {
		ev.Group = userlifecyclev1alpha1.Group
		ev.Version = userlifecyclev1alpha1.Version
		ev.Resource = "userlifecycles"
		ev.ObjectName = e.Subject.Record
		ev.ObjectUID = e.Subject.RecordUID
		// The object is cluster-scoped: said, so that no reader takes the missing namespace for a gap.
		ev.ObjectScope = audit.ObjectScopeCluster
		ev.Preview = audit.PreviewFalse
	} else {
		// A record has one target: the identity provider only where no object is named.
		ev.ServerAddress = a.Server
	}
	if e.Actor.OnBehalfOf != "" && len(e.Actor.Delegation) > 0 {
		ev.OnBehalfOf = e.Actor.OnBehalfOf
		for _, l := range e.Actor.Delegation {
			ev.Delegation = append(ev.Delegation, audit.Link{Class: audit.Class(l.Class), Subject: l.Subject})
		}
	}
	return ev
}

// change is the record of a change that is announced or was tried: the realm of the person's account, and the method of the write.
func (a EmitterAuditor) change(e Entry) audit.Event {
	ev := a.event(e)
	ev.IdentityProvider.Realm = a.Realm
	ev.HTTPMethod = http.MethodPatch
	if ev.Verb == "create" {
		ev.HTTPMethod = http.MethodPost
	}
	return ev
}

// intent is the record written before the change.
func (a EmitterAuditor) intent(e Entry) audit.Event {
	ev := a.change(e)
	ev.RecordPhase = audit.RecordPhaseIntent
	return ev
}

// result is the record of what became of an announced change.
func (a EmitterAuditor) result(e Entry) audit.Event {
	ev := a.change(e)
	ev.RecordPhase = audit.RecordPhaseResult
	switch e.Code {
	case "":
		ev.Outcome = audit.OutcomeSuccess
		// With the uid it is what the controller's records of this change have as their cause. Only a change that was made has one.
		ev.ObjectGeneration = e.Subject.Generation
		return ev
	case CodeOutcomeUnknown:
		ev.Outcome = audit.OutcomeUnknown
	default:
		ev.Outcome = audit.OutcomeFailure
	}
	if ev.ErrorType = auditing.KubeErrorType(e.Err); ev.ErrorType == "" {
		ev.ErrorType = audit.ErrorTypeOther
	}
	return ev
}

// refusal is the record of a refusal; false when there is none to write.
func (a EmitterAuditor) refusal(e Entry) (audit.Event, bool) {
	reason := denialReasons[e.Code]
	early := slices.Contains(audit.ReasonsBeforePersonLookup(), reason)
	// A refused read has no reasons but these.
	if reason == "" || (e.Action == ActionRead && !early) {
		return audit.Event{}, false
	}
	if early {
		// The library's short form: of the person the id alone, and no object. subject_not_a_person is one of these reasons,
		// although the account was looked up to know it.
		e.Subject = Subject{ID: e.Subject.ID}
	}
	// No method: nothing was sent.
	ev := a.event(e)
	if !early {
		ev.IdentityProvider.Realm = a.Realm // never before the person was looked up
	}
	ev.RecordPhase = audit.RecordPhaseResult
	ev.Outcome, ev.DenialReason = audit.OutcomeDenied, reason
	// The one exception of the library: a refusal of one's own access names the person, also with the actor's own name.
	if reason == audit.DenialReasonOwnAccess {
		ev.AffectedUser = e.Subject.PlatformName
	}
	return ev, true
}

// Intent writes the intent and returns an error unless the sink accepted it.
func (a EmitterAuditor) Intent(ctx context.Context, e Entry) error {
	if a.Em == nil || a.Acks == nil {
		return errNotAccepted
	}
	ev := a.intent(e)
	key := ev.RecordKey()
	a.Acks.Forget(key)
	if err := a.Em.EmitChecked(ctx, ev); err != nil {
		return err
	}
	wait := a.Wait
	if wait <= 0 {
		wait = 10 * time.Second
	}
	if a.Flush != nil {
		fctx, cancel := context.WithTimeout(ctx, wait)
		_ = a.Flush(fctx) // what counts is the acknowledgement
		cancel()
	}
	deadline := time.Now().Add(wait)
	for !a.Acks.Confirmed(key) {
		if time.Now().After(deadline) {
			return errNotAccepted
		}
		select {
		case <-ctx.Done():
			return errNotAccepted
		case <-time.After(50 * time.Millisecond):
		}
	}
	return nil
}

// Result writes what became of a change; the change is made or not already, so an error is only logged.
func (a EmitterAuditor) Result(ctx context.Context, e Entry) {
	a.write(ctx, a.result(e))
}

// Refused writes the record of a refusal, if it has one.
func (a EmitterAuditor) Refused(ctx context.Context, e Entry) {
	if ev, ok := a.refusal(e); ok {
		a.write(ctx, ev)
	}
}

func (a EmitterAuditor) write(ctx context.Context, ev audit.Event) {
	if a.Em == nil {
		return
	}
	if err := a.Em.EmitChecked(ctx, ev); err != nil {
		a.Log.Warn("people: an audit record was not written", "error", err.Error(), "requestID", ev.RequestID)
	}
}
