package groups

import (
	"context"
	"errors"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
)

// The audit records of the service (audit library v0.25.0, writer class action). A change leaves two records with ONE
// request id: the intent (PhaseAllowed), written before and without an outcome, which the sink must ACCEPT before the
// change is made (if it cannot be handed over, the change does not happen), and the result (PhaseDone) with the
// outcome success, failure or unknown. Deleting a group with people leaves one membership.leave intent per person as
// well, all with the same id, and ONE result. A refusal is one record: a result with outcome denied (PhaseRefused)
// and a denial reason, and only when there is a reason: input errors before anything is sent leave none. A refused read is one
// such record too (group.read); a read that is answered leaves none. The one exception is
// person_disabled, for which the library has no denial reason: it is recorded without one. A record names
// who (the person), the group by its full path, which change and the result: a closed set of words, never free text from
// the provider, and no e-mail address.
const (
	ActionCreate   = audit.ActionGroupCreate
	ActionDescribe = audit.ActionGroupDescribe
	ActionDelete   = audit.ActionGroupDelete
	ActionJoin     = audit.ActionMembershipJoin
	ActionLeave    = audit.ActionMembershipLeave
	// ActionRead is a read that was refused: there is no other record of a read.
	ActionRead = audit.ActionGroupRead
)

// Phases of a record.
const (
	// PhaseAllowed: the intent.
	PhaseAllowed = "allowed"
	// PhaseDone: the result of a change that was made, failed or is unknown.
	PhaseDone = "done"
	// PhaseRefused: the result of a refusal (outcome denied).
	PhaseRefused = "refused"
)

// An Entry is one audit record.
type Entry struct {
	// Actor is the person who asked.
	Actor Identity
	// Action is one of the Action constants.
	Action string
	// Group is the full name of the group the change is about ("" when unknown).
	Group string
	// Person is the username of the one person a membership change is about ("" otherwise).
	Person string
	// PersonID is the provider's id of that person (joins and leaves; also on a refusal when the person could be looked up).
	PersonID string
	Phase    string
	// Success is the result for PhaseDone.
	Success bool
	// Code is the refusal's code for PhaseRefused.
	Code string
	// Status is the HTTP status the service answered with (PhaseDone, PhaseRefused).
	Status int
	// Method and Path are the request's, the path without its query: url.path of the record.
	Method, Path string
	// Reason is the audit library's closed denial reason of a refusal (see reasonOf); "" when none applies.
	Reason string
	// RequestID is the id of the change (audit.NewRequestID, once per change): every record of it carries it.
	RequestID string
	// MemberCount is the number of people of the group when it is deleted: on both group.delete records.
	MemberCount *int
	// Unknown: the change was sent and its outcome is not known.
	Unknown bool
}

// The denial reasons of the audit library (closed set, declared by the library from v0.25.0).
const (
	ReasonGroupProtected    = audit.DenialReasonGroupProtected
	ReasonGroupDeclared     = audit.DenialReasonGroupDeclared
	ReasonGroupInUse        = audit.DenialReasonGroupInUse
	ReasonGroupChanged      = audit.DenialReasonGroupChanged
	ReasonGroupTooLarge     = audit.DenialReasonGroupTooLarge
	ReasonGroupNamesNotFull = audit.DenialReasonGroupNamesNotFull
	ReasonNotAdministrator  = audit.DenialReasonNotAdministrator
	ReasonHumanRequired     = audit.DenialReasonHumanRequired
	ReasonStepUpRequired    = audit.DenialReasonStepUpRequired
	ReasonOriginNotAllowed  = audit.DenialReasonOriginNotAllowed
)

// reasonOf is the denial reason of a refusal.
func reasonOf(r *Refusal) string {
	if r.reason != "" {
		return r.reason
	}
	switch r.Code {
	case CodeProtected, CodeReserved:
		return ReasonGroupProtected
	case CodeFromSettings:
		return ReasonGroupDeclared
	case CodeInUse:
		return ReasonGroupInUse
	case CodePeopleChanged, CodeMembership:
		return ReasonGroupChanged
	case CodeTooManyPeople:
		return ReasonGroupTooLarge
	case CodeFullNames:
		return ReasonGroupNamesNotFull
	case CodeNotAdministrator:
		return ReasonNotAdministrator
	case CodeSecondFactor:
		return ReasonStepUpRequired
	case CodeWrongOrigin:
		return ReasonOriginNotAllowed
	}
	return ""
}

// AuditQueueSize is the capacity of the audit export queue of the groups service. The deletion of a group with the
// most people it accepts (CountCap) writes one intent per person and one for the group: all of them are in the queue at
// once, and a record that does not fit is counted as not sent and never acknowledged, which would make every such deletion fail.
const AuditQueueSize = CountCap + 2 + 2048

// A Recorder hands records to the audit trail.
type Recorder interface {
	// Record writes one record. For an intent (PhaseAllowed) it returns an error unless the sink accepted it.
	Record(ctx context.Context, e Entry) error
	// RecordIntents writes the intents of one change and returns an error unless the sink accepted ALL of them.
	RecordIntents(ctx context.Context, es []Entry) error
}

// EmitterRecorder records through the audit library's Emitter (writer class action) and waits for the OTLP exporter's
// acknowledgement of every intent (auditing.Acks), matched by the record's key (audit.RecordKey).
type EmitterRecorder struct {
	Em    *audit.Emitter
	Acks  *auditing.Acks
	Flush func(context.Context) error
	// Server is the identity provider (host[:port] or its URL): server.address of every record.
	Server string
	// Wait is how long the intents of a change may take to be accepted; 0 is intentsWait.
	Wait time.Duration
}

// intentsWait is how long the intents of a change may take to be accepted.
const intentsWait = 10 * time.Second

var errNotAccepted = errors.New("groups: the audit trail did not accept the record")

// verbOf is the verb of a record: the method the change makes at the identity provider.
func verbOf(action, method string) string {
	if action == ActionRead || method == "GET" {
		return "get"
	}
	switch action {
	case ActionCreate:
		return "post"
	case ActionDelete, ActionLeave:
		return "delete"
	}
	return "put"
}

func (r EmitterRecorder) event(e Entry) audit.Event {
	action := e.Action
	ev := audit.Event{
		UserName:        e.Actor.Username,
		ActorClass:      audit.Class(e.Actor.Class),
		Action:          action,
		Verb:            verbOf(action, e.Method),
		ServerAddress:   r.Server,
		RequestID:       e.RequestID,
		MembershipGroup: e.Group,
	}
	if action == ActionJoin || action == ActionLeave {
		ev.AffectedUser = e.Person
		ev.AffectedUserUID = e.PersonID
	}
	if action == ActionDelete && e.MemberCount != nil {
		n := int64(*e.MemberCount)
		ev.GroupMemberCount = &n
	}
	if e.Actor.OnBehalfOf != "" && len(e.Actor.Delegation) > 0 {
		// A delegated token: the actor is the outermost one, the signed chain and the person always together.
		ev.OnBehalfOf = e.Actor.OnBehalfOf
		for _, l := range e.Actor.Delegation {
			ev.Delegation = append(ev.Delegation, audit.Link{Class: audit.Class(l.Class), Subject: l.Subject})
		}
	}
	switch e.Phase {
	case PhaseAllowed:
		ev.RecordPhase = audit.RecordPhaseIntent
	case PhaseDone:
		ev.RecordPhase = audit.RecordPhaseResult
		switch {
		case e.Success:
			ev.Outcome = audit.OutcomeSuccess
		case e.Unknown:
			ev.Outcome = audit.OutcomeUnknown
		default:
			ev.Outcome = audit.OutcomeFailure
		}
	default:
		ev.RecordPhase = audit.RecordPhaseResult
		ev.Outcome, ev.DenialReason = audit.OutcomeDenied, e.Reason
	}
	return ev
}

func (r EmitterRecorder) Record(ctx context.Context, e Entry) error {
	if r.Em == nil {
		return errNotAccepted
	}
	if e.Phase == PhaseAllowed {
		return r.RecordIntents(ctx, []Entry{e})
	}
	return r.Em.EmitChecked(ctx, r.event(e))
}

func (r EmitterRecorder) RecordIntents(ctx context.Context, es []Entry) error {
	if r.Em == nil || r.Acks == nil {
		return errNotAccepted
	}
	keys := make(map[string]struct{}, len(es))
	for _, e := range es {
		ev := r.event(e)
		k := ev.RecordKey()
		r.Acks.Forget(k)
		if err := r.Em.EmitChecked(ctx, ev); err != nil {
			return err
		}
		keys[k] = struct{}{}
	}
	wait := r.Wait
	if wait <= 0 {
		wait = intentsWait
	}
	deadline := time.Now().Add(wait)
	if r.Flush != nil {
		fctx, cancel := context.WithTimeout(ctx, wait)
		_ = r.Flush(fctx) // what counts is the acknowledgement
		cancel()
	}
	for len(keys) > 0 {
		for k := range keys {
			if r.Acks.Confirmed(k) {
				delete(keys, k)
			}
		}
		if len(keys) == 0 {
			break
		}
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
