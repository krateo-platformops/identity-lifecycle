package groups

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
)

// The audit records of the service. One change leaves two records: PhaseAllowed, which the sink must ACCEPT
// before the change is made (if it cannot be handed over, the change does not happen, as for the retention
// deletes), and PhaseDone with the result. A refusal leaves one record, PhaseRefused, also when nothing else
// could be done about it. Each record names who (the person), which group, which change, and the result: a
// closed set of words, never free text from the provider, and no e-mail address, no list of people.
const (
	ActionCreate   = "group.create"
	ActionDescribe = "group.describe"
	ActionDelete   = "group.delete"
	ActionJoin     = audit.ActionMembershipJoin
	ActionLeave    = audit.ActionMembershipLeave
)

// Phases of a record.
const (
	PhaseAllowed = "allowed"
	PhaseDone    = "done"
	PhaseRefused = "refused"
)

// An Entry is one audit record.
type Entry struct {
	// Actor is the person who asked.
	Actor Identity
	// Action is one of the Action constants; "" for a refusal that happened before the action was known.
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
	// Unknown: the change was sent and its outcome is not known.
	Unknown bool
}

// The denial reasons of the audit library (from v0.25.0 the library declares them all; until then they live here and
// the body of a refusal carries the code).
const (
	ReasonGroupProtected    = "group_protected"
	ReasonGroupDeclared     = "group_declared"
	ReasonGroupInUse        = "group_in_use"
	ReasonGroupChanged      = "group_changed"
	ReasonGroupTooLarge     = "group_too_large"
	ReasonGroupNamesNotFull = "group_names_not_full"
	ReasonNotAdministrator  = "not_administrator"
	ReasonHumanRequired     = "human_required"
	ReasonStepUpRequired    = "step_up_required"
	ReasonOriginNotAllowed  = "origin_not_allowed"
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
	case CodePeopleChanged:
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

// A Recorder hands records to the audit trail. Record returns an error when the sink did not take the record.
type Recorder interface {
	Record(ctx context.Context, e Entry) error
}

// EmitterRecorder records through the audit library's Emitter and waits for the OTLP exporter's
// acknowledgement of a PhaseAllowed record (auditing.Acks), exactly as the retention deletes do.
type EmitterRecorder struct {
	Em    *audit.Emitter
	Acks  *auditing.Acks
	Flush func(context.Context) error
	// Wait is how long an allowed record may take to be accepted; 0 is 10 seconds.
	Wait time.Duration
}

var errNotAccepted = errors.New("groups: the audit trail did not accept the record")

func (r EmitterRecorder) Record(ctx context.Context, e Entry) error {
	if r.Em == nil {
		return errNotAccepted
	}
	ev := audit.Event{
		UserName:     e.Actor.Username,
		UserRoles:    e.Actor.Groups,
		ActorClass:   audit.Class(e.Actor.Class),
		Action:       e.Action,
		Verb:         verbOf(e.Action, e.Method),
		HTTPMethod:   e.Method,
		AffectedUser: e.Person,
		Preview:      audit.PreviewFalse,
		// The object the record is about: the group, in the API group the rights are named in (no object
		// stands behind it in Kubernetes; the name is the group's full name).
		Group: RightsGroup, Version: "v1", Resource: "groups", Kind: "Group", ObjectName: e.Group,
	}
	if e.Actor.OnBehalfOf != "" && len(e.Actor.Delegation) > 0 {
		// A delegated token: the actor is the outermost one, the signed chain and the person always together.
		ev.OnBehalfOf = e.Actor.OnBehalfOf
		for _, l := range e.Actor.Delegation {
			ev.Delegation = append(ev.Delegation, audit.Link{Class: audit.Class(l.Class), Subject: l.Subject})
		}
	}
	if e.Action == ActionJoin || e.Action == ActionLeave {
		ev.Subresource = "people"
	}
	if ev.Action == "" {
		ev.Action = "group.request"
	}
	if e.Action == ActionJoin || e.Action == ActionLeave {
		ev.MembershipGroup = e.Group
	}
	switch e.Phase {
	case PhaseAllowed:
		ev.Message, ev.Outcome = "group change allowed", audit.OutcomeSuccess
	case PhaseDone:
		ev.StatusCode = e.Status
		if e.Success {
			ev.Message, ev.Outcome = "group change succeeded", audit.OutcomeSuccess
		} else if e.Unknown {
			ev.Message, ev.Outcome = "group change outcome unknown", audit.OutcomeFailure
		} else {
			ev.Message, ev.Outcome = "group change failed", audit.OutcomeFailure
		}
	default:
		// The controller writer declares no denial reason of this kind: the code is in the body, which is a closed set of words.
		ev.Message, ev.Outcome = "group change refused: "+e.Code, audit.OutcomeDenied
	}
	if e.Phase != PhaseAllowed {
		return r.Em.EmitChecked(ctx, ev)
	}
	// The ack key: the action, a fresh uid and a resource version, so that this record alone is waited for.
	var b [12]byte
	_, _ = rand.Read(b[:])
	ev.ObjectUID, ev.ObjectResourceVersion = hex.EncodeToString(b[:]), "allowed"
	key := auditing.AckKey(ev.Action, ev.ObjectUID, ev.ObjectResourceVersion)
	r.Acks.Forget(key)
	if err := r.Em.EmitChecked(ctx, ev); err != nil {
		return err
	}
	wait := r.Wait
	if wait <= 0 {
		wait = 10 * time.Second
	}
	if r.Flush != nil {
		fctx, cancel := context.WithTimeout(ctx, wait)
		_ = r.Flush(fctx) // what counts is the acknowledgement
		cancel()
	}
	deadline := time.Now().Add(wait)
	for !r.Acks.Confirmed(key) {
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

func verbOf(action, method string) string {
	switch action {
	case ActionCreate:
		return "create"
	case ActionDelete, ActionLeave:
		return "delete"
	case ActionDescribe:
		return "update"
	case ActionJoin:
		return "create"
	}
	return strings.ToLower(method)
}
