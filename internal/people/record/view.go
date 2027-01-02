package record

import (
	"maps"
	"slices"
	"time"

	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
)

// The state words of the page. They are a contract: words are only ever added.
const (
	StateActive           = "active"
	StateBlockedElsewhere = "blocked_elsewhere"
	StateEnding           = "ending"
	StateEnded            = "ended"
	StateEndedTimeUnknown = "ended_time_unknown"
	StateReturning        = "returning"
	StateReturned         = "returned"
	StateNeedsAPerson     = "needs_a_person"
	StateSeveralObjects   = "several_objects"
	StateUnknown          = "unknown"
)

var stateTexts = map[string]string{
	StateActive:           "Active",
	StateBlockedElsewhere: "This account is switched off at the identity provider. It cannot be brought back from here; enable it there.",
	StateEnding:           "Access is ending",
	StateEnded:            "Deactivated; the time for open sessions has passed",
	StateEndedTimeUnknown: "Removed what could be looked for; when access ends is not known",
	StateReturning:        "The account is being enabled again",
	StateReturned:         "The account is enabled again",
	StateNeedsAPerson:     "Somebody has to do something",
	StateSeveralObjects:   "More than one record exists for this person",
	StateUnknown:          "Cannot be read right now",
}

// States are the state words, for the OpenAPI document's test.
func States() []string { return slices.Sorted(maps.Keys(stateTexts)) }

// Codes of a change that the service adds to the controller's reasons.
const (
	CodeSessionsRunningOut = "SessionsRunningOut"
	CodeSessionsNotEnded   = "SessionsNotEnded"
	// The account of a finished end of access can sign in: somebody enabled it at the identity provider.
	CodeAccountEnabledElsewhere = "AccountEnabledElsewhere"
	CodeRecordElsewhere         = "RecordElsewhere"
	CodeRecordOfAnotherAccount  = "RecordOfAnotherAccount"
	CodeRecordWithoutAccount    = "RecordWithoutAccount"
	CodeRecordBeingDeleted      = "RecordBeingDeleted"
	CodeWorking                 = string(userlifecyclev1alpha1.ReasonWorking)
)

var codeTexts = map[string]string{
	CodeWorking:                         "Removing access",
	CodeSessionsRunningOut:              "Access removed; open sessions run out",
	CodeSessionsNotEnded:                "Nobody was signed out",
	CodeAccountEnabledElsewhere:         "The account was enabled at the identity provider: the person can sign in",
	CodeRecordElsewhere:                 "The record is about another directory and is left as it is",
	CodeRecordOfAnotherAccount:          "The record is about an earlier account with this name",
	CodeRecordWithoutAccount:            "There was no account when the record was made; it has to be deleted on the cluster first",
	CodeRecordBeingDeleted:              "The record is being removed; try again in a moment",
	"SharedBindings":                    "These grants name others too; take the person out",
	"MarkMissing":                       "A personal area could not be marked; grants would come back",
	"MembershipUndecided":               "A membership is not yet known to be theirs",
	"Limited":                           "This installation does not remove everything",
	"NameHeldByAnother":                 notCertain,
	"OwnerUnknown":                      notCertain,
	"AccountChanged":                    notCertain,
	"NameNotMapped":                     notCertain,
	"UserNotFound":                      "The account does not exist any more",
	"IdentityNotChecked":                "The sign-in service gave no answer",
	"IdentityProviderAddressNotAllowed": "The end of access is not being carried out",
	"WaitingForDependents":              "A grant waits for what it owns",
	"NotSynced":                         "The record cannot be worked on",
	"NoDisableRecord":                   "Left as it is: enable it at the identity provider by hand",
	"Enabled":                           "The account is enabled again",
}

// The sentence of CodeRecordBeingDeleted when the object stays.
const notRemoved = "The record is being removed, but does not go away; an administrator of the platform has to look at it"

const notCertain = "Not certain which account or name is theirs; nothing is reported done"

// personReasons are the reasons that do not pass by themselves.
var personReasons = []string{"SharedBindings", "Limited", "NameHeldByAnother", "OwnerUnknown", "AccountChanged", "NameNotMapped", "UserNotFound", "IdentityProviderAddressNotAllowed"}

const (
	workingTooLong = time.Hour
	waitingTooLong = 10 * time.Minute
)

// An Account is what was read about the person's account in this request.
type Account int

const (
	AccountUnknown Account = iota
	AccountEnabled
	AccountDisabled
	AccountGone
)

// A Change is what is still happening, or has to be done. A time that is not known is nil.
type Change struct {
	Action             string     `json:"action"`
	Running            bool       `json:"running"`
	NeedsPerson        bool       `json:"needsPerson"`
	AskedAt            *time.Time `json:"askedAt,omitempty"`
	RightsGoneEarliest *time.Time `json:"rightsGoneEarliest,omitempty"`
	RightsGoneAt       *time.Time `json:"rightsGoneAt,omitempty"`
	EndsAtLatest       *time.Time `json:"endsAtLatest,omitempty"`
	Code               string     `json:"code"`
	Text               string     `json:"text"`
	// Left and LeftTotal: the grants that are still there, as the controller counted them.
	Left      []userlifecyclev1alpha1.Left `json:"left,omitempty"`
	LeftTotal *int                         `json:"leftTotal,omitempty"`
}

// A View is the state of a person, ready to be shown.
type View struct {
	State  string  `json:"state"`
	Text   string  `json:"stateText"`
	Change *Change `json:"change,omitempty"`
}

func view(state string, c *Change) View {
	if c != nil {
		c.Text = codeTexts[c.Code]
		if c.Text == "" {
			c.Text = c.Code
		}
	}
	return View{State: state, Text: stateTexts[state], Change: c}
}

// The actions of a change.
const (
	ActionDeactivate = "deactivate"
	ActionReactivate = "reactivate"
	// ActionRequestDeletion ends access and asks for the deletion of the account; ActionWithdrawDeletion takes the second back.
	ActionRequestDeletion  = "request-deletion"
	ActionWithdrawDeletion = "withdraw-deletion"
)

// StateOf says what state a person is in: m is what the records say of them (Of), recordsRead whether the records could be
// read at all, account what the provider said in this request. "active" is only ever said of an account read as enabled.
func StateOf(m Match, recordsRead bool, account Account, now time.Time) View {
	switch {
	case !recordsRead:
		return view(StateUnknown, nil)
	case m.Refusal == RefusalSeveralObjects:
		return view(StateSeveralObjects, nil)
	case len(m.Records) == 0:
		switch account {
		case AccountEnabled:
			return view(StateActive, nil)
		case AccountDisabled:
			return view(StateBlockedElsewhere, nil)
		}
		return view(StateUnknown, nil)
	}
	r := m.Records[0]
	switch m.Refusal {
	case RefusalRecordElsewhere:
		return stuck(r, CodeRecordElsewhere)
	case RefusalRecordOtherAccount:
		return stuck(r, CodeRecordOfAnotherAccount)
	case RefusalRecordNoAccount:
		return stuck(r, CodeRecordWithoutAccount)
	}
	var v View
	if r.State == userlifecyclev1alpha1.StateDeactivated {
		v = ending(r, account, now)
	} else {
		v = active(r, account)
	}
	if r.Deleting && v.Change != nil && (v.State == StateEnding || v.State == StateReturning || v.Change.Code == CodeWorking) {
		v = removing(r, v, now)
	}
	if account == AccountUnknown {
		// What the record says of the change is still true; what the person's state is now is not known.
		return view(StateUnknown, v.Change)
	}
	return v
}

// removing is a change of a record that is being deleted: the controller lets it go at its next pass, so it is worth a
// person's time only when it is still there long after.
func removing(r Record, v View, now time.Time) View {
	c := &Change{Action: v.Change.Action, Running: true, Code: CodeRecordBeingDeleted}
	state := StateReturning
	if r.State == userlifecyclev1alpha1.StateDeactivated {
		state = StateEnding
	}
	if now.Sub(r.DeletedAt) <= waitingTooLong {
		return view(state, c)
	}
	c.Running, c.NeedsPerson = false, true
	out := view(StateNeedsAPerson, c)
	out.Change.Text = notRemoved
	return out
}

// stuck is a record with which nothing happens until somebody does something.
func stuck(r Record, code string) View {
	action := ActionReactivate
	if r.State == userlifecyclev1alpha1.StateDeactivated {
		action = ActionDeactivate
	}
	return view(StateNeedsAPerson, &Change{Action: action, NeedsPerson: true, Code: code})
}

func condition(r Record, t commonv1.ConditionType) (commonv1.Condition, bool) {
	for _, c := range r.Status.Conditions {
		if c.Type == t {
			return c, true
		}
	}
	return commonv1.Condition{}, false
}

func ptr(t *metav1.Time) *time.Time {
	if t == nil || t.IsZero() {
		return nil
	}
	u := t.Time.UTC()
	return &u
}

// The status may still be about an earlier spec: right after a change the controller has not written yet, and it can miss
// a change and back altogether. Only what can be tied to the object as it is now is read.
func ending(r Record, account Account, now time.Time) View {
	c := &Change{Action: ActionDeactivate, Code: CodeWorking}
	gone, has := condition(r, userlifecyclev1alpha1.TypeGrantsRemoved)
	// current: the controller computed GrantsRemoved for this generation, so the pass that wrote the status saw this spec.
	current := has && r.Status.GrantsRemovedObservedGeneration == r.Generation
	if !current {
		gone, has = commonv1.Condition{}, false
	}
	// deprovisioned: the end of access is off and the controller says it has finished, after the last write of the state.
	_, stored := condition(r, userlifecyclev1alpha1.TypeGrantsRemoved)
	deprovisioned := !stored && r.Status.Phase == userlifecyclev1alpha1.PhaseDeprovisioned && sinceChanged(r, r.Status.DeprovisionedAt)
	if current {
		c.AskedAt, c.EndsAtLatest = ptr(r.Status.DeactivatedAt), ptr(r.Status.AccessEndsBy)
		c.Left, c.LeftTotal = r.Status.Left, r.Status.LeftTotal
	}
	if c.AskedAt == nil && !r.ChangedAt.IsZero() {
		at := r.ChangedAt.UTC()
		c.AskedAt = &at
	}
	done := current && gone.Status == metav1.ConditionTrue
	switch {
	case done:
		c.RightsGoneAt = ptr(&gone.LastTransitionTime)
	case current && r.Status.GrantsRemovedNotBefore != nil && r.Status.GrantsRemovedNotBefore.After(now):
		c.RightsGoneEarliest = ptr(r.Status.GrantsRemovedNotBefore)
	}

	// What needs a person comes first: it is true whatever else is.
	person := ""
	if has && !done && slices.Contains(personReasons, string(gone.Reason)) {
		person = string(gone.Reason)
	}
	if has && !done && person == "" && gone.Status == metav1.ConditionFalse && gone.Reason != "" &&
		!gone.LastTransitionTime.IsZero() && now.Sub(gone.LastTransitionTime.Time) > workingTooLong {
		person = string(gone.Reason)
	}
	// Ready and Synced carry no generation. One counts with a status of this generation, when it changed after the state
	// was last written, or once a pass had long enough. When nothing says when that write was, the newest condition says
	// how long the object has at least been as it is; with no condition at all nobody has ever worked on it.
	since := r.ChangedAt
	if since.IsZero() {
		for _, cd := range r.Status.Conditions {
			if cd.LastTransitionTime.Time.After(since) {
				since = cd.LastTransitionTime.Time
			}
		}
	}
	// A request for the deletion, or its withdrawal, is a new generation of a state that may be old: the controller needs its time for it.
	if r.DeletionWrittenAt.After(since) {
		since = r.DeletionWrittenAt
	}
	overdue := since.IsZero() || now.Sub(since) > workingTooLong
	mine := func(cd commonv1.Condition) bool {
		return current || overdue || sinceChanged(r, &cd.LastTransitionTime)
	}
	if ready, ok := condition(r, commonv1.TypeReady); ok && ready.Status == metav1.ConditionFalse && mine(ready) {
		switch {
		case slices.Contains(personReasons, string(ready.Reason)):
			person = string(ready.Reason)
		case ready.Reason == "WaitingForDependents" && now.Sub(ready.LastTransitionTime.Time) > waitingTooLong:
			person = string(ready.Reason)
		}
	}
	if synced, ok := condition(r, commonv1.ConditionType("Synced")); ok && synced.Status == metav1.ConditionFalse && mine(synced) {
		person = "NotSynced"
	}
	if (current || deprovisioned) && r.Status.SessionsRevocation == userlifecyclev1alpha1.SessionsRevocationSkipped {
		person = CodeSessionsNotEnded
	}
	// No status of this generation long after the write: nobody is working on it.
	if person == "" && !current && !deprovisioned && overdue {
		person = CodeWorking
	}
	if (done || deprovisioned) && account == AccountEnabled {
		person = CodeAccountEnabledElsewhere
	}
	if person != "" {
		c.Code, c.Running, c.NeedsPerson = person, false, true
		return view(StateNeedsAPerson, c)
	}

	switch {
	case done && c.EndsAtLatest != nil && c.EndsAtLatest.After(now):
		c.Code, c.Running = CodeSessionsRunningOut, true
		return view(StateEnding, c)
	case done && c.EndsAtLatest != nil:
		return view(StateEnded, nil)
	case done, deprovisioned:
		return view(StateEndedTimeUnknown, nil)
	}
	c.Running = true
	if has && gone.Reason != "" && gone.Status != metav1.ConditionTrue {
		c.Code = string(gone.Reason)
	}
	return view(StateEnding, c)
}

// sinceChanged: the object says when the state was last written, and the time is not before it.
func sinceChanged(r Record, t *metav1.Time) bool {
	return t != nil && !t.IsZero() && !r.ChangedAt.IsZero() && !t.Time.Before(r.ChangedAt.Truncate(time.Second))
}

func active(r Record, account Account) View {
	if account == AccountGone {
		return view(StateNeedsAPerson, &Change{Action: ActionReactivate, NeedsPerson: true, Code: string(userlifecyclev1alpha1.ReasonAccountNotFound)})
	}
	if r.Status.Phase != "" && r.Status.Phase != userlifecyclev1alpha1.PhaseActive {
		c := &Change{Action: ActionReactivate, Running: true, Code: CodeWorking}
		if !r.ChangedAt.IsZero() {
			at := r.ChangedAt.UTC()
			c.AskedAt = &at
		}
		return view(StateReturning, c)
	}
	enabled, has := condition(r, userlifecyclev1alpha1.TypeAccountEnabled)
	switch {
	case account == AccountDisabled && has && enabled.Reason == userlifecyclev1alpha1.ReasonNoDisableRecord:
		return view(StateBlockedElsewhere, &Change{Action: ActionReactivate, NeedsPerson: true, Code: string(enabled.Reason)})
	case account == AccountDisabled && r.Status.AccountDisabledAt != nil:
		// This record disabled it and has not enabled it yet.
		return view(StateReturning, &Change{Action: ActionReactivate, Running: true, Code: CodeWorking})
	case account == AccountDisabled:
		return view(StateBlockedElsewhere, nil)
	case has && enabled.Status == metav1.ConditionTrue:
		return view(StateReturned, nil)
	}
	return view(StateActive, nil)
}
