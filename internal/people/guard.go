package people

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/krateo-platformops/plumbing/usernames"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/authn"
	"github.com/krateo-platformops/identity-lifecycle/internal/people/provider"
	"github.com/krateo-platformops/identity-lifecycle/internal/people/record"
)

// sameNameCap bounds the lookups for administrators whose names have the same platform form as the caller's.
const sameNameCap = 5

// An Authn says which usernames an identity has on the platform.
type Authn interface {
	Lookup(ctx context.Context, who authn.Claimant) (authn.Lookup, error)
}

// A Guard is the only way from a request to a record. What it cannot check, it refuses.
//
// The token, the Origin, the question to RBAC, the second factor and the per-person limit come before it.
type Guard struct {
	Config   Config
	Provider provider.Provider
	Records  record.Store
	Authn    Authn
	Turn     *Turn
}

// A Request is a change somebody asks for, with what they saw when they asked.
type Request struct {
	Action string // one of the actions of package record
	// Caller is the username of the token, exactly as it has it.
	Caller string
	// ID is the account at the provider, Username its name there.
	ID, Username string
	// UID and Generation of the record that was shown; empty and 0 when there was none.
	UID        string
	Generation int64
}

// A Subject is the person a change is about, as far as it is known, for the audit trail.
type Subject struct {
	// ID is the provider's, as it is: it can contain a name. accountIDOf says what of it a record may carry.
	ID string
	// PlatformName is a name authn answered, never a computed one; empty when there is none.
	PlatformName string
	// Record is the name of the object that is written; empty before that is known.
	Record string
	// New: the object does not exist yet, the change creates it.
	New bool
	// RecordUID is the uid of the object, empty while it is not known. Generation is the one this change produced, from the
	// answer of the write: 0 until there is one, never the generation that was read before.
	RecordUID  string
	Generation int64
}

// An Outcome of a request. Subject is filled as far as the request came, also when it was refused.
type Outcome struct {
	Subject Subject
	// Written is false when the person already was as asked, and nothing was written.
	Written bool
}

// Change carries out a request, one at a time in the whole installation. intent is called right before the write: when it
// fails, nothing is written and its error is returned. Every other error is a *Refusal.
func (g *Guard) Change(ctx context.Context, req Request, intent func(context.Context, Subject) error) (Outcome, error) {
	var out Outcome
	if !slices.Contains(append([]string{record.ActionDeactivate, record.ActionReactivate}, deletionActions...), req.Action) {
		return out, fmt.Errorf("unknown action %q", req.Action)
	}
	err := g.Turn.Do(ctx, func(t Held) error { return g.change(ctx, t, req, intent, &out) })
	if errors.Is(err, ErrNoTurn) {
		err = unknown(unknownTurn, err)
	}
	return out, err
}

func (g *Guard) claimant(issuer, id string) authn.Claimant {
	return authn.Claimant{Strategy: "oidc", Issuer: issuer, Subject: id}
}

// caller finds the account of the person who asks among the direct members, and makes sure they may still ask.
func (g *Guard) caller(ctx context.Context, name, issuer string, admins []provider.Account, records []record.Record) (provider.Account, error) {
	var named []provider.Account
	for _, a := range admins {
		if name != "" && usernames.Normalize(a.Username) == name {
			named = append(named, a)
		}
	}
	if len(named) == 0 {
		return provider.Account{}, refuse(CodeNotAdministrator)
	}
	if len(named) > sameNameCap {
		return provider.Account{}, unknown(unknownWhose, errors.New("too many administrators with the caller's platform form"))
	}
	var confirmed []provider.Account
	for _, a := range named {
		l, err := g.Authn.Lookup(ctx, g.claimant(issuer, a.ID))
		if err != nil {
			return provider.Account{}, unread(unknownWhose, err)
		}
		if l.Has(name) {
			confirmed = append(confirmed, a)
		}
	}
	if len(confirmed) != 1 {
		return provider.Account{}, unknown(unknownWhose, fmt.Errorf("%d administrators are confirmed as the caller", len(confirmed)))
	}
	if !confirmed[0].Enabled || beingEnded(records, confirmed[0]) {
		return provider.Account{}, refuseFor(CodeNotAdministrator, errors.New("the caller's account is disabled or its access is being ended"))
	}
	return confirmed[0], nil
}

// deletionActions are the actions on the deletion of an account.
var deletionActions = []string{record.ActionRequestDeletion, record.ActionWithdrawDeletion}

// Rule says why this action is not offered for a person, from the records alone: "" when it is, done when
// the person already is as asked. The page and the change use the same rule.
func Rule(action string, m record.Match) (refusal string, done bool) {
	if m.Refusal != "" {
		return m.Refusal, false
	}
	r, has := m.Own()
	switch action {
	case record.ActionRequestDeletion:
		switch {
		case !has:
			return "", false
		case !r.HasProvider:
			return CodeRecordIncomplete, false
		case r.DeletionRequested && r.State == userlifecyclev1alpha1.StateDeactivated:
			return "", true
		case r.DeletionRecorded():
			return CodeDeletionRecorded, false
		}
		return "", false
	case record.ActionWithdrawDeletion:
		switch {
		case !has || !r.DeletionRequested:
			return "", true
		case r.DeletionRecorded():
			return CodeDeletionRecorded, false
		}
		return "", false
	}
	want := userlifecyclev1alpha1.StateDeactivated
	if action == record.ActionReactivate {
		want = userlifecyclev1alpha1.StateActive
	}
	switch {
	case !has && action == record.ActionReactivate:
		return CodeNothingToBring, false
	case !has:
		return "", false
	case action == record.ActionDeactivate && !r.HasProvider:
		return CodeRecordIncomplete, false
	case r.State == want:
		return "", true
	// What is recorded is carried out, whoever or whatever started it. Nobody comes back with a request open either: it would be
	// carried out the next time their access ends.
	case action == record.ActionReactivate && r.DeletionRecorded():
		return CodeDeletionRecorded, false
	case action == record.ActionReactivate && r.DeletionRequested:
		return CodeDeletionRequested, false
	}
	// A change that is under way keeps nobody from being ended or brought back. Ending access is the safe direction and waits
	// for nothing; a removal that is running when somebody is brought back finishes, and what it removes stays removed. A
	// record that is being removed is not written: that is m.Refusal above.
	return "", false
}

// endsAccess: the action takes somebody's access away, so an administrator must remain.
func endsAccess(action string) bool {
	return action == record.ActionDeactivate || action == record.ActionRequestDeletion
}

// deletable says why the controller would never delete this account, "" when nothing is known against it. What can change by
// itself is not asked here: the person's record shows it (record.DeletionOf).
func deletable(ctx context.Context, p provider.Provider, a provider.Account, m record.Match) *Refusal {
	if r, _ := m.Own(); !a.Enabled && r.Status.AccountDisabledAt == nil {
		return refuse(CodeDisabledElsewhere)
	}
	linked, err := p.Linked(ctx, a)
	switch {
	case err != nil:
		return unread(unknownLinks, err)
	case linked:
		return refuse(CodeAccountLinked)
	}
	return nil
}

func (g *Guard) change(ctx context.Context, held Held, req Request, intent func(context.Context, Subject) error, out *Outcome) error {
	admins, err := readAdministrators(ctx, g.Provider, g.Config)
	if err != nil {
		return unread(unknownCount, err)
	}
	records, err := g.Records.List(ctx)
	if err != nil {
		return unknown(unknownRecords, err)
	}
	issuer, err := g.Provider.Issuer(ctx)
	if err != nil {
		return down(err)
	}
	// Who asks comes first: somebody who may not ask learns nothing about the person.
	caller, err := g.caller(ctx, req.Caller, issuer, admins, records)
	if err != nil {
		return err
	}

	target, err := g.Provider.Account(ctx, req.ID)
	if errors.Is(err, provider.ErrNotFound) {
		// A record about nobody, or about another account (Held), says nothing of an account that was there.
		if m := record.Of(records, req.Username, req.ID); len(m.Records) > 0 && m.Refusal != record.RefusalRecordNoAccount {
			out.Subject.ID = accountIDOf(req.ID)
			return refuse(CodeAccountGone)
		}
		return refuse(CodePersonNotFound)
	}
	if err != nil {
		return down(err)
	}
	out.Subject.ID = target.ID
	if !strings.EqualFold(target.Username, req.Username) {
		return refuse("changed_meanwhile")
	}

	// Asked before the other rules, so that their refusals carry the platform's name too; an unclear answer is refused
	// after them.
	l, lerr := g.Authn.Lookup(ctx, g.claimant(issuer, target.ID))
	whose := authn.Judge(l, lerr, req.Caller, target.Username)
	out.Subject.PlatformName = whose.Name
	if target.ID == caller.ID || whose.Ownership == authn.Own {
		return refuse(CodeOwnAccess)
	}
	protected, err := ReadProtected(ctx, g.Provider, g.Config)
	if err != nil {
		return unread(unknownProtected, err)
	}
	switch protected.Kind(target) {
	case KindServiceAccount:
		return refuse(CodeNotAPerson)
	case KindProtected:
		return refuse(CodeAccountProtected)
	}
	if whose.Ownership != authn.Other {
		return unread(unknownWhose, lerr)
	}

	m := record.Of(records, target.Username, target.ID)
	r, has := m.Own()
	if has {
		out.Subject.Record, out.Subject.RecordUID = r.Name, r.UID
	}
	// What was shown must still be what is there.
	if m.Refusal == "" && ((has && (r.UID != req.UID || r.Generation != req.Generation)) || (!has && req.UID != "")) {
		return refuse("changed_meanwhile")
	}
	code, done := Rule(req.Action, m)
	if code != "" {
		return refuse(code)
	}
	if done {
		return nil
	}
	if req.Action == record.ActionRequestDeletion {
		if r := deletable(ctx, g.Provider, target, m); r != nil {
			return r
		}
	}
	if endsAccess(req.Action) {
		enough, err := enoughRemain(ctx, g.Provider, g.Config, protected, records, admins, target.ID)
		if err != nil {
			return unread(unknownCount, err)
		}
		if !enough {
			return refuse(CodeLastAdministrator)
		}
	}
	if !has {
		out.Subject.Record, out.Subject.New = record.Name(target.Username), true
	}
	if err := intent(ctx, out.Subject); err != nil {
		return err
	}
	// The reads and the intent took time: write only while the turn is certainly still ours, and no longer than that.
	wctx, cancel, err := held.ForWrite(ctx)
	if err != nil {
		return unknown(unknownTurn, err)
	}
	defer cancel()
	var written record.Record
	switch {
	case req.Action == record.ActionRequestDeletion:
		there := &r
		if !has {
			there = nil
		}
		written, err = g.Records.RequestDeletion(wctx, target.Username, there, req.Caller)
	case req.Action == record.ActionWithdrawDeletion:
		written, err = g.Records.WithdrawDeletion(wctx, r, req.Caller)
	case !has:
		written, err = g.Records.Create(wctx, target.Username, req.Caller)
	case req.Action == record.ActionDeactivate:
		written, err = g.Records.SetState(wctx, r, userlifecyclev1alpha1.StateDeactivated, req.Caller)
	default:
		written, err = g.Records.SetState(wctx, r, userlifecyclev1alpha1.StateActive, req.Caller)
	}
	switch {
	case err == nil:
		out.Written = true
		out.Subject.RecordUID, out.Subject.Generation = written.UID, written.Generation
		return nil
	case errors.Is(err, record.ErrDeletionRequested): // before the two below, which it wraps
		return refuseFor(CodeDeletionRequested, err)
	case errors.Is(err, record.ErrChanged):
		return refuse("changed_meanwhile")
	case errors.Is(err, record.ErrSeveral):
		return refuse("several_objects")
	case errors.Is(err, record.ErrRefused):
		return refuseFor(CodeWriteRefused, err)
	}
	return refuseFor(CodeOutcomeUnknown, err)
}
