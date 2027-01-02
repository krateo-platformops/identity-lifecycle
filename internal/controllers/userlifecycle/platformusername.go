package userlifecycle

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/plumbing/kubeutil/errortext"
	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	"github.com/krateo-platformops/plumbing/usernames"
	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	"github.com/krateo-platformops/provider-runtime/pkg/reconciler"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	accountinvitationv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accountinvitation/v1alpha1"
	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/authn"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/krateo-platformops/identity-lifecycle/internal/declared"
)

// The person's usernames at authn (userLifecycle.platformUsername). Off by default.
//
// block: when the access of a person ends, every username that is provably theirs is blocked at authn, and GrantsRemoved is not True
// before. The block does not wait for an account that cannot be disabled. A blocked username is asked for again now and then (blockTurns).
// A username is stored in status.usernameBlock BEFORE authn is asked, so that a pass that dies in between leaves no block that
// nobody lifts; before a block is lifted it is stored as Unblocking, so that the status never claims a block that is gone. A username that was blocked
// at authn before this lifecycle blocked it is not lifted on the way back: the status names it.
//
// retire: once the account is deleted, authn keeps only the name, and nobody gets it. Then the objects of this repository that are about
// the account are deleted, and the UserLifecycle last. While an account with the same id exists again nothing of this goes on.
//
// Whose a username is: one that authn names for the identity (issuer and account id), and the account's own username in the form authn
// gives it, while nobody has signed in with it and no other account of the provider has it. The identity goes with every call, so authn
// refuses a username that somebody else took meanwhile. What cannot be told is said and left alone.

// A usernameKeeper is the part of authn that blocks and retires usernames (authn.Client).
type usernameKeeper interface {
	Lookup(ctx context.Context, who authn.Claimant) (authn.Lookup, error)
	Block(ctx context.Context, username string, who authn.Claimant, cause *authn.Cause) authn.NameResult
	Unblock(ctx context.Context, username string, who authn.Claimant, cause *authn.Cause) authn.NameResult
	Retire(ctx context.Context, username string, who authn.Claimant, cause *authn.Cause) authn.NameResult
	Address() string
}

const (
	// usernameCallsWithin bounds what the calls for one person take in a pass: the sign-out and the deletions come after them.
	usernameCallsWithin = 20 * time.Second

	// notEndedRetry is when authn is asked again when it says that something is still valid and not until when.
	notEndedRetry = 5 * time.Minute

	// maxBlockedUsernames is the limit of status.usernameBlock.names (the CRD says the same).
	maxBlockedUsernames = 64

	auditActionBlockUsername    = audit.ActionAuthnSessionEnd
	auditActionUnblockUsername  = audit.ActionAuthnSessionUnblock
	auditActionRemoveRequest    = auditing.ActionAccessRequestRetentionDelete
	auditActionRemoveInvitation = auditing.ActionInvitationRetentionDelete
	auditActionRemoveLifecycle  = auditing.ActionUserLifecycleRetentionDelete

	reasonUsernamesBlocked     plumbingevent.Reason = "UsernamesBlocked"
	reasonUsernameBlockedAgain plumbingevent.Reason = "UsernameBlockedAgain"
	reasonUsernamesUnblocked   plumbingevent.Reason = "UsernamesUnblocked"
	reasonUsernamesLeftBlocked plumbingevent.Reason = "UsernamesLeftBlocked"
	reasonUsernamesRetired     plumbingevent.Reason = "UsernamesRetired"
	reasonUsernameIsRetired    plumbingevent.Reason = "UsernameRetiredAtAuthn"
	reasonAccountObjectGone    plumbingevent.Reason = "AccountObjectDeleted"

	actionKeepUsername plumbingevent.Action = "KeepUsername"
)

var (
	errNoKeeper error = errortext.New("no authn is configured that blocks usernames")
	errNoIssuer error = errortext.New("the issuer of the identity provider's tokens could not be read")
)

func (e *external) keeper() (usernameKeeper, bool) {
	k, ok := e.names.(usernameKeeper)
	return k, ok
}

func (e *external) blockOn() bool  { return e.ul != nil && e.ul.PlatformUsername.Block }
func (e *external) retireOn() bool { return e.ul != nil && e.ul.PlatformUsername.Retire }

func authnCause(cr *userlifecyclev1alpha1.UserLifecycle) *authn.Cause {
	c := causeOf(cr)
	return &authn.Cause{Group: c.Group, Version: c.Version, Resource: c.Resource, Name: c.Name, UID: c.UID, Generation: c.Generation}
}

// --- which usernames --------------------------------------------------------

// claimantOf is the identity of the account: as it was stored with the block, else with the issuer the provider names now.
func (e *external) claimantOf(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle) (authn.Claimant, error) {
	who := authn.Claimant{Strategy: "oidc", Subject: cr.Status.AccountID}
	if b := cr.Status.UsernameBlock; b != nil && b.AccountID == who.Subject && b.Issuer != "" {
		who.Issuer = b.Issuer
		return who, nil
	}
	acc, err := e.gw.Account(ctx, cr.Spec.Username)
	if err != nil {
		return who, errortext.With(err, "cannot read the issuer at the identity provider")
	}
	if acc.Issuer == "" {
		return who, errNoIssuer
	}
	who.Issuer = acc.Issuer
	return who, nil
}

// ownUsernames are the usernames of one account at authn.
type ownUsernames struct {
	names   []string
	said    []string          // usernames that are not this person's, and why
	unclear []string          // the person's own usernames of which authn cannot say whose they are: nothing is complete with one
	earlier map[string]string // usernames that authn holds for an earlier account (status.earlierAccounts), with its id
}

// usernamesOf finds the usernames that are provably the account's. An error is no answer, never "none".
func (e *external) usernamesOf(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle, k usernameKeeper, who authn.Claimant) (ownUsernames, error) {
	var own ownUsernames
	l, err := k.Lookup(ctx, who)
	if err != nil {
		return own, errortext.With(err, "authn did not say which usernames the person has")
	}
	for _, n := range l.Names {
		own.names = append(own.names, n.Username)
	}
	for _, a := range cr.Status.EarlierAccounts {
		was, err := k.Lookup(ctx, authn.Claimant{Strategy: who.Strategy, Issuer: who.Issuer, Subject: a.AccountID})
		if err != nil {
			return own, errortext.With(err, "authn did not say which usernames an earlier account of the person has")
		}
		for _, n := range was.Names {
			if own.earlier == nil {
				own.earlier = map[string]string{}
			}
			own.earlier[n.Username] = a.AccountID
		}
	}
	if !l.Complete {
		own.said = append(own.said, "authn has sign-ins that do not say whose they are")
	}
	spelled := []string{cr.Spec.Username}
	acc, err := e.account(cr).Account(ctx, cr.Spec.Username)
	if err != nil {
		return own, errortext.With(err, "cannot read the account at the identity provider")
	}
	if acc.Found && acc.ID == who.Subject && acc.Username != "" && acc.Username != cr.Spec.Username {
		spelled = append(spelled, acc.Username)
	}
	for _, name := range spelled {
		v, err := e.askAuthn(withoutLimit(askedAnew(ctx)), cr, name, &who)
		if err != nil {
			return own, errortext.With(err, "authn did not say who holds a username of the person")
		}
		if short := usernames.Normalize(name); v.Reason == authn.ReasonInvalid || v.Reason == authn.ReasonNameHeldLegacy {
			// Not a username authn gives as it is spelled: the one it makes of it is the person's.
			if short == "" {
				continue
			}
			if short != name {
				name = short
				if v, err = e.askAuthn(withoutLimit(askedAnew(ctx)), cr, name, &who); err != nil {
					return own, errortext.With(err, "authn did not say who holds a username of the person")
				}
			}
		}
		switch holderOf(v) {
		case holderPerson:
			own.names = append(own.names, name)
		case holderRetired:
			own.said = append(own.said, fmt.Sprintf("%q is retired already", name))
		case holderUnclear:
			own.unclear = append(own.unclear, name)
		case holderAnother:
			if hasBlock(cr.Status.UsernameBlock, name) || own.earlier[name] != "" {
				continue // noted already: authn says this of any blocked username that nobody has signed in with (see blockedHere)
			}
			own.said = append(own.said, fmt.Sprintf("%q is another identity's", name))
		case holderNobody:
			if v.Reason == authn.ReasonInvalid {
				continue
			}
			other, err := e.gw.Account(ctx, name)
			switch {
			case err != nil:
				return own, errortext.With(err, "cannot read the account at the identity provider")
			case other.Found && other.ID != who.Subject:
				own.said = append(own.said, fmt.Sprintf("%q is the username of another account", name))
			case l.HasUnassigned(name):
				own.unclear = append(own.unclear, name)
			case e.gone || (deletionFinished(cr) && foundGone(cr)):
				own.said = append(own.said, fmt.Sprintf("nobody has signed in as %q, and the account is gone: it is left alone", name))
			default:
				own.names = append(own.names, name)
			}
		default:
			own.said = append(own.said, fmt.Sprintf("%q is not this person's (%s)", name, v.Reason))
		}
	}
	own.names, own.unclear = unionOfNames(own.names), unionOfNames(own.unclear)
	return own, nil
}

// noteBlocks adds the usernames that are not noted yet, as not confirmed, and returns the ones that do not fit. One that is noted for an
// earlier account and is this account's by now gets this account's identity, and is asked for again.
func noteBlocks(b *userlifecyclev1alpha1.UsernameBlockStatus, own ownUsernames) (over []string) {
	note := func(n userlifecyclev1alpha1.BlockedUsername) {
		if len(b.Names) >= maxBlockedUsernames || len(n.Username) > maxNotedUsernameLength {
			over = append(over, n.Username)
			return
		}
		b.Names = append(b.Names, n)
	}
	for _, name := range own.names {
		i := slices.IndexFunc(b.Names, func(n userlifecyclev1alpha1.BlockedUsername) bool { return n.Username == name })
		if i < 0 {
			note(userlifecyclev1alpha1.BlockedUsername{Username: name, State: userlifecyclev1alpha1.UsernameBlocking})
			continue
		}
		if n := &b.Names[i]; n.AccountID != "" && n.State != userlifecyclev1alpha1.UsernameRetired {
			n.AccountID, n.Issuer, n.State = "", "", userlifecyclev1alpha1.UsernameUnblocking // a block that is there is this lifecycle's
			if n.BlockedBefore {
				n.State = userlifecyclev1alpha1.UsernameBlocking
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(own.earlier)) {
		if id := own.earlier[name]; !hasBlock(b, name) {
			note(userlifecyclev1alpha1.BlockedUsername{Username: name, State: userlifecyclev1alpha1.UsernameBlocking, AccountID: id, Issuer: b.Issuer})
		}
	}
	return over
}

// identityOf is the identity a username is blocked for: the account of the block, or the earlier one that the entry names.
func identityOf(b *userlifecyclev1alpha1.UsernameBlockStatus, name string) authn.Claimant {
	who := authn.Claimant{Strategy: "oidc", Issuer: b.Issuer, Subject: b.AccountID}
	for _, n := range b.Names {
		if n.Username == name && n.AccountID != "" {
			who.Issuer, who.Subject = n.Issuer, n.AccountID
		}
	}
	return who
}

func hasBlock(b *userlifecyclev1alpha1.UsernameBlockStatus, name string) bool {
	return b != nil && slices.ContainsFunc(b.Names, func(n userlifecyclev1alpha1.BlockedUsername) bool { return n.Username == name })
}

// blocksToLift: a block that this lifecycle made, or may have made, is still to be lifted, or what is left is not said yet.
func blocksToLift(b *userlifecyclev1alpha1.UsernameBlockStatus) bool {
	return b != nil && ((b.Reason != userlifecyclev1alpha1.ReasonUsernameBlockedBefore && b.Reason != userlifecyclev1alpha1.ReasonUsernameRetired) ||
		slices.ContainsFunc(b.Names, func(n userlifecyclev1alpha1.BlockedUsername) bool {
			return !n.BlockedBefore && n.State != userlifecyclev1alpha1.UsernameRetired
		}))
}

// blockedHere: authn confirmed the block of the username for this account. A blocked username that nobody has signed in with is answered as
// another identity's; authn compared the account with whoever holds it when it was blocked, so nobody does.
func blockedHere(cr *userlifecyclev1alpha1.UserLifecycle, name string) bool {
	b := cr.Status.UsernameBlock
	return b != nil && b.AccountID != "" && b.AccountID == cr.Status.AccountID &&
		slices.ContainsFunc(b.Names, func(n userlifecyclev1alpha1.BlockedUsername) bool {
			return n.Username == name && n.State == userlifecyclev1alpha1.UsernameBlocked
		})
}

func blockNames(b *userlifecyclev1alpha1.UsernameBlockStatus) []string {
	var out []string
	for _, n := range b.Names {
		out = append(out, n.Username)
	}
	return out
}

// --- block ------------------------------------------------------------------

// blockDue: a username of the Deactivated person may still be open at authn. With no account there is no identity to ask for, and nobody
// who could sign in. The usernames are worked out once more when the window of a sign-in in progress has ended.
func (e *external) blockDue(cr *userlifecyclev1alpha1.UserLifecycle) bool {
	if !e.blockOn() || cr.Spec.IdentityProvider == nil || cr.Status.AccountID == "" || accountNotFound(cr) {
		return false
	}
	b := cr.Status.UsernameBlock
	if b == nil || b.AccountID != cr.Status.AccountID || b.CompletedAt == nil ||
		slices.ContainsFunc(b.Names, func(n userlifecyclev1alpha1.BlockedUsername) bool {
			return n.State != userlifecyclev1alpha1.UsernameBlocked && n.State != userlifecyclev1alpha1.UsernameRetired
		}) {
		return true
	}
	if end, ok := windowEnd(cr); ok && !e.clock().Before(end) && b.CompletedAt.Time.Before(end) {
		return true
	}
	return slices.ContainsFunc(cr.Status.PlatformUsernames, func(n string) bool { return !hasBlock(b, n) })
}

// notBlockedText is what GrantsRemoved says while blockDue.
func notBlockedText(cr *userlifecyclev1alpha1.UserLifecycle) string {
	if b := cr.Status.UsernameBlock; b != nil && b.Message != "" {
		return b.Message
	}
	return "the usernames of the person are not all blocked at authn yet"
}

// blockUsernames blocks every username of the person. Its error never stops the rest of the pass: see Update.
func (e *external) blockUsernames(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle, names personNames) error {
	if names.changed || !e.blockDue(cr) {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, usernameCallsWithin)
	defer cancel()
	ctx, end := e.span(ctx, "userlifecycle.username-block")
	defer end()
	k, ok := e.keeper()
	if !ok {
		return errNoKeeper
	}
	if b := cr.Status.UsernameBlock; b != nil && b.AccountID != cr.Status.AccountID {
		// Left from an earlier account that was Active again: that block is lifted first, with its own identity.
		if err := e.unblockUsernames(ctx, cr); err != nil {
			return err
		}
		cr.Status.UsernameBlock = nil
	}
	who, err := e.claimantOf(ctx, cr)
	if err != nil {
		return err
	}
	b := cr.Status.UsernameBlock
	if b == nil {
		b = &userlifecyclev1alpha1.UsernameBlockStatus{AccountID: who.Subject, Issuer: who.Issuer}
	}
	own, lookErr := e.usernamesOf(ctx, cr, k, who)
	if lookErr != nil {
		own.earlier = names.earlier
		own.names = slices.DeleteFunc(unionOfNames(names.platform, names.confirmed), func(n string) bool { return own.earlier[n] != "" || hasBlock(b, n) }) // what authn confirmed for this account in the same pass is blocked all the same
	}
	over := noteBlocks(b, own)
	cr.Status.UsernameBlock, b.CompletedAt = b, nil
	if err := e.storeUsernames(ctx, cr); err != nil {
		return err // nothing is blocked that is not noted
	}

	var errs []error
	var kept []userlifecyclev1alpha1.BlockedUsername
	full := false
	for _, n := range b.Names {
		if n.State != userlifecyclev1alpha1.UsernameBlocked && n.State != userlifecyclev1alpha1.UsernameRetired {
			res := e.blockOne(ctx, cr, k, n.Username, identityOf(b, n.Username))
			switch res.Outcome {
			case authn.NameDone:
				if n.State == userlifecyclev1alpha1.UsernameBlocking { // Unblocking: the block that may still be there is this lifecycle's
					n.BlockedBefore = res.AlreadyBlocked
				}
				n.State = userlifecyclev1alpha1.UsernameBlocked
				full = full || res.ListFull
			case authn.NameNotTheirs:
				own.said = append(own.said, fmt.Sprintf("%q is not this person's (%s)", n.Username, res.Cause))
				continue
			default:
				errs = append(errs, errortext.With(res.Err, "cannot block a username of the person"))
			}
		}
		kept = append(kept, n)
	}
	b.Names = kept
	if lookErr != nil {
		errs = append(errs, lookErr)
	}
	said := own.said
	if full {
		said = append(said, "authn's list of blocked people is full")
	}
	switch {
	case len(errs) > 0:
		b.Reason, b.Message = userlifecyclev1alpha1.ReasonUsernameNotBlockedYet, clip("not every username of the person is blocked at authn: "+saidErrors(errs))
		return collect(errs)
	case len(own.unclear)+len(over) > 0:
		b.Reason = userlifecyclev1alpha1.ReasonUsernameNamesUnclear
		b.Message = clip(fmt.Sprintf("authn cannot say whose %s is, or there is no room to note it: it is not blocked", quotedFew(append(own.unclear, over...))))
		return nil
	}
	at := metav1.NewTime(e.clock())
	b.CompletedAt, b.Reason, b.Message = &at, "", clip(strings.Join(said, "; "))
	blocked := 0
	for _, n := range kept {
		if n.State == userlifecyclev1alpha1.UsernameBlocked {
			blocked++
		}
	}
	if blocked > 0 {
		e.rec.Event(cr, plumbingevent.Normal(reasonUsernamesBlocked, actionKeepUsername, fmt.Sprintf("blocked %d username(s) of user %q at authn", blocked, cr.Spec.Username)))
	}
	return nil
}

func (e *external) blockOne(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle, k usernameKeeper, name string, who authn.Claimant) authn.NameResult {
	res := k.Block(ctx, name, who, authnCause(cr))
	e.emitUsername(ctx, cr, auditActionBlockUsername, name, k.Address(), res)
	return res
}

// keepBlocked blocks what is not blocked yet, and asks again for what is blocked when its time has come.
func (e *external) keepBlocked(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle, names personNames) error {
	again := e.blockedToRepeat(cr) // not the ones blocked just below
	err := e.blockUsernames(ctx, cr, names)
	if isStale(err) {
		return err
	}
	againErr := e.blockAgain(ctx, cr, again)
	if isStale(againErr) {
		return againErr
	}
	return both(err, againErr)
}

// both is the error of two steps that do not wait for each other.
func both(a, b error) error {
	switch {
	case a == nil:
		return b
	case b == nil:
		return a
	}
	return collect([]error{a, b})
}

const (
	// blockAgainEvery is how often a blocked username is asked for again.
	blockAgainEvery = 6 * time.Hour
	// blockAgainWithin is the time over which the people are spread, from when this process first saw each of them blocked.
	blockAgainWithin = time.Hour
)

// blockTurns are the times at which the blocked usernames of each UserLifecycle are asked for again: once within blockAgainWithin after this
// process first saw them, then every blockAgainEvery. In memory only. A nil *blockTurns never has a turn.
type blockTurns struct {
	mu sync.Mutex
	of map[types.UID]*blockTurn
}

type blockTurn struct {
	at   time.Time
	done map[string]bool // usernames answered in this turn: a repeat after a failure asks for the others only
}

// due are the usernames to ask for now: none before the turn has come, and not the ones answered in it.
func (t *blockTurns) due(uid types.UID, names []string, now time.Time) []string {
	if t == nil || len(names) == 0 {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	turn, ok := t.of[uid]
	if !ok {
		if t.of == nil {
			t.of = map[types.UID]*blockTurn{}
		}
		h := fnv.New32a()
		_, _ = h.Write([]byte(uid))
		turn = &blockTurn{at: now.Add(time.Duration(h.Sum32()%uint32(blockAgainWithin/time.Second)) * time.Second)}
		t.of[uid] = turn
	}
	if now.Before(turn.at) {
		return nil
	}
	left := slices.DeleteFunc(slices.Clone(names), func(n string) bool { return turn.done[n] })
	if len(left) == 0 { // the one that was left is not the person's any more
		t.of[uid] = &blockTurn{at: now.Add(blockAgainEvery)}
	}
	return left
}

// next is when the turn comes, or came.
func (t *blockTurns) next(uid types.UID) (time.Time, bool) {
	if t == nil {
		return time.Time{}, false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	turn, ok := t.of[uid]
	if !ok {
		return time.Time{}, false
	}
	return turn.at, true
}

// answered notes the answer for one username of the turn.
func (t *blockTurns) answered(uid types.UID, name string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if turn, ok := t.of[uid]; ok {
		if turn.done == nil {
			turn.done = map[string]bool{}
		}
		turn.done[name] = true
	}
}

// finished ends the turn.
func (t *blockTurns) finished(uid types.UID, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.of[uid]; ok {
		t.of[uid] = &blockTurn{at: now.Add(blockAgainEvery)}
	}
}

func (t *blockTurns) drop(uid types.UID) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.of, uid)
}

// blockedToRepeat are the blocked usernames of a Deactivated person that are to be asked for again now; none once the account is deleted.
func (e *external) blockedToRepeat(cr *userlifecyclev1alpha1.UserLifecycle) []string {
	b := cr.Status.UsernameBlock
	if !e.blockOn() || cr.Spec.State != userlifecyclev1alpha1.StateDeactivated || cr.Spec.IdentityProvider == nil || b == nil || deletionFinished(cr) {
		return nil
	}
	return e.turns.due(cr.UID, slices.DeleteFunc(blockNames(b), func(n string) bool { return !blockedHere(cr, n) }), e.clock())
}

// blockAgain asks authn again to block usernames that are blocked, which is safe to repeat. Nothing is recorded unless authn says that it did
// not have the block any more. An error changes nothing in the status: it is returned, and asked again at the next pass.
func (e *external) blockAgain(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle, names []string) error {
	if len(names) == 0 {
		return nil
	}
	k, ok := e.keeper()
	if !ok {
		return errNoKeeper
	}
	ctx, cancel := context.WithTimeout(ctx, usernameCallsWithin)
	defer cancel()
	ctx, end := e.span(ctx, "userlifecycle.username-block-again")
	defer end()
	// Stored as it is: when the object changed since it was read (the person is Active again) this fails and nothing is asked.
	if err := e.storeUsernames(ctx, cr); err != nil {
		return err
	}
	var errs []error
	for _, name := range names {
		b := cr.Status.UsernameBlock
		if !blockedHere(cr, name) {
			continue
		}
		res := k.Block(ctx, name, identityOf(b, name), authnCause(cr))
		switch {
		case res.Outcome == authn.NameDone && res.AlreadyBlocked: // or authn does not say it
			e.back.clearFailure(cr.UID, failureKey(auditActionBlockUsername, name))
		case res.Outcome == authn.NameDone:
			e.emitUsername(ctx, cr, auditActionBlockUsername, name, k.Address(), res)
			e.log.Info("authn did not have the block of a username any more, and has it again")
			e.rec.Event(cr, plumbingevent.Warning(reasonUsernameBlockedAgain, actionKeepUsername,
				fmt.Errorf("authn did not have the block of the username %q any more: it is blocked again", name)))
		case res.Outcome == authn.NameNotTheirs:
			e.emitUsername(ctx, cr, auditActionBlockUsername, name, k.Address(), res)
			b.Names = slices.DeleteFunc(b.Names, func(n userlifecyclev1alpha1.BlockedUsername) bool { return n.Username == name })
			b.Message = clip(joinSentences(b.Message, fmt.Sprintf("%q is not this person's (%s)", name, res.Cause)))
			dropDetermined(cr) // whose the names are is asked anew
			e.answers.forget(cr.UID)
		default:
			e.emitUsername(ctx, cr, auditActionBlockUsername, name, k.Address(), res)
			errs = append(errs, errortext.With(res.Err, "cannot block a username of the person again"))
			continue
		}
		e.turns.answered(cr.UID, name)
	}
	if len(errs) > 0 {
		return collect(errs)
	}
	e.turns.finished(cr.UID, e.clock())
	return nil
}

// unblockUsernames lifts the blocks this lifecycle made, each on its own: one that cannot be lifted stays noted and is tried again.
func (e *external) unblockUsernames(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle) error {
	b := cr.Status.UsernameBlock
	if !blocksToLift(b) {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, usernameCallsWithin)
	defer cancel()
	ctx, end := e.span(ctx, "userlifecycle.username-unblock")
	defer end()
	k, ok := e.keeper()
	if !ok {
		b.Reason, b.Message = userlifecyclev1alpha1.ReasonUsernameNotUnblocked, "no authn is configured that lifts the block"
		return errNoKeeper
	}
	// Stored first: if the person is Deactivated again meanwhile, this conflicts and nothing is lifted, or the next pass blocks again.
	b.CompletedAt = nil
	for i := range b.Names {
		switch n := &b.Names[i]; {
		case n.State == userlifecyclev1alpha1.UsernameRetired:
		case n.BlockedBefore:
			n.State = userlifecyclev1alpha1.UsernameBlocking // who lifts it meanwhile does not say so here: asked for again the next time
		case n.State == userlifecyclev1alpha1.UsernameBlocked:
			n.State = userlifecyclev1alpha1.UsernameUnblocking
		}
	}
	if err := e.storeUsernames(ctx, cr); err != nil {
		return err
	}
	var errs []error
	var kept, before, retired []userlifecyclev1alpha1.BlockedUsername
	for _, n := range b.Names {
		if n.State == userlifecyclev1alpha1.UsernameRetired {
			retired = append(retired, n)
			continue
		}
		if n.BlockedBefore {
			before = append(before, n)
			continue
		}
		res := k.Unblock(ctx, n.Username, identityOf(b, n.Username), authnCause(cr))
		e.emitUsername(ctx, cr, auditActionUnblockUsername, n.Username, k.Address(), res)
		if res.Outcome == authn.NameRetired {
			n.State = userlifecyclev1alpha1.UsernameRetired
			retired = append(retired, n)
			continue
		}
		if res.Outcome == authn.NameDone || res.Outcome == authn.NameNotTheirs {
			continue
		}
		errs = append(errs, errortext.With(res.Err, "cannot lift the block of a username of the person"))
		kept = append(kept, n)
	}
	if len(errs) > 0 {
		b.Names, b.Reason = append(append(kept, before...), retired...), userlifecyclev1alpha1.ReasonUsernameNotUnblocked
		b.Message = clip(fmt.Sprintf("the person is Active, and %s is still blocked at authn: %s", quotedFew(blockNames(b)), saidErrors(errs)))
		return collect(errs)
	}
	if len(retired) > 0 {
		// Nothing to try again: authn never gives a retired username to anybody. Ready stays False, and it is asked no more.
		b.Names, b.Reason = retired, userlifecyclev1alpha1.ReasonUsernameRetired
		b.Message = fmt.Sprintf("the person is Active, and the username %s is retired at authn: nobody can sign in to the platform with it, and it does not come back; the account needs another username", quotedFew(blockNames(b)))
		if b.Names = append(retired, before...); len(before) > 0 {
			b.Message += fmt.Sprintf("; %d other username(s) were blocked at authn already when the access ended and are left so", len(before))
		}
		b.Message = clip(b.Message)
		cr.SetConditions(commonv1.Unavailable().WithMessage(b.Message))
		e.rec.Event(cr, plumbingevent.Warning(reasonUsernameIsRetired, actionKeepUsername, errors.New(b.Message)))
		return nil
	}
	if len(before) > 0 {
		b.Names, b.Reason = before, userlifecyclev1alpha1.ReasonUsernameBlockedBefore
		b.Message = clip(fmt.Sprintf("%s was blocked at authn already when the access ended, or that could not be told; the block is left as it is, and an administrator lifts it", quotedFew(blockNames(b))))
		e.rec.Event(cr, plumbingevent.Warning(reasonUsernamesLeftBlocked, actionKeepUsername, errors.New(b.Message)))
		return nil
	}
	cr.Status.UsernameBlock = nil
	e.rec.Event(cr, plumbingevent.Normal(reasonUsernamesUnblocked, actionKeepUsername, fmt.Sprintf("lifted the block of the username(s) of user %q at authn", cr.Spec.Username)))
	return nil
}

// --- retire -----------------------------------------------------------------

// observeRetirement is the pass over a person whose account is deleted, until the UserLifecycle is deleted too. It does not depend on
// spec.state: an account that is deleted does not come back.
func (e *external) observeRetirement(cr *userlifecyclev1alpha1.UserLifecycle) reconciler.ExternalObservation {
	cr.Status.RemovedGroups = nil
	r := cr.Status.UsernameRetirement
	if r != nil && r.State == userlifecyclev1alpha1.RetirementWaiting && r.NotBefore != nil && e.clock().Before(r.NotBefore.Time) {
		return reconciler.ExternalObservation{ResourceExists: true, ResourceUpToDate: true}
	}
	if r == nil {
		cr.SetConditions(commonv1.Unavailable().WithMessage("the account is deleted; the usernames of the person are to be retired at authn"))
	}
	e.retireDue = true
	return reconciler.ExternalObservation{ResourceExists: true, ResourceUpToDate: false, Diff: "the usernames of the deleted account are to be retired"}
}

// holdRetirement writes why it does not go on.
func holdRetirement(cr *userlifecyclev1alpha1.UserLifecycle, reason, msg string) {
	r := cr.Status.UsernameRetirement
	r.State, r.NotBefore = userlifecyclev1alpha1.RetirementBlocked, nil
	if r.RetiredAt != nil {
		r.State = userlifecyclev1alpha1.RetirementRetired
	}
	r.Reason, r.Message = reason, clip(msg)
	cr.SetConditions(commonv1.Unavailable().WithMessage("the account is deleted; " + r.Message))
}

// retire is Update's part after the account was deleted.
func (e *external) retire(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle) error {
	e.retireDue = false
	ctx, end := e.span(ctx, "userlifecycle.username-retirement")
	defer end()
	if cr.Status.UsernameRetirement == nil {
		cr.Status.UsernameRetirement = &userlifecyclev1alpha1.UsernameRetirementStatus{State: userlifecyclev1alpha1.RetirementBlocked}
	}
	switch {
	case cr.Spec.IdentityProvider == nil:
		holdRetirement(cr, userlifecyclev1alpha1.ReasonUsernameNotRetired, "the UserLifecycle has no identityProvider any more: the identity of the account cannot be named")
		return nil
	case cr.Status.AccountID == "":
		holdRetirement(cr, userlifecyclev1alpha1.ReasonUsernameNotRetired, "status.accountID is missing: nothing proves which usernames and objects are the account's")
		return nil
	}
	if again, err := e.accountExistsAgain(ctx, cr); again || err != nil {
		return err
	}
	if cr.Status.UsernameRetirement.RetiredAt == nil {
		if foundGone(cr) {
			if !e.ul.PlatformUsername.RetireNamed {
				holdRetirement(cr, userlifecyclev1alpha1.ReasonRetirementNotAvailable, messageNamedOff)
				return nil
			}
			if hold := e.usernameHold(askedAnew(ctx), cr, true); hold != nil {
				holdRetirement(cr, hold.reason, hold.msg)
				return hold.err
			}
		}
		if done, err := e.retireUsernames(ctx, cr); err != nil || !done {
			return err
		}
	}
	return e.removeAccountObjects(ctx, cr)
}

// accountExistsAgain looks for the deleted account by its id, never by its username. While it exists, or cannot be read, nothing is retired and
// nothing is deleted. One that is enabled is disabled; it is not deleted again here.
func (e *external) accountExistsAgain(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle) (bool, error) {
	id := cr.Status.AccountID
	r, ok := e.gw.(accountReader)
	if !ok {
		holdRetirement(cr, userlifecyclev1alpha1.ReasonUsernameNotRetired, "the identity provider cannot be asked whether the account exists")
		return true, nil
	}
	found, enabled, err := r.AccountEnabled(ctx, id)
	if err != nil {
		holdRetirement(cr, userlifecyclev1alpha1.ReasonUsernameNotRetired, "the identity provider did not say whether the account exists: "+publicText(err))
		return true, errortext.With(err, "cannot read the account at the identity provider")
	}
	if !found {
		for _, a := range cr.Status.EarlierAccounts {
			there, _, err := r.AccountEnabled(ctx, a.AccountID)
			if err != nil {
				holdRetirement(cr, userlifecyclev1alpha1.ReasonUsernameNotRetired, "the identity provider did not say whether an earlier account exists: "+publicText(err))
				return true, errortext.With(err, "cannot read an earlier account at the identity provider")
			}
			if there {
				holdRetirement(cr, userlifecyclev1alpha1.ReasonRetirementAccountExists, "an earlier account of this username (status.earlierAccounts) exists again at the identity provider: nothing is retired or deleted, and that account is not touched; an administrator decides")
				return true, nil
			}
		}
		return false, nil
	}
	const exists = "an account with the id of the deleted one (status.accountID) exists again at the identity provider: nothing is retired or deleted, and this account is not deleted again by itself; an administrator decides"
	holdRetirement(cr, userlifecyclev1alpha1.ReasonRetirementAccountExists, exists)
	if !enabled {
		return true, nil
	}
	w, err := idp.Pinned(e.gw, id).Disable(ctx, cr.Spec.Username)
	if err != nil {
		e.emitIdP(ctx, cr, auditActionDeactivateUser, "put", w, err)
		holdRetirement(cr, userlifecyclev1alpha1.ReasonRetirementAccountExists, exists+". It is enabled and could not be disabled: "+publicText(err))
		return true, errortext.With(err, "cannot disable user at identity provider")
	}
	if !w.Sent() {
		e.excluded.Add(ctx, auditActionDeactivateUser, auditing.ReasonAlreadyApplied, 1)
		return true, nil
	}
	e.rec.Event(cr, plumbingevent.Normal(reasonUserDisabled, actionDeactivateUser, fmt.Sprintf("disabled user %q at the identity provider", cr.Spec.Username)))
	e.emitIdP(ctx, cr, auditActionDeactivateUser, "put", w, nil)
	return true, nil
}

// retireUsernames asks authn to retire every username of the account. It reports whether all of them are.
func (e *external) retireUsernames(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle) (bool, error) {
	notYet := func(err ...error) (bool, error) {
		holdRetirement(cr, userlifecyclev1alpha1.ReasonUsernameNotRetired, "not every username of the person is retired at authn: "+saidErrors(err))
		return false, collect(err)
	}
	k, ok := e.keeper()
	if !ok {
		return notYet(errNoKeeper)
	}
	who, err := e.claimantOf(ctx, cr)
	if err != nil {
		return notYet(err)
	}
	own, err := e.usernamesOf(ctx, cr, k, who)
	if err != nil {
		return notYet(err)
	}
	b := cr.Status.UsernameBlock
	if b == nil || b.AccountID != who.Subject {
		b = &userlifecyclev1alpha1.UsernameBlockStatus{AccountID: who.Subject, Issuer: who.Issuer}
	}
	over := noteBlocks(b, own)
	cr.Status.UsernameBlock = b
	if err := e.storeUsernames(ctx, cr); err != nil {
		return false, err
	}

	var errs []error
	var open []string
	var notBefore time.Time
	noTime := false // authn gives no time for one of them, and notBefore is when it is asked again
	var kept []userlifecyclev1alpha1.BlockedUsername
	for _, n := range b.Names {
		if n.State != userlifecyclev1alpha1.UsernameRetired {
			res := e.retireOne(ctx, cr, k, &n, identityOf(b, n.Username))
			switch res.Outcome {
			case authn.NameDone:
			case authn.NameNotTheirs:
				e.log.Info("A username is not the deleted account's and is left alone", "cause", res.Cause)
				continue
			case authn.NameNotEnded:
				if res.NotBefore.IsZero() {
					res.NotBefore, noTime = e.clock().Add(notEndedRetry), true
				}
				if res.NotBefore.After(notBefore) {
					notBefore = res.NotBefore
				}
			case authn.NameFailed:
				errs = append(errs, errortext.With(res.Err, "cannot retire a username of the person"))
			default: // not blocked right after it was blocked
				open = append(open, n.Username)
			}
		}
		kept = append(kept, n)
	}
	b.Names = kept
	switch {
	case len(errs) > 0:
		return notYet(errs...)
	case len(own.unclear)+len(over) > 0:
		holdRetirement(cr, userlifecyclev1alpha1.ReasonUsernameNamesUnclear, fmt.Sprintf("authn cannot say whose %s is, or there is no room to note it: it is not retired", quotedFew(append(own.unclear, over...))))
		return false, nil
	case len(open) > 0:
		holdRetirement(cr, userlifecyclev1alpha1.ReasonUsernameNotRetired, fmt.Sprintf("authn does not keep the block of %s: it is not retired, and tried again", quotedFew(open)))
		return false, nil
	case !notBefore.IsZero():
		at := metav1.NewTime(notBefore.Add(time.Second)) // the status keeps whole seconds
		r := cr.Status.UsernameRetirement
		r.State, r.NotBefore, r.Reason = userlifecyclev1alpha1.RetirementWaiting, &at, ""
		r.Message = "what was issued to the person before the block can still be valid until then"
		said := "the usernames of the person are retired from " + at.UTC().Format(time.RFC3339) + " on"
		if noTime {
			r.Message = "what was issued to the person before the block can still be valid, and authn gives no time yet: it is asked again at " + at.UTC().Format(time.RFC3339)
			said = r.Message
		}
		cr.SetConditions(commonv1.Unavailable().WithMessage("the account is deleted; " + said))
		return false, nil
	}
	at := metav1.NewTime(e.clock())
	r := cr.Status.UsernameRetirement
	r.State, r.RetiredAt, r.NotBefore, r.Reason, r.Message = userlifecyclev1alpha1.RetirementRetired, &at, nil, "", clip(strings.Join(own.said, "; "))
	if err := e.storeUsernames(ctx, cr); err != nil {
		return false, err // no object is removed before it is stored that the usernames are retired
	}
	e.rec.Event(cr, plumbingevent.Normal(reasonUsernamesRetired, actionKeepUsername, fmt.Sprintf("retired %d username(s) of user %q at authn", len(kept), cr.Spec.Username)))
	return true, nil
}

// retireOne retires one username, and blocks it first when authn does not have it blocked.
func (e *external) retireOne(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle, k usernameKeeper, n *userlifecyclev1alpha1.BlockedUsername, who authn.Claimant) authn.NameResult {
	block := func() authn.NameResult {
		n.State = userlifecyclev1alpha1.UsernameBlocking
		res := e.blockOne(ctx, cr, k, n.Username, who)
		if res.Outcome == authn.NameDone {
			n.State = userlifecyclev1alpha1.UsernameBlocked
		}
		return res
	}
	if n.State != userlifecyclev1alpha1.UsernameBlocked {
		if res := block(); res.Outcome != authn.NameDone {
			return res
		}
	}
	res := k.Retire(ctx, n.Username, who, authnCause(cr))
	if res.Outcome == authn.NameNotBlocked || (res.Outcome == authn.NameNotEnded && res.NotBefore.IsZero()) {
		if blocked := block(); blocked.Outcome != authn.NameDone {
			return blocked
		}
		res = k.Retire(ctx, n.Username, who, authnCause(cr))
	}
	if res.Outcome == authn.NameDone {
		n.State = userlifecyclev1alpha1.UsernameRetired
	}
	return res
}

// --- the objects about the account --------------------------------------------

// An accountObject is an object of this repository that names the deleted account by its id.
type accountObject struct {
	what   string // kind and place, for the status
	action string
	ref    objectRef
	by     string // what would make it again
	gone   bool   // its deletion is in progress
	remove func(ctx context.Context) error
}

// accountObjects reads, from the API server, what names the account by its id. waiting are the things whose owner has to let go of the
// account first: namespaces that carry the id, and GroupMemberships that carry the owner label; neither is ever deleted here.
func (e *external) accountObjects(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle) (objs []accountObject, waiting []string, err error) {
	ids := accountIDs(cr) // what names an earlier account of the person goes with the last one
	nss := &corev1.NamespaceList{}
	if err := e.apiReader.List(ctx, nss); err != nil {
		return nil, nil, errortext.With(err, "cannot list the namespaces")
	}
	for i := range nss.Items {
		if slices.Contains(ids, nss.Items[i].Annotations[e.ul.PlatformUsername.NamespaceAccountAnnotation]) {
			waiting = append(waiting, "Namespace "+nss.Items[i].Name)
		}
	}
	reqs := &accessrequestv1alpha1.AccessRequestList{}
	if err := e.apiReader.List(ctx, reqs); err != nil {
		return nil, nil, errortext.With(err, "cannot list the access requests")
	}
	for i := range reqs.Items {
		if o := &reqs.Items[i]; slices.Contains(ids, o.Status.KeycloakUserID) {
			objs = append(objs, e.typedObject(o, auditActionRemoveRequest, accessrequestv1alpha1.AccessRequestResource, "AccessRequest"))
		}
	}
	invs := &accountinvitationv1alpha1.AccountInvitationList{}
	if err := e.apiReader.List(ctx, invs); err != nil {
		return nil, nil, errortext.With(err, "cannot list the invitations")
	}
	for i := range invs.Items {
		if o := &invs.Items[i]; slices.Contains(ids, o.Status.KeycloakUserID) {
			objs = append(objs, e.typedObject(o, auditActionRemoveInvitation, accountinvitationv1alpha1.AccountInvitationResource, "AccountInvitation"))
		}
	}
	gvr := groupmembershipv1alpha1.GroupMembershipGroupVersionResource
	list, err := e.dyn.Resource(gvr).List(ctx, metav1.ListOptions{})
	if err != nil {
		if !apierrors.IsNotFound(err) {
			return nil, nil, errortext.With(err, "cannot list the group memberships")
		}
		list = &unstructured.UnstructuredList{} // the cluster has no such kind
	}
	for i := range list.Items {
		o := &list.Items[i]
		if d, _ := e.decideMembership(o, cr.Spec.IdentityProvider, ids, cr.Status.AccountDisabledAt, false); d != membershipMine {
			continue
		}
		what := "GroupMembership " + objName(o)
		if e.heldByOwner(o.GetLabels()) {
			waiting = append(waiting, what)
			continue
		}
		ns, name := o.GetNamespace(), o.GetName()
		pre := asSeen(o)
		objs = append(objs, accountObject{what: what, action: auditActionRevokeIdentity, by: declared.By(o), gone: o.GetDeletionTimestamp() != nil,
			ref: objectRef{group: gvr.Group, version: gvr.Version, resource: gvr.Resource, kind: o.GetKind(), namespace: ns, name: name, uid: string(o.GetUID()), resourceVersion: o.GetResourceVersion()},
			remove: func(ctx context.Context) error {
				return e.dyn.Resource(gvr).Namespace(ns).Delete(ctx, name, metav1.DeleteOptions{Preconditions: &metav1.Preconditions{UID: pre.UID, ResourceVersion: pre.ResourceVersion}})
			}})
	}
	return objs, waiting, nil
}

// typedObject is an access request or an invitation. Its name can be made of the person's address: the record names it by uid.
func (e *external) typedObject(o client.Object, action, resource, kind string) accountObject {
	return accountObject{what: kind + " " + o.GetNamespace() + "/" + o.GetName(), action: action, by: declared.By(o), gone: !o.GetDeletionTimestamp().IsZero(),
		ref: objectRef{group: accessrequestv1alpha1.Group, version: accessrequestv1alpha1.Version, resource: resource, kind: kind,
			namespace: o.GetNamespace(), uid: string(o.GetUID()), resourceVersion: o.GetResourceVersion()},
		remove: func(ctx context.Context) error { return e.kube.Delete(ctx, o, asSeen(o)) }}
}

// heldByOwner: the membership carries the label that says what it belongs to (userLifecycle.membershipOwnerLabel): it is taken away
// there, and made again if it is deleted here.
func (e *external) heldByOwner(labels map[string]string) bool {
	return e.ul != nil && e.ul.MembershipOwnerLabel != "" && labels[e.ul.MembershipOwnerLabel] != ""
}

// removeAccountObjects deletes what names the deleted account, and the UserLifecycle once a read finds nothing more. A finalizer is
// never touched: an access request cleans up its CRM copy behind its own, and is waited for.
func (e *external) removeAccountObjects(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle) error {
	if e.audit == nil || e.sink == nil {
		holdRetirement(cr, userlifecyclev1alpha1.ReasonRetirementAuditNotTaken, "the audit plane is off: nothing about the account is deleted without a confirmed record")
		return nil
	}
	objs, waiting, err := e.accountObjects(ctx, cr)
	if err != nil {
		holdRetirement(cr, userlifecyclev1alpha1.ReasonRetirementUnreadable, "what names the account cannot be read: "+publicText(err))
		return err
	}
	if len(waiting) > 0 {
		holdRetirement(cr, userlifecyclev1alpha1.ReasonRetirementOwnerObjects, fmt.Sprintf("%s still name the account; they are taken away by what they belong to, and nothing else is deleted before", listed(waiting)))
		return nil
	}
	var again, left []string
	var errs []error
	unconfirmed := false
	for _, o := range objs {
		key := fmt.Sprintf("account-object/%s/%s", cr.UID, o.what)
		switch {
		case o.by != "":
			again = append(again, o.what+" ("+o.by+")")
		case o.gone:
			left = append(left, o.what)
		case e.warned.has(key) && !e.warned.has(key+"/"+o.ref.uid):
			again = append(again, o.what+" (made again after it was deleted)")
		default:
			left = append(left, o.what)
			ok, err := e.removeAccountObject(ctx, cr, o)
			switch {
			case err != nil:
				errs = append(errs, errortext.With(err, "cannot delete an object about the account"))
			case !ok:
				unconfirmed = true
			default:
				e.warned.first(key)
				e.warned.first(key + "/" + o.ref.uid)
			}
		}
	}
	switch {
	case len(errs) > 0:
		holdRetirement(cr, userlifecyclev1alpha1.ReasonRetirementObjectsLeft, saidErrors(errs))
		return collect(errs)
	case unconfirmed:
		holdRetirement(cr, userlifecyclev1alpha1.ReasonRetirementAuditNotTaken, "the audit trail did not accept the record of a deletion: the object is not deleted; tried again at the next pass")
		return nil
	case len(again) > 0:
		holdRetirement(cr, userlifecyclev1alpha1.ReasonRetirementDeclared, fmt.Sprintf("%s name the account and would be made again: take them out where they are declared", listed(again)))
		return nil
	case len(left) > 0:
		holdRetirement(cr, userlifecyclev1alpha1.ReasonRetirementObjectsLeft, listed(left)+" are being deleted")
		return nil
	}
	if by := declared.By(cr); by != "" {
		holdRetirement(cr, userlifecyclev1alpha1.ReasonRetirementDeclared, fmt.Sprintf("nothing else names the account; this UserLifecycle is declared by %s and would be made again: take it out there", by))
		return nil
	}
	if again, err := e.accountExistsAgain(ctx, cr); again || err != nil {
		return err
	}
	gvk := userlifecyclev1alpha1.UserLifecycleGroupVersionKind
	ok, err := e.removeAccountObject(ctx, cr, accountObject{what: "UserLifecycle " + cr.Name, action: auditActionRemoveLifecycle,
		ref:    objectRef{group: gvk.Group, version: gvk.Version, resource: "userlifecycles", kind: gvk.Kind, uid: string(cr.UID), resourceVersion: cr.ResourceVersion},
		remove: func(ctx context.Context) error { return e.kube.Delete(ctx, cr.DeepCopy(), asSeen(cr)) }})
	switch {
	case err != nil:
		holdRetirement(cr, userlifecyclev1alpha1.ReasonRetirementObjectsLeft, "nothing else names the account; this UserLifecycle could not be deleted: "+publicText(err))
		return errortext.With(err, "cannot delete the UserLifecycle")
	case !ok:
		holdRetirement(cr, userlifecyclev1alpha1.ReasonRetirementAuditNotTaken, "nothing else names the account; the audit trail did not accept the record of the deletion of this UserLifecycle: it is not deleted; tried again at the next pass")
		return nil
	}
	e.log.Info("Deleted the UserLifecycle of a retired username")
	return nil
}

// removeAccountObject deletes one object once the audit trail has accepted the record that announces it. false: it did not.
func (e *external) removeAccountObject(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle, o accountObject) (bool, error) {
	ev := audit.Event{Message: bodyAccountObjectIntent, AffectedUser: cr.Spec.Username,
		Namespace: o.ref.namespace, Group: o.ref.group, Version: o.ref.version, Resource: o.ref.resource, Kind: o.ref.kind,
		ObjectName: o.ref.name, ObjectUID: o.ref.uid, ObjectResourceVersion: o.ref.resourceVersion, Preview: e.preview(ctx, o.ref.namespace),
		Cause: causeOf(cr), Action: o.action, Verb: "delete", HTTPMethod: http.MethodDelete,
		RequestID: audit.NewRequestID(), RecordPhase: audit.RecordPhaseIntent}
	if o.action == auditActionRemoveInvitation || o.action == auditActionRemoveLifecycle {
		ev.AffectedUserUID = cr.Status.AccountID // the other two do not carry an id
	}
	if !e.sink.Confirm(ctx, ev) {
		return false, nil
	}
	err := o.remove(ctx)
	ev.RecordPhase = audit.RecordPhaseResult
	ev.Outcome, ev.StatusCode = auditing.KubeOutcome(err)
	if apierrors.IsNotFound(err) { // gone already, as asked
		err, ev.Outcome = nil, audit.OutcomeSuccess
	}
	ev.Message = body(o.action, ev.Outcome)
	e.audit.Emit(ctx, ev)
	if err != nil {
		return true, err
	}
	e.rec.Event(cr, plumbingevent.Normal(reasonAccountObjectGone, actionKeepUsername, fmt.Sprintf("deleted the %s of the account of user %q, which is deleted", o.ref.kind, cr.Spec.Username)))
	return true, nil
}

// --- records and status -------------------------------------------------------

const bodyAccountObjectIntent = "object about the account is about to be deleted with it"

// emitUsername records a block or its lifting: the username is the affected user. A refusal that repeats is recorded once.
func (e *external) emitUsername(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle, action, name, address string, res authn.NameResult) {
	key := failureKey(action, name)
	outcome := audit.OutcomeSuccess
	if res.Outcome != authn.NameDone {
		outcome = audit.OutcomeFailure
		if e.back.sameFailure(cr.UID, key, fmt.Sprintf("%d/%s", res.Write.Status, res.Cause)) {
			return
		}
	} else {
		e.back.clearFailure(cr.UID, key)
	}
	e.audit.Emit(ctx, audit.Event{
		Message:       body(action, outcome),
		AffectedUser:  name,
		ServerAddress: address,
		Cause:         causeOf(cr),
		Action:        action,
		Verb:          "post",
		HTTPMethod:    res.Write.Method,
		StatusCode:    res.Write.Status,
		Outcome:       outcome,
	})
}

// storeUsernames writes status.usernameBlock and status.usernameRetirement at once, with the resourceVersion that was read.
func (e *external) storeUsernames(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle) error {
	rv := cr.GetResourceVersion()
	if rv == "" {
		return errortext.New("cannot record the usernames: the object has no resourceVersion")
	}
	block, err := withNulls(cr.Status.UsernameBlock, "names", "completedAt", "reason", "message")
	if err != nil {
		return err
	}
	status := map[string]any{"usernameBlock": block}
	if r := cr.Status.UsernameRetirement; r != nil {
		if status["usernameRetirement"], err = withNulls(r, "notBefore", "retiredAt", "reason", "message"); err != nil {
			return err
		}
	}
	body, err := json.Marshal(map[string]any{"status": status, "metadata": map[string]any{"resourceVersion": rv}})
	if err != nil {
		return err
	}
	written := &userlifecyclev1alpha1.UserLifecycle{ObjectMeta: metav1.ObjectMeta{Name: cr.Name, Namespace: cr.Namespace}}
	if err := e.kube.Status().Patch(ctx, written, client.RawPatch(types.MergePatchType, body)); err != nil {
		if apierrors.IsConflict(err) {
			return &staleObjectError{what: "the usernames", err: err}
		}
		return errortext.With(err, "cannot record the usernames")
	}
	cr.SetResourceVersion(written.GetResourceVersion())
	return nil
}

// withNulls is v as a merge patch: a key that is not in it is taken out of the stored object.
func withNulls(v any, keys ...string) (map[string]any, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	out := map[string]any{}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	for _, k := range keys {
		if _, ok := out[k]; !ok {
			out[k] = nil
		}
	}
	return out, nil
}

// saidErrors is what a status says of failed calls: authn's own closed cause, and the public text of anything else.
func saidErrors(errs []error) string {
	var out []string
	for _, err := range errs {
		text := publicText(err)
		if a, ok := authn.AsError(err); ok {
			text = a.Error()
		}
		if !slices.Contains(out, text) {
			out = append(out, text)
		}
	}
	return strings.Join(out, "; ")
}

// clip keeps a message inside the limit of the CRD.
func clip(s string) string {
	const limit = 1000
	if r := []rune(s); len(r) > limit {
		return string(r[:limit]) + "..."
	}
	return s
}

// isStale: the pass started from an object that is not the stored one any more.
func isStale(err error) bool {
	var s *staleObjectError
	return errors.As(err, &s)
}
