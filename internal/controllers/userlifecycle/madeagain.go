package userlifecycle

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/krateo-platformops/plumbing/kubeutil/errortext"
	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	"github.com/krateo-platformops/plumbing/ptr"
	"github.com/krateo-platformops/plumbing/usernames"
	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	"github.com/krateo-platformops/provider-runtime/pkg/meta"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/authn"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/option"
)

// An account that is made again under the username of a deactivated person (userLifecycle.accountMadeAgain).
//
// A deactivation is about one account, found by its id. When the identity provider does not have that account any more, or has it under
// another username, a pass also looks who has the username now. An account that has it is always reported, in a condition of its own
// (UsernameOfAnotherAccount). Where the noted account does not exist, nothing is reported as done while the other one is enabled. With "deactivate", and only when the noted account does not
// exist, the deactivation goes on with that account, from its start: its id is stored first, in one write with everything that was about the
// end of the earlier account taken out, and then it is disabled as any other. A pass that is cut off after that write is finished by the
// next one in the usual way.
//
// An account that this lifecycle deleted is treated the same where its username is retired afterwards, since nobody is to get that name.
// Without that the name may be given to another person on purpose, and the account is only reported.
//
// The earlier ids stay in status.earlierAccounts: authn goes on holding the username for the id that signed in with it, and is asked with
// each of them. A username that was blocked for an earlier id stays blocked, and is noted with that id.

const (
	reasonAccountMadeAgain plumbingevent.Reason = "AccountMadeAgain"

	// maxEarlierAccounts is the limit of status.earlierAccounts (the CRD says the same).
	maxEarlierAccounts = 20

	// serviceAccountPrefix is how the identity provider names the account of a client.
	serviceAccountPrefix = "service-account-"
)

// The messages of UsernameOfAnotherAccount: one about the account, and one about what a change of spec.state does.
const (
	otherEnabled = "another account of the identity provider has the username of this deactivated person, and it is enabled: this UserLifecycle does not end its access. " +
		"What was blocked or marked under the username stays so, and whoever uses that account may not get in. "
	otherDisabled = "another account of the identity provider has the username of this deactivated person. It is disabled already, and this UserLifecycle does not touch it. "

	releaseGone = "If that account is wanted, set spec.state to Active: what this UserLifecycle blocked and marked is released, and no account is changed; authn may still hold the username for the earlier account. " +
		"If its access is to end, set spec.state to Active and, once status.accountID is empty, to Deactivated again"
	releaseRenamed = "The account this UserLifecycle is about has another username now: setting spec.state to Active enables that one again, and releases what was blocked and marked. A change of spec.username releases nothing"
	releaseDeleted = "Setting spec.state to Active ends this report and changes no account. authn keeps the username, and a block on it, for the deleted account: an administrator moves it there (authn, \"Moving a name to a new identity\"). " +
		"If the access of that account is to end, set spec.state to Active and, once status.accountID is empty, to Deactivated again"
	releaseRetired = "The username is being retired for good, whatever spec.state says: that account needs another username to use the platform"
	// otherHandled takes the place of these when another UserLifecycle is about that account.
	otherHandled = "The UserLifecycle %q is about that account, so nothing is to be done with this one"
	releaseNamed = "This UserLifecycle is only about the account of spec.deletedAccountID: the other account keeps the username, and nothing has to be released"
)

// A newcomer is the account that has the username while the one this deactivation is about does not exist, or (renamed) has another one.
type newcomer struct {
	acc     idp.Account
	renamed bool
	// take: the deactivation goes on with this account. why: what speaks against it, where the setting asks for it.
	take bool
	why  string
	// by is the UserLifecycle that is about this account, "" when there is none.
	by string
}

func (e *external) takesAccountMadeAgain() bool {
	return e.ul != nil && e.ul.AccountMadeAgain == option.AccountMadeAgainDeactivate
}

// sayOther sets UsernameOfAnotherAccount.
func (e *external) sayOther(cr *userlifecyclev1alpha1.UserLifecycle, acc idp.Account, release string) {
	reason, msg := userlifecyclev1alpha1.ReasonOtherAccountEnabled, otherEnabled
	if !acc.Enabled {
		reason, msg = userlifecyclev1alpha1.ReasonOtherAccountDisabled, otherDisabled
	}
	cr.SetConditions(commonv1.Condition{Type: userlifecyclev1alpha1.TypeUsernameOfAnotherAccount, Status: metav1.ConditionTrue,
		LastTransitionTime: metav1.NewTime(e.clock()), Reason: reason, Message: msg + release})
}

// lifecycleOf is the name of another UserLifecycle that is about the account, "" when there is none.
func (e *external) lifecycleOf(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle, id string) (string, error) {
	list := &userlifecyclev1alpha1.UserLifecycleList{}
	if err := e.kube.List(ctx, list); err != nil {
		return "", errortext.With(err, "cannot list the UserLifecycles")
	}
	for i := range list.Items {
		o := &list.Items[i]
		if o.UID != cr.UID && !meta.WasDeleted(o) && o.Status.AccountID == id && o.Spec.IdentityProvider != nil && o.Spec.IdentityProvider.Realm == cr.Spec.IdentityProvider.Realm {
			return o.Name, nil
		}
	}
	return "", nil
}

// releaseText is what follows for this object: the given text, or the UserLifecycle that is about the account.
func releaseText(by, release string) string {
	if by != "" {
		return fmt.Sprintf(otherHandled, by)
	}
	return release
}

// leftAsItIs: acc, which has the username, is disabled already, and nothing stays open here because of it. Where no account was ever noted
// that holds only when another UserLifecycle is about acc: otherwise this one has ended nobody's access.
func (e *external) leftAsItIs(cr *userlifecyclev1alpha1.UserLifecycle, acc idp.Account) bool {
	n := e.newcomer
	return n != nil && !n.take && !n.renamed && acc.Found && acc.ID == n.acc.ID && !acc.Enabled && (cr.Status.AccountID != "" || n.by != "")
}

// dropOther takes UsernameOfAnotherAccount away: a look that worked found no other account.
func dropOther(cr *userlifecyclev1alpha1.UserLifecycle) {
	cr.Status.Conditions = slices.DeleteFunc(cr.Status.Conditions, func(c commonv1.Condition) bool {
		return c.Type == userlifecyclev1alpha1.TypeUsernameOfAnotherAccount
	})
}

// releaseOther is what a return to Active does with the report. The id of an account that is gone stays as an earlier one: authn may go on
// holding the username for it, and a deactivation after that, about the other account, has to ask with it.
func releaseOther(cr *userlifecyclev1alpha1.UserLifecycle, now metav1.Time) {
	c := cr.Status.GetCondition(userlifecyclev1alpha1.TypeUsernameOfAnotherAccount)
	if c.Status == metav1.ConditionTrue && cr.Status.AccountID != "" && !renamedAway(cr) {
		cr.Status.EarlierAccounts = withEarlier(cr.Status.EarlierAccounts, cr.Status.AccountID, "", now)
	}
	dropOther(cr)
}

// lookForNewcomer is the look of a usual pass, after the noted account was read in it. state is that answer.
func (e *external) lookForNewcomer(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle, state idp.State) error {
	id := cr.Status.AccountID
	renamed := !state.Gone && id != "" && state.Username != "" && !strings.EqualFold(state.Username, cr.Spec.Username)
	gone := state.Gone && !e.gone && (id != "" || accountNotFound(cr)) // with spec.deletedAccountID this was looked at already
	if cr.Spec.IdentityProvider == nil || (!gone && !renamed) {
		dropOther(cr)
		return nil
	}
	n, err := e.findNewcomer(ctx, cr, renamed)
	if err != nil {
		return err
	}
	if n != nil && !n.take {
		if n.by, err = e.lifecycleOf(ctx, cr, n.acc.ID); err != nil {
			return err
		}
	}
	e.newcomer = n
	switch {
	case n == nil || n.take:
		dropOther(cr)
	case cr.Spec.DeletedAccountID != "":
		e.sayOther(cr, n.acc, releaseNamed)
	case renamed:
		e.sayOther(cr, n.acc, releaseText(n.by, releaseRenamed))
	default:
		e.sayOther(cr, n.acc, releaseText(n.by, releaseGone))
	}
	e.sayNewcomer(cr)
	return nil
}

// newcomerAfterDeletion is the look after this lifecycle deleted the account, where the username is retired afterwards. It reports whether
// the deactivation goes on with the account that has the username now. A read that fails changes nothing; it is an error where the setting asks
// for that account, since the retirement would end with this object, and nobody would come back to it.
func (e *external) newcomerAfterDeletion(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle) (take bool, err error) {
	if cr.Spec.IdentityProvider == nil {
		dropOther(cr)
		return false, nil
	}
	asked := e.takesAccountMadeAgain() && cr.Spec.State == userlifecyclev1alpha1.StateDeactivated
	acc, err := e.gw.Account(ctx, cr.Spec.Username)
	if err != nil && asked && !errors.Is(err, idp.ErrNoAccounts) {
		return false, errortext.With(err, "the identity provider did not say who has the username")
	}
	if err != nil {
		return false, nil
	}
	if !acc.Found || acc.ID == cr.Status.AccountID {
		dropOther(cr)
		return false, nil
	}
	if asked {
		why, err := e.leavesNewcomer(ctx, cr, acc)
		if err != nil {
			return false, err
		}
		if why == "" {
			state, err := e.account(cr).AccountState(ctx, cr.Spec.Username, false)
			if err != nil {
				return false, errortext.With(err, "cannot query identity provider")
			}
			if state.Gone {
				dropOther(cr)
				e.newcomer = &newcomer{acc: acc, take: true}
				return true, nil
			}
		}
	}
	e.sayOther(cr, acc, releaseRetired)
	return false, nil
}

// findNewcomer looks who has the username of an account that does not exist, or has another username (renamed). nil: nobody. A look that
// failed is an error, never nobody.
func (e *external) findNewcomer(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle, renamed bool) (*newcomer, error) {
	acc, err := e.gw.Account(ctx, cr.Spec.Username)
	switch {
	case errors.Is(err, idp.ErrNoAccounts):
		return nil, nil
	case err != nil:
		return nil, errortext.With(err, "the identity provider did not say who has the username")
	case !acc.Found:
		return nil, nil
	case acc.ID == cr.Status.AccountID && renamed:
		return nil, nil // it got its username back between the two reads
	case acc.ID == cr.Status.AccountID:
		return nil, errortext.With(errortext.New("it is found by its username and not by its id"), "the identity provider did not say whether the account exists")
	}
	n := &newcomer{acc: acc, renamed: renamed}
	if e.takesAccountMadeAgain() {
		if n.why, err = e.leavesNewcomer(ctx, cr, acc); err != nil {
			return nil, err
		}
		n.take = n.why == ""
	}
	return n, nil
}

// leavesNewcomer is why the deactivation does not go on with the account, "" when nothing speaks against it.
func (e *external) leavesNewcomer(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle, acc idp.Account) (string, error) {
	switch {
	case acc.Service || strings.HasPrefix(strings.ToLower(acc.Username), serviceAccountPrefix) || strings.HasPrefix(strings.ToLower(cr.Spec.Username), serviceAccountPrefix):
		return "it is the account of a client", nil
	case cr.Spec.DeletedAccountID != "":
		return "spec.deletedAccountID is set", nil
	case e.staysWithDeletion(cr):
		return "the deletion of the earlier account is recorded", nil
	case renamedAway(cr):
		return fmt.Sprintf("the earlier account had the username %q when it was last read, so this one is somebody else's", cr.Status.AccountUsername), nil
	}
	list := &userlifecyclev1alpha1.UserLifecycleList{}
	if err := e.kube.List(ctx, list); err != nil {
		return "", errortext.With(err, "cannot list the UserLifecycles")
	}
	for i := range list.Items {
		o := &list.Items[i]
		if o.UID == cr.UID || meta.WasDeleted(o) || o.Spec.IdentityProvider == nil || o.Spec.IdentityProvider.Realm != cr.Spec.IdentityProvider.Realm ||
			!strings.EqualFold(o.Spec.Username, cr.Spec.Username) {
			continue
		}
		switch {
		case o.Status.AccountID == acc.ID:
			return fmt.Sprintf("the UserLifecycle %q is about it", o.Name), nil
		case o.Spec.State != userlifecyclev1alpha1.StateDeactivated:
			return fmt.Sprintf("the UserLifecycle %q has the same username and is Active", o.Name), nil
		case o.Spec.DeletedAccountID != "" || e.staysWithDeletion(o) || renamedAway(o):
			continue // it never goes on with another account
		case o.Status.AccountID == "" && !o.NotedNoAccount():
			return fmt.Sprintf("the UserLifecycle %q has the same username and finds it", o.Name), nil
		case olderThan(o, cr):
			return fmt.Sprintf("the UserLifecycle %q has the same username, is older, and goes on with it", o.Name), nil
		}
	}
	return "", nil
}

// deletionToFinish: the deletion is recorded and not finished, and the account is gone: nothing but the record of it is left to do. Another
// account that has the username does not hold that back, and is not looked at before.
func (e *external) deletionToFinish(cr *userlifecyclev1alpha1.UserLifecycle, state idp.State) bool {
	return state.Gone && !e.gone && cr.Status.AccountID != "" && deletionRecorded(cr) && !deletionFinished(cr) && e.deletionOn()
}

func deletionRecorded(cr *userlifecyclev1alpha1.UserLifecycle) bool {
	d := cr.Status.AccountDeletion
	return d != nil && (d.IntentRecordedAt != nil || d.DeletedAt != nil)
}

// staysWithDeletion: the deletion of the noted account is recorded, so the deactivation goes on with no other one: not before it is finished,
// and after that only where the username is retired.
func (e *external) staysWithDeletion(cr *userlifecyclev1alpha1.UserLifecycle) bool {
	return deletionRecorded(cr) && !(deletionFinished(cr) && e.retireOn())
}

// renamedAway: the noted account had another username than spec.username when it was last read.
func renamedAway(cr *userlifecyclev1alpha1.UserLifecycle) bool {
	return cr.Status.AccountUsername != "" && !strings.EqualFold(cr.Status.AccountUsername, cr.Spec.Username)
}

func olderThan(a, b *userlifecyclev1alpha1.UserLifecycle) bool {
	if !a.CreationTimestamp.Equal(&b.CreationTimestamp) {
		return a.CreationTimestamp.Before(&b.CreationTimestamp)
	}
	return a.Name < b.Name
}

// newcomerText is what names.go says of an account that has the username now, when the pass found one where the noted account is gone.
func (e *external) newcomerText(cr *userlifecyclev1alpha1.UserLifecycle) (string, bool) {
	n := e.newcomer
	if n == nil || n.renamed {
		return "", false
	}
	before := "the account this deactivation was about does not exist any more, and another account"
	if cr.Status.AccountID == "" {
		before = "the identity provider had no account of this username when this deactivation looked for it first (status.accountNotFound), and an account"
	}
	msg := fmt.Sprintf("%s has the username %q now", before, cr.Spec.Username)
	if n.take {
		return msg + ": the access of that account is ended as well" + notDone, true
	}
	msg += ": neither that account nor any grant is touched"
	if n.why != "" {
		msg += " (" + n.why + ")"
	}
	return msg + ". The condition UsernameOfAnotherAccount says what releases it" + notDone, true
}

// givenUp are the names that were the noted account's and are acc's now, nil when there is none to leave alone: the noted account exists under
// another username, and its access had ended before. Before that, an account that has the username stops the pass (see confirmedNames).
func (e *external) givenUp(cr *userlifecyclev1alpha1.UserLifecycle, acc idp.Account) []string {
	n := e.newcomer
	if n == nil || !n.renamed || !acc.Found || acc.ID == cr.Status.AccountID || cr.Status.DeprovisionedAt == nil || e.inWindow(cr) {
		return nil
	}
	return namesGivenUp(cr)
}

// namesGivenUp are spec.username and its form on the platform, without what the renamed account is called now.
func namesGivenUp(cr *userlifecyclev1alpha1.UserLifecycle) []string {
	return without(unionOfNames([]string{cr.Spec.Username, usernames.Normalize(cr.Spec.Username)}),
		[]string{cr.Status.AccountUsername, usernames.Normalize(cr.Status.AccountUsername)})
}

// othersNames are the names that another account has now and that no UserLifecycle has ended, nil when there is none.
func (e *external) othersNames(cr *userlifecyclev1alpha1.UserLifecycle) []string {
	switch n := e.newcomer; {
	case n == nil || n.take:
		return nil
	case n.renamed:
		return namesGivenUp(cr)
	case n.by != "":
		return nil
	}
	return unionOfNames([]string{cr.Spec.Username, usernames.Normalize(cr.Spec.Username)})
}

// openSinceTheChange: the names were not settled when another account was seen with the username, so whose a grant under it is cannot be
// told. It is over once no grant carries it.
func openSinceTheChange(cr *userlifecyclev1alpha1.UserLifecycle) bool {
	r := cr.Status.GetCondition(userlifecyclev1alpha1.TypeNamesChecked).Reason
	return r == userlifecyclev1alpha1.ReasonAccountChanged || r == userlifecyclev1alpha1.ReasonOwnerUnknown
}

func without(list, names []string) []string {
	return slices.DeleteFunc(slices.Clone(list), func(n string) bool { return slices.Contains(names, n) })
}

// sayNewcomer emits the one event about an enabled account that is left alone. Of a noted account that was renamed there is none: its access has ended.
func (e *external) sayNewcomer(cr *userlifecyclev1alpha1.UserLifecycle) {
	n := e.newcomer
	if n == nil || n.take || !n.acc.Enabled || !e.warned.first("made-again/"+string(cr.UID)+"/"+n.acc.ID) {
		return
	}
	if text, ok := e.newcomerText(cr); ok {
		e.rec.Event(cr, plumbingevent.Warning(reasonAccountMadeAgain, actionDeactivateUser, errors.New(text)))
	}
}

// takeNewcomer turns the deactivation to the account that has the username now. Nothing was written to that account before the new id is
// stored. false: it does not hold any more, and nothing was changed.
func (e *external) takeNewcomer(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle) (bool, error) {
	n := e.newcomer
	e.newcomer = nil
	if n == nil || !n.take {
		e.newcomer = n
		return false, nil
	}
	// Both are read again: since the observation the account may be back, or the other one gone.
	state, err := e.account(cr).AccountState(ctx, cr.Spec.Username, false)
	if err != nil {
		return false, errortext.With(err, "cannot query identity provider")
	}
	acc, err := e.gw.Account(ctx, cr.Spec.Username)
	if err != nil {
		return false, errortext.With(err, "the identity provider did not say who has the username")
	}
	if !state.Gone || !acc.Found || acc.ID != n.acc.ID {
		return false, nil
	}

	now := metav1.NewTime(e.clock())
	noList := e.noListKey(cr) // from the time the earlier account was disabled, before that is taken out
	earlier := cr.Status.AccountID
	next := cr.DeepCopy()
	s := &next.Status
	s.EarlierAccounts = withEarlier(s.EarlierAccounts, earlier, acc.ID, now)
	s.UsernameBlock = blockForEarlier(s.UsernameBlock, acc)
	s.AccountID, s.AccountUsername, s.AccountNotFound = acc.ID, acc.Username, nil
	s.AccountDisabledAt, s.SessionsLoggedOutAt, s.DeprovisionedAt = nil, nil, nil
	s.RemovedGroups, s.GroupRemovalBegun, s.UsernameRetirement = nil, nil, nil
	if e.providerGroupsOn() {
		s.GroupRemovalBegun = ptr.To(false)
	}
	dropDetermined(next)
	clearEnd(next)
	s.DeactivatedAt = &now
	s.Phase = userlifecyclev1alpha1.PhaseDeprovisioning
	s.SessionsRevoked, s.SessionsRevocation = ptr.To(false), userlifecyclev1alpha1.SessionsRevocationPending
	s.Conditions = slices.DeleteFunc(s.Conditions, func(c commonv1.Condition) bool { return c.Type == userlifecyclev1alpha1.TypeNamesChecked })
	ready := commonv1.Unavailable()
	ready.Reason = userlifecyclev1alpha1.ReasonAccountChanged
	next.SetConditions(ready.WithMessage(fmt.Sprintf("another account has the username %q now, and its access is being ended", cr.Spec.Username)))

	status := map[string]any{"accountID": s.AccountID, "deactivatedAt": s.DeactivatedAt, "phase": s.Phase, "conditions": s.Conditions,
		"sessionsRevoked": false, "sessionsRevocation": s.SessionsRevocation,
		"accountUsername": nil, "earlierAccounts": nil, "usernameBlock": nil, "groupRemovalBegun": nil,
		"accountNotFound": nil, "accountDisabledAt": nil, "accountDisabledSeenAt": nil, "sessionsLoggedOutAt": nil, "deprovisionedAt": nil,
		"accessEndsBy": nil, "grantsRemovedNotBefore": nil, "grantsRemovedObservedGeneration": nil, "lastGrantDeletedAt": nil, "lastMarkSetAt": nil,
		"left": nil, "leftTotal": nil, "accountDeletion": nil, "usernameRetirement": nil, "removedGroups": nil, "remainingProviderGroups": nil,
		"platformUsernames": nil, "identityResourceUsernames": nil, "platformUsernamesDeterminedAt": nil, "platformUsernamesComplete": nil}
	if s.AccountUsername != "" {
		status["accountUsername"] = s.AccountUsername
	}
	if len(s.EarlierAccounts) > 0 {
		status["earlierAccounts"] = s.EarlierAccounts
	}
	if s.GroupRemovalBegun != nil {
		status["groupRemovalBegun"] = *s.GroupRemovalBegun
	}
	if s.AccountList != nil { // an entry about the earlier account may be noted in this pass only
		if status["accountList"], err = withNulls(s.AccountList, "pending", "reason", "message"); err != nil {
			return false, err
		}
	}
	if s.UsernameBlock != nil {
		if status["usernameBlock"], err = withNulls(s.UsernameBlock, "names", "completedAt", "reason", "message"); err != nil {
			return false, err
		}
	}
	written, err := e.patchStatus(ctx, next, status)
	if apierrors.IsConflict(err) {
		return false, &staleObjectError{what: "the account that has the username now", err: err}
	}
	if err != nil {
		return false, err
	}
	if earlier != "" && !slices.ContainsFunc(written.Status.EarlierAccounts, func(a userlifecyclev1alpha1.EarlierAccount) bool { return a.AccountID == earlier }) {
		// The account is stored and its access is ended all the same; only what authn holds for the earlier one is not found by this object.
		e.log.Info("The API server does not keep status.earlierAccounts: the CRDs are older than the controller")
	}
	next.DeepCopyInto(cr)

	// What this process remembers is about the earlier account.
	e.answers.forget(cr.UID)
	e.back.drop(cr.UID)
	e.turns.drop(cr.UID)
	e.forgetHold(cr)
	e.warned.drop(noList)
	e.warned.drop(noList + "/" + userlifecyclev1alpha1.RemovedGroupsReadFailed)
	e.removal, e.notFound, e.seenStored, e.signedOutAsRead = nil, nil, nil, nil
	e.cameBack, e.endNotes = false, ""
	e.deletions.note(cr.UID, e.clock()) // the object comes back soon

	e.log.Info("Another account has the username now: its access is ended")
	e.rec.Event(cr, plumbingevent.Warning(reasonAccountMadeAgain, actionDeactivateUser,
		fmt.Errorf("another account has the username %q now, and the one before it does not exist any more: the access of the new account is ended too", cr.Spec.Username)))
	return true, nil
}

// withEarlier adds the id that was noted until now, and takes out the one that is noted from now on. When the list is full the second
// oldest goes: the first id is the one authn most likely holds the username for.
func withEarlier(list []userlifecyclev1alpha1.EarlierAccount, earlier, id string, at metav1.Time) []userlifecyclev1alpha1.EarlierAccount {
	out := slices.DeleteFunc(slices.Clone(list), func(a userlifecyclev1alpha1.EarlierAccount) bool { return a.AccountID == id || a.AccountID == earlier })
	if earlier != "" {
		out = append(out, userlifecyclev1alpha1.EarlierAccount{AccountID: earlier, ReplacedAt: at})
	}
	for len(out) > maxEarlierAccounts {
		out = slices.Delete(out, 1, 2)
	}
	return out
}

// blockForEarlier is the block of the account from now on, with every username that was noted for the one before it: each keeps the identity
// it was blocked for.
func blockForEarlier(b *userlifecyclev1alpha1.UsernameBlockStatus, acc idp.Account) *userlifecyclev1alpha1.UsernameBlockStatus {
	if b == nil || len(b.Names) == 0 {
		return nil
	}
	out := b.DeepCopy()
	for i := range out.Names {
		n := &out.Names[i]
		if n.AccountID == "" {
			n.AccountID, n.Issuer = b.AccountID, b.Issuer
		}
		if n.AccountID == acc.ID {
			n.AccountID, n.Issuer = "", ""
		}
	}
	out.AccountID, out.CompletedAt, out.Reason, out.Message = acc.ID, nil, "", ""
	if acc.Issuer != "" {
		out.Issuer = acc.Issuer
	}
	return out
}

// holderFor is whose authn says the username is. One that it holds for an earlier account of this username is this person's.
func (e *external) holderFor(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle, name, issuer string, v authn.Verdict) (who holder, earlier string, err error) {
	if holderOf(v) == holderAnother {
		for _, a := range slices.Backward(cr.Status.EarlierAccounts) {
			was, _, err := e.askAuthnAt(ctx, cr, name, &authn.Claimant{Strategy: "oidc", Issuer: issuer, Subject: a.AccountID})
			if err != nil {
				return holderUnclear, "", err
			}
			if holderOf(was) == holderPerson {
				return holderPerson, a.AccountID, nil
			}
		}
	}
	return heldFor(cr, name, v), "", nil
}

// accountIDs are the id of the account and the ids of the earlier accounts of this username.
func accountIDs(cr *userlifecyclev1alpha1.UserLifecycle) []string {
	var ids []string
	if cr.Status.AccountID != "" {
		ids = append(ids, cr.Status.AccountID)
	}
	for _, a := range cr.Status.EarlierAccounts {
		ids = append(ids, a.AccountID)
	}
	return ids
}
