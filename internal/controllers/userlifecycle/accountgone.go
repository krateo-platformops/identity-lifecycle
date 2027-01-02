package userlifecycle

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/krateo-platformops/plumbing/kubeutil/errortext"
	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	"github.com/krateo-platformops/plumbing/usernames"
	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/authn"
)

// A UserLifecycle for an account that the identity provider does not have any more (spec.deletedAccountID): authn retires the person's
// usernames, as it does for an account that this lifecycle deleted.
//
// It is the usual pass over a Deactivated person, about the account with the named id. Before it, every time, the id and the names are looked
// at, and nothing at all is done while the account exists, while another account has the username, or while authn does not say that the
// username is that id's. That last one is asked here because authn compares an identity only where it holds one.
//
// When the access has ended, the account is noted as deleted, with the time at which it was found gone, and the retirement follows. No record
// says that an account was deleted: none was.
//
// The field is acted on only with userLifecycle.accountDeletion.requestPolicy, which limits who writes it.

const (
	reasonAccountFoundGone plumbingevent.Reason = "AccountFoundGone"

	messageNamedOff = "spec.deletedAccountID is acted on only with userLifecycle.accountDeletion.requestPolicy.enabled, and that is off"

	messageFoundGone = "the identity provider has no account with the id of spec.deletedAccountID any more; deletedAt is when that was found, and this lifecycle deleted no account"
)

// foundGone: the account of this UserLifecycle is the one its spec names as deleted, and this lifecycle does not delete it.
func foundGone(cr *userlifecyclev1alpha1.UserLifecycle) bool {
	d := cr.Status.AccountDeletion
	return cr.Spec.DeletedAccountID != "" && cr.Spec.DeletedAccountID == cr.Status.AccountID && (d == nil || d.IntentRecordedAt == nil)
}

// A goneHold says why nothing is done for the named account; nil when nothing speaks against it. err is set when something could not be read.
type goneHold struct {
	reason, msg string
	err         error
}

func unreadable(err error) *goneHold {
	return &goneHold{reason: userlifecyclev1alpha1.ReasonUsernameNotRetired, msg: publicText(err), err: err}
}

// observeNamedAccount is the look before the usual pass. goOn is false when the pass ends here.
func (e *external) observeNamedAccount(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle) (goOn bool, err error) {
	e.gone = false
	id, about := cr.Spec.DeletedAccountID, cr.Status.AccountID
	if id == "" || (about == id && !foundGone(cr)) {
		return true, nil // not asked for, or a deletion of this lifecycle's own that is finished as it was begun
	}
	if about != "" && about != id {
		noteGone(cr, userlifecyclev1alpha1.ReasonNamedOtherAccount,
			"this UserLifecycle is about another account (status.accountID): spec.deletedAccountID is not acted on. Make a UserLifecycle of its own for that id")
		return true, nil // the access of the account it is about ends all the same
	}
	hold, exists := e.namedAccountHold(ctx, cr)
	if hold == nil {
		hold = e.usernameHold(ctx, cr, about == "")
	}
	switch {
	case hold == nil:
		if about == "" {
			// From here on it is a deactivation that is about this account, also where there was none of the username before.
			cr.Status.AccountID, cr.Status.AccountNotFound, cr.Status.DeprovisionedAt = id, nil, nil
			dropDetermined(cr)
		}
		cr.Status.UsernameRetirement = nil
		e.gone = true
		return true, nil
	case about == id && hold.err == nil && (exists || cr.Status.AccountDisabledAt != nil || hold.reason == userlifecyclev1alpha1.ReasonRetirementNotAvailable):
		// It is about this account already: what was begun for it goes on, with the account kept disabled if it is there.
		noteGone(cr, hold.reason, hold.msg)
		return true, nil
	}
	noteGone(cr, hold.reason, hold.msg)
	cr.SetConditions(commonv1.Unavailable().WithMessage("nothing is done for the account of spec.deletedAccountID: " + cr.Status.UsernameRetirement.Message))
	return false, hold.err
}

func noteGone(cr *userlifecyclev1alpha1.UserLifecycle, reason, msg string) {
	cr.Status.UsernameRetirement = &userlifecyclev1alpha1.UsernameRetirementStatus{State: userlifecyclev1alpha1.RetirementBlocked, Reason: reason, Message: clip(msg)}
}

// namedAccountHold: the settings, and the account by its id. An account that cannot be read is not one that is gone.
func (e *external) namedAccountHold(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle) (hold *goneHold, exists bool) {
	r, reads := e.gw.(accountReader)
	_, keeps := e.keeper()
	switch {
	case !e.retireOn():
		return &goneHold{reason: userlifecyclev1alpha1.ReasonRetirementNotAvailable, msg: "usernames are not retired here (userLifecycle.platformUsername.retire is off)"}, false
	case !e.ul.PlatformUsername.RetireNamed:
		return &goneHold{reason: userlifecyclev1alpha1.ReasonRetirementNotAvailable, msg: messageNamedOff}, false
	case cr.Spec.IdentityProvider == nil || !reads:
		return &goneHold{reason: userlifecyclev1alpha1.ReasonRetirementNotAvailable, msg: "the UserLifecycle has no identityProvider that can be asked for the account"}, false
	case !keeps:
		return &goneHold{reason: userlifecyclev1alpha1.ReasonRetirementNotAvailable, msg: "no authn is configured that retires usernames"}, false
	}
	found, _, err := r.AccountEnabled(ctx, cr.Spec.DeletedAccountID)
	switch {
	case err != nil:
		return unreadable(errortext.With(err, "the identity provider did not say whether the account exists")), false
	case found:
		return &goneHold{reason: userlifecyclev1alpha1.ReasonNamedAccountExists,
			msg: "the account with the id of spec.deletedAccountID exists at the identity provider: its username is not retired. End its access with a UserLifecycle without that field, and let the account be deleted"}, true
	}
	return nil, false
}

// usernameHold: another account of the identity provider has the username by now, in whatever spelling, or (with proof) authn does not say that the
// username is the id's. Nothing is done then: what is under the name may be somebody else's.
func (e *external) usernameHold(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle, proof bool) *goneHold {
	// The provider compares a username as it is spelled, and keeps it in lower case.
	forms := unionOfNames([]string{cr.Spec.Username, strings.ToLower(cr.Spec.Username), usernames.Normalize(cr.Spec.Username)})
	if hold := e.takenHold(ctx, cr, forms); hold != nil || !proof {
		return hold
	}
	k, ok := e.keeper()
	if !ok {
		return unreadable(errortext.With(errNoKeeper, "authn cannot be asked whose the username is"))
	}
	about := cr.DeepCopy()
	about.Status.AccountID = cr.Spec.DeletedAccountID
	who, err := e.claimantOf(ctx, about)
	if err != nil {
		return unreadable(errortext.With(err, "the identity of the account cannot be named"))
	}
	l, err := k.Lookup(ctx, who)
	if err != nil {
		return unreadable(errortext.With(err, "authn did not say which usernames the account has"))
	}
	var theirs, others, unclear []string
	for _, n := range l.Names {
		theirs = append(theirs, n.Username)
	}
	if hold := e.takenHold(ctx, cr, theirs); hold != nil {
		return hold
	}
	own := []string{cr.Spec.Username, usernames.Normalize(cr.Spec.Username)}
	ask := own
	if b := cr.Status.UsernameBlock; b != nil {
		ask = append(slices.Clone(own), blockNames(b)...) // a username noted earlier is not retired without a proof either
	}
	settled := false // authn says that the username is the id's, or it is retired already
	for _, name := range unionOfNames(ask) {
		holds := holderPerson
		if !l.Has(name) {
			v, err := e.askAuthn(withoutLimit(ctx), about, name, &who)
			if err != nil {
				return unreadable(errortext.With(err, "authn did not say whose the username is"))
			}
			if holds = holderOf(v); v.Reason == authn.ReasonNameHeldLegacy && usernames.Normalize(name) != name && slices.Contains(own, name) {
				continue // not a name authn gives: the form it makes of it is asked for as well, and decides
			}
		}
		switch holds {
		case holderPerson, holderRetired:
			settled = settled || slices.Contains(own, name)
		case holderUnclear:
			unclear = append(unclear, name)
		case holderNobody:
			if l.HasUnassigned(name) {
				unclear = append(unclear, name)
			}
		default:
			others = append(others, name)
		}
	}
	switch {
	case len(others) > 0:
		return &goneHold{reason: userlifecyclev1alpha1.ReasonUsernameOfAnother,
			msg: fmt.Sprintf("authn says that %s is another identity's, or it is blocked and authn does not keep whose it was: nothing is retired", quotedFew(others))}
	case len(unclear) > 0:
		return &goneHold{reason: userlifecyclev1alpha1.ReasonUsernameNamesUnclear, msg: fmt.Sprintf("authn cannot say whose %s is: nothing is retired", quotedFew(unclear))}
	case !settled && len(theirs) > 0:
		return &goneHold{reason: userlifecyclev1alpha1.ReasonUsernameNotProven,
			msg: fmt.Sprintf("authn knows the account under %s and not under %q: nothing is retired. Make a UserLifecycle with that username", quotedFew(theirs), cr.Spec.Username)}
	case !settled:
		return &goneHold{reason: userlifecyclev1alpha1.ReasonUsernameNotProven,
			msg: fmt.Sprintf("authn holds no proof that %q is the username of the account (people.keepOwner at authn keeps it): nothing is retired", cr.Spec.Username)}
	}
	return nil
}

// takenHold: an account with another id has one of the usernames.
func (e *external) takenHold(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle, names []string) *goneHold {
	for _, name := range names {
		switch acc, err := e.gw.Account(ctx, name); {
		case err != nil:
			return unreadable(errortext.With(err, "the identity provider did not say who has the username"))
		case acc.Found && acc.ID != cr.Spec.DeletedAccountID:
			if strings.EqualFold(name, cr.Spec.Username) {
				e.sayOther(cr, acc, releaseNamed)
			}
			return &goneHold{reason: userlifecyclev1alpha1.ReasonUsernameTaken,
				msg: fmt.Sprintf("the username %q belongs to an account with another id by now: it is not retired, and that account keeps it", name)}
		case acc.Found:
			return unreadable(errortext.With(errortext.New("it is found by its username and not by its id"), "the identity provider did not say whether the account exists"))
		}
	}
	return nil
}

// recordFoundGone notes the account as deleted once the access has ended and nothing would make it again. ends: the pass ends here. The
// usernames are retired from the next pass on, when the note is stored.
func (e *external) recordFoundGone(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle, names personNames) (ends bool, err error) {
	cr.Status.AccountDeletion = nil
	if cr.GetCondition(userlifecyclev1alpha1.TypeGrantsRemoved).Status != metav1.ConditionTrue {
		return false, nil
	}
	d := &userlifecyclev1alpha1.AccountDeletionStatus{State: userlifecyclev1alpha1.AccountDeletionBlocked}
	switch {
	case cr.Spec.AccountDeletionPaused:
		d.State, d.Message = userlifecyclev1alpha1.AccountDeletionPaused, "spec.accountDeletionPaused is true: the usernames of the account are not retired"
	case !names.ok || names.changed:
		d.Reason, d.Message = userlifecyclev1alpha1.ReasonDeletionNamesUnsettled, "it is not settled whose the username is"+notDone
	default:
		d.Reason, d.Message = e.recreation(ctx, cr)
	}
	if d.Message != "" {
		cr.Status.AccountDeletion = d
		return false, nil
	}
	if hold := e.usernameHold(askedAnew(ctx), cr, true); hold != nil {
		noteGone(cr, hold.reason, hold.msg)
		cr.SetConditions(commonv1.Unavailable().WithMessage("the account is gone; " + cr.Status.UsernameRetirement.Message))
		return true, hold.err
	}
	at := metav1.NewTime(e.clock())
	d.State, d.DeletedAt, d.Message = userlifecyclev1alpha1.AccountDeletionDeleted, &at, messageFoundGone
	cr.Status.AccountDeletion, cr.Status.RemovedGroups = d, nil
	cr.SetConditions(commonv1.Unavailable().WithMessage("the account is gone; the usernames of the person are to be retired at authn"))
	e.rec.Event(cr, plumbingevent.Normal(reasonAccountFoundGone, actionKeepUsername,
		fmt.Sprintf("the identity provider has no account any more with the id that the UserLifecycle of user %q names; its usernames are retired", cr.Spec.Username)))
	return true, nil
}
