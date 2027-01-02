package accountinvitation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	kerrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"

	"github.com/krateo-platformops/identity-lifecycle/apis/accountinvitation/v1alpha1"
	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/authn"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/krateo-platformops/identity-lifecycle/internal/provisioning"
)

const (
	// AnnotationInvitation names the invitation a GroupMembership was created for, and
	// AnnotationInvitationUID says which one of that name: only its own are deleted with
	// it. Neither is an ownerReference: the person stays in the group when a finished
	// invitation is deleted.
	AnnotationInvitation    = "access.krateo.io/account-invitation"
	AnnotationInvitationUID = "access.krateo.io/account-invitation-uid"
)

// lateAccountWait is how long after the deletion an account may still appear whose
// creation never answered. It counts from the deletion, so a restart changes nothing.
const lateAccountWait = 2 * time.Minute

// The krateo.action logical verbs of a withdrawal, as a leaver's.
const (
	auditActionDisable = provisioning.ActionAccountDisable
	auditActionLogout  = provisioning.ActionSessionLogout
	auditActionDelete  = provisioning.ActionAccountDelete
)

// memberships are the GroupMemberships the invitation asks for, one per group, each with
// a name that is the same on every pass.
func (r *Reconciler) memberships(inv *v1alpha1.AccountInvitation) []*groupmembershipv1alpha1.GroupMembership {
	all := make([]*groupmembershipv1alpha1.GroupMembership, 0, len(inv.Spec.Groups))
	for _, g := range inv.Spec.Groups {
		sum := sha256.Sum256([]byte(g))
		gm := provisioning.NewMembership(inv.Namespace, inv.Name+"-invite-"+hex.EncodeToString(sum[:5]), groupmembershipv1alpha1.GroupMembershipSpec{
			Username:         inv.Spec.Username,
			Group:            g,
			IdentityProvider: groupmembershipv1alpha1.GroupMembershipIdentityProvider{Realm: r.opts.Realm},
			// This invitation's account: whoever has the name later joins nothing with it.
			ExpectedUserID: inv.Status.KeycloakUserID,
		})
		gm.Annotations[AnnotationInvitation] = inv.Name
		gm.Annotations[AnnotationInvitationUID] = string(inv.UID)
		all = append(all, gm)
	}
	return all
}

// withdraw ends an invitation that is being deleted. After the first sign-in nothing is
// touched. Before it, the account is disabled, its sessions and the memberships of this
// invitation are ended, and an account nobody ever signed in to is deleted, so that the
// person can be invited again, with the mistake corrected: a username and an address
// belong to one account only. Every step can be repeated, and the finalizer goes last. A
// failure is returned: the queue's backoff tries again (Setup), because a next attempt in
// the status belongs to phase Creating alone.
func (r *Reconciler) withdraw(ctx context.Context, inv *v1alpha1.AccountInvitation) (reconcile.Result, error) {
	if inv.Status.SignedInAt != nil {
		return reconcile.Result{}, r.release(ctx, inv)
	}
	kept := func(why string) (reconcile.Result, error) {
		r.rec.Event(inv, plumbingevent.Normal(reasonKept, actionWithdraw, why+": the account stays as it is"))
		if p := inv.Status.Replacement; p != nil && p.DisabledAt != nil {
			r.rec.Event(inv, plumbingevent.Warning(plumbingevent.Reason(v1alpha1.ReasonSignedInDuringReplacement), actionWithdraw,
				errors.New("the account was disabled by a replacement of it: enable it at the identity provider")))
		}
		return reconcile.Result{}, r.release(ctx, inv)
	}
	if endedByRetention(inv) && inv.Status.Retention.Deletes == v1alpha1.RetentionDeletesInvitation {
		// Nothing is asked and nothing is changed anywhere else.
		return kept("the period of the invitation is over, and only the invitation goes")
	}
	if inv.GetCondition(commonv1.TypeReady).Reason != commonv1.ReasonDeleting {
		if err := r.withdrawing(ctx, inv, "the invitation is being withdrawn"); err != nil {
			return reconcile.Result{}, client.IgnoreNotFound(err)
		}
	}
	failed := func(msg string, err error) (reconcile.Result, error) {
		if serr := r.withdrawing(ctx, inv, explained(msg, err)); serr != nil {
			return reconcile.Result{}, client.IgnoreNotFound(serr)
		}
		return reconcile.Result{}, fmt.Errorf("%s: %w", msg, err)
	}

	// The account of this invitation is being deleted by a UserLifecycle, or it is already: there is nothing to withdraw.
	switch ul, err := r.deletedWith(ctx, inv); {
	case err != nil:
		return failed("it could not be checked whether the account is being deleted; it is tried again", err)
	case ul != nil:
		return r.endWithAccount(ctx, inv, ul, failed)
	}

	own, err := r.ownAccount(ctx, inv)
	if err != nil {
		return failed("the identity provider could not be asked for the account; it is tried again", err)
	}
	if own == nil && inv.Status.KeycloakUserID == "" {
		// The controller was about to create the account and never learned what came of
		// it. The identity provider may still be at it: look once more before letting go.
		if wait := inv.DeletionTimestamp.Add(lateAccountWait).Sub(r.now()); wait > 0 {
			if err := r.withdrawing(ctx, inv, "checking that no account was created"); err != nil {
				return reconcile.Result{}, client.IgnoreNotFound(err)
			}
			return again(wait)
		}
	}
	// Nobody asked for this account to end but the period: it stays, with its groups and the reservation of its name, if it may be somebody's.
	if endedByRetention(inv) && inv.Status.Phase != v1alpha1.PhaseWithdrawn {
		id := inv.Status.KeycloakUserID
		if own != nil {
			id = own.ID
		}
		switch j := r.judge(ctx, inv, id); {
		case j.unread != "":
			return failed("it could not be checked whether the account is in use; it is tried again", errors.New(j.why))
		case j.stays != "":
			return kept(j.stays)
		}
	}
	// Withdrawn means closed: from then on the account is this withdrawal's to end.
	if own != nil && inv.Status.Phase != v1alpha1.PhaseWithdrawn {
		// A pass may have stopped before it stored the id: authn is asked by it below.
		if err := r.store(ctx, inv, func(st *v1alpha1.AccountInvitationStatus) { st.KeycloakUserID = own.ID }); err != nil {
			return reconcile.Result{}, client.IgnoreNotFound(err)
		}
		// Asked now, not taken from an earlier look: somebody who has signed in keeps the
		// account. Without an answer nothing is decided.
		switch signIn, err := r.askSignedIn(ctx, inv, own); signIn {
		case provisioning.SignInUnknown:
			return failed("it could not be checked whether the person has signed in; it is tried again", err)
		case provisioning.HasSignedIn:
			return kept("the person has signed in")
		}
		if err := r.closeAccount(ctx, inv, own.Username, own.ID); err != nil {
			return failed("the account could not be disabled; it is tried again", err)
		}
		if err := r.store(ctx, inv, func(st *v1alpha1.AccountInvitationStatus) {
			st.Phase = v1alpha1.PhaseWithdrawn
			r.ready(st, metav1.ConditionFalse, commonv1.ReasonDeleting, "the account is disabled; the withdrawal goes on")
		}); err != nil {
			return reconcile.Result{}, client.IgnoreNotFound(err)
		}
	}

	// The memberships go while the account still exists, and all the way: the next
	// invitation of this name asks for memberships of the same names.
	left, err := r.leave(ctx, inv)
	if err != nil {
		return failed("a group membership could not be deleted; it is tried again", err)
	}
	if left {
		if err := r.withdrawing(ctx, inv, "waiting for the group memberships to end"); err != nil {
			return reconcile.Result{}, client.IgnoreNotFound(err)
		}
		return again(membershipPoll)
	}

	ended := "the invitation was withdrawn; no account was found"
	if own == nil && inv.Status.KeycloakUserID != "" {
		ended = "the invitation was withdrawn; the account no longer exists"
	}
	if inv.Status.KeycloakUserID != "" {
		meanwhile, msg, err := r.signedInMeanwhile(ctx, inv, own, r.askUsed)
		if err != nil {
			return failed(msg, err)
		}
		switch {
		case meanwhile:
			// The account stays disabled, and the name stays with it.
			ended = "the invitation was withdrawn; the account is disabled and kept, because the person signed in meanwhile"
			if endedByRetention(inv) {
				ended = "the invitation was withdrawn; the account is disabled and kept, because it came into use meanwhile"
			}
			r.rec.Event(inv, plumbingevent.Warning(reasonSignedInMeanwhile, actionWithdraw, errors.New("the person signed in while the invitation was withdrawn: the account stays disabled")))
		case own != nil && !provisioning.CreatedFor(own, AttributeInvitationUID, string(inv.UID)):
			// Known by its id alone, in a realm that drops the attribute. Enough to disable
			// it, not to delete it.
			ended = "the invitation was withdrawn; the account is disabled, but not deleted, because it does not carry the invitation's mark (the realm does not keep the user attribute " + AttributeInvitationUID + ")"
		case own != nil && renamed(inv, own):
			// Somebody at the identity provider gave it another purpose, or another name.
			// What cannot be undone is not done on a guess.
			ended = "the invitation was withdrawn; the account is disabled, but not deleted, because the account was renamed at the identity provider"
		case own != nil:
			if err := r.remove(ctx, inv, own.ID); err != nil {
				return failed("the account could not be deleted; it is tried again", err)
			}
			ended = "the invitation was withdrawn; the account was deleted, nobody had signed in to it"
		}
	}
	if err := r.store(ctx, inv, func(st *v1alpha1.AccountInvitationStatus) {
		st.Phase = v1alpha1.PhaseWithdrawn
		r.ready(st, metav1.ConditionFalse, commonv1.ReasonDeleting, ended)
	}); err != nil {
		return reconcile.Result{}, client.IgnoreNotFound(err)
	}
	r.rec.Event(inv, plumbingevent.Normal(reasonWithdrawn, actionWithdraw, ended))
	return reconcile.Result{}, r.release(ctx, inv)
}

// deletedWith is the UserLifecycle that has recorded the deletion of this invitation's account (by its id), or that the account was gone
// already (spec.deletedAccountID); nil when none has.
func (r *Reconciler) deletedWith(ctx context.Context, inv *v1alpha1.AccountInvitation) (*userlifecyclev1alpha1.UserLifecycle, error) {
	if inv.Status.KeycloakUserID == "" {
		return nil, nil
	}
	list := &userlifecyclev1alpha1.UserLifecycleList{}
	if err := r.reader.List(ctx, list); err != nil {
		if meta.IsNoMatchError(err) {
			return nil, nil // the kind is not installed
		}
		return nil, err
	}
	for i := range list.Items {
		ul := &list.Items[i]
		if d := ul.Status.AccountDeletion; d != nil && (d.IntentRecordedAt != nil || d.DeletedAt != nil) && ul.Status.AccountID == inv.Status.KeycloakUserID && strings.EqualFold(ul.Spec.Username, inv.Spec.Username) {
			return ul, nil
		}
	}
	return nil, nil
}

// endWithAccount lets the invitation go together with its account, which ul deletes: its memberships end, and the account is neither read
// nor written. A username that ul has blocked at authn stays so (ul retires it, or it stays blocked), and authn would answer no question about it
// as this invitation needs; without a block the reservation is given up as in any withdrawal.
func (r *Reconciler) endWithAccount(ctx context.Context, inv *v1alpha1.AccountInvitation, ul *userlifecyclev1alpha1.UserLifecycle,
	failed func(string, error) (reconcile.Result, error)) (reconcile.Result, error) {
	left, err := r.leave(ctx, inv)
	if err != nil {
		return failed("a group membership could not be deleted; it is tried again", err)
	}
	if left {
		if err := r.withdrawing(ctx, inv, "waiting for the group memberships to end"); err != nil {
			return reconcile.Result{}, client.IgnoreNotFound(err)
		}
		return again(membershipPoll)
	}
	if r.opts.NamesReserved && ul.Status.UsernameBlock == nil {
		if a := r.steps.Release(ctx, request(inv), *r.claimant(inv)); !a.Done() {
			return failed(a.Message(), errors.New(a.Cause))
		}
	}
	const ended = "the invitation ended with its account, which a UserLifecycle deletes"
	if err := r.store(ctx, inv, func(st *v1alpha1.AccountInvitationStatus) {
		st.Phase = v1alpha1.PhaseWithdrawn
		r.ready(st, metav1.ConditionFalse, commonv1.ReasonDeleting, ended)
	}); err != nil {
		return reconcile.Result{}, client.IgnoreNotFound(err)
	}
	r.rec.Event(inv, plumbingevent.Normal(reasonWithdrawn, actionWithdraw, ended))
	return reconcile.Result{}, r.release(ctx, inv)
}

// askSignedIn asks authn whether the person has signed in, under the name the account has
// now or under the invitation's: authn holds the one it was used with. A yes for either
// is a yes. Unknown comes with an error.
func (r *Reconciler) askSignedIn(ctx context.Context, inv *v1alpha1.AccountInvitation, own *idp.User) (provisioning.SignIn, error) {
	return r.ask(ctx, inv, own, provisioning.SignedIn, true)
}

// askReplaceable is askSignedIn before an account is replaced (provisioning.MayReplace).
func (r *Reconciler) askReplaceable(ctx context.Context, inv *v1alpha1.AccountInvitation, own *idp.User) (provisioning.SignIn, error) {
	return r.ask(ctx, inv, own, provisioning.MayReplace, true)
}

// ask asks with an audit record of each question, or without one (record false: a look that is repeated and decides about nothing yet).
func (r *Reconciler) ask(ctx context.Context, inv *v1alpha1.AccountInvitation, own *idp.User, read func(authn.Verdict, error, bool) provisioning.SignIn, record bool) (provisioning.SignIn, error) {
	names := []string{own.Username}
	if renamed(inv, own) {
		names = append(names, inv.Spec.Username)
	}
	for _, name := range names {
		p := request(inv)
		p.Username = name
		v, err := r.steps.CheckName(ctx, p, r.claimantOf(own.ID), record)
		switch signIn := read(v, err, r.opts.NamesReserved); signIn {
		case provisioning.HasSignedIn:
			return signIn, nil
		case provisioning.SignInUnknown:
			switch {
			case err != nil:
			case provisioning.HeldByAnother(v):
				err = provisioning.ErrNameHeldByAnother
			case v.ClaimedBy == authn.ClaimedByYou:
				err = errors.New("authn does not say signedIn: it needs 0.82.0 or later where names are reserved")
			default:
				err = errors.New("authn's answer does not show whether the person has signed in")
			}
			return signIn, err
		}
	}
	return provisioning.NotSignedIn, nil
}

// renamed reports whether the account has another name than the invitation gave it. The
// identity provider does not tell upper from lower case in a username.
func renamed(inv *v1alpha1.AccountInvitation, own *idp.User) bool {
	return !strings.EqualFold(own.Username, inv.Spec.Username)
}

// signedInMeanwhile asks once more, now that nobody can sign in to the account any more,
// and gives up the reservation: a name that is in use answers so, and that is the surest
// sign. Both come before the account is deleted. An error comes with what to say.
func (r *Reconciler) signedInMeanwhile(ctx context.Context, inv *v1alpha1.AccountInvitation, own *idp.User,
	ask func(context.Context, *v1alpha1.AccountInvitation, *idp.User) (provisioning.SignIn, error)) (yes bool, msg string, err error) {
	if own != nil {
		signIn, err := ask(ctx, inv, own)
		if signIn == provisioning.SignInUnknown {
			return false, "it could not be checked whether the person has signed in; it is tried again", err
		}
		yes = signIn == provisioning.HasSignedIn
		if yes && endedByRetention(inv) {
			return true, "", nil // the account stays, and so does the reservation of its name, which nobody may have signed in under yet
		}
	}
	if r.opts.NamesReserved {
		a := r.steps.Release(ctx, request(inv), *r.claimant(inv))
		if !a.Done() {
			return false, a.Message(), errors.New(a.Cause) // it says what an operator has to do
		}
		yes = yes || a.Outcome == authn.InUse
	}
	return yes, "", nil
}

// remove deletes the account for good, with its own audit record. One that is gone
// already gets none.
func (r *Reconciler) remove(ctx context.Context, inv *v1alpha1.AccountInvitation, id string) error {
	return r.steps.RemoveAccount(ctx, request(inv), r.remover, id)
}

// withdrawing says how far the withdrawal is. The wait of a step before it is over.
func (r *Reconciler) withdrawing(ctx context.Context, inv *v1alpha1.AccountInvitation, msg string) error {
	return r.store(ctx, inv, func(st *v1alpha1.AccountInvitationStatus) {
		st.Failures, st.NextAttemptAt = 0, nil
		r.ready(st, metav1.ConditionFalse, commonv1.ReasonDeleting, msg)
	})
}

// closeOwn disables this invitation's account, whatever it is called now. Whoever else has
// the username is not touched.
func (r *Reconciler) closeOwn(ctx context.Context, inv *v1alpha1.AccountInvitation) error {
	own, err := r.ownAccount(ctx, inv)
	if err != nil || own == nil {
		return err
	}
	return r.closeAccount(ctx, inv, own.Username, own.ID)
}

// closeAccount disables the account and ends its sessions, with one audit record per
// request sent: an account that is disabled already gets none.
func (r *Reconciler) closeAccount(ctx context.Context, inv *v1alpha1.AccountInvitation, username, id string) error {
	return r.steps.CloseAccount(ctx, request(inv), r.accounts, username, id)
}

// ownAccount is this invitation's account with the name it has now, nil when there is
// none: found by the UID it carries or, in a realm that does not keep the attribute, by
// the id its creation answered. An account that is neither is a stranger's.
func (r *Reconciler) ownAccount(ctx context.Context, inv *v1alpha1.AccountInvitation) (*idp.User, error) {
	id := inv.Status.KeycloakUserID
	users, err := r.steps.Gateway.UsersWithAttribute(ctx, AttributeInvitationUID, string(inv.UID))
	if err != nil {
		return nil, err
	}
	var own []idp.User
	for i := range users {
		if provisioning.CreatedFor(&users[i], AttributeInvitationUID, string(inv.UID)) && (id == "" || users[i].ID == id) {
			own = append(own, users[i])
		}
	}
	switch {
	case len(own) == 1:
		return &own[0], nil
	case len(own) > 1:
		return nil, fmt.Errorf("%d accounts carry the UID of the invitation", len(own))
	case id == "":
		return nil, nil // none was created, or none that can be told from a stranger's
	}
	holder, err := r.steps.Gateway.LookupUserID(ctx, inv.Spec.Username)
	if err != nil || holder != id {
		return nil, err
	}
	return &idp.User{ID: id, Username: inv.Spec.Username}, nil
}

// leave deletes the GroupMemberships made for this invitation. left says that some are
// still on their way out.
func (r *Reconciler) leave(ctx context.Context, inv *v1alpha1.AccountInvitation) (left bool, err error) {
	for _, want := range r.memberships(inv) {
		key := client.ObjectKeyFromObject(want)
		gm := &groupmembershipv1alpha1.GroupMembership{}
		err := r.reader.Get(ctx, key, gm)
		if err == nil && gm.Annotations[AnnotationInvitationUID] == string(inv.UID) {
			if gm.DeletionTimestamp.IsZero() {
				err = r.steps.Leave(ctx, request(inv), gm)
			}
			if err == nil {
				err = r.reader.Get(ctx, key, gm)
				left = left || err == nil
			}
		}
		if err != nil && !kerrors.IsNotFound(err) {
			return false, err
		}
	}
	return left, nil
}
