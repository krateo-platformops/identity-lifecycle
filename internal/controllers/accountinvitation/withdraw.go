package accountinvitation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"

	"github.com/krateo-platformops/identity-lifecycle/apis/accountinvitation/v1alpha1"
	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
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
	auditActionDisable = "deactivate.user"
	auditActionLogout  = "session.logout"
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
		})
		gm.Annotations[AnnotationInvitation] = inv.Name
		gm.Annotations[AnnotationInvitationUID] = string(inv.UID)
		all = append(all, gm)
	}
	return all
}

// withdraw ends an invitation that is being deleted. Before the first sign-in the account
// is disabled, its sessions are ended and the memberships of this invitation deleted;
// afterwards nothing is touched. The account itself is never deleted. Every step can be
// repeated, and the finalizer goes last. A failure is returned: the queue's backoff tries
// again (Setup), because a next attempt in the status belongs to phase Creating alone.
func (r *Reconciler) withdraw(ctx context.Context, inv *v1alpha1.AccountInvitation) (reconcile.Result, error) {
	if inv.Status.SignedInAt != nil {
		return reconcile.Result{}, r.release(ctx, inv)
	}
	if inv.GetCondition(commonv1.TypeReady).Reason != commonv1.ReasonDeleting {
		if err := r.withdrawing(ctx, inv, "the invitation is being withdrawn"); err != nil {
			return reconcile.Result{}, client.IgnoreNotFound(err)
		}
	}
	failed := func(msg string, err error) (reconcile.Result, error) {
		if serr := r.withdrawing(ctx, inv, msg); serr != nil {
			return reconcile.Result{}, client.IgnoreNotFound(serr)
		}
		return reconcile.Result{}, fmt.Errorf("%s: %w", msg, err)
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
	ended := "the invitation was withdrawn; no account was found"
	if own != nil {
		ended = "the invitation was withdrawn; the account is disabled"
		// A pass may have stopped before it stored the id: authn is asked by it below.
		if err := r.store(ctx, inv, func(st *v1alpha1.AccountInvitationStatus) { st.KeycloakUserID = own.ID }); err != nil {
			return reconcile.Result{}, client.IgnoreNotFound(err)
		}
		// Asked now, not taken from an earlier look: somebody who has signed in keeps the
		// account. Without an answer nothing is decided.
		v, err := r.steps.CheckName(ctx, request(inv), r.claimant(inv), true)
		switch provisioning.SignedIn(v, err, r.opts.NamesReserved) {
		case provisioning.SignInUnknown:
			if err == nil {
				err = errors.New("authn does not say signedIn: it needs 0.82.0 or later where names are reserved")
			}
			return failed("it could not be checked whether the person has signed in; it is tried again", err)
		case provisioning.HasSignedIn:
			r.rec.Event(inv, plumbingevent.Normal(reasonKept, actionWithdraw, "the person has signed in: the account stays as it is"))
			return reconcile.Result{}, r.release(ctx, inv)
		}
		if err := r.closeAccount(ctx, inv, own.Username); err != nil {
			return failed("the account could not be disabled; it is tried again", err)
		}
	}
	if err := r.leave(ctx, inv); err != nil {
		return failed("a group membership could not be deleted; it is tried again", err)
	}
	if r.opts.NamesReserved && inv.Status.KeycloakUserID != "" {
		a := r.steps.Release(ctx, request(inv), *r.claimant(inv))
		if !a.Done() {
			return failed(a.Message(), errors.New(a.Cause)) // it says what an operator has to do
		}
		if a.Outcome == authn.InUse {
			// Between the question above and the disabling. An administrator asked for the
			// withdrawal: the account stays disabled, and the name stays with it.
			r.rec.Event(inv, plumbingevent.Warning(reasonSignedInMeanwhile, actionWithdraw, errors.New("the person signed in while the invitation was withdrawn: the account stays disabled")))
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
	return r.closeAccount(ctx, inv, own.Username)
}

// closeAccount disables the account and ends its sessions, with one audit record per
// request sent: an account that is disabled already gets none.
func (r *Reconciler) closeAccount(ctx context.Context, inv *v1alpha1.AccountInvitation, username string) error {
	record := func(action, verb, success, failure string, w idp.Write, err error) {
		if w.Sent() || err != nil {
			provisioning.Emit(ctx, r.audit, request(inv), provisioning.Record{Action: action, Verb: verb, Address: r.steps.Address,
				Success: success, Failure: failure, Write: w, Err: err})
		}
	}
	w, err := r.accounts.Disable(ctx, username)
	record(auditActionDisable, "put", "account disabled", "account disable failed", w, err)
	if err != nil {
		return err
	}
	w, err = r.accounts.Logout(ctx, username)
	record(auditActionLogout, "post", "sessions revoked", "session revocation failed", w, err)
	return err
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

// leave deletes the GroupMemberships made for this invitation.
func (r *Reconciler) leave(ctx context.Context, inv *v1alpha1.AccountInvitation) error {
	for _, want := range r.memberships(inv) {
		gm := &groupmembershipv1alpha1.GroupMembership{}
		err := r.reader.Get(ctx, client.ObjectKeyFromObject(want), gm)
		if err == nil && gm.Annotations[AnnotationInvitationUID] == string(inv.UID) {
			err = r.kube.Delete(ctx, gm, client.Preconditions{UID: &gm.UID})
		}
		if err != nil && !kerrors.IsNotFound(err) {
			return err
		}
	}
	return nil
}
