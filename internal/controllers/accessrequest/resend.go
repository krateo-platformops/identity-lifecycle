package accessrequest

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"time"

	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/util/retry"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/naming"
)

// Resending the confirmation email.
//
// The intake files an AccessRequestConfirmation with spec.resend set, for the
// submission named after the address (it never reads a submission, so it
// cannot know whether one exists), and answers the requester at once with the
// same body whatever the address. This reconciler acts on that ticket and
// deletes it: nobody reads its answer.
//
// A resend does NOT invalidate the link the requester already holds. Anyone
// knowing a pending address can ask for a resend, so a resend that replaced
// the live token would let a stranger kill the real requester's link, and
// one whose mail then failed would leave no live link at all. Instead the
// submission has TWO token slots: status.tokenHash (the current link, with
// its own expiry, which a resend never extends) and status.nextTokenHash
// (the link a resend emailed, with its own expiry). A resend writes only the
// next slot, replacing any earlier next token, so at most two links are ever
// live. The first use of the next link promotes it and the earlier link stops
// working; the first use of the current link clears the next one. A failed
// resend mail leaves the next hash stored (it simply never arrived), the
// budget spent, and the requester's link untouched.
//
// Every decision is on uncached reads (the reader), one worker, and the
// budget is spent on the submission before anything is sent (a crash gives no
// free email). The whole gate is re-evaluated on every conflict retry, on the
// fresh submission and a fresh read of the address's request:
//
//   - only a submission still awaiting confirmation resends: its first email
//     sent, at least one live link, no AccessRequest filed for the address,
//     not being deleted. Anything else is dropped silently;
//   - at most MaxResends over the request's life, at least ResendInterval
//     apart (both persisted on the submission: this is the only gate on a
//     resend per address, the intake keeps no per-address state);
//   - the new link lasts TTL from the resend; the username-check and
//     final-submit budgets are NOT reset: a resend buys a link, never more
//     tries at names.

// ResendReconciler answers resend tickets.
type ResendReconciler struct {
	*SubmissionReconciler
}

// NewResendReconciler builds the reconciler on the submission reconciler's
// mail sender, settings, audit and clients.
func NewResendReconciler(subs *SubmissionReconciler) *ResendReconciler {
	return &ResendReconciler{SubmissionReconciler: subs}
}

// resendTickets selects the tickets this reconciler owns; confirmationTickets
// the rest. Two controllers on one kind, each with its own predicate.
var (
	resendTickets       = predicate.NewPredicateFuncs(func(o client.Object) bool { return isResend(o) })
	confirmationTickets = predicate.NewPredicateFuncs(func(o client.Object) bool { return !isResend(o) })
)

func isResend(o client.Object) bool {
	c, ok := o.(*accessrequestv1alpha1.AccessRequestConfirmation)
	return ok && c.Spec.Resend
}

// SetupResends adds the resend controller to mgr.
func SetupResends(mgr ctrl.Manager, r *ResendReconciler, name string) error {
	return ctrl.NewControllerManagedBy(mgr).
		Named(name).
		WithOptions(ConfirmationControllerOptions()).
		For(&accessrequestv1alpha1.AccessRequestConfirmation{}, builder.WithPredicates(resendTickets)).
		Complete(r)
}

// Reconcile implements reconcile.Reconciler.
func (r *ResendReconciler) Reconcile(ctx context.Context, req reconcile.Request) (reconcile.Result, error) {
	ctx, span := r.tracer.Start(ctx, "accessrequest.resend")
	defer span.End()

	conf := &accessrequestv1alpha1.AccessRequestConfirmation{}
	if err := r.reader.Get(ctx, req.NamespacedName, conf); err != nil {
		return reconcile.Result{}, client.IgnoreNotFound(err)
	}
	if !conf.DeletionTimestamp.IsZero() || !conf.Spec.Resend {
		return reconcile.Result{}, nil
	}
	now := r.now()
	// A ticket older than ResultTTL is stale (a backlog, a restarted
	// controller): dropped, not acted on. The requester asks again.
	// Resend retracted (intake.resendEnabled false): the ticket is dropped unacted on, so none lingers.
	stale := r.opts.ResendDisabled || !conf.CreationTimestamp.IsZero() && !now.Before(conf.CreationTimestamp.Add(r.opts.ResultTTL))
	if !stale {
		if err := r.resend(ctx, conf.Namespace, conf.Spec.Submission, now); err != nil {
			// Retried with backoff until the ticket is stale, then dropped.
			return reconcile.Result{}, err
		}
	}
	err := r.kube.Delete(ctx, conf, client.Preconditions{UID: &conf.UID})
	if kerrors.IsNotFound(err) {
		return reconcile.Result{}, nil
	}
	return reconcile.Result{}, err
}

// resend re-sends the confirmation email of the named submission when it is
// still awaiting confirmation and its budget allows. Every other case is nil:
// the ticket is dropped, and nothing tells the requester which case it was.
func (r *ResendReconciler) resend(ctx context.Context, namespace, name string, now time.Time) error {
	raw := make([]byte, 32)
	if _, err := r.rand(raw); err != nil {
		return fmt.Errorf("cannot generate the confirmation token: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(token))
	key := client.ObjectKey{Namespace: namespace, Name: name}
	var sub *accessrequestv1alpha1.AccessRequestSubmission
	allowed := false
	// Gate and write in one conflict-retried step: each attempt reads the
	// submission and the address's request afresh and decides again.
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		allowed = false
		fresh := &accessrequestv1alpha1.AccessRequestSubmission{}
		if err := r.reader.Get(ctx, key, fresh); err != nil {
			return client.IgnoreNotFound(err)
		}
		if !r.pending(fresh, now) {
			return nil
		}
		arKey := client.ObjectKey{Namespace: fresh.Namespace, Name: naming.RequestName(fresh.Spec.Email)}
		switch err := r.reader.Get(ctx, arKey, &accessrequestv1alpha1.AccessRequest{}); {
		case err == nil:
			return nil // the link was used: nothing is pending
		case !kerrors.IsNotFound(err):
			return err
		}
		st := &fresh.Status
		if int(st.Resends) >= r.opts.MaxResends ||
			(st.LastResendAt != nil && now.Before(st.LastResendAt.Add(r.opts.ResendInterval))) {
			return nil
		}
		// Never overwrite the only live link: with the current link expired and
		// the next one live, the next one becomes the current one first.
		if (st.ExpiresAt == nil || !now.Before(st.ExpiresAt.Time)) && st.NextTokenHash != "" &&
			st.NextExpiresAt != nil && now.Before(st.NextExpiresAt.Time) {
			st.SupersededHash = st.TokenHash
			st.TokenHash, st.ExpiresAt = st.NextTokenHash, st.NextExpiresAt
			st.NextTokenHash, st.NextExpiresAt = "", nil
		}
		if st.NextTokenHash != "" {
			st.SupersededHash = st.NextTokenHash
		}
		st.Resends++
		st.LastResendAt = &metav1.Time{Time: now}
		st.NextTokenHash = hex.EncodeToString(sum[:])
		st.NextExpiresAt = &metav1.Time{Time: now.Add(r.opts.TTL)}
		if err := r.kube.Status().Update(ctx, fresh); err != nil {
			return err
		}
		sub, allowed = fresh, true
		return nil
	})
	if err != nil {
		return fmt.Errorf("cannot persist the resend: %w", err)
	}
	if !allowed {
		r.log.Info("Resend dropped", "submission", name)
		return nil
	}
	const failure = "the resent confirmation email failed at %s; the earlier link still works"
	if err := r.deliver(ctx, sub, token, auditActionResendEmail, failure); err != nil {
		// Not retried: a retry would mint another token and spend another resend.
		r.log.Info("The resent confirmation email failed", "submission", name, "error", err.Error())
	}
	return nil
}

// pending: the submission still awaits confirmation: its first email is out,
// at least one link is live, and it is not being deleted.
func (r *ResendReconciler) pending(sub *accessrequestv1alpha1.AccessRequestSubmission, now time.Time) bool {
	return sub.DeletionTimestamp.IsZero() && sub.Name == naming.SubmissionName(sub.Spec.Email) &&
		sub.Status.EmailSentAt != nil && sub.Status.TokenHash != "" && now.Before(lastExpiry(sub))
}
