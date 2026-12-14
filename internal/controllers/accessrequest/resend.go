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
// A resend REPLACES the token. A new one is generated, its SHA-256 overwrites
// status.tokenHash (the only place a token's hash lives), and the link is
// emailed again: the previous link stops verifying at that write, so a
// submission never has more than one live token however often a resend is
// asked. Invalidating without replacing would leave the requester with no
// link; minting a second live one would let a resend loop leave any number
// of live tokens in an inbox.
//
// Every decision is on uncached reads (the reader), one worker, and the
// budget is spent on the submission before anything is sent (a crash gives no
// free email):
//
//   - only a submission still awaiting confirmation resends: its first email
//     sent, not expired, no AccessRequest filed for the address, not being
//     deleted. Anything else is dropped silently;
//   - at most MaxResends over the request's life, at least ResendInterval
//     apart (both persisted on the submission: the intake's per-address
//     bucket is only best effort, per replica);
//   - the expiry restarts from the resend (the email says the link lasts TTL),
//     so a request lives at most (1+MaxResends) x TTL; the username-check and
//     final-submit budgets are NOT reset: a resend buys a new link, never
//     more tries at names.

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
	stale := !conf.CreationTimestamp.IsZero() && !now.Before(conf.CreationTimestamp.Add(r.opts.ResultTTL))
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
	sub := &accessrequestv1alpha1.AccessRequestSubmission{}
	err := r.reader.Get(ctx, client.ObjectKey{Namespace: namespace, Name: name}, sub)
	switch {
	case kerrors.IsNotFound(err):
		return nil
	case err != nil:
		return err
	}
	log := r.log.WithValues("submission", sub.Name)
	if !sub.DeletionTimestamp.IsZero() || sub.Name != naming.SubmissionName(sub.Spec.Email) ||
		sub.Status.TokenHash == "" || sub.Status.EmailSentAt == nil ||
		sub.Status.ExpiresAt == nil || !now.Before(sub.Status.ExpiresAt.Time) {
		return nil
	}
	// The address already has a request: the link was used, nothing is pending.
	arKey := client.ObjectKey{Namespace: sub.Namespace, Name: naming.RequestName(sub.Spec.Email)}
	switch err := r.reader.Get(ctx, arKey, &accessrequestv1alpha1.AccessRequest{}); {
	case err == nil:
		return nil
	case !kerrors.IsNotFound(err):
		return err
	}

	raw := make([]byte, 32)
	if _, err := r.rand(raw); err != nil {
		return fmt.Errorf("cannot generate the confirmation token: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(token))

	// Spend the budget and replace the token in ONE status write; on a
	// conflict the gate is evaluated again on the fresh submission.
	allowed := false
	if err := r.persist(ctx, sub, func(s *accessrequestv1alpha1.AccessRequestSubmission) {
		st := &s.Status
		allowed = int(st.Resends) < r.opts.MaxResends &&
			(st.LastResendAt == nil || !now.Before(st.LastResendAt.Add(r.opts.ResendInterval)))
		if !allowed {
			return
		}
		st.Resends++
		st.LastResendAt = &metav1.Time{Time: now}
		st.TokenHash = hex.EncodeToString(sum[:])
		st.ExpiresAt = &metav1.Time{Time: now.Add(r.opts.TTL)}
	}); err != nil {
		return fmt.Errorf("cannot persist the resend: %w", err)
	}
	if !allowed {
		log.Info("Resend dropped: the budget is spent or too recent")
		return nil
	}
	if err := r.deliver(ctx, sub, token, auditActionResendEmail); err != nil {
		// The ticket is dropped, not retried: a retry would mint another token and
		// spend another resend. The requester can ask again once the interval passes.
		log.Info("The resent confirmation email failed", "error", err.Error())
	}
	return nil
}
