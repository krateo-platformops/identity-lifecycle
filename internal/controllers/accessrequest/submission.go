package accessrequest

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"time"

	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/trace"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/util/retry"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/krateo-platformops/audit"
	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/mail"
	"github.com/krateo-platformops/identity-lifecycle/internal/naming"
	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
)

// Email confirmation, before a request exists.
//
// The intake files an AccessRequestSubmission (sub-<hash of the email>): the
// form, without a username. The controller generates a 256-bit one-time
// token, stores only its SHA-256 (status.tokenHash) and the expiry, and emails
// the link <linkBaseURL>#s=<submission>&t=<token>: the token is in the
// fragment, so it reaches no server, access log or Referer. On that page the
// requester chooses a username: each check, and the final submit, is an
// AccessRequestConfirmation the intake files (confirmation.go). An
// unconfirmed submission is deleted at its expiry. A submission for an email
// that already has an AccessRequest is deleted and files nothing (one request
// per address while it exists); the address's owner gets a short notice
// email, at most once per window (repeat_notice.go).

// Defaults.
const (
	DefaultConfirmationTTL = 24 * time.Hour
	// DefaultMaxNameChecks is how many username checks one token may spend.
	DefaultMaxNameChecks = 10
	// DefaultMaxFinalSubmits is how many final submits one token may spend.
	DefaultMaxFinalSubmits = 3
	// DefaultResultTTL is how long an answered confirmation is kept unread.
	DefaultResultTTL = time.Minute
	// DefaultMaxResends is how many times one request's confirmation email
	// may be re-sent.
	DefaultMaxResends = 3
	// DefaultResendInterval is the least time between two resends of one request.
	DefaultResendInterval = time.Minute
	// DefaultEmailBackoffBase and DefaultEmailBackoffMax bound the wait between
	// two attempts to send the first confirmation email: doubling from the base
	// up to the maximum, like the CRM writes and the username re-checks.
	DefaultEmailBackoffBase = 30 * time.Second
	DefaultEmailBackoffMax  = 10 * time.Minute
)

// Event reasons.
const (
	reasonConfirmationSent   plumbingevent.Reason = "ConfirmationEmailSent"
	reasonConfirmationFailed plumbingevent.Reason = "ConfirmationEmailFailed"
	actionConfirm            plumbingevent.Action = "Confirm"
)

// Submission audit actions and bodies.
const (
	auditActionConfirmationEmail = "email.confirmation"
	auditActionResendEmail       = "email.confirmation.resend"
	auditActionRequestCreate     = "accessrequest.create"
	auditActionSubmissionDelete  = "submission.delete"
	auditActionConfirmDelete     = "confirmation.delete"
	auditActionConfirmAnswer     = "confirmation.answer"
)

var submissionBodies = map[string][2]string{
	auditActionConfirmationEmail: {"confirmation email sent", "confirmation email failed"},
	auditActionResendEmail:       {"confirmation email re-sent", "confirmation email re-send failed"},
	auditActionRepeatEmail:       {"repeat-request email sent", "repeat-request email failed"},
	auditActionRequestCreate:     {"access request filed", "access request filing failed"},
	auditActionSubmissionDelete:  {"submission deleted", "submission deletion failed"},
	auditActionConfirmDelete:     {"confirmation deleted", "confirmation deletion failed"},
	auditActionConfirmAnswer:     {"confirmation answered", "confirmation answer failed"},
	auditActionNameCheck:         {"username check answered", "username check failed"},
	auditActionConsentRecord:     {bodyConsentRecorded, bodyConsentRecorded},
}

// TypeConfirmationEmail is the submission's condition on its email.
const TypeConfirmationEmail commonv1.ConditionType = "ConfirmationEmail"

// SubmissionReconciler reconciles AccessRequestSubmissions: the confirmation
// email, the expiry, one request per address.
type SubmissionReconciler struct {
	kube   client.Client
	reader client.Reader
	mail   mail.Sender
	opts   ConfirmationSettings
	log    logging.Logger
	rec    plumbingevent.Recorder
	audit  *audit.Emitter
	tracer trace.Tracer
	now    func() time.Time
	rand   func([]byte) (int, error)
}

// ConfirmationSettings configure the confirmation.
type ConfirmationSettings struct {
	// RefusedNames are the lists of names no new account may have.
	RefusedNames naming.Refused

	// LinkBaseURL is the requester's confirmation page, e.g.
	// https://cmp.example.com/public/request-access-confirm.
	LinkBaseURL string
	TTL         time.Duration
	// MaxNameChecks is how many username checks one token may spend.
	MaxNameChecks int32
	// MaxFinalSubmits is how many final submits one token may spend.
	MaxFinalSubmits int32
	// ResultTTL is how long an answered confirmation is kept unread.
	ResultTTL time.Duration
	// MaxResends is how many times one request's confirmation email may be
	// re-sent (each resend replaces the token); ResendInterval is the least
	// time between two. Both are persisted on the submission.
	MaxResends int
	// ResendDisabled: resend tickets are deleted unacted on.
	ResendDisabled bool
	ResendInterval time.Duration
	Subject        string
	// EmailBackoffBase and EmailBackoffMax: the wait after a failed first
	// confirmation email doubles from the base up to the maximum.
	EmailBackoffBase time.Duration
	EmailBackoffMax  time.Duration
	// DisableRepeatNotice turns the email to an address that already has a
	// request off (it is on by default).
	DisableRepeatNotice bool
	// RepeatNoticeWindow is the minimum time between two such emails to one address.
	RepeatNoticeWindow time.Duration
	// PortalURL is the sign-in link named in the notice, used verbatim
	// (repeatNotice.signInUrl); when empty, the origin of LinkBaseURL, which
	// is wrong for a portal served under a path prefix.
	PortalURL string
}

func (s *ConfirmationSettings) defaults() {
	if s.TTL <= 0 {
		s.TTL = DefaultConfirmationTTL
	}
	if s.MaxNameChecks <= 0 {
		s.MaxNameChecks = DefaultMaxNameChecks
	}
	if s.MaxFinalSubmits <= 0 {
		s.MaxFinalSubmits = DefaultMaxFinalSubmits
	}
	if s.ResultTTL <= 0 {
		s.ResultTTL = DefaultResultTTL
	}
	if s.MaxResends <= 0 {
		s.MaxResends = DefaultMaxResends
	}
	if s.ResendInterval <= 0 {
		s.ResendInterval = DefaultResendInterval
	}
	if s.RepeatNoticeWindow <= 0 {
		s.RepeatNoticeWindow = DefaultRepeatNoticeWindow
	}
	if s.EmailBackoffBase <= 0 {
		s.EmailBackoffBase = DefaultEmailBackoffBase
	}
	if s.EmailBackoffMax < s.EmailBackoffBase {
		s.EmailBackoffMax = max(s.EmailBackoffBase, DefaultEmailBackoffMax)
	}
	if s.PortalURL == "" {
		s.PortalURL = portalURLOf(s.LinkBaseURL)
	}
	if s.Subject == "" {
		s.Subject = "Confirm your Krateo account request"
	}
}

// NewSubmissionReconciler builds the reconciler.
func NewSubmissionReconciler(kube client.Client, reader client.Reader, sender mail.Sender, s ConfirmationSettings,
	log logging.Logger, rec plumbingevent.Recorder, em *audit.Emitter) *SubmissionReconciler {
	s.defaults()
	return &SubmissionReconciler{kube: kube, reader: reader, mail: sender, opts: s, log: log, rec: rec, audit: em,
		tracer: otel.Tracer(tracerName), now: time.Now, rand: rand.Read}
}

// submissionEvents decides which events wake the submission controller. Its
// own status writes (a token hash, a condition, the attempt count) must not:
// each would queue the submission at once, past the rate limiter, and a mail
// server that refuses was then tried every few milliseconds. A new object, a
// change of the spec, labels or annotations, and a delete wake it; the time
// of the next attempt, and of the expiry, are RequeueAfter and stored.
var submissionEvents = predicate.Or[client.Object](
	predicate.GenerationChangedPredicate{},
	predicate.AnnotationChangedPredicate{},
	predicate.LabelChangedPredicate{},
)

// SetupSubmissions adds the submission controller to mgr.
func SetupSubmissions(mgr ctrl.Manager, r *SubmissionReconciler, name string) error {
	return ctrl.NewControllerManagedBy(mgr).
		Named(name).
		For(&accessrequestv1alpha1.AccessRequestSubmission{}, builder.WithPredicates(submissionEvents)).
		Complete(r)
}

// Reconcile implements reconcile.Reconciler.
func (r *SubmissionReconciler) Reconcile(ctx context.Context, req reconcile.Request) (reconcile.Result, error) {
	ctx, span := r.tracer.Start(ctx, "accessrequest.submission")
	defer span.End()

	// Read uncached: every branch below acts on the status (a token hash, a
	// sent email), and the informer lags the status writes this reconciler
	// has just made. Deciding on the cache resent the email once per stale
	// read and compared confirmations with a hash already replaced.
	sub := &accessrequestv1alpha1.AccessRequestSubmission{}
	if err := r.reader.Get(ctx, req.NamespacedName, sub); err != nil {
		return reconcile.Result{}, client.IgnoreNotFound(err)
	}
	if !sub.DeletionTimestamp.IsZero() {
		return reconcile.Result{}, nil
	}
	now := r.now()
	log := r.log.WithValues("submission", sub.Name, "namespace", sub.Namespace)

	// Only the intake's names: one submission per address.
	if sub.Name != naming.SubmissionName(sub.Spec.Email) {
		log.Info("Submission not named after its email; deleted")
		return reconcile.Result{}, r.discard(ctx, sub)
	}
	// One request per address while it exists: no email, no second request.
	arKey := client.ObjectKey{Namespace: sub.Namespace, Name: naming.RequestName(sub.Spec.Email)}
	existing := &accessrequestv1alpha1.AccessRequest{}
	if err := r.reader.Get(ctx, arKey, existing); err == nil {
		return r.repeatRequest(ctx, log, sub, existing)
	} else if !kerrors.IsNotFound(err) {
		return reconcile.Result{}, err
	}
	if last := lastExpiry(sub); !last.IsZero() && !now.Before(last) {
		log.Info("Submission expired unconfirmed; deleted")
		return reconcile.Result{}, r.discard(ctx, sub)
	}

	if sub.Status.EmailSentAt == nil {
		// The next attempt has a time that is stored: whatever wakes the
		// controller (a restart, a resync, an update) does not send before it.
		if next := sub.Status.NextEmailAttemptAt; next != nil && now.Before(next.Time) {
			return reconcile.Result{RequeueAfter: r.untilAttempt(sub, now)}, nil
		}
		if err := r.sendConfirmation(ctx, sub); err != nil {
			var ra *retryLater
			if errors.As(err, &ra) {
				// Not returned as an error: the runtime's rate limiter does not know
				// the stored time, and a status write must never be what retries.
				log.Info("The confirmation email failed; the next attempt is stored", "attempts", ra.attempts, "next", ra.next.Format(time.RFC3339), "error", err.Error())
				return reconcile.Result{RequeueAfter: r.untilAttempt(sub, now)}, nil
			}
			return reconcile.Result{}, err
		}
	}
	return reconcile.Result{RequeueAfter: lastExpiry(sub).Sub(now) + time.Second}, nil
}

// untilAttempt is the wait until the stored next attempt, and never beyond the
// expiry (an unconfirmed submission is deleted then).
func (r *SubmissionReconciler) untilAttempt(sub *accessrequestv1alpha1.AccessRequestSubmission, now time.Time) time.Duration {
	d := sub.Status.NextEmailAttemptAt.Sub(now)
	if last := lastExpiry(sub); !last.IsZero() && last.Sub(now)+time.Second < d {
		d = last.Sub(now) + time.Second
	}
	return max(d, time.Second)
}

// retryLater is a failed first send whose next attempt is stored.
type retryLater struct {
	attempts int32
	next     time.Time
	cause    error
}

func (e *retryLater) Error() string { return e.cause.Error() }
func (e *retryLater) Unwrap() error { return e.cause }

// emailDelay is the wait before attempt n+1, n >= 1: doubling from the base up to the maximum.
func (r *SubmissionReconciler) emailDelay(n int32) time.Duration {
	d := r.opts.EmailBackoffBase
	for i := int32(1); i < n && d < r.opts.EmailBackoffMax; i++ {
		d *= 2
	}
	return min(d, r.opts.EmailBackoffMax)
}

// lastExpiry is when the last live link stops working: the later of the
// current link's expiry and the next one's. Zero when none is set.
func lastExpiry(sub *accessrequestv1alpha1.AccessRequestSubmission) time.Time {
	var last time.Time
	if t := sub.Status.ExpiresAt; t != nil {
		last = t.Time
	}
	if t := sub.Status.NextExpiresAt; t != nil && sub.Status.NextTokenHash != "" && t.After(last) {
		last = t.Time
	}
	return last
}

// sendConfirmation generates a token, persists its hash and the expiry, then
// sends the link. The hash is persisted first, so the link the requester gets
// always verifies; a failed send makes a new token on the retry.
func (r *SubmissionReconciler) sendConfirmation(ctx context.Context, sub *accessrequestv1alpha1.AccessRequestSubmission) error {
	raw := make([]byte, 32)
	if _, err := r.rand(raw); err != nil {
		return fmt.Errorf("cannot generate the confirmation token: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(token))
	now := r.now()
	if err := r.persist(ctx, sub, func(s *accessrequestv1alpha1.AccessRequestSubmission) {
		st := &s.Status
		st.Phase = accessrequestv1alpha1.PhaseUnconfirmed
		st.TokenHash = hex.EncodeToString(sum[:])
		if st.ExpiresAt == nil {
			st.ExpiresAt = &metav1.Time{Time: now.Add(r.opts.TTL)}
		}
	}); err != nil {
		return fmt.Errorf("cannot persist the confirmation: %w", err)
	}
	return r.deliverFirst(ctx, sub, token)
}

// deliverFirst is the first confirmation email: a failure stores the attempt and the time of the next in the same
// write as the condition.
func (r *SubmissionReconciler) deliverFirst(ctx context.Context, sub *accessrequestv1alpha1.AccessRequestSubmission, token string) error {
	var next time.Time
	var attempts int32
	err := r.send(ctx, sub, token, auditActionConfirmationEmail, func(stage string, s *accessrequestv1alpha1.AccessRequestSubmission) string {
		attempts = s.Status.EmailAttempts + 1
		next = r.now().Add(r.emailDelay(attempts))
		s.Status.EmailAttempts = attempts
		s.Status.NextEmailAttemptAt = &metav1.Time{Time: next}
		return fmt.Sprintf("the confirmation email failed at %s (attempt %d); the next attempt is at %s", stage, attempts, next.UTC().Format(time.RFC3339))
	})
	if err != nil && !next.IsZero() {
		return &retryLater{attempts: attempts, next: next, cause: err}
	}
	return err
}

// deliver emails the link for token and records the outcome: the audit event
// (action), the ConfirmationEmail condition, and an Event. The token's hash
// is already persisted.
func (r *SubmissionReconciler) deliver(ctx context.Context, sub *accessrequestv1alpha1.AccessRequestSubmission, token, action, failure string) error {
	return r.send(ctx, sub, token, action, func(stage string, _ *accessrequestv1alpha1.AccessRequestSubmission) string {
		return fmt.Sprintf(failure, stage)
	})
}

// send is deliver with the failure's message (and any status it stores with it) made by onFail.
func (r *SubmissionReconciler) send(ctx context.Context, sub *accessrequestv1alpha1.AccessRequestSubmission, token, action string,
	onFail func(stage string, s *accessrequestv1alpha1.AccessRequestSubmission) string) error {
	link := r.opts.LinkBaseURL + "#s=" + url.QueryEscape(sub.Name) + "&t=" + token
	// No requester-supplied text: anyone can file a form for any address, so
	// what they typed (a name, a URL) must never reach that inbox.
	body, err := confirmationBody(r.opts.TTL, link)
	if err != nil {
		return err
	}
	w, err := r.mail.Send(ctx, sub.Spec.Email, r.opts.Subject, body)
	r.emitEmailAction(ctx, sub, w, err, action)
	if err != nil {
		var me *mail.Error
		stage := "send"
		if errors.As(err, &me) {
			stage = me.Stage
			if me.Hint != "" {
				stage += " (" + me.Hint + ")"
			}
		}
		var msg string
		_ = r.persist(ctx, sub, func(s *accessrequestv1alpha1.AccessRequestSubmission) {
			msg = onFail(stage, s)
			s.SetConditions(r.condition(s, metav1.ConditionFalse, "Failed", msg))
		})
		r.rec.Event(sub, plumbingevent.Warning(reasonConfirmationFailed, actionConfirm, errors.New(msg)))
		return fmt.Errorf("cannot send the confirmation email: %w", err)
	}
	at := metav1.Time{Time: r.now()}
	if err := r.persist(ctx, sub, func(s *accessrequestv1alpha1.AccessRequestSubmission) {
		if s.Status.EmailSentAt == nil { // a resend keeps the first send's time (LastResendAt records it)
			s.Status.EmailSentAt = &at
			// The mail promises the link lives for the TTL: it counts from the first successful send, not from the
			// first attempt (a submission whose mail never goes out is deleted at the first attempt's expiry).
			s.Status.ExpiresAt = &metav1.Time{Time: at.Add(r.opts.TTL)}
		}
		s.Status.EmailAttempts, s.Status.NextEmailAttemptAt = 0, nil
		s.SetConditions(r.condition(s, metav1.ConditionTrue, "Sent", "the confirmation email was accepted for sending"))
	}); err != nil {
		return fmt.Errorf("sent the confirmation email, but cannot persist it: %w", err)
	}
	r.rec.Event(sub, plumbingevent.Normal(reasonConfirmationSent, actionConfirm, "the confirmation email was accepted for sending"))
	return nil
}

// condition is the ConfirmationEmail condition; its LastTransitionTime moves only when its status does.
func (r *SubmissionReconciler) condition(s *accessrequestv1alpha1.AccessRequestSubmission, status metav1.ConditionStatus, reason, msg string) commonv1.Condition {
	at := metav1.NewTime(r.now())
	if old := s.GetCondition(TypeConfirmationEmail); old.Status == status && !old.LastTransitionTime.IsZero() {
		at = old.LastTransitionTime
	}
	return commonv1.Condition{Type: TypeConfirmationEmail, Status: status, LastTransitionTime: at, Reason: commonv1.ConditionReason(reason), Message: msg}
}

func ttlText(d time.Duration) string {
	if d%time.Hour == 0 {
		return fmt.Sprintf("%d hours", int(d/time.Hour))
	}
	return d.String()
}

// discard deletes the submission. Its confirmations are answered Expired
// from then on, and deleted on their own TTL.
func (r *SubmissionReconciler) discard(ctx context.Context, sub *accessrequestv1alpha1.AccessRequestSubmission) error {
	return discardSubmission(ctx, r.kube, r.audit, r.reader, sub)
}

func discardSubmission(ctx context.Context, kube client.Client, em *audit.Emitter, reader client.Reader,
	sub *accessrequestv1alpha1.AccessRequestSubmission) error {
	err := kube.Delete(ctx, sub, client.Preconditions{UID: &sub.UID})
	if kerrors.IsNotFound(err) {
		return nil
	}
	emitKube(ctx, em, reader, sub, "", auditActionSubmissionDelete, "delete", "DELETE", kubeRef{
		resource: accessrequestv1alpha1.AccessRequestSubmissionResource, kind: "AccessRequestSubmission",
		namespace: sub.Namespace, name: sub.Name, uid: string(sub.UID), resourceVersion: sub.ResourceVersion}, err)
	return err
}

// persist applies mutate to the submission's status and writes it. On a
// conflict it re-reads the submission and applies mutate again to what it
// read, so a write never replaces a newer status with an older one.
func (r *SubmissionReconciler) persist(ctx context.Context, sub *accessrequestv1alpha1.AccessRequestSubmission,
	mutate func(*accessrequestv1alpha1.AccessRequestSubmission)) error {
	return persistSubmission(ctx, r.kube, r.reader, sub, mutate)
}

func persistSubmission(ctx context.Context, kube client.Client, reader client.Reader, sub *accessrequestv1alpha1.AccessRequestSubmission,
	mutate func(*accessrequestv1alpha1.AccessRequestSubmission)) error {
	mutate(sub)
	uid := sub.UID // from before the first write: a refused one may leave sub changed
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		err := kube.Status().Update(ctx, sub)
		if !kerrors.IsConflict(err) {
			return err
		}
		fresh := &accessrequestv1alpha1.AccessRequestSubmission{}
		if gerr := reader.Get(ctx, client.ObjectKeyFromObject(sub), fresh); gerr != nil {
			return gerr
		}
		if fresh.UID != uid { // another submission of the same name: nothing of this one is written to it
			return kerrors.NewNotFound(accessrequestv1alpha1.SchemeGroupVersion.WithResource(accessrequestv1alpha1.AccessRequestSubmissionResource).GroupResource(), sub.Name)
		}
		mutate(fresh)
		*sub = *fresh
		return err
	})
}

type kubeRef struct {
	resource, kind, namespace, name, uid, resourceVersion string
}

func submissionCause(sub *accessrequestv1alpha1.AccessRequestSubmission) audit.CauseRef {
	return audit.CauseRef{
		Group: accessrequestv1alpha1.Group, Version: accessrequestv1alpha1.Version,
		Resource:  accessrequestv1alpha1.AccessRequestSubmissionResource,
		Namespace: sub.Namespace, Name: sub.Name, UID: string(sub.UID), Generation: sub.Generation,
	}
}

func submissionBody(action, outcome string) string {
	b := submissionBodies[action]
	if outcome == audit.OutcomeSuccess {
		return b[0]
	}
	return b[1]
}

// emitKube records a write sent to the apiserver; affected is the username
// the write is for, "" before one is chosen.
func emitKube(ctx context.Context, em *audit.Emitter, reader client.Reader, sub *accessrequestv1alpha1.AccessRequestSubmission,
	affected, action, verb, method string, ref kubeRef, err error) {
	outcome, status := auditing.KubeOutcome(err)
	em.Emit(ctx, audit.Event{
		Message:               submissionBody(action, outcome),
		AffectedUser:          affected,
		Namespace:             ref.namespace,
		Group:                 accessrequestv1alpha1.Group,
		Version:               accessrequestv1alpha1.Version,
		Resource:              ref.resource,
		Kind:                  ref.kind,
		ObjectName:            ref.name,
		ObjectUID:             ref.uid,
		ObjectResourceVersion: ref.resourceVersion,
		Preview:               auditing.Preview(ctx, reader, ref.namespace),
		Cause:                 submissionCause(sub),
		Action:                action,
		Verb:                  verb,
		HTTPMethod:            method,
		StatusCode:            status,
		Outcome:               outcome,
	})
}

// emitEmailAction records a confirmation send: an external write to the SMTP
// endpoint, no address, no token, no link.
func (r *SubmissionReconciler) emitEmailAction(ctx context.Context, sub *accessrequestv1alpha1.AccessRequestSubmission, w mail.Write, err error, action string) {
	outcome := audit.OutcomeSuccess
	if err != nil || !w.Sent {
		outcome = audit.OutcomeFailure
	}
	r.audit.Emit(ctx, audit.Event{
		Message:       submissionBody(action, outcome),
		ServerAddress: r.mail.Address(),
		Cause:         submissionCause(sub),
		Action:        action,
		Verb:          "create",
		Outcome:       outcome,
	})
}
