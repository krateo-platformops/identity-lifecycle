package accessrequest

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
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
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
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
// The intake files an AccessRequestSubmission (sub-<hash of the email>). The
// controller generates a 256-bit one-time token, stores only its SHA-256
// (status.tokenHash) and the expiry, and emails the link
// <linkBaseURL>#s=<submission>&t=<token>: the token is in the fragment, so it
// reaches no server, access log or Referer. The requester's page posts it to
// the intake, which creates an AccessRequestConfirmation named after the
// submission, holding only the token's SHA-256 (the intake may create
// nothing else). On a matching hash the controller creates the AccessRequest
// (decision Pending) and deletes the submission and the confirmation, so the
// token is single-use by construction; a mismatch deletes the confirmation
// and counts a failure, and the submission is discarded at the maximum. An
// unconfirmed submission is deleted at its expiry. A submission for an email
// that already has an AccessRequest is deleted without an email (one request
// per address while it exists).

// Defaults.
const (
	DefaultConfirmationTTL         = 24 * time.Hour
	DefaultConfirmationMaxFailures = 5
)

// Event reasons.
const (
	reasonConfirmationSent    plumbingevent.Reason = "ConfirmationEmailSent"
	reasonConfirmationFailed  plumbingevent.Reason = "ConfirmationEmailFailed"
	reasonConfirmationNoMatch plumbingevent.Reason = "ConfirmationTokenMismatch"
	actionConfirm             plumbingevent.Action = "Confirm"
)

// Submission audit actions and bodies.
const (
	auditActionConfirmationEmail = "email.confirmation"
	auditActionRequestCreate     = "accessrequest.create"
	auditActionSubmissionDelete  = "submission.delete"
	auditActionConfirmDelete     = "confirmation.delete"
)

var submissionBodies = map[string][2]string{
	auditActionConfirmationEmail: {"confirmation email sent", "confirmation email failed"},
	auditActionRequestCreate:     {"access request filed", "access request filing failed"},
	auditActionSubmissionDelete:  {"submission deleted", "submission deletion failed"},
	auditActionConfirmDelete:     {"confirmation deleted", "confirmation deletion failed"},
}

// TypeConfirmationEmail is the submission's condition on its email.
const TypeConfirmationEmail commonv1.ConditionType = "ConfirmationEmail"

// SubmissionReconciler reconciles AccessRequestSubmissions and their
// AccessRequestConfirmations.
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
	// LinkBaseURL is the requester's confirmation page, e.g.
	// https://cmp.example.com/request-access/confirm.
	LinkBaseURL string
	TTL         time.Duration
	MaxFailures int32
	Subject     string
}

func (s *ConfirmationSettings) defaults() {
	if s.TTL <= 0 {
		s.TTL = DefaultConfirmationTTL
	}
	if s.MaxFailures <= 0 {
		s.MaxFailures = DefaultConfirmationMaxFailures
	}
	if s.Subject == "" {
		s.Subject = "Confirm your Krateo access request"
	}
}

// NewSubmissionReconciler builds the reconciler.
func NewSubmissionReconciler(kube client.Client, reader client.Reader, sender mail.Sender, s ConfirmationSettings,
	log logging.Logger, rec plumbingevent.Recorder, em *audit.Emitter) *SubmissionReconciler {
	s.defaults()
	return &SubmissionReconciler{kube: kube, reader: reader, mail: sender, opts: s, log: log, rec: rec, audit: em,
		tracer: otel.Tracer(tracerName), now: time.Now, rand: rand.Read}
}

// SetupSubmissions adds the submission controller to mgr: submissions, and
// the confirmations mapped to the submission they are named after.
func SetupSubmissions(mgr ctrl.Manager, r *SubmissionReconciler, name string) error {
	return ctrl.NewControllerManagedBy(mgr).
		Named(name).
		For(&accessrequestv1alpha1.AccessRequestSubmission{}).
		Watches(&accessrequestv1alpha1.AccessRequestConfirmation{},
			handler.EnqueueRequestsFromMapFunc(func(_ context.Context, o client.Object) []reconcile.Request {
				return []reconcile.Request{{NamespacedName: types.NamespacedName{Namespace: o.GetNamespace(), Name: o.GetName()}}}
			})).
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
		if kerrors.IsNotFound(err) {
			// A confirmation for no (or no longer a) submission: removed.
			r.deleteStrayConfirmation(ctx, req.NamespacedName)
			return reconcile.Result{}, nil
		}
		return reconcile.Result{}, err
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
	if err := r.reader.Get(ctx, arKey, &accessrequestv1alpha1.AccessRequest{}); err == nil {
		log.Info("A request exists for the address; submission deleted without an email")
		return reconcile.Result{}, r.discard(ctx, sub)
	} else if !kerrors.IsNotFound(err) {
		return reconcile.Result{}, err
	}
	if sub.Status.ExpiresAt != nil && !now.Before(sub.Status.ExpiresAt.Time) {
		log.Info("Submission expired unconfirmed; deleted")
		return reconcile.Result{}, r.discard(ctx, sub)
	}

	conf := &accessrequestv1alpha1.AccessRequestConfirmation{}
	switch err := r.reader.Get(ctx, req.NamespacedName, conf); {
	case err == nil:
		return r.confirm(ctx, sub, conf)
	case !kerrors.IsNotFound(err):
		return reconcile.Result{}, err
	}

	if sub.Status.EmailSentAt == nil {
		if err := r.sendConfirmation(ctx, sub); err != nil {
			return reconcile.Result{}, err
		}
	}
	return reconcile.Result{RequeueAfter: sub.Status.ExpiresAt.Sub(now) + time.Second}, nil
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

	link := r.opts.LinkBaseURL + "#s=" + url.QueryEscape(sub.Name) + "&t=" + token
	body := fmt.Sprintf("Hello %s,\n\nwe received a request for a Krateo account (username %s) for this address.\n"+
		"To confirm it, open this link within %s:\n\n%s\n\nIf you did not ask for an account, ignore this email: "+
		"nothing is created, and the request expires.\n", sub.Spec.FirstName, sub.Spec.Username, ttlText(r.opts.TTL), link)
	w, err := r.mail.Send(ctx, sub.Spec.Email, r.opts.Subject, body)
	r.emitEmail(ctx, sub, w, err)
	if err != nil {
		var me *mail.Error
		stage := "send"
		if errors.As(err, &me) {
			stage = me.Stage
		}
		msg := fmt.Sprintf("the confirmation email failed at %s; retried with backoff", stage)
		_ = r.persist(ctx, sub, func(s *accessrequestv1alpha1.AccessRequestSubmission) {
			s.SetConditions(commonv1.Condition{Type: TypeConfirmationEmail, Status: metav1.ConditionFalse,
				LastTransitionTime: metav1.Now(), Reason: "Failed", Message: msg})
		})
		r.rec.Event(sub, plumbingevent.Warning(reasonConfirmationFailed, actionConfirm, errors.New(msg)))
		return fmt.Errorf("cannot send the confirmation email: %w", err)
	}
	at := metav1.Time{Time: r.now()}
	if err := r.persist(ctx, sub, func(s *accessrequestv1alpha1.AccessRequestSubmission) {
		s.Status.EmailSentAt = &at
		s.SetConditions(commonv1.Condition{Type: TypeConfirmationEmail, Status: metav1.ConditionTrue,
			LastTransitionTime: metav1.Now(), Reason: "Sent", Message: "the confirmation email was accepted for sending"})
	}); err != nil {
		return fmt.Errorf("sent the confirmation email, but cannot persist it: %w", err)
	}
	r.rec.Event(sub, plumbingevent.Normal(reasonConfirmationSent, actionConfirm, "the confirmation email was accepted for sending"))
	return nil
}

func ttlText(d time.Duration) string {
	if d%time.Hour == 0 {
		return fmt.Sprintf("%d hours", int(d/time.Hour))
	}
	return d.String()
}

// confirm compares a presented confirmation with the submission.
func (r *SubmissionReconciler) confirm(ctx context.Context, sub *accessrequestv1alpha1.AccessRequestSubmission,
	conf *accessrequestv1alpha1.AccessRequestConfirmation) (reconcile.Result, error) {
	if sub.Status.TokenHash == "" || sub.Status.EmailSentAt == nil {
		// No link was sent yet: nothing can match.
		return reconcile.Result{Requeue: true}, r.deleteConfirmation(ctx, sub, conf)
	}
	if subtle.ConstantTimeCompare([]byte(conf.Spec.TokenHash), []byte(sub.Status.TokenHash)) != 1 {
		failures := sub.Status.Failures + 1
		if err := r.persist(ctx, sub, func(s *accessrequestv1alpha1.AccessRequestSubmission) { s.Status.Failures = failures }); err != nil {
			return reconcile.Result{}, err
		}
		r.rec.Event(sub, plumbingevent.Warning(reasonConfirmationNoMatch, actionConfirm,
			fmt.Errorf("a confirmation did not match (%d of %d)", failures, r.opts.MaxFailures)))
		if err := r.deleteConfirmation(ctx, sub, conf); err != nil {
			return reconcile.Result{}, err
		}
		if failures >= r.opts.MaxFailures {
			r.log.Info("Submission discarded after too many failed confirmations", "submission", sub.Name)
			return reconcile.Result{}, r.discard(ctx, sub)
		}
		return reconcile.Result{}, nil
	}

	// Confirmed: the request, then the cleanup. An existing request (a
	// retry of this step) is the one to keep.
	ar := &accessrequestv1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{Name: naming.RequestName(sub.Spec.Email), Namespace: sub.Namespace},
		Spec: accessrequestv1alpha1.AccessRequestSpec{
			FirstName: sub.Spec.FirstName, LastName: sub.Spec.LastName, Email: sub.Spec.Email, Company: sub.Spec.Company,
			Country: sub.Spec.Country, Phone: sub.Spec.Phone, Username: sub.Spec.Username, UseCase: sub.Spec.UseCase,
			ConsentProcessing: sub.Spec.ConsentProcessing, ConsentNewsletter: sub.Spec.ConsentNewsletter,
			Source: sub.Spec.Source, HubSpotContactID: sub.Spec.HubSpotContactID,
			Decision: accessrequestv1alpha1.DecisionPending,
		},
	}
	err := r.kube.Create(ctx, ar)
	if kerrors.IsAlreadyExists(err) {
		err = nil
	} else {
		r.emitKube(ctx, sub, auditActionRequestCreate, "create", "POST", kubeRef{
			resource: accessrequestv1alpha1.AccessRequestResource, kind: accessrequestv1alpha1.AccessRequestKind,
			namespace: ar.Namespace, name: ar.Name, uid: string(ar.UID), resourceVersion: ar.ResourceVersion}, err)
	}
	if err != nil {
		return reconcile.Result{}, fmt.Errorf("cannot file the confirmed request: %w", err)
	}
	r.log.Info("Submission confirmed; request filed", "submission", sub.Name, "request", ar.Name)
	if err := r.deleteConfirmation(ctx, sub, conf); err != nil {
		return reconcile.Result{}, err
	}
	return reconcile.Result{}, r.discard(ctx, sub)
}

// discard deletes the submission and any confirmation of it.
func (r *SubmissionReconciler) discard(ctx context.Context, sub *accessrequestv1alpha1.AccessRequestSubmission) error {
	conf := &accessrequestv1alpha1.AccessRequestConfirmation{}
	if err := r.reader.Get(ctx, client.ObjectKeyFromObject(sub), conf); err == nil {
		if err := r.deleteConfirmation(ctx, sub, conf); err != nil {
			return err
		}
	}
	err := r.kube.Delete(ctx, sub, client.Preconditions{UID: &sub.UID})
	if kerrors.IsNotFound(err) {
		return nil
	}
	r.emitKube(ctx, sub, auditActionSubmissionDelete, "delete", "DELETE", kubeRef{
		resource: accessrequestv1alpha1.AccessRequestSubmissionResource, kind: "AccessRequestSubmission",
		namespace: sub.Namespace, name: sub.Name, uid: string(sub.UID), resourceVersion: sub.ResourceVersion}, err)
	return err
}

func (r *SubmissionReconciler) deleteConfirmation(ctx context.Context, sub *accessrequestv1alpha1.AccessRequestSubmission,
	conf *accessrequestv1alpha1.AccessRequestConfirmation) error {
	err := r.kube.Delete(ctx, conf, client.Preconditions{UID: &conf.UID})
	if kerrors.IsNotFound(err) {
		return nil
	}
	r.emitKube(ctx, sub, auditActionConfirmDelete, "delete", "DELETE", kubeRef{
		resource: accessrequestv1alpha1.AccessRequestConfirmationResource, kind: "AccessRequestConfirmation",
		namespace: conf.Namespace, name: conf.Name, uid: string(conf.UID), resourceVersion: conf.ResourceVersion}, err)
	return err
}

func (r *SubmissionReconciler) deleteStrayConfirmation(ctx context.Context, key types.NamespacedName) {
	conf := &accessrequestv1alpha1.AccessRequestConfirmation{}
	if err := r.reader.Get(ctx, key, conf); err != nil {
		return
	}
	if err := r.kube.Delete(ctx, conf, client.Preconditions{UID: &conf.UID}); err != nil && !kerrors.IsNotFound(err) {
		r.log.Info("Cannot delete a confirmation of no submission", "confirmation", key.Name, "error", err.Error())
	}
}

// persist writes the submission's status with mutate applied.
// persist applies mutate to the submission's status and writes it. On a
// conflict it re-reads the submission and applies mutate again to what it
// read, so a write never replaces a newer status with an older one.
func (r *SubmissionReconciler) persist(ctx context.Context, sub *accessrequestv1alpha1.AccessRequestSubmission,
	mutate func(*accessrequestv1alpha1.AccessRequestSubmission)) error {
	mutate(sub)
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		err := r.kube.Status().Update(ctx, sub)
		if !kerrors.IsConflict(err) {
			return err
		}
		fresh := &accessrequestv1alpha1.AccessRequestSubmission{}
		if gerr := r.reader.Get(ctx, client.ObjectKeyFromObject(sub), fresh); gerr != nil {
			return gerr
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

// emitKube records a write sent to the apiserver.
func (r *SubmissionReconciler) emitKube(ctx context.Context, sub *accessrequestv1alpha1.AccessRequestSubmission,
	action, verb, method string, ref kubeRef, err error) {
	outcome, status := auditing.KubeOutcome(err)
	r.audit.Emit(ctx, audit.Event{
		Message:               submissionBody(action, outcome),
		AffectedUser:          sub.Spec.Username,
		Namespace:             ref.namespace,
		Group:                 accessrequestv1alpha1.Group,
		Version:               accessrequestv1alpha1.Version,
		Resource:              ref.resource,
		Kind:                  ref.kind,
		ObjectName:            ref.name,
		ObjectUID:             ref.uid,
		ObjectResourceVersion: ref.resourceVersion,
		Preview:               auditing.Preview(ctx, r.reader, ref.namespace),
		Cause:                 submissionCause(sub),
		Action:                action,
		Verb:                  verb,
		HTTPMethod:            method,
		StatusCode:            status,
		Outcome:               outcome,
	})
}

// emitEmail records the confirmation send: an external write to the SMTP
// endpoint, no address, no token, no link.
func (r *SubmissionReconciler) emitEmail(ctx context.Context, sub *accessrequestv1alpha1.AccessRequestSubmission, w mail.Write, err error) {
	outcome := audit.OutcomeSuccess
	if err != nil || !w.Sent {
		outcome = audit.OutcomeFailure
	}
	r.audit.Emit(ctx, audit.Event{
		Message:       submissionBody(auditActionConfirmationEmail, outcome),
		AffectedUser:  sub.Spec.Username,
		ServerAddress: r.mail.Address(),
		Cause:         submissionCause(sub),
		Action:        auditActionConfirmationEmail,
		Verb:          "create",
		Outcome:       outcome,
	})
}
