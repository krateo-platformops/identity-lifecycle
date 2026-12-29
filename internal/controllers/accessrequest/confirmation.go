package accessrequest

import (
	"context"
	"crypto/subtle"
	"fmt"
	"time"

	"github.com/krateo-platformops/provider-runtime/pkg/logging"
	"go.opentelemetry.io/otel"
	otelattribute "go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/krateo-platformops/audit"
	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/krateo-platformops/identity-lifecycle/internal/naming"
	"github.com/krateo-platformops/identity-lifecycle/internal/provisioning"
	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
)

// Choosing the username, on the confirmation page.
//
// Every use of the emailed link is an AccessRequestConfirmation the intake
// files under a random ticket name: {submission, sha256(token), username,
// final}. The intake may create one, read its result back for the holder of
// the token, and delete it; it never sees whether a token is valid, and never
// calls authn or the identity provider. This reconciler answers it:
//
//   - a token that does not match a live submission (unknown, wrong, expired,
//     already used) is Expired, and nothing about the name is looked at. A
//     wrong token is counted on the submission (a Warning Event and
//     krateo_accessrequest_confirmation_mismatches_total), never a reason to
//     discard it;
//   - a check spends one of the link's MaxNameChecks, a final submit one of
//     its MaxFinalSubmits (a budget of their own, so a link whose checks are
//     spent can still file), persisted on the submission before any lookup
//     (a crash gives no free answer), and each is Limit past its own;
//   - the name is Available only when it meets the platform's rules, no
//     identity-provider user holds it, no AccessRequest that is not rejected
//     asks for it, and authn answers it available. Unavailable never says
//     which; an identity provider or authn that does not answer is Retry,
//     never Available (fail closed);
//   - the final submit runs the same check: Available files the
//     AccessRequest (decision Pending) and deletes the submission, so the
//     token is consumed (Filed); Unavailable spends one final submit only,
//     and another name can be submitted; a request that cannot be
//     filed (its quota full) is Retry;
//   - a ticket unanswered ResultTTL after its creation is deleted.
//
// At approval the controller checks the name again, as it always has.
// An answered confirmation is deleted by the intake once read, or here after
// ResultTTL.

// MetricConfirmationMismatches counts the confirmations whose token did not
// match a live submission's; served as
// krateo_accessrequest_confirmation_mismatches_total.
const MetricConfirmationMismatches = "krateo.accessrequest.confirmation.mismatches"

// MetricUsernameChecks counts the answered username checks and final
// submits, by result; served as krateo_accessrequest_username_checks_total.
const MetricUsernameChecks = "krateo.accessrequest.username.checks"

// reasonConfirmationNoMatch is the Warning Event of a mismatched token.
const reasonConfirmationNoMatch plumbingevent.Reason = "ConfirmationTokenMismatch"

// A GatewayFunc returns the identity provider's client.
type GatewayFunc func() (idp.UserGateway, error)

// ConfirmationReconciler answers AccessRequestConfirmations.
type ConfirmationReconciler struct {
	kube    client.Client
	reader  client.Reader // uncached: every decision is on the apiserver's state
	gateway GatewayFunc
	names   NameChecker
	opts    ConfirmationSettings
	log     logging.Logger
	rec     plumbingevent.Recorder
	audit   *audit.Emitter
	tracer  trace.Tracer
	now     func() time.Time

	mismatches metric.Int64Counter
	checks     metric.Int64Counter
}

// NewConfirmationReconciler builds the reconciler; mp nil is the global
// MeterProvider.
func NewConfirmationReconciler(kube client.Client, reader client.Reader, gateway GatewayFunc, names NameChecker,
	s ConfirmationSettings, log logging.Logger, rec plumbingevent.Recorder, em *audit.Emitter, mp metric.MeterProvider) (*ConfirmationReconciler, error) {
	s.defaults()
	if mp == nil {
		mp = otel.GetMeterProvider()
	}
	m := mp.Meter(tracerName)
	mismatches, err := m.Int64Counter(MetricConfirmationMismatches,
		metric.WithDescription("Confirmations whose token did not match a live submission's."))
	if err != nil {
		return nil, fmt.Errorf("cannot register %s: %w", MetricConfirmationMismatches, err)
	}
	checks, err := m.Int64Counter(MetricUsernameChecks,
		metric.WithDescription("Answered username checks and final submits, by kind (check, submit) and result."))
	if err != nil {
		return nil, fmt.Errorf("cannot register %s: %w", MetricUsernameChecks, err)
	}
	return &ConfirmationReconciler{kube: kube, reader: reader, gateway: gateway, names: names, opts: s, log: log,
		rec: rec, audit: em, tracer: otel.Tracer(tracerName), now: time.Now, mismatches: mismatches, checks: checks}, nil
}

// ConfirmationControllerOptions are the confirmation controller's options:
// ONE worker. Every answer reads a submission, spends its budget and may file
// its request; one worker answers a link's tickets one after the other, so
// two of them never race on one submission's budget or on filing its one
// request (persistSubmission's conflict retry would still keep the count
// right, but the order of the answers would be the race's).
func ConfirmationControllerOptions() controller.Options {
	return controller.Options{MaxConcurrentReconciles: 1}
}

// SetupConfirmations adds the confirmation controller to mgr.
func SetupConfirmations(mgr ctrl.Manager, r *ConfirmationReconciler, name string) error {
	return ctrl.NewControllerManagedBy(mgr).
		Named(name).
		WithOptions(ConfirmationControllerOptions()).
		For(&accessrequestv1alpha1.AccessRequestConfirmation{}, builder.WithPredicates(confirmationTickets)).
		Complete(r)
}

// Reconcile implements reconcile.Reconciler.
func (r *ConfirmationReconciler) Reconcile(ctx context.Context, req reconcile.Request) (reconcile.Result, error) {
	ctx, span := r.tracer.Start(ctx, "accessrequest.confirmation")
	defer span.End()

	conf := &accessrequestv1alpha1.AccessRequestConfirmation{}
	if err := r.reader.Get(ctx, req.NamespacedName, conf); err != nil {
		return reconcile.Result{}, client.IgnoreNotFound(err)
	}
	if !conf.DeletionTimestamp.IsZero() || conf.Spec.Resend {
		// A resend ticket is the resend controller's (resend.go).
		return reconcile.Result{}, nil
	}
	now := r.now()
	// Every ticket expires ResultTTL after its creation if unanswered (its
	// holder is gone, and nothing keeps it), after its answer otherwise.
	if conf.Status.Result == "" && !conf.CreationTimestamp.IsZero() && !now.Before(conf.CreationTimestamp.Add(r.opts.ResultTTL)) {
		return reconcile.Result{}, r.deleteConfirmation(ctx, conf)
	}
	if conf.Status.Result != "" {
		// Answered: kept for the page to read, then deleted.
		at := conf.CreationTimestamp.Time
		if conf.Status.At != nil {
			at = conf.Status.At.Time
		}
		if left := at.Add(r.opts.ResultTTL).Sub(now); left > 0 {
			return reconcile.Result{RequeueAfter: left + time.Second}, nil
		}
		return reconcile.Result{}, r.deleteConfirmation(ctx, conf)
	}

	result, sub, mismatched, err := r.answer(ctx, conf, now)
	if err != nil {
		return reconcile.Result{}, err
	}
	conf.Status.Result = result
	conf.Status.At = &metav1.Time{Time: r.now()}
	if err := r.kube.Status().Update(ctx, conf); err != nil {
		return reconcile.Result{}, client.IgnoreNotFound(err)
	}
	if mismatched {
		// Counted only once the answer is written: an Expired answer for a
		// wrong token is written as fast as one for an unknown link.
		if err := r.mismatch(ctx, sub); err != nil {
			r.log.Info("A mismatched token was not counted", "submission", sub.Name, "error", err.Error())
		}
	}
	if result == accessrequestv1alpha1.ResultFiled {
		// Only once the answer is recorded: a submission deleted first would
		// leave a lost answer to be read as Expired. A failure here is
		// harmless: the submission reconciler deletes a submission whose
		// address has a request.
		if err := discardSubmission(ctx, r.kube, r.audit, r.reader, sub); err != nil {
			r.log.Info("Request filed; the submission is left for the submission reconciler", "submission", sub.Name, "error", err.Error())
		}
	}
	kind := "check"
	if conf.Spec.Final {
		kind = "submit"
	}
	r.checks.Add(ctx, 1, metric.WithAttributes(otelattribute.String("kind", kind), otelattribute.String("result", result)))
	return reconcile.Result{RequeueAfter: r.opts.ResultTTL + time.Second}, nil
}

// refundFinal gives back the final submit a Retry answer spent: nothing
// about the name was learned, so only Unavailable submits use up the link's
// tries (the page says "you tried N usernames that were already taken").
// The spend stays persisted before the lookup, so a crash never gives a free
// answer; a refund that fails only leaves the try spent (fail closed).
func (r *ConfirmationReconciler) refundFinal(ctx context.Context, conf *accessrequestv1alpha1.AccessRequestConfirmation,
	sub *accessrequestv1alpha1.AccessRequestSubmission) {
	if !conf.Spec.Final {
		return
	}
	if err := persistSubmission(ctx, r.kube, r.reader, sub, func(s *accessrequestv1alpha1.AccessRequestSubmission) {
		if s.Status.FinalSubmits > 0 {
			s.Status.FinalSubmits--
		}
	}); err != nil {
		r.log.Info("A final submit answered Retry was not refunded", "submission", sub.Name, "error", err.Error())
	}
}

// answer decides the confirmation's result, and returns the submission it
// was decided on, and whether its token mismatched (counted once the answer
// is written). An error is a write that must be retried (the budget): the
// ticket is answered when it succeeds, or expires unanswered.
func (r *ConfirmationReconciler) answer(ctx context.Context, conf *accessrequestv1alpha1.AccessRequestConfirmation,
	now time.Time) (string, *accessrequestv1alpha1.AccessRequestSubmission, bool, error) {
	sub := &accessrequestv1alpha1.AccessRequestSubmission{}
	err := r.reader.Get(ctx, client.ObjectKey{Namespace: conf.Namespace, Name: conf.Spec.Submission}, sub)
	switch {
	case kerrors.IsNotFound(err):
		return accessrequestv1alpha1.ResultExpired, nil, false, nil
	case err != nil:
		return "", nil, false, err
	}
	if !sub.DeletionTimestamp.IsZero() || sub.Name != naming.SubmissionName(sub.Spec.Email) || sub.Status.EmailSentAt == nil {
		return accessrequestv1alpha1.ResultExpired, sub, false, nil
	}
	if matchSlot(sub, conf.Spec.TokenHash, now) == slotNone {
		// Unknown, wrong or expired: a wrong token is counted, an expired
		// link (matching a slot past its own expiry) is not.
		return accessrequestv1alpha1.ResultExpired, sub, !slotExpired(sub, conf.Spec.TokenHash), nil
	}

	// The address already has a request: this link filed it (a final submit
	// answered after the request was created, its answer lost), or the
	// address is taken (one request per address).
	ar := &accessrequestv1alpha1.AccessRequest{}
	arKey := client.ObjectKey{Namespace: sub.Namespace, Name: naming.RequestName(sub.Spec.Email)}
	switch err := r.reader.Get(ctx, arKey, ar); {
	case err == nil:
		if conf.Spec.Final && ar.Spec.Username == conf.Spec.Username {
			return accessrequestv1alpha1.ResultFiled, sub, false, nil
		}
		return accessrequestv1alpha1.ResultExpired, sub, false, nil
	case !kerrors.IsNotFound(err):
		return "", nil, false, err
	}

	// Every answer about a name is budgeted, persisted before any lookup:
	// checks against MaxNameChecks, final submits against MaxFinalSubmits.
	// A final submit answered Unavailable is an answer about a name too, so
	// it is bounded; its own budget keeps a link whose checks are spent able
	// to file.
	over, stale := false, false
	if err := persistSubmission(ctx, r.kube, r.reader, sub, func(s *accessrequestv1alpha1.AccessRequestSubmission) {
		// The presented hash is re-checked against the submission this
		// write is applied to: a resend or a promotion between the read
		// above and this write (a conflict retry) can have replaced it.
		over, stale = false, false
		if !s.DeletionTimestamp.IsZero() || matchSlot(s, conf.Spec.TokenHash, now) == slotNone {
			stale = true
			return
		}
		useSlot(s, conf.Spec.TokenHash, now)
		spent, max := &s.Status.NameChecks, r.opts.MaxNameChecks
		if conf.Spec.Final {
			spent, max = &s.Status.FinalSubmits, r.opts.MaxFinalSubmits
		}
		over = *spent >= max
		if !over {
			*spent++
		}
	}); err != nil {
		return "", nil, false, fmt.Errorf("cannot spend a username check: %w", err)
	}
	if stale {
		return accessrequestv1alpha1.ResultExpired, sub, !slotExpired(sub, conf.Spec.TokenHash), nil
	}
	if over {
		return accessrequestv1alpha1.ResultLimit, sub, false, nil
	}

	free, err := r.available(ctx, sub, conf.Spec.Username)
	if err != nil {
		r.log.Info("Username check could not be made; answered Retry", "submission", sub.Name, "error", err.Error())
		r.refundFinal(ctx, conf, sub)
		return accessrequestv1alpha1.ResultRetry, sub, false, nil
	}
	if !free {
		return accessrequestv1alpha1.ResultUnavailable, sub, false, nil
	}
	if !conf.Spec.Final {
		return accessrequestv1alpha1.ResultAvailable, sub, false, nil
	}
	if err := r.file(ctx, sub, conf.Spec.Username); err != nil {
		// Answered Retry, so the ticket expires like any answer (a full
		// request quota would otherwise keep it unanswered for ever); the
		// token is not consumed.
		r.log.Info("The request could not be filed; answered Retry", "submission", sub.Name, "error", err.Error())
		r.refundFinal(ctx, conf, sub)
		return accessrequestv1alpha1.ResultRetry, sub, false, nil
	}
	return accessrequestv1alpha1.ResultFiled, sub, false, nil
}

// The slots of a submission's links: the current one and the next one a
// resend emailed.
const (
	slotNone = iota
	slotCurrent
	slotNext
)

// matchSlot is the live slot whose hash the presented one equals (constant
// time on both), or slotNone. A slot past its own expiry is not live.
func matchSlot(sub *accessrequestv1alpha1.AccessRequestSubmission, hash string, now time.Time) int {
	st := &sub.Status
	cur := st.TokenHash != "" && st.ExpiresAt != nil && now.Before(st.ExpiresAt.Time) &&
		subtle.ConstantTimeCompare([]byte(hash), []byte(st.TokenHash)) == 1
	next := st.NextTokenHash != "" && st.NextExpiresAt != nil && now.Before(st.NextExpiresAt.Time) &&
		subtle.ConstantTimeCompare([]byte(hash), []byte(st.NextTokenHash)) == 1
	switch {
	case cur:
		return slotCurrent
	case next:
		return slotNext
	}
	return slotNone
}

// slotExpired reports that the hash equals a slot's, which has expired, or
// the link a promotion or clearing retired: answered Expired, never counted
// as a wrong token.
func slotExpired(sub *accessrequestv1alpha1.AccessRequestSubmission, hash string) bool {
	st := &sub.Status
	return (st.SupersededHash != "" && subtle.ConstantTimeCompare([]byte(hash), []byte(st.SupersededHash)) == 1) ||
		(st.TokenHash != "" && subtle.ConstantTimeCompare([]byte(hash), []byte(st.TokenHash)) == 1) ||
		(st.NextTokenHash != "" && subtle.ConstantTimeCompare([]byte(hash), []byte(st.NextTokenHash)) == 1)
}

// useSlot records the use of a live link: the next link, used first,
// becomes the current one and the earlier link stops working; the current
// link, used after a resend, clears the next one. Two links are never both
// live after a use.
func useSlot(sub *accessrequestv1alpha1.AccessRequestSubmission, hash string, now time.Time) {
	st := &sub.Status
	switch matchSlot(sub, hash, now) {
	case slotNext:
		st.SupersededHash = st.TokenHash
		st.TokenHash, st.ExpiresAt = st.NextTokenHash, st.NextExpiresAt
		st.NextTokenHash, st.NextExpiresAt = "", nil
	case slotCurrent:
		if st.NextTokenHash != "" {
			st.SupersededHash = st.NextTokenHash
		}
		st.NextTokenHash, st.NextExpiresAt = "", nil
	}
}

// mismatch counts a token that does not match: on the submission, as a
// Warning Event and in the metric. The submission is kept.
func (r *ConfirmationReconciler) mismatch(ctx context.Context, sub *accessrequestv1alpha1.AccessRequestSubmission) error {
	var failures int32
	if err := persistSubmission(ctx, r.kube, r.reader, sub, func(s *accessrequestv1alpha1.AccessRequestSubmission) {
		s.Status.Failures++
		failures = s.Status.Failures
	}); err != nil {
		return fmt.Errorf("cannot count a mismatched confirmation: %w", err)
	}
	r.mismatches.Add(ctx, 1)
	r.rec.Event(sub, plumbingevent.Warning(reasonConfirmationNoMatch, actionConfirm,
		fmt.Errorf("a confirmation did not match the emailed token (%d so far); the submission is kept", failures)))
	return nil
}

// available is the check before a request exists: the platform's rules, the
// identity provider, the requests not rejected, then authn. An error means
// the check could not be made.
func (r *ConfirmationReconciler) available(ctx context.Context, sub *accessrequestv1alpha1.AccessRequestSubmission, username string) (bool, error) {
	if r.opts.RefusedNames.CheckUsername(username) != nil {
		return false, nil
	}
	gw, err := r.gateway()
	if err != nil {
		return false, err
	}
	holder, err := gw.LookupUserID(ctx, username)
	if err != nil {
		return false, err
	}
	if holder != "" {
		return false, nil
	}
	reserved, err := r.reserved(ctx, sub.Namespace, username)
	if err != nil || reserved {
		return false, err
	}

	ctx, sp := r.tracer.Start(ctx, "accessrequest.username_check")
	defer sp.End()
	v, w, err := r.names.Check(provisioning.WithSession(ctx, string(sub.UID)), username, nil)
	outcome, status := auditing.IdPOutcome(idp.Write{Method: w.Method, Status: w.Status}, err)
	r.audit.Emit(ctx, audit.Event{
		Message:       submissionBody(auditActionNameCheck, outcome),
		ServerAddress: r.names.Address(),
		Cause:         submissionCause(sub),
		Action:        auditActionNameCheck,
		Verb:          "post",
		HTTPMethod:    w.Method,
		StatusCode:    status,
		Outcome:       outcome,
	})
	if err != nil {
		return false, err
	}
	return v.Available, nil
}

// reserved: an AccessRequest that is not rejected asks for the name.
func (r *ConfirmationReconciler) reserved(ctx context.Context, namespace, username string) (bool, error) {
	list := &accessrequestv1alpha1.AccessRequestList{}
	if err := r.reader.List(ctx, list, client.InNamespace(namespace)); err != nil {
		return false, err
	}
	for i := range list.Items {
		ar := &list.Items[i]
		if ar.Spec.Username == username && ar.Spec.Decision != accessrequestv1alpha1.DecisionRejected {
			return true, nil
		}
	}
	return false, nil
}

// file creates the AccessRequest (decision Pending) with the chosen name,
// then deletes the submission: the token is consumed.
func (r *ConfirmationReconciler) file(ctx context.Context, sub *accessrequestv1alpha1.AccessRequestSubmission, username string) error {
	ar := &accessrequestv1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{Name: naming.RequestName(sub.Spec.Email), Namespace: sub.Namespace},
		Spec: accessrequestv1alpha1.AccessRequestSpec{
			FirstName: sub.Spec.FirstName, LastName: sub.Spec.LastName, Email: sub.Spec.Email, Company: sub.Spec.Company,
			Country: sub.Spec.Country, Phone: sub.Spec.Phone, Username: username, UseCase: sub.Spec.UseCase,
			ConsentProcessing: sub.Spec.ConsentProcessing, ConsentNewsletter: sub.Spec.ConsentNewsletter,
			Consent: sub.Spec.Consent.DeepCopy(),
			Source:  sub.Spec.Source, HubSpotContactID: sub.Spec.HubSpotContactID,
			SubmissionUID: string(sub.UID),
			Decision:      accessrequestv1alpha1.DecisionPending,
		},
	}
	err := r.kube.Create(ctx, ar)
	emitKube(ctx, r.audit, r.reader, sub, username, auditActionRequestCreate, "create", "POST", kubeRef{
		resource: accessrequestv1alpha1.AccessRequestResource, kind: accessrequestv1alpha1.AccessRequestKind,
		namespace: ar.Namespace, name: ar.Name, uid: string(ar.UID), resourceVersion: ar.ResourceVersion}, err)
	if err != nil {
		return fmt.Errorf("cannot file the confirmed request: %w", err)
	}
	r.emitConsentRecord(ctx, sub, ar)
	r.log.Info("Username chosen; request filed", "submission", sub.Name, "request", ar.Name)
	return nil
}

// deleteConfirmation deletes an answered confirmation nobody read in time.
func (r *ConfirmationReconciler) deleteConfirmation(ctx context.Context, conf *accessrequestv1alpha1.AccessRequestConfirmation) error {
	err := r.kube.Delete(ctx, conf, client.Preconditions{UID: &conf.UID})
	if kerrors.IsNotFound(err) {
		return nil
	}
	outcome, status := auditing.KubeOutcome(err)
	r.audit.Emit(ctx, audit.Event{
		Message:               submissionBody(auditActionConfirmDelete, outcome),
		Namespace:             conf.Namespace,
		Group:                 accessrequestv1alpha1.Group,
		Version:               accessrequestv1alpha1.Version,
		Resource:              accessrequestv1alpha1.AccessRequestConfirmationResource,
		Kind:                  "AccessRequestConfirmation",
		ObjectName:            conf.Name,
		ObjectUID:             string(conf.UID),
		ObjectResourceVersion: conf.ResourceVersion,
		Preview:               auditing.Preview(ctx, r.reader, conf.Namespace),
		Cause:                 confirmationCause(conf),
		Action:                auditActionConfirmDelete,
		Verb:                  "delete",
		HTTPMethod:            "DELETE",
		StatusCode:            status,
		Outcome:               outcome,
	})
	return err
}

func confirmationCause(conf *accessrequestv1alpha1.AccessRequestConfirmation) audit.CauseRef {
	return audit.CauseRef{
		Group: accessrequestv1alpha1.Group, Version: accessrequestv1alpha1.Version,
		Resource:  accessrequestv1alpha1.AccessRequestConfirmationResource,
		Namespace: conf.Namespace, Name: conf.Name, UID: string(conf.UID), Generation: conf.Generation,
	}
}
