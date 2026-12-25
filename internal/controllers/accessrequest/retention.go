package accessrequest

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/krateo-platformops/audit"
	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"
	"go.opentelemetry.io/otel"
	otelattribute "go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"

	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm"
)

// Retention of decided requests.
//
// A request holds a requester's personal data (name, email, company, country, phone, use case,
// and a reject reason an administrator may have typed). When accessRequest.retention.afterDecision
// is set, a request is DELETED that long after its decision (approved or rejected). Deletion is
// permanent. Nothing else changes: the Keycloak user, the join GroupMembership (which has no
// ownerReference) and the username stay.
//
// Three rules hold it back from deleting what it must not:
//  1. A pending request is never touched.
//  2. A request is deleted only once the record of its decision is CONFIRMED in the audit
//     trail: the decision record is emitted and the OTLP exporter reports that the endpoint
//     accepted it (auditing.Acks); only then is status.audit.decisionRecordedAt set. If that
//     cannot be confirmed (the audit plane is off, the sink is down) the request is kept, with
//     the RetentionBlocked condition and a Warning event, for as long as it takes.
//  3. The deletion has its own record ("access request data deleted after retention", the
//     request's uid, no personal data), confirmed BEFORE the delete; if it cannot be, the
//     request is kept and the same warning is raised.
//
// A request decided before this release has no status.audit: its decision is recorded on the
// first pass (it is not deleted without that, and warned about if it cannot be recorded).
//
// It runs as its own runnable, on the elected leader only, and does nothing when retention is
// off (the default).

const (
	// MinRetention is the shortest retention accepted.
	MinRetention = time.Minute

	// retentionMaxInterval bounds how often the sweep runs, so that a decision is recorded
	// soon after it is made and a window is honoured within seconds of its end.
	retentionMaxInterval = 30 * time.Second

	auditActionDecision        = "accessrequest.decision"
	auditActionRetentionDelete = "accessrequest.retention_delete"
	auditActionCRMCleanup      = audit.ActionAccessRequestCRMCleanup

	bodyDecisionApproved       = "access request approved"
	bodyDecisionRejected       = "access request rejected"
	bodyRetentionDeleted       = "access request data deleted after retention"
	bodyCRMArchived            = "crm contact archived after retention"
	bodyCRMErased              = "crm contact erased permanently after retention"
	bodyCRMNotFoundRecoverable = "crm contact not live at retention: it may still be restorable in the CRM's recycle bin, nothing was done"
	bodyCRMCleared             = "crm contact properties cleared after retention"
	bodyCRMCleanupStarted      = "crm contact cleanup after retention started"
	bodyCRMCleanupFailed       = "crm contact cleanup after retention failed"
	bodyCRMNotFound            = "crm contact not found at retention: nothing to remove"
	bodyCRMRemovedEarlier      = "crm contact not found when an interrupted cleanup was resumed: an earlier attempt may have removed it"
	bodyCRMKeptSubscriber      = "crm contact kept for the newsletter after retention: own standard fields emptied, watched until the person unsubscribes"

	// The texts of the cleanup's records when the request's DELETION started it (a decider's delete): they say "at the request's deletion",
	// never "after retention", which did not happen. The retention texts above stay letter for letter.
	bodyDelCRMArchived                                 = "crm contact archived at the request's deletion"
	bodyDelCRMErased                                   = "crm contact erased permanently at the request's deletion"
	bodyDelCRMNotFoundRecoverable                      = "crm contact not live at the request's deletion: it may still be restorable in the CRM's recycle bin, nothing was done"
	bodyDelCRMCleared                                  = "crm contact properties cleared at the request's deletion"
	bodyDelCRMCleanupStarted                           = "crm contact cleanup at the request's deletion started"
	bodyDelCRMCleanupFailed                            = "crm contact cleanup at the request's deletion failed"
	bodyDelCRMNotFound                                 = "crm contact not found at the request's deletion: nothing to remove"
	bodyDelCRMKeptSubscriber                           = "crm contact kept for the newsletter at the request's deletion: own standard fields emptied, watched until the person unsubscribes"
	reasonRetentionBlock          plumbingevent.Reason = "RetentionBlocked"
	reasonRetentionDelete         plumbingevent.Reason = "RetentionDeleted"
	actionRetention               plumbingevent.Action = "Retention"

	// MetricRetentionDeleted counts the requests deleted by retention; MetricRetentionBlocked
	// the requests found past their window and kept, by reason. No identity in either.
	// Served as krateo_accessrequest_retention_deleted_total and
	// krateo_accessrequest_retention_blocked_total{reason}.
	MetricRetentionDeleted = "krateo.accessrequest.retention.deleted"
	MetricRetentionBlocked = "krateo.accessrequest.retention.blocked"
)

// A decisionSink emits an audit record and says whether the audit sink ACCEPTED it.
type decisionSink interface {
	Confirm(ctx context.Context, ev audit.Event) bool
	// Record writes a record whose acceptance nobody waits for: the result of a change that was made (or failed) is
	// written after it, when there is nothing left to hold back.
	Record(ctx context.Context, ev audit.Event)
}

// ackedSink confirms a record through the OTLP exporter's acknowledgements.
type ackedSink struct {
	em    *audit.Emitter
	acks  *auditing.Acks
	flush func(context.Context) error
}

func (s ackedSink) Confirm(ctx context.Context, ev audit.Event) bool {
	if s.em == nil || s.acks == nil {
		return false
	}
	key := auditing.AckKey(ev.Action, ev.ObjectUID, ev.ObjectResourceVersion)
	if ev.RecordPhase != "" {
		// A record of a change with an intent and a result (v0.25.0) is acknowledged under its record key.
		key = ev.RecordKey()
	}
	s.acks.Forget(key)
	if err := s.em.EmitChecked(ctx, ev); err != nil {
		return false
	}
	if s.flush != nil {
		fctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		_ = s.flush(fctx) // what counts is the acknowledgement, not this error
		cancel()
	}
	// The exporter may answer a moment after a flush that did not wait for it.
	for i := 0; i < 20 && !s.acks.Confirmed(key); i++ {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(100 * time.Millisecond):
		}
	}
	return s.acks.Confirmed(key)
}

// Record emits ev without waiting for the sink: the result of a change already made.
func (s ackedSink) Record(ctx context.Context, ev audit.Event) {
	if s.em != nil {
		_ = s.em.EmitChecked(ctx, ev)
	}
}

// intentOf is ev as the INTENT of a change: written before it, with no outcome, under the request id of the change.
func intentOf(ev audit.Event, requestID string) audit.Event {
	ev.RequestID, ev.RecordPhase, ev.Outcome = requestID, audit.RecordPhaseIntent, ""
	return ev
}

// resultOf is ev as the RESULT of the change an intent announced: the same request id, with the outcome.
func resultOf(ev audit.Event, requestID, outcome string) audit.Event {
	ev.RequestID, ev.RecordPhase, ev.Outcome = requestID, audit.RecordPhaseResult, outcome
	return ev
}

type retentionMetrics struct {
	deleted metric.Int64Counter
	blocked metric.Int64Counter
}

func newRetentionMetrics(mp metric.MeterProvider) (*retentionMetrics, error) {
	if mp == nil {
		mp = otel.GetMeterProvider()
	}
	m := mp.Meter(tracerName)
	d, err := m.Int64Counter(MetricRetentionDeleted,
		metric.WithDescription("AccessRequests deleted after the retention window, their decision record confirmed in the audit trail."))
	if err != nil {
		return nil, fmt.Errorf("cannot register %s: %w", MetricRetentionDeleted, err)
	}
	b, err := m.Int64Counter(MetricRetentionBlocked,
		metric.WithDescription("Sweeps that found an AccessRequest past its retention window and kept it, by reason."))
	if err != nil {
		return nil, fmt.Errorf("cannot register %s: %w", MetricRetentionBlocked, err)
	}
	return &retentionMetrics{deleted: d, blocked: b}, nil
}

type retention struct {
	c        *connector
	after    time.Duration
	interval time.Duration
	sink     decisionSink
	log      logging.Logger
	m        *retentionMetrics
}

// newRetention returns the sweep, or nil when retention is off.
func newRetention(c *connector, interval time.Duration, sink decisionSink, mp metric.MeterProvider, log logging.Logger) (*retention, error) {
	if c.opts.RetentionAfterDecision <= 0 {
		return nil, nil
	}
	if interval <= 0 || interval > retentionMaxInterval {
		interval = retentionMaxInterval
	}
	m, err := newRetentionMetrics(mp)
	if err != nil {
		return nil, err
	}
	return &retention{c: c, after: c.opts.RetentionAfterDecision, interval: interval, sink: sink, log: log, m: m}, nil
}

// Start sweeps now and then every interval, until ctx is done. A failed pass is logged and
// the next is the retry.
func (r *retention) Start(ctx context.Context) error {
	t := time.NewTicker(r.interval)
	defer t.Stop()
	for {
		if err := r.sweep(ctx); err != nil {
			r.log.Info("The retention sweep did not complete; retried next interval", "error", err.Error())
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// sweep makes one pass over the requests of the namespace.
func (r *retention) sweep(ctx context.Context) error {
	l := &accessrequestv1alpha1.AccessRequestList{}
	if err := r.c.kube.List(ctx, l, client.InNamespace(r.c.opts.Namespace)); err != nil {
		return fmt.Errorf("cannot list the AccessRequests: %w", err)
	}
	var errs []error
	for i := range l.Items {
		if err := r.one(ctx, l.Items[i].Name); err != nil {
			errs = append(errs, fmt.Errorf("request %s: %w", l.Items[i].Name, err))
		}
	}
	return errors.Join(errs...)
}

// decided reports whether the request carries an attributed, settled decision: the stamp
// matches the current decision, status.decidedBy and decidedAt are set for it, and the phase
// is the controller's own answer to that decision (a decision just changed is not yet one).
func decided(cr *accessrequestv1alpha1.AccessRequest) bool {
	by, ok, _ := decisionStamp(cr)
	if !ok || cr.Status.DecidedBy != by || cr.Status.DecidedAt == nil {
		return false
	}
	switch cr.Spec.Decision {
	case accessrequestv1alpha1.DecisionRejected:
		return cr.Status.Phase == accessrequestv1alpha1.PhaseRejected
	case accessrequestv1alpha1.DecisionApproved:
		return cr.Status.Phase != "" && cr.Status.Phase != accessrequestv1alpha1.PhasePending &&
			cr.Status.Phase != accessrequestv1alpha1.PhaseRejected
	}
	return false
}

// recorded reports whether the audit sink accepted the record of the CURRENT decision.
func recorded(cr *accessrequestv1alpha1.AccessRequest) bool {
	a := cr.Status.Audit
	return a != nil && a.DecisionRecordedAt != nil && a.RecordedDecidedAt != nil && cr.Status.DecidedAt != nil &&
		a.RecordedDecidedAt.Time.Equal(cr.Status.DecidedAt.Time)
}

// inFlight is an approved request whose user is not provisioned yet: deleting it would abort
// the provisioning.
func inFlight(cr *accessrequestv1alpha1.AccessRequest) bool {
	return cr.Spec.Decision == accessrequestv1alpha1.DecisionApproved &&
		(cr.Status.Phase == accessrequestv1alpha1.PhaseApproved || cr.Status.Phase == accessrequestv1alpha1.PhaseUserCreated)
}

func (r *retention) one(ctx context.Context, name string) error {
	tr := r.c.tracer
	if tr == nil {
		tr = otel.Tracer(tracerName)
	}
	ctx, sp := tr.Start(ctx, "accessrequest.retention")
	defer sp.End()

	// Decide on the apiserver's state, never the cache's: a deletion is not undone.
	cr := &accessrequestv1alpha1.AccessRequest{}
	if err := r.c.reader.Get(ctx, client.ObjectKey{Namespace: r.c.opts.Namespace, Name: name}, cr); err != nil {
		return client.IgnoreNotFound(err)
	}
	if !cr.DeletionTimestamp.IsZero() || cr.Spec.Decision == accessrequestv1alpha1.DecisionPending || !decided(cr) {
		return nil
	}

	now := r.c.now()
	if !recorded(cr) {
		if !r.sink.Confirm(ctx, r.withPreview(ctx, decisionEvent(cr))) {
			return r.hold(ctx, cr, now, accessrequestv1alpha1.ReasonAuditRecordNotConfirmed,
				"the audit record of the decision is not confirmed: the audit plane is off or the sink did not accept it")
		}
		at := metav1.NewTime(now)
		if err := r.patchStatus(ctx, cr, func(s *accessrequestv1alpha1.AccessRequestStatus) {
			s.Audit = &accessrequestv1alpha1.AuditStatus{DecisionRecordedAt: &at, RecordedDecidedAt: cr.Status.DecidedAt.DeepCopy()}
		}); err != nil {
			return fmt.Errorf("the decision record was confirmed but cannot be persisted: %w", err)
		}
		r.log.Info("Decision record confirmed in the audit trail", "request", cr.Name)
	}

	if now.Sub(cr.Status.DecidedAt.Time) < r.after {
		return r.release(ctx, cr)
	}
	if inFlight(cr) {
		return r.hold(ctx, cr, now, accessrequestv1alpha1.ReasonProvisioningInProgress,
			"the request is approved and its user is still being provisioned: kept until provisioning has settled")
	}
	if r.c.crm != nil {
		if ok, err := r.cleanCRM(ctx, cr, now, accessrequestv1alpha1.CRMCleanupStartedByRetention, func(reason commonv1.ConditionReason, why string) error { return r.hold(ctx, cr, now, reason, why) }); !ok {
			return err
		}
	}
	if r.deleting(ctx, cr) {
		return nil // a decider deleted the request while the cleanup ran: that deletion goes on by itself, and is not deleted a second time here
	}
	// The deletion is recorded twice, with one request id: the intent, which the sink must accept BEFORE the request is
	// deleted, and the result, after it.
	reqID := audit.NewRequestID()
	del := r.withPreview(ctx, deletionEvent(cr))
	if !r.sink.Confirm(ctx, intentOf(del, reqID)) {
		return r.hold(ctx, cr, now, accessrequestv1alpha1.ReasonAuditRecordNotConfirmed,
			"the audit record of the deletion is not confirmed: the audit plane is off or the sink did not accept it")
	}
	uid := cr.UID
	if err := r.c.kube.Delete(ctx, cr, client.Preconditions{UID: &uid}); err != nil {
		// Not found: someone else deleted it; this controller did not, so the result is a failure all the same.
		out, status := auditing.KubeOutcome(err)
		failed := resultOf(del, reqID, out)
		failed.StatusCode = status
		r.sink.Record(ctx, failed)
		if kerrors.IsNotFound(err) {
			return nil
		}
		return fmt.Errorf("cannot delete: %w", err)
	}
	r.sink.Record(ctx, resultOf(del, reqID, audit.OutcomeSuccess))
	r.m.deleted.Add(ctx, 1)
	r.log.Info("Deleted a decided request after its retention", "request", cr.Name, "uid", string(cr.UID), "decision", cr.Spec.Decision)
	return nil
}

// deleting reports whether the request has a deletion timestamp NOW (read from the API server, never the cache): the sweep and a deletion
// by hand can meet on one object.
func (r *retention) deleting(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest) bool {
	fresh := &accessrequestv1alpha1.AccessRequest{}
	if err := r.c.reader.Get(ctx, client.ObjectKeyFromObject(cr), fresh); err != nil || fresh.UID != cr.UID {
		return false
	}
	return !fresh.DeletionTimestamp.IsZero()
}

// hold keeps a request that is past its window (or whose decision cannot yet be recorded)
// and says why: the RetentionBlocked condition, a Warning event when it first turns True or
// changes reason, and a count. It warns only once the window has ended: a decision not yet
// recorded earlier is retried silently.
func (r *retention) hold(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest, now time.Time,
	reason commonv1.ConditionReason, why string) error {
	if now.Sub(cr.Status.DecidedAt.Time) < r.after {
		return nil
	}
	r.m.blocked.Add(ctx, 1, metric.WithAttributes(otelattribute.String("reason", string(reason))))
	cur := cr.GetCondition(accessrequestv1alpha1.TypeRetentionBlocked)
	if cur.Status == metav1.ConditionTrue && cur.Reason == reason {
		return nil
	}
	msg := "retention is on and this request is past its window, but it is kept: " + why + "; retried each pass"
	err := r.patchStatus(ctx, cr, func(s *accessrequestv1alpha1.AccessRequestStatus) {
		s.SetConditions(commonv1.Condition{Type: accessrequestv1alpha1.TypeRetentionBlocked, Status: metav1.ConditionTrue,
			LastTransitionTime: metav1.Now(), Reason: reason, Message: msg})
	})
	r.c.rec.Event(cr, plumbingevent.Warning(reasonRetentionBlock, actionRetention, errors.New(msg)))
	r.log.Info("A request past its retention is kept", "request", cr.Name, "reason", string(reason))
	return err
}

// release clears RetentionBlocked once nothing holds the request back.
func (r *retention) release(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest) error {
	if cur := cr.GetCondition(accessrequestv1alpha1.TypeRetentionBlocked); cur.Status != metav1.ConditionTrue {
		return nil
	}
	return r.patchStatus(ctx, cr, func(s *accessrequestv1alpha1.AccessRequestStatus) {
		s.SetConditions(commonv1.Condition{Type: accessrequestv1alpha1.TypeRetentionBlocked, Status: metav1.ConditionFalse,
			LastTransitionTime: metav1.Now(), Reason: accessrequestv1alpha1.ReasonRetentionClear})
	})
}

// patchStatus applies mutate to the status with a merge patch that fails on a concurrent
// change (the next pass retries), so it never replaces a newer status with an older one.
func (r *retention) patchStatus(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest, mutate func(*accessrequestv1alpha1.AccessRequestStatus)) error {
	base := cr.DeepCopy()
	mutate(&cr.Status)
	return r.c.kube.Status().Patch(ctx, cr, client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{}))
}

// errRequestReplaced: the request the cleanup was started for is gone and another one has its name.
var errRequestReplaced = errors.New("the request was deleted and made again under the same name")

// storeBackoff: a conflict only means "read again"; ten steps are far more than another writer of one request needs.
var storeBackoff = wait.Backoff{Steps: 10, Duration: 20 * time.Millisecond, Factor: 1.5, Jitter: 0.1}

// patchStatusAfterCRM stores what the cleanup did, from the moment its intent is accepted. The CRM may have acted by now, so the
// result must not be lost to a conflict with another writer of the request, or the next pass would repeat the cleanup. Each try reads
// the request FRESH (uncached): gone is an error (reason notfound); another uid is an error (reason replaced) and nothing is written,
// so the result of this cleanup never lands on a request made again under the same name (the uid in a status patch would be dropped
// by the API server, so it is checked here); then mutate is applied to the fresh status and patched with the resource version
// checked, a conflict reading it again. The stored state is copied back into cr for the steps that follow. A failure is logged with
// its reason, so that it is known and not inferred. mutate runs on the fresh object: it sets the retention fields only.
func (r *retention) patchStatusAfterCRM(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest, what string, mutate func(*accessrequestv1alpha1.AccessRequestStatus)) error {
	var stored *accessrequestv1alpha1.AccessRequest
	uid := cr.UID // kept before the first write: the comparison never depends on what a client does to cr on an error
	err := retry.OnError(storeBackoff, kerrors.IsConflict, func() error {
		fresh := &accessrequestv1alpha1.AccessRequest{}
		if err := r.c.reader.Get(ctx, client.ObjectKeyFromObject(cr), fresh); err != nil {
			return err
		}
		if fresh.UID != uid {
			return errRequestReplaced
		}
		base := fresh.DeepCopy()
		mutate(&fresh.Status)
		if err := r.c.kube.Status().Patch(ctx, fresh, client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{})); err != nil {
			return err
		}
		stored = fresh
		return nil
	})
	if err != nil {
		r.log.Info("Storing the state of the CRM cleanup failed", "request", cr.Name, "stored", what, "reason", storeFailureReason(err), "error", err.Error())
		return err
	}
	stored.DeepCopyInto(cr)
	return nil
}

// storeFailureReason names why a status store failed: replaced, conflict, timeout, notfound (the request is gone), or error.
func storeFailureReason(err error) string {
	switch {
	case errors.Is(err, errRequestReplaced):
		return "replaced"
	case kerrors.IsConflict(err):
		return "conflict"
	case errors.Is(err, context.DeadlineExceeded), kerrors.IsTimeout(err), kerrors.IsServerTimeout(err):
		return "timeout"
	case kerrors.IsNotFound(err):
		return "notfound"
	}
	return "error"
}

// withPreview marks the record with whether the namespace is the preview sandbox, read from
// the apiserver, never from the object.
func (r *retention) withPreview(ctx context.Context, ev audit.Event) audit.Event {
	ev.Preview = auditing.Preview(ctx, r.c.reader, ev.Namespace)
	return ev
}

func requestCause(cr *accessrequestv1alpha1.AccessRequest) audit.CauseRef {
	gvk := accessrequestv1alpha1.AccessRequestGroupVersionKind
	return audit.CauseRef{
		Group: gvk.Group, Version: gvk.Version, Resource: accessrequestv1alpha1.AccessRequestResource,
		Namespace: cr.Namespace, Name: cr.Name, UID: string(cr.UID), Generation: cr.Generation,
	}
}

// requestEvent is what the two retention records share: the request as the object they are
// about. No name, email, company, reason or phone is written.
func requestEvent(cr *accessrequestv1alpha1.AccessRequest) audit.Event {
	return audit.Event{
		AffectedUser:          cr.Spec.Username,
		Namespace:             cr.Namespace,
		Group:                 accessrequestv1alpha1.Group,
		Version:               accessrequestv1alpha1.Version,
		Resource:              accessrequestv1alpha1.AccessRequestResource,
		Kind:                  "AccessRequest",
		ObjectName:            cr.Name,
		ObjectUID:             string(cr.UID),
		ObjectGeneration:      cr.Generation,
		ObjectResourceVersion: cr.ResourceVersion,
		Cause:                 requestCause(cr),
		Outcome:               audit.OutcomeSuccess,
	}
}

// decisionEvent is the record of a decision: the decider is its actor (the server-side stamp,
// never a ServiceAccount), the outcome is in the body, and the time is the record's own (the
// decision's authoritative time is status.decidedAt).
func decisionEvent(cr *accessrequestv1alpha1.AccessRequest) audit.Event {
	ev := requestEvent(cr)
	ev.Message = bodyDecisionApproved
	if cr.Spec.Decision == accessrequestv1alpha1.DecisionRejected {
		ev.Message = bodyDecisionRejected
	}
	ev.UserName = cr.Status.DecidedBy
	ev.ActorClass = audit.ClassHuman
	ev.Action = auditActionDecision
	ev.Verb = "update"
	return ev
}

// deletionEvent is the record of the deletion by retention: the controller acts, the request
// is named by its uid.
func deletionEvent(cr *accessrequestv1alpha1.AccessRequest) audit.Event {
	ev := requestEvent(cr)
	ev.Message = bodyRetentionDeleted
	// The request's name is a hash of the email address: the record names the request by uid only.
	// (cause_ref.name is required by the schema: it carries the uid too.)
	ev.ObjectName = ""
	ev.Cause.Name = string(cr.UID)
	ev.Action = auditActionRetentionDelete
	ev.Verb = "delete"
	ev.HTTPMethod = "DELETE"
	return ev
}

// crmTexts are the bodies of the cleanup's audit records for one way the cleanup was started.
type crmTexts struct {
	archived, erased, notFoundRecoverable, cleared, started, failed, notFound, removedEarlier, keptSubscriber string
}

// crmTextsFor is the ONE place that chooses the texts by how the cleanup was started (status.crm.cleanupStartedBy; empty is retention).
func crmTextsFor(cr *accessrequestv1alpha1.AccessRequest) crmTexts {
	if cr.Status.CRM != nil && cr.Status.CRM.CleanupStartedBy == accessrequestv1alpha1.CRMCleanupStartedByDeletion {
		return crmTexts{bodyDelCRMArchived, bodyDelCRMErased, bodyDelCRMNotFoundRecoverable, bodyDelCRMCleared, bodyDelCRMCleanupStarted, bodyDelCRMCleanupFailed, bodyDelCRMNotFound, bodyCRMRemovedEarlier, bodyDelCRMKeptSubscriber}
	}
	return crmTexts{bodyCRMArchived, bodyCRMErased, bodyCRMNotFoundRecoverable, bodyCRMCleared, bodyCRMCleanupStarted, bodyCRMCleanupFailed, bodyCRMNotFound, bodyCRMRemovedEarlier, bodyCRMKeptSubscriber}
}

// A holdFunc keeps the request for a reason and says why.
type holdFunc func(reason commonv1.ConditionReason, why string) error

// cleanCRM makes sure the CRM copy is cleaned up and the cleanup recorded in the audit
// trail, before the request (which holds the only link to the contact) may be deleted. It
// reports whether the request may go on to its deletion; when it may not, the request is kept
// and says why, through hold (retention's: the RetentionBlocked condition once the window has ended; a deletion by hand's: the reason is
// returned to the caller, which keeps the finalizer; startedBy says which of the two began it, for the texts of the records). It is the one cleanup of both ways a request goes: retention's sweep and a deletion.
func (r *retention) cleanCRM(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest, now time.Time, startedBy string, hold holdFunc) (bool, error) {
	st := cr.Status.CRM
	if st == nil || st.RetentionDoneAt == nil {
		if st != nil && st.RetentionNextAttemptAt != nil && now.Before(st.RetentionNextAttemptAt.Time) {
			return false, hold(accessrequestv1alpha1.ReasonCRMCleanupPending,
				"the CRM copy of the request is not cleaned up yet (the CRM did not answer, refused, or gave no clear answer): the request holds the only link to the contact")
		}
		if startedBy == accessrequestv1alpha1.CRMCleanupStartedByRetention && r.deleting(ctx, cr) {
			return false, nil // the request is being deleted: the deletion runs this cleanup (nothing was started here)
		}
		// The cleanup is recorded twice, with one request id: the intent, which the sink must accept BEFORE the CRM is
		// called, and the result, after it (below, once the request status holds it).
		// The id is stored in the request's status BEFORE the intent: after a restart the result closes the same
		// intent, never an intent of its own that nothing closes.
		reqID := ""
		resumed := st != nil && st.RetentionIntentAt != nil // an intent was accepted already: an earlier pass may have called the CRM
		if st != nil {
			reqID = st.RetentionRequestID
		}
		if reqID == "" {
			reqID = audit.NewRequestID()
			if err := r.patchStatus(ctx, cr, func(s *accessrequestv1alpha1.AccessRequestStatus) {
				if s.CRM == nil {
					s.CRM = &accessrequestv1alpha1.CRMStatus{}
				}
				s.CRM.Provider = r.c.crm.Name()
				s.CRM.RetentionRequestID = reqID
				if s.CRM.CleanupStartedBy == "" { // the first start counts: a deletion that finishes a retention cleanup keeps retention's texts
					s.CRM.CleanupStartedBy = startedBy
				}
			}); err != nil {
				return false, fmt.Errorf("cannot store the request id of the CRM cleanup: %w", err)
			}
		}
		texts := crmTextsFor(cr)
		intent := crmCleanupIntent(cr, r.c.crm.Name())
		intent.ServerAddress = r.c.crm.CleanupAddress()
		if !resumed {
			if !r.sink.Confirm(ctx, intentOf(r.withPreview(ctx, intent), reqID)) {
				return false, hold(accessrequestv1alpha1.ReasonAuditRecordNotConfirmed,
					"the audit record of the CRM cleanup is not confirmed: the audit plane is off or the sink did not accept it")
			}
			at := metav1.NewTime(now)
			if err := r.patchStatusAfterCRM(ctx, cr, "intent", func(s *accessrequestv1alpha1.AccessRequestStatus) {
				if s.CRM == nil {
					s.CRM = &accessrequestv1alpha1.CRMStatus{}
				}
				s.CRM.RetentionIntentAt = &at
			}); err != nil {
				return false, fmt.Errorf("the audit intent of the CRM cleanup was confirmed but cannot be persisted: %w", err)
			}
		}
		if startedBy == accessrequestv1alpha1.CRMCleanupStartedByRetention && r.deleting(ctx, cr) {
			return false, nil // a deletion arrived after the intent: it finishes this cleanup, closing the same intent
		}
		result, err := r.crmCleanup(ctx, cr)
		if err != nil {
			failed := intent
			failed.Message = texts.failed
			// Known and accepted: if storing this failed attempt fails afterwards (the API server away), the next pass writes a second
			// result under the same request id.
			r.sink.Record(ctx, resultOf(r.withPreview(ctx, failed), reqID, audit.OutcomeFailure))
			next := metav1.NewTime(now)
			perr := r.patchStatusAfterCRM(ctx, cr, "failed attempt", func(s *accessrequestv1alpha1.AccessRequestStatus) {
				if s.CRM == nil {
					s.CRM = &accessrequestv1alpha1.CRMStatus{}
				}
				s.CRM.Provider = r.c.crm.Name()
				s.CRM.RetentionRequestID, s.CRM.RetentionIntentAt = "", nil // the next attempt is a new cleanup: a new intent and its own id
				s.CRM.RetentionFailures++
				next = metav1.NewTime(now.Add(backoff(s.CRM.RetentionFailures)))
				s.CRM.RetentionNextAttemptAt = &next
			})
			r.log.Info("The CRM cleanup of a request past its retention failed; retried on backoff", "request", cr.Name, "error", err.Error())
			msg := "the CRM copy of the request is not cleaned up yet (the CRM did not answer or refused): the request holds the only link to the contact"
			var unclear *crm.UnclearError
			var action *crm.ActionError
			if errors.As(err, &action) {
				msg = "the CRM copy of the request is not cleaned up yet (" + action.Needed + "): the request holds the only link to the contact"
			} else if errors.As(err, &unclear) {
				msg = "the CRM copy of the request is not cleaned up yet (the CRM gave no clear answer whether the contact is subscribed to the newsletter, so it is left untouched): the request holds the only link to the contact"
			}
			if herr := hold(accessrequestv1alpha1.ReasonCRMCleanupPending, msg); herr != nil {
				return false, herr
			}
			return false, perr
		}
		if resumed && result == accessrequestv1alpha1.CRMCleanupNotFound && st != nil && st.RetentionContactID != "" {
			// The contact is gone, and an earlier try of this cleanup had found it (it stored its id): that try presumably removed it.
			result = accessrequestv1alpha1.CRMCleanupRemovedEarlier
		}
		at := metav1.NewTime(now)
		if err := r.patchStatusAfterCRM(ctx, cr, "result", func(s *accessrequestv1alpha1.AccessRequestStatus) {
			if s.CRM == nil {
				s.CRM = &accessrequestv1alpha1.CRMStatus{}
			}
			s.CRM.Provider = r.c.crm.Name()
			if s.CRM.RetentionDoneAt != nil {
				return // another pass (the sweep and a deletion can meet) finished it first: its result stands and is not written twice
			}
			s.CRM.RetentionDoneAt, s.CRM.RetentionResult = &at, result
			s.CRM.RetentionFailures, s.CRM.RetentionNextAttemptAt = 0, nil
		}); err != nil {
			return false, fmt.Errorf("the CRM cleanup was done (%s) but cannot be persisted: %w", result, err)
		}
		result = cr.Status.CRM.RetentionResult
		r.log.Info("The CRM copy of a request was cleaned up", "request", cr.Name, "result", result)
	}
	if cr.Status.CRM.RetentionRecordedAt == nil {
		ev := crmCleanupEvent(cr, r.c.crm.Name())
		ev.ServerAddress = r.c.crm.CleanupAddress()
		reqID := cr.Status.CRM.RetentionRequestID
		if reqID == "" {
			// Only a request whose cleanup began before the id was stored: the result stands without its intent.
			reqID = audit.NewRequestID()
		}
		if !r.sink.Confirm(ctx, resultOf(r.withPreview(ctx, ev), reqID, audit.OutcomeSuccess)) {
			return false, hold(accessrequestv1alpha1.ReasonAuditRecordNotConfirmed,
				"the audit record of the CRM cleanup is not confirmed: the audit plane is off or the sink did not accept it")
		}
		at := metav1.NewTime(now)
		if err := r.patchStatusAfterCRM(ctx, cr, "record", func(s *accessrequestv1alpha1.AccessRequestStatus) {
			if s.CRM == nil {
				s.CRM = &accessrequestv1alpha1.CRMStatus{}
			}
			s.CRM.RetentionRecordedAt, s.CRM.RetentionRequestID, s.CRM.RetentionIntentAt, s.CRM.RetentionContactID = &at, "", nil, ""
			s.CRM.CleanupStartedBy = ""
		}); err != nil {
			return false, fmt.Errorf("the CRM cleanup record was confirmed but cannot be persisted: %w", err)
		}
	}
	return true, nil
}

// cleanOnDeletion is the same cleanup for a request that is being deleted by hand (a decider's delete, or a reopen that deletes): the
// request holds the only link to the contact, so its finalizer stays until the cleanup is done and recorded. Nothing here is a second
// implementation: it is cleanCRM, by the request's own decision, with the same proof, the same stored contact id and the same audit
// records. When the CRM, the audit sink or a person is to be waited for, the error says what for; the runtime keeps the finalizer and
// retries with its own growing delay (and cleanCRM's own, stored in the status).
func (r *retention) cleanOnDeletion(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest) error {
	why := ""
	ok, err := r.cleanCRM(ctx, cr, r.c.now(), accessrequestv1alpha1.CRMCleanupStartedByDeletion, func(_ commonv1.ConditionReason, w string) error { why = w; return nil })
	if err != nil {
		return err
	}
	if !ok {
		if why == "" {
			why = "the CRM copy of the request is not cleaned up yet"
		}
		return errors.New("the request is being deleted and waits for its CRM copy to be cleaned up first: " + why)
	}
	return nil
}

// crmCleanupIntent is the record that announces the cleanup, before the CRM is called: what will be done is not known
// yet, so the body says only that it is started and the verb is the usual one (the result carries the one that was used).
func crmCleanupIntent(cr *accessrequestv1alpha1.AccessRequest, provider string) audit.Event {
	ev := requestEvent(cr)
	ev.ObjectName = ""
	ev.Cause.Name = string(cr.UID)
	ev.Action = auditActionCRMCleanup
	ev.Message, ev.Verb, ev.HTTPMethod = crmTextsFor(cr).started, "delete", "DELETE"
	ev.CRMProvider = provider
	return ev
}

// crmCleanupEvent is the record of the cleanup: the controller acts, the request is named by
// its uid only (never the name, a hash of the email address, and no email); the result is in the
// body (provider-neutral; the provider is krateo.audit.crm.provider), the outcome is success (the cleanup is only
// recorded once the CRM answered).
func crmCleanupEvent(cr *accessrequestv1alpha1.AccessRequest, provider string) audit.Event {
	ev := requestEvent(cr)
	ev.ObjectName = ""
	ev.Cause.Name = string(cr.UID)
	ev.Action = auditActionCRMCleanup
	t := crmTextsFor(cr)
	switch cr.Status.CRM.RetentionResult {
	case accessrequestv1alpha1.CRMCleanupArchived:
		ev.Message, ev.Verb, ev.HTTPMethod = t.archived, "delete", "DELETE"
	case accessrequestv1alpha1.CRMCleanupErased:
		ev.Message, ev.Verb, ev.HTTPMethod = t.erased, "delete", "POST" // the permanent delete is a POST
	case accessrequestv1alpha1.CRMCleanupNotFoundRecoverable:
		ev.Message, ev.Verb, ev.HTTPMethod = t.notFoundRecoverable, "get", "GET"
	case accessrequestv1alpha1.CRMCleanupCleared:
		ev.Message, ev.Verb, ev.HTTPMethod = t.cleared, "patch", "PATCH"
	case accessrequestv1alpha1.CRMCleanupKeptSubscriber:
		ev.Message, ev.Verb, ev.HTTPMethod = t.keptSubscriber, "patch", "PATCH"
	case accessrequestv1alpha1.CRMCleanupRemovedEarlier:
		ev.Message, ev.Verb, ev.HTTPMethod = t.removedEarlier, "delete", "DELETE" // the intent's verb: intent and result describe one change (the body says this pass only read)
	default:
		ev.Message, ev.Verb, ev.HTTPMethod = t.notFound, "get", "GET"
	}
	ev.CRMProvider = provider
	return ev
}

// crmCleanup is the retention cleanup of the CRM copy: the provider's, once, for this request. Any
// error (the CRM down, the token missing, a status other than expected) leaves the request kept
// with the condition RetentionBlocked/CRMCleanupPending and a doubling backoff.
func (r *retention) crmCleanup(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest) (string, error) {
	o := crm.Origin{Portal: cr.Spec.Source == accessrequestv1alpha1.SourcePortal}
	if st := cr.Status.CRM; st != nil {
		// The first attempt's time, stored before the form was sent, when there is one: a repeated copy or a lost answer may have created the
		// contact before copiedAt. Else the time of the accepted copy.
		switch {
		case st.CopyAttemptedAt != nil:
			t := st.CopyAttemptedAt.Time
			o.CopiedAt = &t
		case st.CopiedAt != nil:
			t := st.CopiedAt.Time
			o.CopiedAt = &t
		}
	}
	switch cr.Spec.Decision {
	case accessrequestv1alpha1.DecisionApproved:
		o.Decision = crm.DecisionApproved
	case accessrequestv1alpha1.DecisionRejected:
		o.Decision = crm.DecisionRejected
	}
	if cr.Status.CRM != nil {
		o.ContactID = cr.Status.CRM.RetentionContactID
		o.ContactBeforeCopy = cr.Status.CRM.ContactBeforeCopy
	}
	// The id of the contact is stored before the CRM is changed: a later attempt works by this number.
	o.Found = func(ctx context.Context, id string) error {
		if cr.Status.CRM != nil && cr.Status.CRM.RetentionContactID == id {
			return nil
		}
		return r.patchStatusAfterCRM(ctx, cr, "contact id", func(s *accessrequestv1alpha1.AccessRequestStatus) {
			if s.CRM == nil {
				s.CRM = &accessrequestv1alpha1.CRMStatus{}
			}
			s.CRM.RetentionContactID = id
		})
	}
	keeper, keeps := r.c.crm.(crm.SubscriberKeeper)
	if keeps && o.Decision == crm.DecisionRejected {
		// A contact that an earlier refused request kept for the newsletter is treated like the first time. Never for an approved
		// person: an approved person's contact is kept, not watched.
		o.Watched = func(ctx context.Context, id string) bool {
			return isWatchedContact(ctx, r.c.reader, cr.Namespace, r.c.crm.Name(), id)
		}
	}
	result, err := r.c.crm.Cleanup(ctx, crmRequest(cr), o)
	if err != nil || !keeps {
		return result, err
	}
	id := ""
	if cr.Status.CRM != nil {
		id = cr.Status.CRM.RetentionContactID
	}
	switch {
	case result == crm.ResultKeptSubscriber:
		// The object is written BEFORE the request's cleanup is recorded as done: the request holds the only link to the contact, and
		// goes once that is recorded. Written again by a retry of this cleanup, it exists already: done.
		removal := keeper.RemovalFor(o.Decision)
		if id == "" || (removal != accessrequestv1alpha1.CRMSubscriberRemovalArchive && removal != accessrequestv1alpha1.CRMSubscriberRemovalErase) {
			return "", errors.New("the contact is kept for the newsletter but there is no id or no removal to watch it with")
		}
		if err := watchContact(ctx, r.c.kube, cr.Namespace, r.c.crm.Name(), id, removal, r.c.now()); err != nil {
			return "", fmt.Errorf("cannot write the object that watches the kept contact: %w", err)
		}
	case o.Decision == crm.DecisionApproved && id != "":
		// An approved person is kept: a watching that an earlier, refused request left on this contact ends for good (the outcome update
		// ended it already when it could; this is the last net).
		if _, err := endWatching(ctx, r.c.kube, r.c.reader, cr.Namespace, r.c.crm.Name(), id); err != nil {
			return "", fmt.Errorf("cannot end the watching of an approved person's contact: %w", err)
		}
	}
	return result, nil
}
