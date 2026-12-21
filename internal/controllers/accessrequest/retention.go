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
	"sigs.k8s.io/controller-runtime/pkg/client"

	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/hubspot"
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
	auditActionHubSpotCleanup  = "accessrequest.hubspot_cleanup"

	bodyDecisionApproved                       = "access request approved"
	bodyDecisionRejected                       = "access request rejected"
	bodyRetentionDeleted                       = "access request data deleted after retention"
	bodyHubSpotArchived                        = "hubspot contact archived after retention"
	bodyHubSpotCleared                         = "hubspot contact properties cleared after retention"
	bodyHubSpotNotFound                        = "hubspot contact not found at retention: nothing to remove"
	reasonRetentionBlock  plumbingevent.Reason = "RetentionBlocked"
	reasonRetentionDelete plumbingevent.Reason = "RetentionDeleted"
	actionRetention       plumbingevent.Action = "Retention"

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
	if r.c.hubspot != nil {
		if ok, err := r.cleanHubSpot(ctx, cr, now); !ok {
			return err
		}
	}
	if !r.sink.Confirm(ctx, r.withPreview(ctx, deletionEvent(cr))) {
		return r.hold(ctx, cr, now, accessrequestv1alpha1.ReasonAuditRecordNotConfirmed,
			"the audit record of the deletion is not confirmed: the audit plane is off or the sink did not accept it")
	}
	uid := cr.UID
	if err := r.c.kube.Delete(ctx, cr, client.Preconditions{UID: &uid}); err != nil {
		if kerrors.IsNotFound(err) {
			return nil
		}
		return fmt.Errorf("cannot delete: %w", err)
	}
	r.m.deleted.Add(ctx, 1)
	r.log.Info("Deleted a decided request after its retention", "request", cr.Name, "uid", string(cr.UID), "decision", cr.Spec.Decision)
	return nil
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

// hubspotCleanup is what the retention cleanup of the HubSpot copy does, in this order:
//
//  1. the contact is found NOW, by email (idProperty=email), or by id when the request carries
//     one (an agentiko.eu request; a portal request stores no id: the form creates the contact,
//     the controller never learns its id). None found: done, "notfound".
//  2. a contact this request's own form submission CREATED (source portal, form submitted, and
//     the contact's createdate is not before status.hubspot.formSubmittedAt, the controller's own
//     clock taken before the call) and that is not subscribed to the newsletter is ARCHIVED
//     (HubSpot's recycle bin, restorable for 90 days; never the GDPR purge).
//  3. any other contact (one that existed before, whose address the form merged into; one
//     subscribed to the newsletter; one whose creation cannot be shown) is KEPT and only its
//     krateo_demo_* properties are CLEARED.
//
// Any error (HubSpot down, token missing, a status other than expected) leaves the request kept
// with the condition RetentionBlocked/HubSpotCleanupPending and a doubling backoff.
func (r *retention) hubspotCleanup(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest) (string, error) {
	tok, err := readHubSpotToken(r.c.opts.HubSpot)
	if err != nil {
		return "", err
	}
	ref := contactRef(cr)
	ct, _, err := r.c.hubspot.FindContact(ctx, tok, ref)
	if err != nil {
		return "", err
	}
	if ct == nil {
		return accessrequestv1alpha1.HubSpotCleanupNotFound, nil
	}
	hs := cr.Status.HubSpot
	byUs := cr.Spec.Source == accessrequestv1alpha1.SourcePortal && hs != nil && hs.FormSubmittedAt != nil &&
		!ct.CreatedAt.IsZero() && !ct.CreatedAt.Before(hs.FormSubmittedAt.Time)
	if byUs {
		subscribed := false
		if id := r.c.opts.HubSpot.Config.NewsletterSubscriptionTypeID; id != 0 {
			if subscribed, _, err = r.c.hubspot.Subscribed(ctx, tok, cr.Spec.Email, id); err != nil {
				return "", err
			}
		}
		if !subscribed {
			if _, err := r.c.hubspot.ArchiveContact(ctx, tok, ct.ID); err != nil {
				return "", err
			}
			return accessrequestv1alpha1.HubSpotCleanupArchived, nil
		}
	}
	props := map[string]string{}
	for _, p := range r.c.opts.HubSpot.Config.ClearedProperties() {
		props[p] = ""
	}
	if _, err := r.c.hubspot.UpdateContact(ctx, tok, hubspot.ContactRef{ID: ct.ID}, props); err != nil {
		return "", err
	}
	return accessrequestv1alpha1.HubSpotCleanupCleared, nil
}

// cleanHubSpot makes sure the HubSpot copy is cleaned up and the cleanup recorded in the audit
// trail, before the request (which holds the only link to the contact) may be deleted. It
// reports whether the request may go on to its deletion; when it may not, the request is kept
// and says why.
func (r *retention) cleanHubSpot(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest, now time.Time) (bool, error) {
	hs := cr.Status.HubSpot
	if hs == nil || hs.RetentionDoneAt == nil {
		if hs != nil && hs.RetentionNextAttemptAt != nil && now.Before(hs.RetentionNextAttemptAt.Time) {
			return false, r.hold(ctx, cr, now, accessrequestv1alpha1.ReasonHubSpotCleanupPending,
				"the HubSpot copy of the request is not cleaned up yet (HubSpot did not answer or refused): the request holds the only link to the contact")
		}
		result, err := r.hubspotCleanup(ctx, cr)
		if err != nil {
			next := metav1.NewTime(now)
			perr := r.patchStatus(ctx, cr, func(s *accessrequestv1alpha1.AccessRequestStatus) {
				if s.HubSpot == nil {
					s.HubSpot = &accessrequestv1alpha1.HubSpotStatus{}
				}
				s.HubSpot.RetentionFailures++
				next = metav1.NewTime(now.Add(backoff(s.HubSpot.RetentionFailures)))
				s.HubSpot.RetentionNextAttemptAt = &next
			})
			r.log.Info("The HubSpot cleanup of a request past its retention failed; retried on backoff", "request", cr.Name, "error", err.Error())
			if herr := r.hold(ctx, cr, now, accessrequestv1alpha1.ReasonHubSpotCleanupPending,
				"the HubSpot copy of the request is not cleaned up yet (HubSpot did not answer or refused): the request holds the only link to the contact"); herr != nil {
				return false, herr
			}
			return false, perr
		}
		at := metav1.NewTime(now)
		if err := r.patchStatus(ctx, cr, func(s *accessrequestv1alpha1.AccessRequestStatus) {
			if s.HubSpot == nil {
				s.HubSpot = &accessrequestv1alpha1.HubSpotStatus{}
			}
			s.HubSpot.RetentionDoneAt, s.HubSpot.RetentionResult = &at, result
			s.HubSpot.RetentionFailures, s.HubSpot.RetentionNextAttemptAt = 0, nil
		}); err != nil {
			return false, fmt.Errorf("the HubSpot cleanup was done (%s) but cannot be persisted: %w", result, err)
		}
		r.log.Info("The HubSpot copy of a request was cleaned up", "request", cr.Name, "result", result)
	}
	if cr.Status.HubSpot.RetentionRecordedAt == nil {
		ev := hubspotCleanupEvent(cr)
		ev.ServerAddress = r.c.hubspot.APIAddress()
		if !r.sink.Confirm(ctx, r.withPreview(ctx, ev)) {
			return false, r.hold(ctx, cr, now, accessrequestv1alpha1.ReasonAuditRecordNotConfirmed,
				"the audit record of the HubSpot cleanup is not confirmed: the audit plane is off or the sink did not accept it")
		}
		at := metav1.NewTime(now)
		if err := r.patchStatus(ctx, cr, func(s *accessrequestv1alpha1.AccessRequestStatus) { s.HubSpot.RetentionRecordedAt = &at }); err != nil {
			return false, fmt.Errorf("the HubSpot cleanup record was confirmed but cannot be persisted: %w", err)
		}
	}
	return true, nil
}

// hubspotCleanupEvent is the record of the cleanup: the controller acts, the request is named by
// its uid only (never the name, a hash of the email address, and no email); the result is in the
// body, the outcome is success (the cleanup is only recorded once HubSpot answered).
func hubspotCleanupEvent(cr *accessrequestv1alpha1.AccessRequest) audit.Event {
	ev := requestEvent(cr)
	ev.ObjectName = ""
	ev.Cause.Name = string(cr.UID)
	ev.Action = auditActionHubSpotCleanup
	switch cr.Status.HubSpot.RetentionResult {
	case accessrequestv1alpha1.HubSpotCleanupArchived:
		ev.Message, ev.Verb, ev.HTTPMethod = bodyHubSpotArchived, "delete", "DELETE"
	case accessrequestv1alpha1.HubSpotCleanupCleared:
		ev.Message, ev.Verb, ev.HTTPMethod = bodyHubSpotCleared, "patch", "PATCH"
	default:
		ev.Message, ev.Verb, ev.HTTPMethod = bodyHubSpotNotFound, "get", "GET"
	}
	return ev
}
