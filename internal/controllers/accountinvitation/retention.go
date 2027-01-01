package accountinvitation

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/krateo-platformops/audit"
	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/metric"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	"github.com/krateo-platformops/identity-lifecycle/apis/accountinvitation/v1alpha1"
	provisioningv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/provisioning/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/hold"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/overdue"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/removal"
	"github.com/krateo-platformops/identity-lifecycle/internal/declared"
	"github.com/krateo-platformops/identity-lifecycle/internal/provisioning"
)

// Retention of invitations.
//
// An invitation holds a person's address, first and last name. One period, off by default (accountInvitation.retention.after), says when
// it is deleted. It counts from the invitation's creation, whatever happened to it since:
//
//   - of one whose person signed in, only the object goes: the account, its groups and its username stay as they are;
//   - one whose account nobody ever used is deleted as an administrator would delete it: the withdrawal ends the account;
//   - one whose account shows any sign of use, or is not the invitation's to end (judge), goes alone as well: the account, its groups and the
//     reservation of its username stay.
//
// One whose mailed link is still valid when the period ends goes once the link is used or has expired (linkValidUntil). A mail that is asked for
// again makes a new link and never moves the date: status.retention.dueAt stays, and RetentionBlocked says LinkStillValid.
//
// What holds a deletion back (status condition RetentionBlocked, an event, a metric), looked at again by every pass:
//   - an invitation that carries the marks of a deployment tool: it would be created again;
//   - an account about which something cannot be read, and one that was left disabled when its person signed in;
//   - a replacement of the account, or a request for another mail, that is not finished, and a link that is still valid;
//   - the audit trail: the record of the deletion has to be accepted BEFORE it.
//
// Nothing is deleted earlier than 24 hours after its date was first shown (package hold). The withdrawal that a deletion of the retention
// starts judges the account again, right before it is disabled and right before it is deleted.
//
// It runs on the elected leader only, and not at all while the period is off.

const (
	// MinRetention is the shortest period accepted: nothing is deleted earlier than a day after its date was first shown.
	MinRetention = hold.MinHold

	// retentionInterval is how often the invitations are looked at.
	retentionInterval = 5 * time.Minute

	bodyRetentionAlone   = "account invitation deleted after its period: only the invitation, the account stays"
	bodyRetentionAccount = "account invitation deleted after its period: with the account made for it, which nobody used"

	reasonRetentionBlocked plumbingevent.Reason = "RetentionBlocked"
	actionRetention        plumbingevent.Action = "Retention"

	// MetricRetentionDeleted counts the invitations deleted after their period, MetricRetentionBlocked the passes that found one past it and
	// kept it, by reason. No identity in either.
	MetricRetentionDeleted = "krateo.accountinvitation.retention.deleted"
	MetricRetentionBlocked = "krateo.accountinvitation.retention.blocked"
)

// heldReasons are the reasons a deletion is held back for, as the gauge names them.
var heldReasons = []string{
	string(v1alpha1.ReasonAuditRecordNotConfirmed),
	string(v1alpha1.ReasonProvisioningInProgress),
	string(v1alpha1.ReasonLinkStillValid),
	string(v1alpha1.ReasonSignInNotKnown),
	string(v1alpha1.ReasonAccountUnreadable),
	string(v1alpha1.ReasonAccountLeftDisabled),
	string(v1alpha1.ReasonDeclaredElsewhere),
}

// retention deletes the invitations whose period is over.
type retention struct {
	// build makes a reconciler with the client secret as it is now; one serves one pass.
	build     func() (*Reconciler, error)
	namespace string
	sink      removal.Sink
	log       logging.Logger
	m         *removal.Metrics
	held      *overdue.Gauge
}

// newRetention returns the sweep, or nil when the period is off.
func newRetention(period time.Duration, namespace string, build func() (*Reconciler, error), sink removal.Sink, mp metric.MeterProvider,
	log logging.Logger, now func() time.Time) (*retention, error) {
	if period <= 0 {
		return nil, nil
	}
	if mp == nil {
		mp = otel.GetMeterProvider()
	}
	m, err := removal.NewMetrics(mp, tracerName,
		MetricRetentionDeleted, "AccountInvitations deleted after their period, the record of it confirmed in the audit trail.",
		MetricRetentionBlocked, "Sweeps that found an AccountInvitation past its period and kept it, by reason.")
	if err != nil {
		return nil, err
	}
	g, err := overdue.New(mp, tracerName, overdue.KindAccountInvitation, heldReasons, 3*retentionInterval+10*time.Second, now)
	if err != nil {
		return nil, fmt.Errorf("cannot register the held-back gauge: %w", err)
	}
	return &retention{build: build, namespace: namespace, sink: sink, log: log, m: m, held: g}, nil
}

// Start implements manager.Runnable.
func (t *retention) Start(ctx context.Context) error {
	return removal.Loop(ctx, retentionInterval, t.log, t.sweep)
}

// sweep makes one pass over the invitations of the namespace.
func (t *retention) sweep(ctx context.Context) error {
	r, err := t.build()
	if err != nil {
		return err
	}
	all := &v1alpha1.AccountInvitationList{}
	if err := r.kube.List(ctx, all, client.InNamespace(t.namespace)); err != nil {
		return fmt.Errorf("cannot list the AccountInvitations: %w", err)
	}
	var errs []error
	var held []overdue.Item
	for i := range all.Items {
		inv, err := t.one(ctx, r, all.Items[i].Name)
		if err != nil {
			errs = append(errs, fmt.Errorf("invitation %s: %w", all.Items[i].UID, err))
		}
		if inv == nil || !inv.DeletionTimestamp.IsZero() || inv.Status.Retention == nil || inv.Status.Retention.DueAt == nil {
			continue
		}
		if c := inv.GetCondition(v1alpha1.TypeRetentionBlocked); c.Status == metav1.ConditionTrue {
			held = append(held, overdue.Item{Reason: string(c.Reason), DueAt: inv.Status.Retention.DueAt.Time})
		}
	}
	t.held.Set(held)
	return errors.Join(errs...)
}

// one looks at one invitation and answers it as this pass leaves it, nil when it is gone.
func (t *retention) one(ctx context.Context, r *Reconciler, name string) (*v1alpha1.AccountInvitation, error) {
	ctx, span := r.tracer.Start(ctx, "accountinvitation.retention")
	defer span.End()

	// Decided on the API server's state, never the cache's: a deletion is not undone.
	inv := &v1alpha1.AccountInvitation{}
	if err := r.reader.Get(ctx, client.ObjectKey{Namespace: t.namespace, Name: name}, inv); err != nil {
		return nil, client.IgnoreNotFound(err)
	}
	if !inv.DeletionTimestamp.IsZero() {
		return inv, nil
	}
	now := r.now().Truncate(time.Second) // as the status stores it
	var prevDue, prevShown, prevLink *time.Time
	if st := inv.Status.Retention; st != nil && st.DueAt != nil && st.ShownAt != nil {
		prevDue, prevShown = &st.DueAt.Time, &st.ShownAt.Time
		if st.LinkValidUntil != nil {
			prevLink = &st.LinkValidUntil.Time
		}
	}
	due, shown, changed := hold.Due(inv.CreationTimestamp.Add(r.opts.Retention), prevDue, prevShown, hold.MinHold, now)
	link := linkValidUntil(inv, r.opts.Mail.Lifespan, prevLink)
	if changed || (link == nil) != (prevLink == nil) || link != nil && !link.Equal(*prevLink) {
		t.endStarted(ctx, r, inv)
		dates := &v1alpha1.RetentionStatus{DueAt: &metav1.Time{Time: due}, ShownAt: &metav1.Time{Time: shown}}
		if link != nil {
			dates.LinkValidUntil = &metav1.Time{Time: *link}
		}
		if err := r.storeRetention(ctx, inv, func(st *v1alpha1.AccountInvitationStatus) { st.Retention = dates }); err != nil || !inv.DeletionTimestamp.IsZero() {
			return inv, err
		}
	}
	if now.Before(due) {
		return inv, r.storeRetention(ctx, inv, r.unblocked)
	}
	deletes, reason, why := r.look(ctx, inv)
	if reason != "" {
		return inv, t.block(ctx, r, inv, reason, why)
	}
	return inv, t.delete(ctx, r, inv, deletes)
}

// linkValidUntil is when the last link mailed for an invitation expires, nil when there is none that could still be used: no mail went out to the
// account it has now, the person signed in, or the invitation failed. A mail that may have gone out counts from when it was asked for. shown is
// what the status says: a link already mailed keeps its time when the setting is made shorter.
func linkValidUntil(inv *v1alpha1.AccountInvitation, lifespan time.Duration, shown *time.Time) *time.Time {
	st := inv.Status
	if st.SignedInAt != nil || st.Phase == v1alpha1.PhaseSignedIn || st.Phase == v1alpha1.PhaseFailed {
		return nil
	}
	var mailed time.Time
	if st.MailSentAt != nil {
		mailed = st.MailSentAt.Time
	}
	if a := st.MailAttempt; a != nil && a.AccountID == st.KeycloakUserID && a.Outcome != provisioningv1alpha1.MailNotSent && a.At.After(mailed) {
		mailed = a.At.Time
	}
	if mailed.IsZero() {
		return nil
	}
	until := mailed.Add(lifespan).Truncate(time.Second) // as the status stores it
	if shown != nil && shown.After(until) {
		return shown
	}
	return &until
}

// look says what the deletion of an invitation past its period takes with it (v1alpha1.RetentionDeletes...), or what holds it back: reason and why.
func (r *Reconciler) look(ctx context.Context, inv *v1alpha1.AccountInvitation) (deletes string, reason commonv1.ConditionReason, why string) {
	if by := declared.By(inv); by != "" {
		return "", v1alpha1.ReasonDeclaredElsewhere, "it belongs to " + by + ", which would create it again: remove it where it is declared"
	}
	if inv.Status.SignedInAt != nil {
		if inv.Status.AccountDisabled {
			return "", v1alpha1.ReasonAccountLeftDisabled, "it stays, with the person's name and address, until somebody decides: " +
				"the person signed in while the account was being replaced, and the account is still disabled. Enable the account at the identity provider, " +
				"or withdraw the invitation (the account then stays disabled)"
		}
		return v1alpha1.RetentionDeletesInvitation, "", ""
	}
	if p := inv.Status.Phase; p == v1alpha1.PhaseCreating || p == v1alpha1.PhaseMailSent {
		if v := inv.GetAnnotations()[v1alpha1.AnnotationResend]; inv.Status.Replacement != nil || v != "" && v != inv.Status.LastResend {
			return "", v1alpha1.ReasonProvisioningInProgress, "the account is being replaced, or a mail was asked for that is not answered yet"
		}
	}
	j := r.judge(ctx, inv, inv.Status.KeycloakUserID)
	if j.unread != "" {
		return "", j.unread, j.why
	}
	if st := inv.Status.Retention; !j.used && st != nil && st.LinkValidUntil != nil && r.now().Before(st.LinkValidUntil.Time) {
		return "", v1alpha1.ReasonLinkStillValid, "the last mailed link is valid until " + st.LinkValidUntil.UTC().Format(time.RFC3339) + ", and the person can still accept the invitation"
	}
	if j.stays != "" {
		return v1alpha1.RetentionDeletesInvitation, "", ""
	}
	return v1alpha1.RetentionDeletesAccount, "", ""
}

// A judgement says what becomes of the account when its invitation is deleted after the period.
type judgement struct {
	// stays says why the account is kept; "" for one that nobody ever used, or that does not exist.
	stays string
	// used: the person took the account over, so the mailed link has done its work.
	used bool
	// unread is the reason nothing can be said, "" when everything was read; why says what could not be.
	unread commonv1.ConditionReason
	why    string
}

// judge looks for anything that shows that the account made for the invitation is, or may be, somebody's: such an account is never deleted
// because a period is over. id is the account's, "" when the invitation does not know it.
func (r *Reconciler) judge(ctx context.Context, inv *v1alpha1.AccountInvitation, id string) judgement {
	unreadable := func(what string, err error) judgement {
		return judgement{unread: v1alpha1.ReasonAccountUnreadable, why: explained(what, err)}
	}
	const account = "the account could not be read at the identity provider"
	if id == "" {
		if !controllerutil.ContainsFinalizer(inv, v1alpha1.Finalizer) {
			return judgement{} // none was made
		}
		own, err := r.ownAccount(ctx, inv)
		if err != nil {
			return unreadable(account, err)
		}
		if own == nil {
			return judgement{}
		}
		id = own.ID
	}
	a, err := r.steps.Inspect(ctx, request(inv), r.remover, id)
	if err != nil {
		return unreadable("the account, or the UserLifecycles, could not be read", err)
	}
	if !a.Found {
		return judgement{}
	}
	switch creds, err := r.remover.Credentials(ctx, id); {
	case err != nil:
		return unreadable(account, err)
	case len(creds) > 0:
		return judgement{stays: "the account has a password or another credential", used: true}
	}
	const lifecycle = "a UserLifecycle names this username and decides about the account"
	switch signIn, _ := r.ask(ctx, inv, &idp.User{ID: id, Username: inv.Spec.Username}, provisioning.SignedIn, false); signIn {
	case provisioning.HasSignedIn:
		return judgement{stays: "the person has signed in", used: true}
	case provisioning.SignInUnknown:
		if a.Obstacle == provisioning.NamedByLifecycle {
			return judgement{stays: lifecycle} // whatever authn would say: it has no answer for a username that the lifecycle has blocked there
		}
		return judgement{unread: v1alpha1.ReasonSignInNotKnown, why: "authn does not say whether the person has signed in"}
	}
	switch a.Obstacle {
	case provisioning.NoObstacle:
	case provisioning.NamedByLifecycle:
		return judgement{stays: lifecycle}
	case provisioning.AccountRenamed:
		return judgement{stays: "the account has another username now"}
	case provisioning.AccountLinked:
		return judgement{stays: "the account is linked to an outside identity provider"}
	default:
		return judgement{stays: "the account does not carry the mark of this invitation (the realm's user profile has to declare the attribute " + AttributeInvitationUID + ")"}
	}
	if inv.Status.Phase == v1alpha1.PhaseFailed && a.Enabled {
		return judgement{stays: "the account was enabled again after the invitation had failed"}
	}
	return judgement{}
}

// endedByRetention reports whether the deletion of the invitation is one the retention started.
func endedByRetention(inv *v1alpha1.AccountInvitation) bool {
	return inv.Status.Retention != nil && inv.Status.Retention.StartedAt != nil
}

// askUsed is askSignedIn for a withdrawal that has disabled the account. One that the retention started deletes no account that is somebody's by
// any sign: nobody asked for that person's account to end.
func (r *Reconciler) askUsed(ctx context.Context, inv *v1alpha1.AccountInvitation, own *idp.User) (provisioning.SignIn, error) {
	signIn, err := r.askSignedIn(ctx, inv, own)
	if signIn != provisioning.NotSignedIn || !endedByRetention(inv) {
		return signIn, err
	}
	switch j := r.judge(ctx, inv, own.ID); {
	case j.unread != "":
		return provisioning.SignInUnknown, errors.New(j.why)
	case j.stays != "":
		return provisioning.HasSignedIn, nil
	}
	return provisioning.NotSignedIn, nil
}

// delete records the deletion, waits until the audit trail has accepted the record, and deletes the invitation as it was read: whatever
// changes it meanwhile makes the deletion fail, and the next pass judges it anew. The request id is stored first and the acceptance after it,
// so that a pass that stopped in between goes on with the same records. What is deleted is stored with the id: the records say it, and the
// withdrawal of an invitation that goes alone does nothing.
func (t *retention) delete(ctx context.Context, r *Reconciler, inv *v1alpha1.AccountInvitation, deletes string) error {
	write := func() error {
		derive(inv)
		return r.kube.Status().Update(ctx, inv)
	}
	st := inv.Status.Retention
	if st.Deletes != deletes {
		// The look of a pass that stopped said otherwise: its deletion is not made, and this one has records of its own.
		t.endStarted(ctx, r, inv)
		st.RequestID, st.StartedAt, st.Deletes = "", nil, deletes
	}
	if st.RequestID == "" {
		st.RequestID = audit.NewRequestID()
		if err := write(); err != nil {
			return fmt.Errorf("the request id of the deletion cannot be stored: %w", err)
		}
		st = inv.Status.Retention
	}
	id := st.RequestID
	ev := r.retentionEvent(ctx, inv)
	if st.StartedAt == nil {
		if !t.sink.Confirm(ctx, removal.IntentOf(ev, id)) {
			return t.block(ctx, r, inv, v1alpha1.ReasonAuditRecordNotConfirmed, "the audit record of the deletion is not confirmed: the audit plane is off or the sink did not accept it")
		}
		st.StartedAt = &metav1.Time{Time: r.now()}
		if err := write(); err != nil {
			t.sink.Record(ctx, removal.ResultOf(ev, id, audit.OutcomeFailure))
			if kerrors.IsNotFound(err) {
				return nil // somebody else deleted it
			}
			return errors.Join(fmt.Errorf("the deletion was recorded, but that cannot be stored: %w", err), r.forgetStarted(ctx, inv))
		}
	}
	if err := removal.Delete(ctx, r.kube, t.sink, inv, ev, id); err != nil {
		if kerrors.IsNotFound(err) {
			return nil
		}
		return errors.Join(fmt.Errorf("cannot delete: %w", err), r.forgetStarted(ctx, inv))
	}
	t.m.Deleted(ctx)
	t.log.Info("Deleted an invitation after its period", "uid", string(inv.UID), "deleted", deletes)
	return nil
}

// block keeps an invitation that is past its period and says why: the condition, a Warning event when it first turns True or changes reason,
// and a count.
func (t *retention) block(ctx context.Context, r *Reconciler, inv *v1alpha1.AccountInvitation, reason commonv1.ConditionReason, why string) error {
	t.m.Blocked(ctx, string(reason))
	t.endStarted(ctx, r, inv)
	before := inv.GetCondition(v1alpha1.TypeRetentionBlocked)
	msg := "this invitation is past its period, but it is kept: " + why + "; looked at again by every pass"
	if err := r.storeRetention(ctx, inv, func(st *v1alpha1.AccountInvitationStatus) {
		if st.Retention != nil && st.Retention.StartedAt != nil {
			st.Retention.RequestID, st.Retention.StartedAt, st.Retention.Deletes = "", nil, ""
		}
		r.retentionBlocked(st, metav1.ConditionTrue, reason, msg)
	}); err != nil {
		return err
	}
	if before.Status != metav1.ConditionTrue || before.Reason != reason {
		r.rec.Event(inv, plumbingevent.Warning(reasonRetentionBlocked, actionRetention, errors.New(msg)))
	}
	return nil
}

// endStarted gives a deletion that was announced in the audit trail, and is not made now, its result.
func (t *retention) endStarted(ctx context.Context, r *Reconciler, inv *v1alpha1.AccountInvitation) {
	if endedByRetention(inv) {
		t.sink.Record(ctx, removal.ResultOf(r.retentionEvent(ctx, inv), inv.Status.Retention.RequestID, audit.OutcomeFailure))
	}
}

// noRetention clears the date and the condition. An invitation that never had them is not written.
func (r *Reconciler) noRetention(ctx context.Context, inv *v1alpha1.AccountInvitation) error {
	return r.storeRetention(ctx, inv, func(st *v1alpha1.AccountInvitationStatus) {
		st.Retention = nil
		r.unblocked(st)
	})
}

// forgetStarted drops the request id of a deletion that failed: the next one has records of its own.
func (r *Reconciler) forgetStarted(ctx context.Context, inv *v1alpha1.AccountInvitation) error {
	return r.storeRetention(ctx, inv, func(st *v1alpha1.AccountInvitationStatus) {
		if st.Retention != nil {
			st.Retention.RequestID, st.Retention.StartedAt, st.Retention.Deletes = "", nil, ""
		}
	})
}

// storeRetention is store for the fields of the retention. Those of an invitation that is being deleted are never changed: its withdrawal reads
// from them who started it. One that is gone, or replaced under the same name, is left alone.
func (r *Reconciler) storeRetention(ctx context.Context, inv *v1alpha1.AccountInvitation, change func(*v1alpha1.AccountInvitationStatus)) error {
	return client.IgnoreNotFound(r.store(ctx, inv, func(st *v1alpha1.AccountInvitationStatus) {
		if inv.DeletionTimestamp.IsZero() {
			change(st)
		}
	}))
}

// unblocked takes RetentionBlocked back, if it was ever set.
func (r *Reconciler) unblocked(st *v1alpha1.AccountInvitationStatus) {
	if st.GetCondition(v1alpha1.TypeRetentionBlocked).Status == metav1.ConditionTrue {
		r.retentionBlocked(st, metav1.ConditionFalse, v1alpha1.ReasonRetentionClear, "")
	}
}

func (r *Reconciler) retentionBlocked(st *v1alpha1.AccountInvitationStatus, status metav1.ConditionStatus, reason commonv1.ConditionReason, msg string) {
	at := metav1.NewTime(r.now())
	if old := st.GetCondition(v1alpha1.TypeRetentionBlocked); old.Status == status && !old.LastTransitionTime.IsZero() {
		at = old.LastTransitionTime
	}
	st.SetConditions(commonv1.Condition{Type: v1alpha1.TypeRetentionBlocked, Status: status, LastTransitionTime: at, Reason: reason, Message: msg})
}

// retentionEvent is the record of the deletion: the controller acts, and the invitation is named by its uid only. Its name is the username,
// so it is in no field.
func (r *Reconciler) retentionEvent(ctx context.Context, inv *v1alpha1.AccountInvitation) audit.Event {
	cause := request(inv).Cause
	cause.Name = string(inv.UID) // required by the schema
	ev := audit.Event{
		Message:          bodyRetentionAccount,
		Action:           auditing.ActionInvitationRetentionDelete,
		Verb:             "delete",
		HTTPMethod:       "DELETE",
		Namespace:        inv.Namespace,
		Group:            cause.Group,
		Version:          cause.Version,
		Resource:         cause.Resource,
		Kind:             v1alpha1.AccountInvitationGroupVersionKind.Kind,
		ObjectUID:        string(inv.UID),
		ObjectGeneration: inv.Generation,
		Cause:            cause,
		Outcome:          audit.OutcomeSuccess,
		Preview:          auditing.Preview(ctx, r.reader, inv.Namespace),
	}
	if inv.Status.Retention.Deletes == v1alpha1.RetentionDeletesInvitation {
		ev.Message = bodyRetentionAlone
	}
	return ev
}
