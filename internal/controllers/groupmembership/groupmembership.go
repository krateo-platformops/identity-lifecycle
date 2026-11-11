// Package groupmembership reconciles GroupMembership managed resources: a
// user's direct membership of an identity-provider (Keycloak) group, added
// while the resource exists and removed when it is deleted (joiner).
package groupmembership

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"
	"github.com/krateo-platformops/provider-runtime/pkg/meta"
	"github.com/krateo-platformops/provider-runtime/pkg/ratelimiter"
	"github.com/krateo-platformops/provider-runtime/pkg/reconciler"
	"github.com/krateo-platformops/provider-runtime/pkg/resource"

	"github.com/krateo-platformops/audit"
	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/option"
	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	"github.com/krateo-platformops/plumbing/kubeutil/eventrecorder"
	"github.com/krateo-platformops/plumbing/ptr"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/trace"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

var errNotGroupMembership = errors.New("managed resource is not a GroupMembership custom resource")

// Event reasons/actions: joining and leaving a group are audited.
const (
	reasonGroupJoined plumbingevent.Reason = "IdentityProviderGroupJoined"
	reasonGroupLeft   plumbingevent.Reason = "IdentityProviderGroupLeft"

	actionJoinGroup  plumbingevent.Action = "JoinGroup"
	actionLeaveGroup plumbingevent.Action = "LeaveGroup"
)

const tracerName = "github.com/krateo-platformops/identity-lifecycle/internal/controllers/groupmembership"

// Setup adds a controller that reconciles GroupMembership managed resources.
func Setup(mgr ctrl.Manager, o option.SetupOptions) error {
	name := reconciler.ControllerName(groupmembershipv1alpha1.GroupMembershipGroupKind)

	log := o.Controller.Logger.WithValues("controller", name)

	recorder, err := eventrecorder.Create(context.Background(), mgr.GetConfig(), name, nil)
	if err != nil {
		return fmt.Errorf("failed to create event recorder: %w", err)
	}

	r := reconciler.NewReconciler(mgr,
		resource.ManagedKind(groupmembershipv1alpha1.GroupMembershipGroupVersionKind),
		reconciler.WithExternalConnecter(&connector{
			kube:     mgr.GetClient(),
			log:      log,
			rec:      plumbingevent.NewAPIRecorder(recorder),
			audit:    o.Audit,
			excluded: o.Excluded,
			nsReader: mgr.GetAPIReader(),
			tracer:   otel.Tracer(tracerName),
		}),
		reconciler.WithPollInterval(o.Controller.PollInterval),
		reconciler.WithLogger(log),
		reconciler.WithRecorder(plumbingevent.NewAPIRecorder(recorder)),
		reconciler.WithTimeout(o.Controller.Timeout),
	)

	return ctrl.NewControllerManagedBy(mgr).
		Named(name).
		WithOptions(o.Controller.ForControllerRuntime()).
		For(&groupmembershipv1alpha1.GroupMembership{}).
		Complete(ratelimiter.New(name, r, o.Controller.GlobalRateLimiter))
}

type connector struct {
	kube     client.Client
	log      logging.Logger
	rec      plumbingevent.Recorder
	audit    *audit.Emitter     // OTLP AuditEvent system of record (D19a); nil => no-op
	excluded *auditing.Excluded // writes the AUDIT-7 predicate keeps out of the trail
	nsReader client.Reader      // uncached Namespace reads, for the records' preview key
	tracer   trace.Tracer
}

func (c *connector) Connect(ctx context.Context, mg resource.Managed) (reconciler.ExternalClient, error) {
	cr, ok := mg.(*groupmembershipv1alpha1.GroupMembership)
	if !ok {
		return nil, errNotGroupMembership
	}

	hook := cr.Spec.IdentityProvider
	if hook.ClientSecretRef == nil {
		return nil, errors.New("spec.identityProvider.clientSecretRef is required")
	}
	clientSecret, err := resource.GetSecret(ctx, c.kube, hook.ClientSecretRef)
	if err != nil {
		return nil, fmt.Errorf("cannot get identity provider client secret: %w", err)
	}
	if clientSecret == "" {
		// Name the reference, never the value.
		return nil, fmt.Errorf("identity provider client secret %s/%s has no value at key %q",
			hook.ClientSecretRef.Namespace, hook.ClientSecretRef.Name, hook.ClientSecretRef.Key)
	}

	return &external{
		gw: idp.NewKeycloak(idp.KeycloakOpts{
			BaseURL:      hook.BaseURL,
			Realm:        hook.Realm,
			ClientID:     hook.ClientID,
			ClientSecret: clientSecret,
			Insecure:     hook.Insecure,
		}),
		idpAddress: hook.BaseURL,
		log:        c.log.WithValues("name", cr.Name, "namespace", cr.Namespace, "username", cr.Spec.Username, "group", cr.Spec.Group),
		rec:        c.rec,
		audit:      c.audit,
		excluded:   c.excluded,
		nsReader:   c.nsReader,
		tracer:     c.tracer,
	}, nil
}

type external struct {
	gw idp.GroupGateway
	// idpAddress is the identity provider's base URL; the records keep its
	// host[:port] only (server.address).
	idpAddress string
	log        logging.Logger
	rec        plumbingevent.Recorder
	audit      *audit.Emitter
	excluded   *auditing.Excluded
	nsReader   client.Reader
	previews   *auditing.Previews // the preview key, memoized for this reconcile
	tracer     trace.Tracer
}

func (e *external) span(ctx context.Context, name string) (context.Context, func()) {
	tr := e.tracer
	if tr == nil {
		tr = otel.Tracer(tracerName)
	}
	ctx, sp := tr.Start(ctx, name)
	return ctx, func() { sp.End() }
}

// Observe resolves the user and the group by exact name and reads the
// membership. The answer maps onto the reconciler as follows:
//
//   - member: the membership exists and is up to date (Ready Available);
//   - user and group exist, not a member: the membership does not exist, so
//     the reconciler calls Create, which adds it (Ready NotMember until then);
//   - user or group missing: nothing can be done on this pass, and it is not
//     an error. It is reported as existing and up to date, so that the
//     reconciler neither calls Create nor reports a failure, and re-observes
//     on the next poll; Ready is False with reason UserNotFound or
//     GroupNotFound and the phase says what is awaited;
//   - being deleted: the membership exists only if the user is a member, so
//     a missing user or group lets the finalizer go without calling Delete.
func (e *external) Observe(ctx context.Context, mg resource.Managed) (reconciler.ExternalObservation, error) {
	cr, ok := mg.(*groupmembershipv1alpha1.GroupMembership)
	if !ok {
		return reconciler.ExternalObservation{}, errNotGroupMembership
	}
	username, group := cr.Spec.Username, cr.Spec.Group
	realm := cr.Spec.IdentityProvider.Realm

	m, err := e.gw.ObserveMembership(ctx, username, group)
	if err != nil {
		return reconciler.ExternalObservation{}, fmt.Errorf("cannot observe group membership: %w", err)
	}

	cr.Status.UserID = m.UserID
	cr.Status.GroupID = m.GroupID
	cr.Status.Member = ptr.To(m.Member)

	if meta.WasDeleted(cr) {
		// Ready reads Deleting on the deletion path (the runtime writes it too).
		cr.SetConditions(commonv1.Deleting())
		return reconciler.ExternalObservation{ResourceExists: m.Member, ResourceUpToDate: true}, nil
	}

	switch {
	case m.UserID == "":
		cr.Status.Phase = groupmembershipv1alpha1.PhaseWaitingForUser
		cr.SetConditions(notReady(groupmembershipv1alpha1.ReasonUserNotFound,
			fmt.Sprintf("user %q does not exist in realm %q yet (e.g. before the first login); retried every poll", username, realm)))
		e.excluded.Add(ctx, auditing.ActionReconcile, auditing.ReasonWaiting, 1)
		return reconciler.ExternalObservation{ResourceExists: true, ResourceUpToDate: true}, nil

	case m.GroupID == "":
		cr.Status.Phase = groupmembershipv1alpha1.PhaseWaitingForGroup
		cr.SetConditions(notReady(groupmembershipv1alpha1.ReasonGroupNotFound,
			fmt.Sprintf("group %q does not exist in realm %q yet; retried every poll", group, realm)))
		e.excluded.Add(ctx, auditing.ActionReconcile, auditing.ReasonWaiting, 1)
		return reconciler.ExternalObservation{ResourceExists: true, ResourceUpToDate: true}, nil

	case !m.Member:
		cr.Status.Phase = groupmembershipv1alpha1.PhasePending
		cr.SetConditions(notReady(groupmembershipv1alpha1.ReasonNotMember,
			fmt.Sprintf("user %q is not a member of group %q yet", username, group)))
		return reconciler.ExternalObservation{ResourceExists: false}, nil
	}

	cr.Status.Phase = groupmembershipv1alpha1.PhaseMember
	cr.SetConditions(commonv1.Available().WithMessage(
		fmt.Sprintf("user %q is a member of group %q", username, group)))
	e.excluded.Add(ctx, auditing.ActionReconcile, auditing.ReasonUnchanged, 1)
	return reconciler.ExternalObservation{ResourceExists: true, ResourceUpToDate: true}, nil
}

// Create adds the membership: PUT /admin/realms/{realm}/users/{userId}/groups/{groupId}.
func (e *external) Create(ctx context.Context, mg resource.Managed) error {
	return e.join(ctx, mg)
}

// Update re-asserts the membership. Observe never reports an existing
// membership as out of date (there is nothing to update in one), so this is a
// safety net that behaves as Create.
func (e *external) Update(ctx context.Context, mg resource.Managed) error {
	return e.join(ctx, mg)
}

func (e *external) join(ctx context.Context, mg resource.Managed) error {
	cr, ok := mg.(*groupmembershipv1alpha1.GroupMembership)
	if !ok {
		return errNotGroupMembership
	}
	ctx, end := e.span(ctx, "groupmembership.join")
	defer end()

	username, group := cr.Spec.Username, cr.Spec.Group
	m, w, err := e.gw.Join(ctx, username, group)
	if err != nil {
		// A user or group missing here went away since Observe: the next
		// Observe reports the waiting state. Recorded either way.
		e.emitIdP(ctx, cr, auditActionJoinGroup, "put", w, err)
		return fmt.Errorf("cannot add user to group: %w", err)
	}
	if !w.Sent() {
		e.excluded.Add(ctx, auditActionJoinGroup, auditing.ReasonAlreadyApplied, 1)
		return nil // already a member
	}

	msg := fmt.Sprintf("added user %q to group %q at the identity provider", username, group)
	e.log.Info("Joined group", "userId", m.UserID, "groupId", m.GroupID)
	e.rec.Event(cr, plumbingevent.Normal(reasonGroupJoined, actionJoinGroup, msg))
	e.emitIdP(ctx, cr, auditActionJoinGroup, "put", w, nil)
	return nil
}

// Delete removes the membership: DELETE /admin/realms/{realm}/users/{userId}/groups/{groupId}.
// A user or group that no longer exists counts as done.
func (e *external) Delete(ctx context.Context, mg resource.Managed) error {
	cr, ok := mg.(*groupmembershipv1alpha1.GroupMembership)
	if !ok {
		return errNotGroupMembership
	}
	ctx, end := e.span(ctx, "groupmembership.leave")
	defer end()

	username, group := cr.Spec.Username, cr.Spec.Group
	w, err := e.gw.Leave(ctx, username, group)
	if err != nil {
		e.emitIdP(ctx, cr, auditActionLeaveGroup, "delete", w, err)
		return fmt.Errorf("cannot remove user from group: %w", err)
	}
	if !w.Sent() || w.Status == http.StatusNotFound {
		// No user, no group, or the IdP answered 404 to the DELETE (the user
		// or the group went away in between): the membership is not in
		// effect, so nothing was removed. Not recorded, counted; and no
		// "left" Event, so the log, the Event and the trail agree.
		e.excluded.Add(ctx, auditActionLeaveGroup, auditing.ReasonAlreadyApplied, 1)
		e.log.Info("Membership already absent at the identity provider")
		return nil
	}

	msg := fmt.Sprintf("removed user %q from group %q at the identity provider", username, group)
	e.log.Info("Left group")
	e.rec.Event(cr, plumbingevent.Normal(reasonGroupLeft, actionLeaveGroup, msg))
	e.emitIdP(ctx, cr, auditActionLeaveGroup, "delete", w, nil)
	return nil
}

func notReady(reason commonv1.ConditionReason, msg string) commonv1.Condition {
	return commonv1.Condition{
		Type:               commonv1.TypeReady,
		Status:             metav1.ConditionFalse,
		LastTransitionTime: metav1.Now(),
		Reason:             reason,
		Message:            msg,
	}
}
