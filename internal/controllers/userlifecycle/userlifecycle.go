package userlifecycle

import (
	"context"
	"errors"
	"fmt"

	commonv1 "github.com/krateoplatformops/provider-runtime/apis/common/v1"

	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/krateoplatformops/provider-runtime/pkg/logging"
	"github.com/krateoplatformops/provider-runtime/pkg/ratelimiter"
	"github.com/krateoplatformops/provider-runtime/pkg/reconciler"
	"github.com/krateoplatformops/provider-runtime/pkg/resource"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/audit"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/option"
	plumbingevent "github.com/krateoplatformops/plumbing/kubeutil/event"
	"github.com/krateoplatformops/plumbing/kubeutil/eventrecorder"
	"github.com/krateoplatformops/plumbing/ptr"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/trace"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
)

var errNotUserLifecycle = errors.New("managed resource is not a UserLifecycle custom resource")

// Audit event reasons/actions: every de-provisioning action emits a
// Kubernetes event so that the whole flow is audited end-to-end.
const (
	reasonUserDisabled           plumbingevent.Reason = "IdentityProviderUserDisabled"
	reasonBackChannelLogoutFired plumbingevent.Reason = "BackChannelLogoutFired"
	reasonGrantRevoked           plumbingevent.Reason = "GrantRevoked"
	reasonIdentityDeprovisioned  plumbingevent.Reason = "IdentityDeprovisioned"
	reasonUserDeprovisioned      plumbingevent.Reason = "UserDeprovisioned"
	reasonLifecycleRemoved       plumbingevent.Reason = "LifecycleRemoved"

	actionDeactivateUser plumbingevent.Action = "DeactivateUser"
	actionRevokeGrant    plumbingevent.Action = "RevokeGrant"
)

// Canonical krateo.action logical verbs stamped on the OTLP AuditEvent
// (D19a). These are Krateo-namespaced business verbs; no semconv key exists
// for a logical action.
const (
	auditActionDeactivateUser  = "deactivate.user"
	auditActionLogout          = "session.logout"
	auditActionRevokeBinding   = "revoke.binding"
	auditActionRevokeIdentity  = "revoke.identity"
	auditActionDeprovisionUser = "deprovision.user"
	auditActionLifecycleRemove = "lifecycle.remove"
)

// tracerName is the instrumentation scope for the reconcile spans that make
// SpanContextFromContext(ctx) valid at every audit emit site.
const tracerName = "github.com/krateo-platformops/identity-lifecycle/internal/controllers/userlifecycle"

// Setup adds a controller that reconciles UserLifecycle managed resources.
func Setup(mgr ctrl.Manager, o option.SetupOptions) error {
	name := reconciler.ControllerName(userlifecyclev1alpha1.UserLifecycleGroupKind)

	log := o.Controller.Logger.WithValues("controller", name)

	recorder, err := eventrecorder.Create(context.Background(), mgr.GetConfig(), name, nil)
	if err != nil {
		return fmt.Errorf("failed to create event recorder: %w", err)
	}

	dyn, err := dynamic.NewForConfig(mgr.GetConfig())
	if err != nil {
		return fmt.Errorf("failed to create dynamic client: %w", err)
	}

	r := reconciler.NewReconciler(mgr,
		resource.ManagedKind(userlifecyclev1alpha1.UserLifecycleGroupVersionKind),
		reconciler.WithExternalConnecter(&connector{
			kube:   mgr.GetClient(),
			dyn:    dyn,
			log:    log,
			rec:    plumbingevent.NewAPIRecorder(recorder),
			audit:  o.Audit,
			tracer: otel.Tracer(tracerName),
		}),
		reconciler.WithPollInterval(o.Controller.PollInterval),
		reconciler.WithLogger(log),
		reconciler.WithRecorder(plumbingevent.NewAPIRecorder(recorder)),
		reconciler.WithTimeout(o.Controller.Timeout),
	)

	return ctrl.NewControllerManagedBy(mgr).
		Named(name).
		WithOptions(o.Controller.ForControllerRuntime()).
		For(&userlifecyclev1alpha1.UserLifecycle{}).
		Complete(ratelimiter.New(name, r, o.Controller.GlobalRateLimiter))
}

type connector struct {
	kube   client.Client
	dyn    dynamic.Interface
	log    logging.Logger
	rec    plumbingevent.Recorder
	audit  *audit.Emitter // OTLP AuditEvent system of record (D19a); nil => no-op
	tracer trace.Tracer   // reconcile spans that carry TraceId/SpanId onto audit records
}

func (c *connector) Connect(ctx context.Context, mg resource.Managed) (reconciler.ExternalClient, error) {
	cr, ok := mg.(*userlifecyclev1alpha1.UserLifecycle)
	if !ok {
		return nil, errNotUserLifecycle
	}

	var gw idp.Gateway = idp.NopGateway{}
	if hook := cr.Spec.IdentityProvider; hook != nil {
		clientSecret, err := resource.GetSecret(ctx, c.kube, hook.ClientSecretRef)
		if err != nil {
			return nil, fmt.Errorf("cannot get identity provider client secret: %w", err)
		}
		gw = idp.NewKeycloak(idp.KeycloakOpts{
			BaseURL:      hook.BaseURL,
			Realm:        hook.Realm,
			ClientID:     hook.ClientID,
			ClientSecret: clientSecret,
			Insecure:     hook.Insecure,
		})
	}

	return &external{
		kube:   c.kube,
		dyn:    c.dyn,
		gw:     gw,
		log:    c.log.WithValues("name", cr.Name, "username", cr.Spec.Username),
		rec:    c.rec,
		audit:  c.audit,
		tracer: c.tracer,
	}, nil
}

// An external observes, then either creates, updates, or deletes the set of
// downstream grants (RoleBindings, ClusterRoleBindings, identity custom
// resources) bound to the user, plus the identity-provider account state.
type external struct {
	kube   client.Client
	dyn    dynamic.Interface
	gw     idp.Gateway
	log    logging.Logger
	rec    plumbingevent.Recorder
	audit  *audit.Emitter // OTLP AuditEvent system of record (D19a); nil => no-op
	tracer trace.Tracer   // reconcile spans that carry TraceId/SpanId onto audit records
}

// span starts a reconcile span so that trace.SpanContextFromContext(ctx) is
// valid at every audit emit site (the Logs SDK stamps TraceId/SpanId from it,
// which is the otel_logs <-> otel_traces join key). provider-runtime
// reconcilers are not HTTP-server-driven, so no span is on ctx otherwise. When
// telemetry is off, tracer is the global no-op Tracer and this is zero-cost.
// The returned end func is always safe to defer.
func (e *external) span(ctx context.Context, name string) (context.Context, func()) {
	tr := e.tracer
	if tr == nil {
		tr = otel.Tracer(tracerName)
	}
	ctx, sp := tr.Start(ctx, name)
	return ctx, func() { sp.End() }
}

// auditGVK returns the group/version/resource/kind strings for the
// UserLifecycle object itself, stamped as k8s.resource.* on every audit
// record for this reconcile.
func auditGVK() (group, version, resource, kind string) {
	gvk := userlifecyclev1alpha1.UserLifecycleGroupVersionKind
	return gvk.Group, gvk.Version, "userlifecycles", gvk.Kind
}

// identityItem locates a single downstream identity custom resource.
type identityItem struct {
	gvr       schema.GroupVersionResource
	namespace string
	name      string
}

// grants is the observed set of resources still bound to the user.
type grants struct {
	roleBindings        []rbacv1.RoleBinding
	clusterRoleBindings []rbacv1.ClusterRoleBinding
	identities          []identityItem
}

func (g grants) count() int {
	return len(g.roleBindings) + len(g.clusterRoleBindings) + len(g.identities)
}

func (e *external) Observe(ctx context.Context, mg resource.Managed) (reconciler.ExternalObservation, error) {
	cr, ok := mg.(*userlifecyclev1alpha1.UserLifecycle)
	if !ok {
		return reconciler.ExternalObservation{}, errNotUserLifecycle
	}

	if cr.Spec.State != userlifecyclev1alpha1.StateDeactivated {
		cr.Status.Phase = userlifecyclev1alpha1.PhaseActive
		cr.SetConditions(commonv1.Available().WithMessage("user is active"))
		return reconciler.ExternalObservation{
			ResourceExists:   true,
			ResourceUpToDate: true,
		}, nil
	}

	found, err := e.listGrants(ctx, cr)
	if err != nil {
		return reconciler.ExternalObservation{}, err
	}

	disabled, err := e.gw.IsDisabled(ctx, cr.Spec.Username)
	if err != nil {
		return reconciler.ExternalObservation{}, fmt.Errorf("cannot query identity provider: %w", err)
	}

	// Make the layer-1 identity provider step explicit: with no
	// identityProvider hook the NopGateway reports the account disabled, so
	// SessionsRevoked stays true (backward compatible) but the distinct
	// `Skipped` outcome surfaces that NO session was revoked by this
	// controller (revocation happens out-of-band).
	revocation := userlifecyclev1alpha1.SessionsRevocationSkipped
	if cr.Spec.IdentityProvider != nil {
		revocation = userlifecyclev1alpha1.SessionsRevocationPending
		if disabled {
			revocation = userlifecyclev1alpha1.SessionsRevocationRevoked
		}
	}

	remaining := found.count()
	cr.Status.RemainingGrants = ptr.To(remaining)
	cr.Status.SessionsRevoked = ptr.To(disabled)
	cr.Status.SessionsRevocation = revocation

	if remaining == 0 && disabled {
		cr.Status.Phase = userlifecyclev1alpha1.PhaseDeprovisioned
		if cr.Status.DeprovisionedAt == nil {
			now := metav1.Now()
			cr.Status.DeprovisionedAt = &now
		}
		msg := "user fully de-provisioned"
		if revocation == userlifecyclev1alpha1.SessionsRevocationSkipped {
			msg += " (session revocation skipped: no identityProvider hook configured)"
		}
		cr.SetConditions(commonv1.Available().WithMessage(msg))
		return reconciler.ExternalObservation{
			ResourceExists:   true,
			ResourceUpToDate: true,
		}, nil
	}

	cr.Status.Phase = userlifecyclev1alpha1.PhaseDeprovisioning
	cr.SetConditions(commonv1.Unavailable().WithMessage(
		fmt.Sprintf("de-provisioning in progress: %d grant(s) left, session revocation: %s", remaining, revocation)))
	return reconciler.ExternalObservation{
		ResourceExists:   true,
		ResourceUpToDate: false,
		Diff: fmt.Sprintf("remaining grants: %d (rolebindings: %d, clusterrolebindings: %d, identities: %d), session revocation: %s",
			remaining, len(found.roleBindings), len(found.clusterRoleBindings), len(found.identities), revocation),
	}, nil
}

// Create has nothing to do: the lifecycle CR only mirrors grants created
// elsewhere (role assignment, adapters). Observe always reports the external
// state as existing, so Create is never called.
func (e *external) Create(ctx context.Context, mg resource.Managed) error {
	return nil
}

// Update performs the de-provisioning pass: identity-provider disable +
// back-channel logout first (kills active sessions immediately), then
// deletes every RoleBinding/ClusterRoleBinding/identity CR bound to the
// user so that each service adapter de-provisions the native identity.
func (e *external) Update(ctx context.Context, mg resource.Managed) error {
	cr, ok := mg.(*userlifecyclev1alpha1.UserLifecycle)
	if !ok {
		return errNotUserLifecycle
	}
	if cr.Spec.State != userlifecyclev1alpha1.StateDeactivated {
		return nil
	}

	// Reconcile span: makes SpanContextFromContext(ctx) valid so the Logs SDK
	// stamps TraceId/SpanId onto every AuditEvent below (D19a join key).
	ctx, end := e.span(ctx, "userlifecycle.deprovision")
	defer end()

	username := cr.Spec.Username
	group, version, res, kind := auditGVK()

	// base is the per-reconcile AuditEvent shape; each emit site overlays its
	// action, message, outcome and (for grant deletions) the acted-on object.
	base := audit.Event{
		EndUserID:  username,
		UserName:   username,
		Namespace:  cr.Namespace,
		Group:      group,
		Version:    version,
		Resource:   res,
		Kind:       kind,
		ObjectName: cr.Name,
		Outcome:    "success",
	}

	// 1. Identity provider hook points: disable the account, then fire the
	// OIDC back-channel logout so every active session dies at once.
	disabled, err := e.gw.IsDisabled(ctx, username)
	if err != nil {
		return fmt.Errorf("cannot query identity provider: %w", err)
	}
	if !disabled {
		if err := e.gw.Disable(ctx, username); err != nil {
			return fmt.Errorf("cannot disable user at identity provider: %w", err)
		}
		e.rec.Event(cr, plumbingevent.Normal(reasonUserDisabled, actionDeactivateUser,
			fmt.Sprintf("disabled user %q at the identity provider", username)))
		ev := base
		ev.Action = auditActionDeactivateUser
		ev.Message = fmt.Sprintf("disabled user %q at the identity provider", username)
		e.audit.Emit(ctx, ev)

		if err := e.gw.Logout(ctx, username); err != nil {
			return fmt.Errorf("cannot fire back-channel logout: %w", err)
		}
		e.rec.Event(cr, plumbingevent.Normal(reasonBackChannelLogoutFired, actionDeactivateUser,
			fmt.Sprintf("revoked all sessions of user %q (back-channel logout)", username)))
		ev = base
		ev.Action = auditActionLogout
		ev.Message = fmt.Sprintf("revoked all sessions of user %q (back-channel logout)", username)
		e.audit.Emit(ctx, ev)
	}

	// 2. Revoke every grant still bound to the user.
	found, err := e.listGrants(ctx, cr)
	if err != nil {
		return err
	}

	for i := range found.roleBindings {
		rb := &found.roleBindings[i]
		if err := resource.IgnoreNotFound(e.kube.Delete(ctx, rb)); err != nil {
			return fmt.Errorf("cannot delete rolebinding %s/%s: %w", rb.Namespace, rb.Name, err)
		}
		e.log.Info("Revoked grant", "kind", "RoleBinding", "namespace", rb.Namespace, "name", rb.Name)
		e.rec.Event(cr, plumbingevent.Normal(reasonGrantRevoked, actionRevokeGrant,
			fmt.Sprintf("deleted RoleBinding %s/%s bound to user %q", rb.Namespace, rb.Name, username)))
		ev := base
		ev.Action = auditActionRevokeBinding
		ev.Namespace = rb.Namespace
		ev.Group = rbacv1.GroupName
		ev.Version = "v1"
		ev.Resource = "rolebindings"
		ev.Kind = "RoleBinding"
		ev.ObjectName = rb.Name
		ev.Message = fmt.Sprintf("deleted RoleBinding %s/%s bound to user %q", rb.Namespace, rb.Name, username)
		e.audit.Emit(ctx, ev)
	}

	for i := range found.clusterRoleBindings {
		crb := &found.clusterRoleBindings[i]
		if err := resource.IgnoreNotFound(e.kube.Delete(ctx, crb)); err != nil {
			return fmt.Errorf("cannot delete clusterrolebinding %s: %w", crb.Name, err)
		}
		e.log.Info("Revoked grant", "kind", "ClusterRoleBinding", "name", crb.Name)
		e.rec.Event(cr, plumbingevent.Normal(reasonGrantRevoked, actionRevokeGrant,
			fmt.Sprintf("deleted ClusterRoleBinding %s bound to user %q", crb.Name, username)))
		ev := base
		ev.Action = auditActionRevokeBinding
		ev.Namespace = ""
		ev.Group = rbacv1.GroupName
		ev.Version = "v1"
		ev.Resource = "clusterrolebindings"
		ev.Kind = "ClusterRoleBinding"
		ev.ObjectName = crb.Name
		ev.Message = fmt.Sprintf("deleted ClusterRoleBinding %s bound to user %q", crb.Name, username)
		e.audit.Emit(ctx, ev)
	}

	for _, item := range found.identities {
		ri := e.dyn.Resource(item.gvr)
		var err error
		if item.namespace != "" {
			err = ri.Namespace(item.namespace).Delete(ctx, item.name, metav1.DeleteOptions{})
		} else {
			err = ri.Delete(ctx, item.name, metav1.DeleteOptions{})
		}
		if err = resource.IgnoreNotFound(err); err != nil {
			return fmt.Errorf("cannot delete identity resource %s %s/%s: %w",
				item.gvr.String(), item.namespace, item.name, err)
		}
		e.log.Info("De-provisioned identity", "gvr", item.gvr.String(), "namespace", item.namespace, "name", item.name)
		e.rec.Event(cr, plumbingevent.Normal(reasonIdentityDeprovisioned, actionRevokeGrant,
			fmt.Sprintf("deleted identity resource %s %s/%s of user %q; the owning adapter de-provisions the native identity",
				item.gvr.Resource, item.namespace, item.name, username)))
		ev := base
		ev.Action = auditActionRevokeIdentity
		ev.Namespace = item.namespace
		ev.Group = item.gvr.Group
		ev.Version = item.gvr.Version
		ev.Resource = item.gvr.Resource
		ev.Kind = ""
		ev.ObjectName = item.name
		ev.Message = fmt.Sprintf("deleted identity resource %s %s/%s of user %q; the owning adapter de-provisions the native identity",
			item.gvr.Resource, item.namespace, item.name, username)
		e.audit.Emit(ctx, ev)
	}

	if found.count() > 0 {
		e.rec.Event(cr, plumbingevent.Normal(reasonUserDeprovisioned, actionDeactivateUser,
			fmt.Sprintf("revoked %d grant(s) of user %q", found.count(), username)))
		ev := base
		ev.Action = auditActionDeprovisionUser
		ev.Message = fmt.Sprintf("revoked %d grant(s) of user %q", found.count(), username)
		e.audit.Emit(ctx, ev)
	}
	return nil
}

// Delete is called when the UserLifecycle CR itself is deleted: the grants
// belong to the user, not to this CR, so nothing downstream is touched.
func (e *external) Delete(ctx context.Context, mg resource.Managed) error {
	cr, ok := mg.(*userlifecyclev1alpha1.UserLifecycle)
	if !ok {
		return errNotUserLifecycle
	}
	ctx, end := e.span(ctx, "userlifecycle.remove")
	defer end()

	e.log.Info("UserLifecycle removed, downstream grants left untouched", "username", cr.Spec.Username)
	e.rec.Event(cr, plumbingevent.Normal(reasonLifecycleRemoved, actionDeactivateUser,
		fmt.Sprintf("lifecycle tracking removed for user %q, downstream grants left untouched", cr.Spec.Username)))

	group, version, res, kind := auditGVK()
	e.audit.Emit(ctx, audit.Event{
		Message:    fmt.Sprintf("lifecycle tracking removed for user %q, downstream grants left untouched", cr.Spec.Username),
		EndUserID:  cr.Spec.Username,
		UserName:   cr.Spec.Username,
		Namespace:  cr.Namespace,
		Group:      group,
		Version:    version,
		Resource:   res,
		Kind:       kind,
		ObjectName: cr.Name,
		Action:     auditActionLifecycleRemove,
		Outcome:    "success",
	})
	return nil
}

func (e *external) listGrants(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle) (grants, error) {
	out := grants{}
	username := cr.Spec.Username

	// RoleBindings. Within explicitly listed target namespaces every binding
	// is listed (a bounded, per-namespace scan) and matched client-side by
	// RBAC `User` subject or by the well-known identity label. With no
	// target namespaces the scan is cluster-wide: instead of transferring
	// every RoleBinding in the cluster on each reconcile, the list is
	// filtered server-side by the `identity.krateo.io/user=<username>`
	// label — the same server-side selection used for identity custom
	// resources below. Subject-only bindings (no label) are therefore
	// matched only within explicit target namespaces.
	if len(cr.Spec.TargetNamespaces) == 0 {
		all := &rbacv1.RoleBindingList{}
		if err := e.kube.List(ctx, all,
			client.MatchingLabels{userlifecyclev1alpha1.UserLabel: username}); err != nil {
			return out, fmt.Errorf("cannot list rolebindings: %w", err)
		}
		out.roleBindings = append(out.roleBindings, all.Items...)
	}
	for _, ns := range cr.Spec.TargetNamespaces {
		all := &rbacv1.RoleBindingList{}
		if err := e.kube.List(ctx, all, client.InNamespace(ns)); err != nil {
			return out, fmt.Errorf("cannot list rolebindings in namespace %q: %w", ns, err)
		}
		for i := range all.Items {
			if bindsUser(all.Items[i].Subjects, all.Items[i].Labels, username) {
				out.roleBindings = append(out.roleBindings, all.Items[i])
			}
		}
	}

	// ClusterRoleBindings.
	crbs := &rbacv1.ClusterRoleBindingList{}
	if err := e.kube.List(ctx, crbs); err != nil {
		return out, fmt.Errorf("cannot list clusterrolebindings: %w", err)
	}
	for i := range crbs.Items {
		if bindsUser(crbs.Items[i].Subjects, crbs.Items[i].Labels, username) {
			out.clusterRoleBindings = append(out.clusterRoleBindings, crbs.Items[i])
		}
	}

	// Downstream identity custom resources, matched by the well-known label.
	selector := fmt.Sprintf("%s=%s", userlifecyclev1alpha1.UserLabel, username)
	for _, ref := range cr.Spec.IdentityResources {
		gvr := schema.GroupVersionResource{Group: ref.Group, Version: ref.Version, Resource: ref.Resource}

		var (
			list *unstructured.UnstructuredList
			err  error
		)
		if ref.Namespace != "" {
			list, err = e.dyn.Resource(gvr).Namespace(ref.Namespace).List(ctx, metav1.ListOptions{LabelSelector: selector})
		} else {
			list, err = e.dyn.Resource(gvr).List(ctx, metav1.ListOptions{LabelSelector: selector})
		}
		if err != nil {
			return out, fmt.Errorf("cannot list identity resources %s: %w", gvr.String(), err)
		}
		for i := range list.Items {
			out.identities = append(out.identities, identityItem{
				gvr:       gvr,
				namespace: list.Items[i].GetNamespace(),
				name:      list.Items[i].GetName(),
			})
		}
	}

	return out, nil
}

// bindsUser returns true if the binding grants something to the user, either
// via an RBAC `User` subject or via the well-known identity label.
func bindsUser(subjects []rbacv1.Subject, labels map[string]string, username string) bool {
	if labels[userlifecyclev1alpha1.UserLabel] == username {
		return true
	}
	for _, s := range subjects {
		if s.Kind == rbacv1.UserKind && s.Name == username {
			return true
		}
	}
	return false
}
