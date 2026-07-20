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

	userlifecyclev1alpha1 "github.com/braghettos/krateo-identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/braghettos/krateo-identity-lifecycle/internal/clients/idp"
	"github.com/braghettos/krateo-identity-lifecycle/internal/controllers/common/option"
	plumbingevent "github.com/krateoplatformops/plumbing/kubeutil/event"
	"github.com/krateoplatformops/plumbing/kubeutil/eventrecorder"
	"github.com/krateoplatformops/plumbing/ptr"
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
			kube: mgr.GetClient(),
			dyn:  dyn,
			log:  log,
			rec:  plumbingevent.NewAPIRecorder(recorder),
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
	kube client.Client
	dyn  dynamic.Interface
	log  logging.Logger
	rec  plumbingevent.Recorder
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
		kube: c.kube,
		dyn:  c.dyn,
		gw:   gw,
		log:  c.log.WithValues("name", cr.Name, "username", cr.Spec.Username),
		rec:  c.rec,
	}, nil
}

// An external observes, then either creates, updates, or deletes the set of
// downstream grants (RoleBindings, ClusterRoleBindings, identity custom
// resources) bound to the user, plus the identity-provider account state.
type external struct {
	kube client.Client
	dyn  dynamic.Interface
	gw   idp.Gateway
	log  logging.Logger
	rec  plumbingevent.Recorder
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

	remaining := found.count()
	cr.Status.RemainingGrants = ptr.To(remaining)
	cr.Status.SessionsRevoked = ptr.To(disabled)

	if remaining == 0 && disabled {
		cr.Status.Phase = userlifecyclev1alpha1.PhaseDeprovisioned
		if cr.Status.DeprovisionedAt == nil {
			now := metav1.Now()
			cr.Status.DeprovisionedAt = &now
		}
		cr.SetConditions(commonv1.Available().WithMessage("user fully de-provisioned"))
		return reconciler.ExternalObservation{
			ResourceExists:   true,
			ResourceUpToDate: true,
		}, nil
	}

	cr.Status.Phase = userlifecyclev1alpha1.PhaseDeprovisioning
	cr.SetConditions(commonv1.Unavailable().WithMessage(
		fmt.Sprintf("de-provisioning in progress: %d grant(s) left, sessions revoked: %t", remaining, disabled)))
	return reconciler.ExternalObservation{
		ResourceExists:   true,
		ResourceUpToDate: false,
		Diff: fmt.Sprintf("remaining grants: %d (rolebindings: %d, clusterrolebindings: %d, identities: %d), idp disabled: %t",
			remaining, len(found.roleBindings), len(found.clusterRoleBindings), len(found.identities), disabled),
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

	username := cr.Spec.Username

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

		if err := e.gw.Logout(ctx, username); err != nil {
			return fmt.Errorf("cannot fire back-channel logout: %w", err)
		}
		e.rec.Event(cr, plumbingevent.Normal(reasonBackChannelLogoutFired, actionDeactivateUser,
			fmt.Sprintf("revoked all sessions of user %q (back-channel logout)", username)))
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
	}

	for i := range found.clusterRoleBindings {
		crb := &found.clusterRoleBindings[i]
		if err := resource.IgnoreNotFound(e.kube.Delete(ctx, crb)); err != nil {
			return fmt.Errorf("cannot delete clusterrolebinding %s: %w", crb.Name, err)
		}
		e.log.Info("Revoked grant", "kind", "ClusterRoleBinding", "name", crb.Name)
		e.rec.Event(cr, plumbingevent.Normal(reasonGrantRevoked, actionRevokeGrant,
			fmt.Sprintf("deleted ClusterRoleBinding %s bound to user %q", crb.Name, username)))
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
	}

	if found.count() > 0 {
		e.rec.Event(cr, plumbingevent.Normal(reasonUserDeprovisioned, actionDeactivateUser,
			fmt.Sprintf("revoked %d grant(s) of user %q", found.count(), username)))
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
	e.log.Info("UserLifecycle removed, downstream grants left untouched", "username", cr.Spec.Username)
	e.rec.Event(cr, plumbingevent.Normal(reasonLifecycleRemoved, actionDeactivateUser,
		fmt.Sprintf("lifecycle tracking removed for user %q, downstream grants left untouched", cr.Spec.Username)))
	return nil
}

func (e *external) listGrants(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle) (grants, error) {
	out := grants{}
	username := cr.Spec.Username

	// RoleBindings, optionally restricted to the target namespaces.
	namespaces := cr.Spec.TargetNamespaces
	if len(namespaces) == 0 {
		namespaces = []string{""} // all namespaces
	}
	for _, ns := range namespaces {
		all := &rbacv1.RoleBindingList{}
		opts := []client.ListOption{}
		if ns != "" {
			opts = append(opts, client.InNamespace(ns))
		}
		if err := e.kube.List(ctx, all, opts...); err != nil {
			return out, fmt.Errorf("cannot list rolebindings: %w", err)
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
