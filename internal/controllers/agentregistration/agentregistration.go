// Package agentregistration reconciles AgentRegistrationCleanup managed
// resources: it lists the clients that registered themselves in a Keycloak
// realm and that no administrator enabled. It reads events and writes nothing
// to Keycloak.
package agentregistration

import (
	"context"
	"errors"
	"fmt"
	"time"

	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/krateo-platformops/identity-lifecycle/internal/actionable"
	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"
	"github.com/krateo-platformops/provider-runtime/pkg/meta"
	"github.com/krateo-platformops/provider-runtime/pkg/ratelimiter"
	"github.com/krateo-platformops/provider-runtime/pkg/reconciler"
	"github.com/krateo-platformops/provider-runtime/pkg/resource"

	agentregistrationv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/agentregistration/v1alpha1"
	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/finalizer"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/option"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/said"
	"github.com/krateo-platformops/plumbing/kubeutil/errortext"
	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	"github.com/krateo-platformops/plumbing/kubeutil/eventrecorder"
	"github.com/krateo-platformops/plumbing/ptr"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

var errNotCleanup error = errortext.New("managed resource is not an AgentRegistrationCleanup custom resource")

// Setup adds a controller that reconciles AgentRegistrationCleanups; a no-op
// unless the feature is on.
func Setup(mgr ctrl.Manager, o option.SetupOptions) error {
	if !o.AgentRegistrationCleanup {
		return nil
	}
	name := reconciler.ControllerName(agentregistrationv1alpha1.AgentRegistrationCleanupGroupKind)
	log := o.Controller.Logger.WithValues("controller", name)

	recorder, err := eventrecorder.Create(context.Background(), mgr.GetConfig(), name, nil)
	if err != nil {
		return fmt.Errorf("failed to create event recorder: %w", err)
	}

	r := reconciler.NewReconciler(mgr,
		resource.ManagedKind(agentregistrationv1alpha1.AgentRegistrationCleanupGroupVersionKind),
		reconciler.WithExternalConnecter(&connector{kube: mgr.GetClient(), log: log,
			rec: plumbingevent.NewAPIRecorder(recorder), addresses: o.IdentityProviderAddresses, ownSecret: o.OwnNamespaceSecretOnly,
			saidOnce: &said.Said{}}),
		finalizer.Option(mgr.GetClient()),
		reconciler.WithPollInterval(o.Controller.PollInterval),
		reconciler.WithLogger(log),
		reconciler.WithRecorder(plumbingevent.NewAPIRecorder(recorder)),
		reconciler.WithTimeout(o.Controller.Timeout),
	)

	return ctrl.NewControllerManagedBy(mgr).
		Named(name).
		WithOptions(o.Controller.ForControllerRuntime()).
		For(&agentregistrationv1alpha1.AgentRegistrationCleanup{}).
		Complete(ratelimiter.New(name, r, o.Controller.GlobalRateLimiter))
}

type connector struct {
	kube      client.Client
	log       logging.Logger
	rec       plumbingevent.Recorder
	addresses idp.AddressList // empty: every identity provider a resource names is used
	ownSecret bool            // only a client Secret of the object's own namespace is used
	saidOnce  *said.Said      // the refusals already reported by an event
}

func (c *connector) Connect(ctx context.Context, mg resource.Managed) (reconciler.ExternalClient, error) {
	cr, ok := mg.(*agentregistrationv1alpha1.AgentRegistrationCleanup)
	if !ok {
		return nil, errNotCleanup
	}
	e := &external{log: c.log.WithValues("name", cr.Name, "namespace", cr.Namespace, "realm", cr.Spec.IdentityProvider.Realm), now: time.Now, rec: c.rec, saidOnce: c.saidOnce}
	if meta.WasDeleted(cr) {
		return e, nil // nothing at the provider to clean up: no credentials needed
	}

	hook := cr.Spec.IdentityProvider
	if hook.ClientSecretRef == nil {
		return nil, errortext.New("spec.identityProvider.clientSecretRef is required")
	}
	// Before the Secret is read.
	if err := idp.OwnNamespaceSecret(c.ownSecret, cr.Namespace, hook.ClientSecretRef.Namespace); err != nil {
		e.notListed = err
		return e, nil
	}
	baseURL, err := c.addresses.Use(idp.AddressUse{BaseURL: hook.BaseURL, Realm: hook.Realm, Insecure: hook.Insecure,
		SecretNamespace: hook.ClientSecretRef.Namespace, SecretName: hook.ClientSecretRef.Name, SecretKey: hook.ClientSecretRef.Key})
	if err != nil {
		e.notListed = err
		return e, nil
	}
	clientSecret, err := resource.GetSecret(ctx, c.kube, hook.ClientSecretRef)
	if err != nil {
		return nil, errortext.With(err, "cannot get identity provider client secret")
	}
	if clientSecret == "" {
		// Name the reference, never the value.
		return nil, actionable.Ready(mg, actionable.With(errortext.New("the identity provider client secret has no value at the key the reference names"),
			fmt.Sprintf("identity provider client secret %s/%s has no value at key %q",
				hook.ClientSecretRef.Namespace, hook.ClientSecretRef.Name, hook.ClientSecretRef.Key)))
	}
	e.gw = idp.NewKeycloak(idp.KeycloakOpts{
		BaseURL:      baseURL,
		Realm:        hook.Realm,
		ClientID:     hook.ClientID,
		ClientSecret: clientSecret,
		Insecure:     hook.Insecure,
	})
	return e, nil
}

type external struct {
	// notListed: the settings do not let the controller use what spec.identityProvider asks for; gw is nil then.
	notListed error
	rec       plumbingevent.Recorder
	saidOnce  *said.Said

	gw  idp.RegistrationGateway
	log logging.Logger
	now func() time.Time
}

// Observe checks the realm every spec.interval and lists what it finds. The
// resource always "exists and is up to date" (there is nothing to write), and
// does not exist once it is being deleted, which releases its finalizer. A
// failed check keeps the last answer's findings and reports the failure.
func (e *external) Observe(ctx context.Context, mg resource.Managed) (reconciler.ExternalObservation, error) {
	obs, err := e.observe(ctx, mg)
	return obs, actionable.Ready(mg, err)
}

func (e *external) observe(ctx context.Context, mg resource.Managed) (reconciler.ExternalObservation, error) {
	cr, ok := mg.(*agentregistrationv1alpha1.AgentRegistrationCleanup)
	if !ok {
		return reconciler.ExternalObservation{}, errNotCleanup
	}
	if meta.WasDeleted(cr) {
		e.saidOnce.Forget(cr.UID) // nothing is kept for an object that is going
		return reconciler.ExternalObservation{ResourceExists: false}, nil
	}
	upToDate := reconciler.ExternalObservation{ResourceExists: true, ResourceUpToDate: true}

	if e.notListed != nil {
		msg := "the realm is not checked: " + e.notListed.Error()
		reason := userlifecyclev1alpha1.ReasonIdentityProviderNotListed
		if !idp.IsNotListed(e.notListed) {
			reason = userlifecyclev1alpha1.ReasonSecretNamespaceNotAllowed
		}
		if old := cr.GetCondition(commonv1.TypeReady); old.Reason != reason || old.Message != msg {
			if e.saidOnce.First(cr.UID, msg) {
				e.rec.Event(cr, plumbingevent.Warning(plumbingevent.Reason(reason), "CheckIdentityProvider", errors.New(msg)))
			}
		}
		cr.Status.Candidates, cr.Status.CandidateCount = nil, nil // an old list never reads as current
		cr.SetConditions(commonv1.Condition{Type: commonv1.TypeReady, Status: metav1.ConditionFalse, LastTransitionTime: metav1.Now(),
			Reason: reason, Message: msg})
		return upToDate, nil
	}

	e.saidOnce.Forget(cr.UID)

	now := e.now()
	// A check that was held back for its address is made at once, not after the interval of the check before it.
	was := cr.GetCondition(commonv1.TypeReady).Reason
	held := was == userlifecyclev1alpha1.ReasonIdentityProviderNotListed || was == userlifecyclev1alpha1.ReasonSecretNamespaceNotAllowed
	if last := cr.Status.LastCheckTime; !held && last != nil && cr.Status.ObservedGeneration == cr.Generation &&
		now.Sub(last.Time) < cr.Spec.Interval.Duration {
		return upToDate, nil
	}

	found, err := e.gw.NeverEnabled(ctx, now.Add(-cr.Spec.After.Duration))
	switch {
	case errors.Is(err, idp.ErrEventsNotRecorded):
		// Not a failure to retry fast: the realm's settings say nothing can be
		// told. Nothing is listed, so an old list never reads as current.
		cr.Status.Candidates, cr.Status.CandidateCount = nil, nil
		cr.SetConditions(commonv1.Condition{
			Type:               commonv1.TypeReady,
			Status:             metav1.ConditionFalse,
			LastTransitionTime: metav1.Now(),
			Reason:             agentregistrationv1alpha1.ReasonEventsNotRecorded,
			Message:            err.Error(),
		})
	case err != nil:
		return reconciler.ExternalObservation{}, errortext.With(err, "cannot list never-enabled registrations")
	default:
		cr.Status.CandidateCount = ptr.To(int32(len(found))) //nolint:gosec // bounded by the realm's Max Clients Limit
		cr.Status.Candidates = nil
		for i, r := range found {
			if i < agentregistrationv1alpha1.MaxCandidates {
				cr.Status.Candidates = append(cr.Status.Candidates, agentregistrationv1alpha1.Candidate{
					ClientID: r.ClientID, RegisteredAt: metav1.NewTime(r.RegisteredAt),
				})
			}
			e.log.Info("Never-enabled self-registered client (report only, nothing is deleted)",
				"clientId", r.ClientID, "registeredAt", r.RegisteredAt.UTC().Format(time.RFC3339))
		}
		cr.SetConditions(commonv1.Available().WithMessage(fmt.Sprintf(
			"%d self-registered client(s) older than %s were never enabled; report only, nothing is deleted",
			len(found), cr.Spec.After.Duration)))
	}
	t := metav1.NewTime(now)
	cr.Status.LastCheckTime, cr.Status.ObservedGeneration = &t, cr.Generation
	return upToDate, nil
}

// Create, Update and Delete write nothing: there is nothing at the provider.
func (e *external) Create(context.Context, resource.Managed) error { return nil }
func (e *external) Update(context.Context, resource.Managed) error { return nil }
func (e *external) Delete(context.Context, resource.Managed) error { return nil }
