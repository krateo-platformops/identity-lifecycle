// Package agentclientrequest files and reconciles AgentClientRequests: one per
// client that registered itself anonymously (dynamic client registration) and
// that no administrator touched, so is still disabled. A decider approves or
// rejects each; on approval the client is enabled through a
// KeycloakClientEnablement CR (keycloak-config-kog >= 0.17.0), so this
// controller needs no client-management role in the realm: its Keycloak client
// reads events only (realm-management view-events).
//
// Two parts share one in-memory snapshot of the realm. The filer reads the
// realm's events on an interval and files the requests and their
// KeycloakClientEnablement CRs. The reconciler is the only writer of a
// request's status and of the CRs' `enabled`.
package agentclientrequest

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/source"

	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"
	"github.com/krateo-platformops/provider-runtime/pkg/ratelimiter"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	v1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/agentclientrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/option"
)

const controllerName = "agentclientrequest"

// CacheByObject restricts the manager cache of requests to the one namespace
// they live in. The KeycloakClientEnablement kind is NOT here: a cache option
// on a kind the cluster does not serve fails the manager's construction, so
// the kind gets its own namespaced cache once it is served (see gate.go).
func CacheByObject(namespace string) map[client.Object]cache.ByObject {
	return map[client.Object]cache.ByObject{
		&v1alpha1.AgentClientRequest{}: {Namespaces: map[string]cache.Config{namespace: {}}},
	}
}

// Setup arranges the reconciler and the filer; a no-op when the controller is
// off. They are not added to the manager here: they start, in-process, once
// the cluster serves the KeycloakClientEnablement kind (see gate.go), so a
// missing kind never takes the manager, nor the other controllers, down.
func Setup(mgr ctrl.Manager, o option.SetupOptions) error {
	if o.AgentClientRequest == nil {
		return nil
	}
	opts := *o.AgentClientRequest
	log := o.Controller.Logger.WithValues("controller", controllerName)
	return mgr.Add(&gate{
		mapper:   mgr.GetRESTMapper(),
		interval: gateInterval,
		log:      log,
		start:    newStarter(mgr, o, opts, log).start,
	})
}

// A starter adds the KOG CR's namespaced cache, the controller and the filer
// to the running manager. The gate calls start until it succeeds, so start is
// safe to repeat: what a failed attempt left behind (the cache, the shared
// state, the registered controller, the added runnables) is kept and reused,
// never redone. controller-runtime refuses a second controller of the same
// name, and the registered controller holds this cache and these channels.
type starter struct {
	mgr  ctrl.Manager
	o    option.SetupOptions
	opts option.AgentClientRequestOptions
	log  logging.Logger

	state *realmState
	w     wake
	kicks chan struct{}

	kogCache   cache.Cache // nil until created
	registered bool        // the controller is registered with the manager
	cacheAdded bool        // the cache runs under the manager
}

func newStarter(mgr ctrl.Manager, o option.SetupOptions, opts option.AgentClientRequestOptions, log logging.Logger) *starter {
	return &starter{
		mgr: mgr, o: o, opts: opts, log: log,
		state: &realmState{}, w: make(wake, 1024), kicks: make(chan struct{}, 1),
	}
}

// start completes the steps not yet done, in order. Creating the cache leaves
// nothing behind when it fails, so it runs before the registration, which is
// not repeatable.
func (s *starter) start(_ context.Context) error {
	mgr, o, opts := s.mgr, s.o, s.opts
	if s.kogCache == nil {
		// The controller's RBAC on keycloakclientenablements is a Role in
		// opts.Namespace: the cache lists and watches that namespace only.
		c, err := cache.New(mgr.GetConfig(), cache.Options{
			Scheme:            mgr.GetScheme(),
			Mapper:            mgr.GetRESTMapper(),
			DefaultNamespaces: map[string]cache.Config{opts.Namespace: {}},
		})
		if err != nil {
			return fmt.Errorf("cannot create the KeycloakClientEnablement cache: %w", err)
		}
		s.kogCache = c
	}
	if !s.registered {
		// The reconciler reads the CR through mgr.GetClient(): the client reads an
		// unstructured object straight from the API server (client.CacheOptions.Unstructured
		// is false), so no read path depends on a manager cache for the kind.
		r := &Reconciler{kube: mgr.GetClient(), opts: opts, state: s.state, now: time.Now, log: s.log, kickCh: s.kicks}
		owner := handler.TypedEnqueueRequestForOwner[*unstructured.Unstructured](
			mgr.GetScheme(), mgr.GetRESTMapper(), &v1alpha1.AgentClientRequest{}, handler.OnlyControllerOwner())
		if err := ctrl.NewControllerManagedBy(mgr).
			Named(controllerName).
			WithOptions(o.Controller.ForControllerRuntime()).
			For(&v1alpha1.AgentClientRequest{}).
			WatchesRawSource(source.Kind(s.kogCache, newKOG(), owner)).
			WatchesRawSource(source.Channel((chan event.GenericEvent)(s.w), &handler.EnqueueRequestForObject{})).
			Complete(ratelimiter.New(controllerName, r, o.Controller.GlobalRateLimiter)); err != nil {
			return err
		}
		s.registered = true
	}
	if !s.cacheAdded {
		if err := mgr.Add(s.kogCache); err != nil {
			return err
		}
		s.cacheAdded = true
	}
	f := &Filer{kube: mgr.GetClient(), opts: opts, state: s.state, wake: s.w, log: s.log, kicks: s.kicks}
	f.newGateway = func() (idp.SnapshotGateway, error) {
		raw, err := os.ReadFile(opts.KeycloakSecretFile)
		secret := strings.TrimSpace(string(raw))
		if err != nil || secret == "" {
			return nil, fmt.Errorf("the identity provider client secret file %s is unreadable or empty", opts.KeycloakSecretFile)
		}
		return idp.NewKeycloak(idp.KeycloakOpts{
			BaseURL: opts.KeycloakBaseURL, Realm: opts.KeycloakRealm, ClientID: opts.KeycloakClient,
			ClientSecret: secret, Insecure: opts.KeycloakInsecure,
		}), nil
	}
	return mgr.Add(f)
}

// A Reconciler decides each request's phase from its decision, the realm's
// snapshot and its KeycloakClientEnablement CR.
type Reconciler struct {
	kube  client.Client
	opts  option.AgentClientRequestOptions
	state *realmState
	now   func() time.Time
	log   logging.Logger
	// kick asks the filer to read the realm again soon (nil: nobody listens).
	kickCh chan<- struct{}
}

func (r *Reconciler) kick() {
	if r.kickCh == nil {
		return
	}
	select {
	case r.kickCh <- struct{}{}:
	default:
	}
}

func ready(status corev1.ConditionStatus, reason commonv1.ConditionReason, msg string) commonv1.Condition {
	return commonv1.Condition{
		Type: commonv1.TypeReady, Status: metav1.ConditionStatus(status), Reason: reason,
		Message: msg, LastTransitionTime: metav1.Now(),
	}
}

// Reconcile implements reconcile.Reconciler.
func (r *Reconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var cr v1alpha1.AgentClientRequest
	if err := r.kube.Get(ctx, req.NamespacedName, &cr); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !cr.DeletionTimestamp.IsZero() || cr.Namespace != r.opts.Namespace || cr.Status.Phase == v1alpha1.PhaseClientGone {
		return ctrl.Result{}, nil
	}

	kog := newKOG()
	if err := r.kube.Get(ctx, client.ObjectKeyFromObject(&cr), kog); err != nil {
		if !kerrors.IsNotFound(err) {
			return ctrl.Result{}, err
		}
		kog = nil
	} else if !ours(kog, &cr) {
		kog = nil // a CR of that name that this controller did not create is never touched
	}

	st := cr.Status.DeepCopy()
	requeue, err := r.evaluate(ctx, &cr, kog, st)
	if err != nil {
		return ctrl.Result{}, err
	}
	if !equalStatus(&cr.Status, st) {
		cr.Status = *st
		if err := r.kube.Status().Update(ctx, &cr); err != nil {
			return ctrl.Result{}, err
		}
	}
	return ctrl.Result{RequeueAfter: requeue}, nil
}

func equalStatus(a, b *v1alpha1.AgentClientRequestStatus) bool {
	x, y := a.DeepCopy(), b.DeepCopy()
	for _, s := range []*v1alpha1.AgentClientRequestStatus{x, y} {
		for i := range s.Conditions {
			s.Conditions[i].LastTransitionTime = metav1.Time{}
		}
	}
	return equality.Semantic.DeepEqual(x, y)
}

// evaluate moves st on from the request, the realm and the KOG CR (nil when
// absent or not this request's). It returns when to look again.
func (r *Reconciler) evaluate(ctx context.Context, cr *v1alpha1.AgentClientRequest, kog *unstructured.Unstructured, st *v1alpha1.AgentClientRequestStatus) (time.Duration, error) {
	now := r.now()
	rs, known := r.state.get(cr.Spec.ClientID)

	// The client was deleted in the realm: nothing more is done.
	if known && rs.Deleted {
		st.Phase, st.CleanupCandidate = v1alpha1.PhaseClientGone, false
		st.SetConditions(ready(corev1.ConditionFalse, v1alpha1.ReasonClientGone, "the client was deleted in the realm; nothing more is done"))
		return 0, nil
	}

	// Details come from the KOG CR's status, once it has resolved the client.
	mirrored := false
	if kog != nil {
		if d, ok := readDetails(kog); ok {
			st.ClientName, st.RedirectURIs, st.DefaultClientScopes, st.OptionalClientScopes =
				d.name, d.redirectURIs, d.defaultScopes, d.optionalScopes
			mirrored = true
		}
	}
	if st.Phase == "" {
		st.Phase = v1alpha1.PhaseObserving
	}

	var requeue time.Duration
	switch dec := cr.Spec.Decision; {
	case st.Phase == v1alpha1.PhaseObserving && !mirrored:
		st.SetConditions(ready(corev1.ConditionFalse, v1alpha1.ReasonObserving,
			"the client's details are not read yet; nobody can decide until they are"))
		requeue = 30 * time.Second
	case dec == v1alpha1.DecisionPending:
		if st.Phase == v1alpha1.PhaseObserving {
			st.Phase = v1alpha1.PhasePending
		}
		st.SetConditions(ready(corev1.ConditionFalse, v1alpha1.ReasonAwaitingDecision, "waiting for a decision"))
	default:
		if st.Phase == v1alpha1.PhaseObserving {
			st.Phase = v1alpha1.PhasePending // details are read now; the decision recorded before them is acted on
		}
		reason, msg := attribution(cr)
		if reason != "" {
			st.SetConditions(ready(corev1.ConditionFalse, reason, msg))
			break
		}
		by := cr.Annotations[accessrequestv1alpha1.AnnotationDecidedBy]
		if dec == v1alpha1.DecisionRevoked {
			// decidedBy/decidedAt keep the approval.
			st.RevokedBy = by
			if st.RevokedAt == nil {
				t := metav1.NewTime(now)
				st.RevokedAt = &t
			}
		} else {
			st.DecidedBy = by
			if st.DecidedAt == nil {
				t := metav1.NewTime(now)
				st.DecidedAt = &t
			}
		}
		rq, err := r.act(ctx, cr, kog, st, dec, rs, known)
		if err != nil {
			return 0, err
		}
		requeue = rq
	}

	// A cleanup candidate: still Pending or Rejected past the threshold and, as
	// far as the realm's events say, never touched by an administrator.
	if known {
		touched := !rs.Untouched
		age := now.Sub(cr.Spec.RegisteredAt.Time)
		open := st.Phase == v1alpha1.PhasePending || st.Phase == v1alpha1.PhaseRejected
		st.CleanupCandidate = open && !touched && age > r.opts.CleanupAfter
		if open && !touched && age <= r.opts.CleanupAfter {
			if until := r.opts.CleanupAfter - age + time.Second; requeue == 0 || until < requeue {
				requeue = until
			}
		}
	}
	return requeue, nil
}

// attribution: the decision is acted on only with the stamp of the update that
// made it, by a user (never a ServiceAccount). A stamp left by an earlier
// decision attributes nothing.
func attribution(cr *v1alpha1.AgentClientRequest) (commonv1.ConditionReason, string) {
	by := cr.Annotations[accessrequestv1alpha1.AnnotationDecidedBy]
	value := cr.Annotations[accessrequestv1alpha1.AnnotationDecidedValue]
	switch {
	case by == "":
		return v1alpha1.ReasonDecisionNotAttributed, "the decision carries no decided-by stamp: it is not acted on"
	case value != cr.Spec.Decision:
		return v1alpha1.ReasonDecisionStampStale, "the decided-by stamp attributes another decision: it is not acted on"
	case strings.HasPrefix(by, "system:serviceaccount:"):
		return v1alpha1.ReasonDecisionByServiceAccount, "a ServiceAccount never decides: the decision is not acted on"
	}
	return "", ""
}

// act carries out an attributed decision on the request's KOG CR.
func (r *Reconciler) act(ctx context.Context, cr *v1alpha1.AgentClientRequest, kog *unstructured.Unstructured, st *v1alpha1.AgentClientRequestStatus, dec string, rs clientState, known bool) (time.Duration, error) {
	if dec == v1alpha1.DecisionRejected {
		// Rejected leaves the client disabled. A CR left enabled is put back.
		if kog != nil && kogEnabled(kog) {
			if err := r.setEnabled(ctx, kog, false); err != nil {
				return 0, err
			}
		}
		st.Phase = v1alpha1.PhaseRejected
		st.SetConditions(ready(corev1.ConditionFalse, v1alpha1.ReasonRejected,
			fmt.Sprintf("rejected by %s; the client stays disabled", st.DecidedBy)))
		return 0, nil
	}
	if dec == v1alpha1.DecisionRevoked {
		return r.revoke(ctx, kog, st, rs, known)
	}
	if st.Phase == v1alpha1.PhaseEnabled {
		return 0, nil
	}
	if kog == nil {
		st.SetConditions(ready(corev1.ConditionFalse, v1alpha1.ReasonEnablementFailed,
			"there is no KeycloakClientEnablement CR created for this request"))
		return time.Minute, nil
	}
	if !kogEnabled(kog) {
		if err := r.setEnabled(ctx, kog, true); err != nil {
			return 0, err
		}
		st.SetConditions(ready(corev1.ConditionFalse, v1alpha1.ReasonEnabling,
			fmt.Sprintf("approved by %s; enabling the client", st.DecidedBy)))
		return 10 * time.Second, nil
	}
	// The KOG CR's Ready condition carries no observedGeneration, so a Ready that
	// predates the patch cannot be told from one that follows it. The write is
	// confirmed by the realm itself: Keycloak records an admin event on the
	// client when the KOG's update lands, after the decision.
	r.kick()
	wrote := known && !rs.TouchedAt.IsZero() && st.DecidedAt != nil && rs.TouchedAt.After(st.DecidedAt.Add(-time.Second))
	if !kogReady(kog) || !wrote {
		st.SetConditions(ready(corev1.ConditionFalse, v1alpha1.ReasonEnabling,
			fmt.Sprintf("approved by %s; waiting for the client to be enabled in the realm", st.DecidedBy)))
		return 10 * time.Second, nil
	}
	st.Phase = v1alpha1.PhaseEnabled
	st.SetConditions(ready(corev1.ConditionTrue, v1alpha1.ReasonEnabled,
		fmt.Sprintf("approved by %s; the client is enabled", st.DecidedBy)))
	return 0, nil
}

// revoke disables the client again, confirmed like enabling it: the KOG CR is
// Ready and the realm records an admin event on the client after the revoke.
// Once Revoked, a CR found enabled is disabled again.
func (r *Reconciler) revoke(ctx context.Context, kog *unstructured.Unstructured, st *v1alpha1.AgentClientRequestStatus, rs clientState, known bool) (time.Duration, error) {
	revoked := st.Phase == v1alpha1.PhaseRevoked
	if kog == nil {
		if revoked {
			return 0, nil
		}
		st.SetConditions(ready(corev1.ConditionFalse, v1alpha1.ReasonEnablementFailed,
			"there is no KeycloakClientEnablement CR created for this request"))
		return time.Minute, nil
	}
	if kogEnabled(kog) {
		if err := r.setEnabled(ctx, kog, false); err != nil {
			return 0, err
		}
		if !revoked {
			st.SetConditions(ready(corev1.ConditionFalse, v1alpha1.ReasonRevoking,
				fmt.Sprintf("revoked by %s; disabling the client", st.RevokedBy)))
		}
		return 10 * time.Second, nil
	}
	if revoked {
		return 0, nil
	}
	r.kick()
	wrote := known && !rs.TouchedAt.IsZero() && st.RevokedAt != nil && rs.TouchedAt.After(st.RevokedAt.Add(-time.Second))
	if !kogReady(kog) || !wrote {
		st.SetConditions(ready(corev1.ConditionFalse, v1alpha1.ReasonRevoking,
			fmt.Sprintf("revoked by %s; waiting for the client to be disabled in the realm", st.RevokedBy)))
		return 10 * time.Second, nil
	}
	st.Phase = v1alpha1.PhaseRevoked
	st.SetConditions(ready(corev1.ConditionTrue, v1alpha1.ReasonRevoked,
		fmt.Sprintf("revoked by %s; the client is disabled", st.RevokedBy)))
	return 0, nil
}

// setEnabled patches `spec.enabled` of a CR that is this request's. The patch
// tests the UID, so it is refused when the CR is another one of the name now,
// and the next pass reads that one. It does not carry the resourceVersion: a
// revocation must not wait because the KOG has just written the status.
func (r *Reconciler) setEnabled(ctx context.Context, kog *unstructured.Unstructured, enabled bool) error {
	patch, err := json.Marshal([]map[string]any{
		{"op": "test", "path": "/metadata/uid", "value": kog.GetUID()},
		{"op": "add", "path": "/spec/enabled", "value": enabled}, // add also replaces
	})
	if err != nil {
		return err
	}
	if err := r.kube.Patch(ctx, kog, client.RawPatch(types.JSONPatchType, patch)); err != nil {
		if kerrors.IsInvalid(err) { // the API server does not say which operation it refused
			return fmt.Errorf("KeycloakClientEnablement %s is another object since it was read, or cannot have enabled=%t; it is read again: %w", kog.GetName(), enabled, err)
		}
		return fmt.Errorf("cannot set enabled=%t on KeycloakClientEnablement %s: %w", enabled, kog.GetName(), err)
	}
	r.log.Info("KeycloakClientEnablement enabled set", "name", kog.GetName(), "enabled", enabled)
	return nil
}
