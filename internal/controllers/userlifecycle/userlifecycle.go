package userlifecycle

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/krateo-platformops/identity-lifecycle/internal/actionable"
	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"

	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/source"

	"github.com/krateo-platformops/provider-runtime/pkg/logging"
	"github.com/krateo-platformops/provider-runtime/pkg/meta"
	"github.com/krateo-platformops/provider-runtime/pkg/ratelimiter"
	"github.com/krateo-platformops/provider-runtime/pkg/reconciler"
	"github.com/krateo-platformops/provider-runtime/pkg/resource"

	"github.com/krateo-platformops/audit"
	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/authn"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/finalizer"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/option"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/said"
	"github.com/krateo-platformops/plumbing/kubeutil/errortext"
	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	"github.com/krateo-platformops/plumbing/kubeutil/eventrecorder"
	"github.com/krateo-platformops/plumbing/ptr"
	"github.com/krateo-platformops/plumbing/usernames"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/trace"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/selection"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/dynamic"
)

var errNotUserLifecycle error = errortext.New("managed resource is not a UserLifecycle custom resource")

// Audit event reasons/actions: every de-provisioning action emits a
// Kubernetes event so that the whole flow is audited end-to-end.
const (
	reasonUserDisabled           plumbingevent.Reason = "IdentityProviderUserDisabled"
	reasonAccountDeleted         plumbingevent.Reason = "IdentityProviderUserDeleted"
	reasonAccountDeletedEarlier  plumbingevent.Reason = "IdentityProviderUserDeletedEarlier"
	reasonAccountDeleteFailed    plumbingevent.Reason = "IdentityProviderUserDeleteFailed"
	reasonBackChannelLogoutFired plumbingevent.Reason = "BackChannelLogoutFired"
	reasonClientGrantRevoked     plumbingevent.Reason = "ClientGrantRevoked"
	reasonGrantRevoked           plumbingevent.Reason = "GrantRevoked"
	reasonIdentityDeprovisioned  plumbingevent.Reason = "IdentityDeprovisioned"
	reasonUserDeprovisioned      plumbingevent.Reason = "UserDeprovisioned"
	reasonLifecycleRemoved       plumbingevent.Reason = "LifecycleRemoved"
	reasonUserEnabled            plumbingevent.Reason = "IdentityProviderUserEnabled"
	reasonUserEnableNotFound     plumbingevent.Reason = "IdentityProviderUserNotFound"

	// Warnings: a binding that waits too long on its dependents, and a
	// username that label selection cannot serve.
	reasonDependentsStuck  plumbingevent.Reason = "DependentDeletionStuck"
	reasonUsernameNotLabel plumbingevent.Reason = "UsernameNotLabelSafe"
	reasonForeignMatch     plumbingevent.Reason = "ForeignLabelMatchSkipped"

	actionDeactivateUser plumbingevent.Action = "DeactivateUser"
	actionDeleteAccount  plumbingevent.Action = "DeleteAccount"
	actionRevokeGrant    plumbingevent.Action = "RevokeGrant"
	actionReactivateUser plumbingevent.Action = "ReactivateUser"
)

// Ready condition reasons of a user being de-provisioned.
const (
	// ConditionReasonWaitingForDependents: a binding is deleted but kept by
	// Kubernetes (foreground deletion) until the objects that name it as owner
	// are gone.
	ConditionReasonWaitingForDependents commonv1.ConditionReason = "WaitingForDependents"

	// ConditionReasonUsernameNotLabelSafe: the username is not a valid label
	// value, so objects matched only by the identity.krateo.io/user label
	// cannot be found for it.
	ConditionReasonUsernameNotLabelSafe commonv1.ConditionReason = "UsernameNotLabelSafe"
)

// DefaultForegroundDeletionWarnAfter is how long a binding may wait on its
// dependents before a Warning event names it.
const DefaultForegroundDeletionWarnAfter = 10 * time.Minute

// Canonical krateo.action logical verbs stamped on the OTLP AuditEvent
// (D19a), one per write site; see audit.go. deprovision.user (a summary of the
// revoke records beside it) and lifecycle.remove (no write) are retired.
const (
	auditActionDeactivateUser = "deactivate.user"
	auditActionReactivateUser = "reactivate.user"
	auditActionLogout         = "session.logout"
	auditActionRevokeBinding  = "revoke.binding"
	auditActionRevokeIdentity = "revoke.identity"
	auditActionRevokeClient   = "revoke.client_grant"
	auditActionMarkSet        = audit.ActionAccessMarkSet
	auditActionMarkRemove     = audit.ActionAccessMarkRemove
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

	names := namesFrom(o)
	if asked := authnOf(o); names != nil {
		log.Info("authn is asked which usernames a person has on the platform", "url", asked.URL)
	} else {
		log.Info("authn is not asked which usernames a person has on the platform: grants are looked for under spec.username only")
	}

	if _, ok := names.(usernameKeeper); !ok && o.UserLifecycle != nil && o.UserLifecycle.PlatformUsername.Block {
		return fmt.Errorf("%sUSERNAME_BLOCK needs an authn: %sAUTHN_URL, or the access requests' authn", EnvPrefix, EnvPrefix)
	}

	list, looks, err := accountListOf(mgr, o, log)
	if err != nil {
		return err
	}

	deletions := &deletionClock{}
	turns := &blockTurns{}
	answers := newNameAnswers()
	warned := &onceSet{}
	look := DefaultSecondLook
	if o.UserLifecycle != nil && o.UserLifecycle.SecondLook > 0 {
		look = o.UserLifecycle.SecondLook
	}

	r := reconciler.NewReconciler(mgr,
		resource.ManagedKind(userlifecyclev1alpha1.UserLifecycleGroupVersionKind),
		reconciler.WithExternalConnecter(&connector{
			kube:      mgr.GetClient(),
			dyn:       dyn,
			log:       log,
			rec:       plumbingevent.NewAPIRecorder(recorder),
			audit:     o.Audit,
			excluded:  o.Excluded,
			apiReader: mgr.GetAPIReader(),
			tracer:    otel.Tracer(tracerName),

			names:       names,
			answers:     answers,
			fgWarnAfter: o.Controller.ForegroundDeletionWarnAfter,
			warned:      warned,

			addresses: o.IdentityProviderAddresses,
			saidOnce:  &said.Said{},
			ul:        o.UserLifecycle,
			deletions: deletions,
			turns:     turns,
			back:      &passCounter{},
			sink:      sinkOf(o),
			list:      list,

			invitations: o.AccountInvitation != nil,
			requests:    requestsIn(o),
		}),
		finalizer.Option(mgr.GetClient()),
		reconciler.WithPollInterval(o.Controller.PollInterval),
		// A person whose bindings were just deleted is looked at again when the second look is due, not a poll later.
		reconciler.WithPollIntervalHook(pollHook(o.UserLifecycle, deletions, answers, look, time.Now, warned, turns)),
		reconciler.WithLogger(log),
		reconciler.WithRecorder(plumbingevent.NewAPIRecorder(recorder)),
		reconciler.WithTimeout(o.Controller.Timeout),
	)

	if err := reportHeld(mgr, o.UserLifecycle); err != nil {
		return fmt.Errorf("cannot register the held-back gauge: %w", err)
	}
	b := ctrl.NewControllerManagedBy(mgr).
		Named(name).
		WithOptions(o.Controller.ForControllerRuntime()).
		For(&userlifecyclev1alpha1.UserLifecycle{})
	if looks != nil {
		b = b.WatchesRawSource(source.Channel(looks, &handler.EnqueueRequestForObject{}))
	}
	return b.Complete(ratelimiter.New(name, r, o.Controller.GlobalRateLimiter))
}

// requestsIn is the namespace of the AccessRequest controller, empty when it does not run.
func requestsIn(o option.SetupOptions) string {
	if o.AccessRequest == nil {
		return ""
	}
	return o.AccessRequest.Namespace
}

// authnOf is the one authn the controller asks: that of the access requests where they are on (same address, same token, same
// permission), else the one of its own settings, which the chart sets with the people service. The zero value: none.
func authnOf(o option.SetupOptions) option.AuthnOptions {
	switch {
	case o.AccessRequest != nil:
		return o.AccessRequest.Authn
	case o.UserLifecycle != nil:
		return o.UserLifecycle.Authn
	}
	return option.AuthnOptions{}
}

// namesFrom is the check of a username at that authn, nil when there is none.
func namesFrom(o option.SetupOptions) nameChecker {
	a := authnOf(o)
	if a.URL == "" {
		return nil
	}
	return authn.New(authn.Config{URL: a.URL, TokenFile: a.TokenFile, CAFile: a.CAFile})
}

// pollHook is when an object comes back: at the poll interval, or sooner when something of it is due before.
func pollHook(ul *option.UserLifecycleOptions, deletions *deletionClock, answers *nameAnswers, look time.Duration,
	now func() time.Time, warned *onceSet, turns *blockTurns) reconciler.PollIntervalHook {
	until := func(t time.Time) time.Duration { return t.Sub(now()) }
	return func(mg resource.Managed, poll time.Duration) time.Duration {
		if cr, ok := mg.(*userlifecyclev1alpha1.UserLifecycle); ok && notListed(cr) {
			return poll // nothing is carried out: nothing to come back for sooner
		}
		if next, ok := nextLook(deletions, mg.GetUID(), look, now()); ok && next < poll {
			poll = next
		}
		poll = limitedPoll(answers, mg, poll)
		if cr, ok := mg.(*userlifecyclev1alpha1.UserLifecycle); ok && cr.Status.AccountDeletion != nil && cr.Status.AccountDeletion.DueAt != nil {
			if left := until(cr.Status.AccountDeletion.DueAt.Time) + time.Second; left > 0 && left < poll {
				poll = left // the date of the deletion is looked at when it comes
			}
		}
		if cr, ok := mg.(*userlifecyclev1alpha1.UserLifecycle); ok && cr.Status.UsernameRetirement != nil && cr.Status.UsernameRetirement.NotBefore != nil {
			if left := until(cr.Status.UsernameRetirement.NotBefore.Time) + time.Second; left > 0 && left < poll {
				poll = left // authn is asked again when everything issued has ended
			}
		}
		if cr, ok := mg.(*userlifecyclev1alpha1.UserLifecycle); ok && cr.Spec.State == userlifecyclev1alpha1.StateDeactivated {
			if at, ok := turns.next(cr.UID); ok {
				if left := until(at) + time.Second; left > 0 && left < poll {
					poll = left // the blocked usernames are asked for again at their own time
				}
			}
		}
		// The window of a sign-in that was in progress ends without anything else happening: the object comes back by itself.
		if cr, ok := mg.(*userlifecyclev1alpha1.UserLifecycle); ok && cr.Spec.State == userlifecyclev1alpha1.StateDeactivated && windowOn(ul) {
			if end, ok := windowEnd(cr); ok {
				if left := until(end) + time.Second; left > 0 {
					poll = min(poll, left, windowAnswerKept+time.Second) // inside the window the names are asked again
				}
			}
		}
		if cr, ok := mg.(*userlifecyclev1alpha1.UserLifecycle); ok {
			poll = heldPoll(cr, poll, now(), warned)
		}
		return poll
	}
}

type connector struct {
	kube      client.Client
	dyn       dynamic.Interface
	log       logging.Logger
	rec       plumbingevent.Recorder
	audit     *audit.Emitter     // OTLP AuditEvent system of record (D19a); nil => no-op
	excluded  *auditing.Excluded // writes the AUDIT-7 predicate keeps out of the trail
	apiReader client.Reader      // uncached reads: Namespaces (the records' preview key) and the UserLifecycle
	tracer    trace.Tracer       // reconcile spans that carry TraceId/SpanId onto audit records
	addresses idp.AddressList    // empty: every identity provider a resource names is used
	saidOnce  *said.Said         // the refusals already reported by an event

	names   nameChecker  // authn's check of a username; nil = not asked (see names.go)
	answers *nameAnswers // its recent answers, shared by every reconcile

	fgWarnAfter time.Duration // see option.ControllerOptions.ForegroundDeletionWarnAfter
	warned      *onceSet      // Warning events already emitted, shared by every reconcile

	ul        *option.UserLifecycleOptions // the end of access (nil: all of it off)
	deletions *deletionClock               // when each person's grants or namespaces were last changed, shared by every reconcile
	turns     *blockTurns                  // when each person's blocked usernames are asked for again, shared by every reconcile
	back      *passCounter                 // passes in a row with a binding that came back, shared by every reconcile
	sink      confirmer                    // the audit trail that says whether it accepted a record (nil: the audit plane is off)
	list      accountLister                // the writer of the account list (nil: no list is kept)

	invitations bool   // the AccountInvitation controller runs: an invitation that is deleted ends
	requests    string // the namespace whose access requests the AccessRequest controller ends with their account (empty: none)
}

// onceSet remembers keys, so that an event is emitted once per key for the
// life of the process. A nil *onceSet remembers nothing (every key is new).
type onceSet struct {
	mu    sync.Mutex
	seen  map[string]struct{}
	last  map[string]string
	tried map[string]time.Time
}

// changed reports whether text differs from the last one recorded for key, and records it: one entry per key, however often it changes.
func (s *onceSet) changed(key, text string) bool {
	if s == nil {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if old, ok := s.last[key]; ok && old == text {
		return false
	}
	if s.last == nil {
		s.last = map[string]string{}
	}
	s.last[key] = text
	return true
}

// firstTry is the time key was first asked for: now, the first time.
func (s *onceSet) firstTry(key string, now time.Time) time.Time {
	if s == nil {
		return now
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if at, ok := s.tried[key]; ok {
		return at
	}
	if s.tried == nil {
		s.tried = map[string]time.Time{}
	}
	s.tried[key] = now
	return now
}

// triedSince is the time firstTry recorded for key.
func (s *onceSet) triedSince(key string) (time.Time, bool) {
	if s == nil {
		return time.Time{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	at, ok := s.tried[key]
	return at, ok
}

// drop forgets key.
func (s *onceSet) drop(key string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.seen, key)
	delete(s.last, key)
	delete(s.tried, key)
}

// has reports whether key was recorded.
func (s *onceSet) has(key string) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.seen[key]
	return ok
}

// first reports whether key is seen for the first time, and records it.
func (s *onceSet) first(key string) bool {
	if s == nil {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.seen[key]; ok {
		return false
	}
	if s.seen == nil {
		s.seen = map[string]struct{}{}
	}
	s.seen[key] = struct{}{}
	return true
}

func (c *connector) Connect(ctx context.Context, mg resource.Managed) (reconciler.ExternalClient, error) {
	cr, ok := mg.(*userlifecyclev1alpha1.UserLifecycle)
	if !ok {
		return nil, errNotUserLifecycle
	}

	var gw idp.Gateway = idp.NopGateway{}
	idpAddress := ""
	if hook := cr.Spec.IdentityProvider; hook != nil {
		idpAddress = hook.BaseURL
		// Before the Secret is read. An object that is being deleted sends nothing and needs none.
		baseURL, err := c.addresses.Use(addressUse(hook))
		if err != nil {
			return c.external(ctx, cr, nil, idpAddress, err), nil
		}
		clientSecret, err := resource.GetSecret(ctx, c.kube, hook.ClientSecretRef)
		if err != nil {
			return nil, errortext.With(err, "cannot get identity provider client secret")
		}
		gw = idp.NewKeycloak(idp.KeycloakOpts{
			BaseURL:      baseURL,
			Realm:        hook.Realm,
			ClientID:     hook.ClientID,
			ClientSecret: clientSecret,
			Insecure:     hook.Insecure,
		})
	}

	return c.external(ctx, cr, gw, idpAddress, nil), nil
}

func (c *connector) external(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle, gw idp.Gateway, idpAddress string, notListed error) *external {
	return &external{
		notListed:  notListed,
		saidOnce:   c.saidOnce,
		kube:       c.kube,
		dyn:        c.dyn,
		gw:         gw,
		idpAddress: idpAddress,
		log:        c.log.WithValues("name", cr.Name, "username", cr.Spec.Username),
		rec:        c.rec,
		audit:      c.audit,
		excluded:   c.excluded,
		apiReader:  c.apiReader,
		tracer:     c.tracer,

		names:       c.names,
		answers:     c.answers,
		fgWarnAfter: c.fgWarnAfter,
		warned:      c.warned,

		ul:        c.ul,
		deletions: c.deletions,
		turns:     c.turns,
		back:      c.back,
		plainLog:  c.log,
		sink:      c.sink,
		list:      c.list,

		invitations: c.invitations,
		requests:    c.requests,
	}
}

// An external observes, then either creates, updates, or deletes the set of
// downstream grants (RoleBindings, ClusterRoleBindings, identity custom
// resources) bound to the user, plus the identity-provider account state.
type external struct {
	// notListed: what spec.identityProvider asks for is not in the allowed addresses (see notlisted.go); gw is nil then.
	notListed error
	saidOnce  *said.Said

	kube client.Client
	dyn  dynamic.Interface
	gw   idp.Gateway
	// idpAddress is the identity provider's base URL; the records keep its
	// host[:port] only (server.address).
	idpAddress string
	log        logging.Logger
	rec        plumbingevent.Recorder
	audit      *audit.Emitter     // OTLP AuditEvent system of record (D19a); nil => no-op
	excluded   *auditing.Excluded // writes the AUDIT-7 predicate keeps out of the trail
	apiReader  client.Reader      // uncached reads: Namespaces (the records' preview key) and the UserLifecycle
	previews   *auditing.Previews // the preview key, memoized for this reconcile
	tracer     trace.Tracer       // reconcile spans that carry TraceId/SpanId onto audit records

	names   nameChecker  // authn's check of a username; nil = not asked (see names.go)
	answers *nameAnswers // its recent answers (nil: none remembered)

	fgWarnAfter time.Duration    // how long a binding may wait on dependents before a Warning; 0 = default
	warned      *onceSet         // Warning events already emitted (nil: none remembered)
	now         func() time.Time // the clock; nil = time.Now

	ul        *option.UserLifecycleOptions // the end of access (nil: all of it off)
	deletions *deletionClock               // when this person's grants or namespaces were last changed (nil: not remembered)
	turns     *blockTurns                  // when this person's blocked usernames are asked for again (nil: never)
	back      *passCounter                 // passes in a row with a binding that came back (nil: not counted)
	sessErr   error                        // this pass: the open sessions could not be read (set by Observe, returned at the end of Update)
	outErr    error                        // this pass: the time of a sign-out that was sent could not be stored at once (returned at the end of Update)
	// signedOutAsRead is status.sessionsLoggedOutAt as this pass read it, before Observe takes it away (set by Observe).
	signedOutAsRead *metav1.Time
	plainLog        logging.Logger // the controller's log without this object's name and username: the line the alert reads
	cameBack        bool           // this pass found a binding that was deleted before (set by Observe, read by Update)
	endNotes        string         // this pass: what Observe said about the person's namespaces (owner unknown, none found), kept by Update's text

	sink        confirmer      // see connector
	list        accountLister  // see connector
	invitations bool           // see connector
	requests    string         // see connector
	deleteDue   bool           // this pass: the account is to be deleted (set by Observe, read by Update)
	retireDue   bool           // this pass: the account is deleted, and its usernames or objects are not done (set by Observe, read by Update)
	gone        bool           // this pass: the account that spec.deletedAccountID names is gone, and this UserLifecycle is about it (set by Observe)
	groups      *groupsVerdict // this pass: what Observe found of the person's groups at the provider (nil: the step is off)
	// seenStored is status.accountDisabledSeenAt as it is stored (nil: not stored).
	seenStored *metav1.Time
	// newcomer is the account that has the username while the noted one does not exist, as this pass found it (see madeagain.go).
	newcomer *newcomer
	removal  *removalMark // this pass: set by Observe, read by Update (see restoreMark)
	// notFound is status.accountNotFound as Observe left it, read by Update (see restoreMark).
	notFound *userlifecyclev1alpha1.AccountNotFoundStatus
}

func (e *external) clock() time.Time {
	if e.now != nil {
		return e.now()
	}
	return time.Now()
}

func (e *external) warnAfter() time.Duration {
	if e.fgWarnAfter > 0 {
		return e.fgWarnAfter
	}
	return DefaultForegroundDeletionWarnAfter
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

// identityItem locates a single downstream identity custom resource.
type identityItem struct {
	gvr             schema.GroupVersionResource
	kind            string
	namespace       string
	name            string
	uid             string
	resourceVersion string
	created         time.Time
	terminating     bool // its deletion is in progress: it is not deleted again
	owned           bool // it carries the owner label: what it belongs to takes it away
}

// grants is the observed set of resources still bound to the user.
type grants struct {
	roleBindings        []rbacv1.RoleBinding
	clusterRoleBindings []rbacv1.ClusterRoleBinding
	identities          []identityItem
	// undecided: memberships found by account id that cannot be told to be the person's or somebody else's yet (see memberships_by_id.go).
	undecided []string
	// owned: memberships that carry the owner label: named, never deleted (see heldByOwner).
	owned []string

	// labelUnsafe: neither the username nor its bounded form is a valid label
	// value, so nothing was selected by the identity.krateo.io/user label (see
	// listGrants).
	labelUnsafe bool

	// skipped: label matches on the hashed form without the username
	// annotation: never deleted, only reported.
	skipped []skippedMatch
}

// merge adds what was found under another of the person's names; an object that both names lead to counts once.
func (g *grants) merge(o grants) {
	seen := map[string]bool{}
	for _, x := range g.roleBindings {
		seen[string(x.UID)+"/"+x.Namespace+"/"+x.Name] = true
	}
	for _, x := range o.roleBindings {
		if !seen[string(x.UID)+"/"+x.Namespace+"/"+x.Name] {
			g.roleBindings = append(g.roleBindings, x)
		}
	}
	for _, x := range g.clusterRoleBindings {
		seen[string(x.UID)+"//"+x.Name] = true
	}
	for _, x := range o.clusterRoleBindings {
		if !seen[string(x.UID)+"//"+x.Name] {
			g.clusterRoleBindings = append(g.clusterRoleBindings, x)
		}
	}
	for _, x := range g.identities {
		seen[x.gvr.String()+"/"+x.namespace+"/"+x.name] = true
	}
	for _, x := range o.identities {
		if !seen[x.gvr.String()+"/"+x.namespace+"/"+x.name] {
			g.identities = append(g.identities, x)
		}
	}
	g.undecided = append(g.undecided, o.undecided...)
	g.skipped = append(g.skipped, o.skipped...)
	g.labelUnsafe = g.labelUnsafe || o.labelUnsafe
}

// skippedMatch is an object whose label carries the hashed form of the
// username but whose annotation does not vouch for it.
type skippedMatch struct {
	kind, namespace, name, uid string
	annotation                 string // what the annotation says; "" when missing
}

func (s skippedMatch) String() string {
	if s.namespace != "" {
		return s.kind + " " + s.namespace + "/" + s.name
	}
	return s.kind + " " + s.name
}

// labelSafe reports whether username can be the value of a label selector.
func labelSafe(username string) bool {
	return len(validation.IsValidLabelValue(username)) == 0
}

// labelForms returns the values the identity.krateo.io/user label may carry
// for username (userlifecyclev1alpha1.LabelForms, shared with the controller
// that ensures the label).
func labelForms(username string) []string {
	return userlifecyclev1alpha1.LabelForms(username)
}

// userSelector is `identity.krateo.io/user in (forms...)`.
func userSelector(forms []string) (labels.Selector, error) {
	req, err := labels.NewRequirement(userlifecyclev1alpha1.UserLabel, selection.In, forms)
	if err != nil {
		return nil, err
	}
	return labels.NewSelector().Add(*req), nil
}

// waiting returns "Kind namespace/name" of every binding whose deletion is in
// progress: it has a deletionTimestamp, so the apiserver (foreground
// propagation) keeps it until the objects that name it as owner are gone.
func (g grants) waiting() []string {
	var out []string
	for i := range g.roleBindings {
		if g.roleBindings[i].DeletionTimestamp != nil {
			out = append(out, fmt.Sprintf("RoleBinding %s/%s", g.roleBindings[i].Namespace, g.roleBindings[i].Name))
		}
	}
	for i := range g.clusterRoleBindings {
		if g.clusterRoleBindings[i].DeletionTimestamp != nil {
			out = append(out, fmt.Sprintf("ClusterRoleBinding %s", g.clusterRoleBindings[i].Name))
		}
	}
	sort.Strings(out)
	return out
}

// warnStuck emits one Warning event per binding that has waited on its
// dependents longer than the bound. The finalizers are never touched: a stuck
// dependent is for a person to look at.
func (e *external) warnStuck(cr *userlifecyclev1alpha1.UserLifecycle, g grants) {
	bound := e.warnAfter()
	check := func(kind, ns, name, uid string, ts *metav1.Time) {
		if ts == nil {
			return
		}
		waited := e.clock().Sub(ts.Time)
		if waited < bound {
			return
		}
		if !e.warned.first("fg/" + uid) {
			return
		}
		what := kind + " " + name
		if ns != "" {
			what = kind + " " + ns + "/" + name
		}
		e.rec.Event(cr, plumbingevent.Warning(reasonDependentsStuck, actionRevokeGrant,
			fmt.Errorf("%s of user %q has waited %s (bound %s) for the objects it owns to be deleted; "+
				"look for dependents with ownerReferences to it and blockOwnerDeletion: true that are held by a finalizer",
				what, cr.Spec.Username, waited.Round(time.Second), bound)))
	}
	for i := range g.roleBindings {
		rb := &g.roleBindings[i]
		check("RoleBinding", rb.Namespace, rb.Name, string(rb.UID), rb.DeletionTimestamp)
	}
	for i := range g.clusterRoleBindings {
		crb := &g.clusterRoleBindings[i]
		check("ClusterRoleBinding", "", crb.Name, string(crb.UID), crb.DeletionTimestamp)
	}
}

// toDelete is how many of the grants are really about to be deleted in a pass: not the ones whose deletion is in progress, and not the
// memberships that are not decided.
func (g grants) toDelete() int {
	n := len(g.identities) - len(g.waitingIdentities())
	for i := range g.roleBindings {
		if g.roleBindings[i].DeletionTimestamp == nil {
			n++
		}
	}
	for i := range g.clusterRoleBindings {
		if g.clusterRoleBindings[i].DeletionTimestamp == nil {
			n++
		}
	}
	return n
}

func (g grants) waitingIdentities() []identityItem {
	var out []identityItem
	for _, it := range g.identities {
		if it.terminating {
			out = append(out, it)
		}
	}
	return out
}

func (g grants) count() int {
	return len(g.roleBindings) + len(g.clusterRoleBindings) + len(g.identities) + len(g.undecided) + len(g.owned)
}

// endDeactivation: what belongs to a deactivation ends with the first pass that sees the person not Deactivated, also one that can
// read and write nothing. It needs neither the identity provider nor the cluster. It reports whether the account of the
// deactivation had been deleted.
func (e *external) endDeactivation(cr *userlifecyclev1alpha1.UserLifecycle) (deleted bool) {
	if deletionFinished(cr) && e.retireOn() {
		return false // the usernames of the deleted account are still to be retired, whatever spec.state says: nothing is forgotten
	}
	releaseOther(cr, metav1.NewTime(e.clock()))
	noList := e.noListKey(cr) // from the time the account was disabled, before anything below clears it
	if deleted = deletionFinished(cr); deleted {
		// The account this lifecycle deleted belongs to a life that is over: nothing of it is carried into the next deactivation, which then
		// works in full for whatever account the name has by then (a person invited again under the same name).
		e.rec.Event(cr, plumbingevent.Normal(reasonAccountDeletedEarlier, actionDeactivateUser,
			fmt.Sprintf("the account of user %q that this lifecycle deleted is forgotten; a new deactivation starts from the account the name has then", cr.Spec.Username)))
		cr.Status.AccountID, cr.Status.AccountDisabledAt, cr.Status.RemovedGroups = "", nil, nil
		cr.Status.AccountUsername, cr.Status.EarlierAccounts = "", nil
		cr.Status.UsernameBlock, cr.Status.UsernameRetirement = nil, nil // the username is the deleted account's at authn: no block to lift for anybody
	}
	if cr.Status.AccountDisabledAt == nil {
		cr.Status.AccountNotFound = nil // with a disabling on record it stays, as the id does: it says that there is nothing to enable
	}
	e.forgetHold(cr)
	// A list given up is remembered by that time, which stays while the account is not enabled again.
	e.warned.drop(noList)
	e.warned.drop(noList + "/" + userlifecyclev1alpha1.RemovedGroupsReadFailed)
	// A later deactivation signs the sessions out anew and gets its own dates.
	cr.Status.SessionsLoggedOutAt, cr.Status.DeprovisionedAt = nil, nil
	clearEnd(cr)
	return deleted
}

func (e *external) Observe(ctx context.Context, mg resource.Managed) (reconciler.ExternalObservation, error) {
	cr, ok := mg.(*userlifecyclev1alpha1.UserLifecycle)
	if ok {
		e.followAccountList(cr) // notes what is due as well: of a deleted object nothing is noted after the look at entriesWait
		if meta.WasDeleted(cr) {
			if e.entriesWait(cr) {
				return reconciler.ExternalObservation{ResourceExists: true, ResourceUpToDate: true}, nil // it stays until its entries are written
			}
			e.forgetAccountList(cr)
		}
	}
	obs, err := e.observe(ctx, mg)
	if ok {
		e.noteEnded(cr)
	}
	return obs, actionable.Ready(mg, err)
}

func (e *external) observe(ctx context.Context, mg resource.Managed) (reconciler.ExternalObservation, error) {
	cr, ok := mg.(*userlifecyclev1alpha1.UserLifecycle)
	if !ok {
		return reconciler.ExternalObservation{}, errNotUserLifecycle
	}

	// Being deleted: the grants belong to the user, not to this CR, so there
	// is nothing to delete downstream. Report the external state as gone, so
	// the runtime removes the finalizer instead of calling Delete on every
	// requeue (which kept the CR, and its finalizer, forever). Nothing is
	// written or counted.
	if meta.WasDeleted(cr) {
		e.answers.forget(cr.UID)
		e.back.drop(cr.UID)
		e.turns.drop(cr.UID)
		e.saidOnce.Forget(cr.UID)
		e.log.Info("UserLifecycle removed, downstream grants left untouched", "username", cr.Spec.Username)
		e.rec.Event(cr, plumbingevent.Normal(reasonLifecycleRemoved, actionDeactivateUser,
			fmt.Sprintf("lifecycle tracking removed for user %q, downstream grants left untouched", cr.Spec.Username)))
		return reconciler.ExternalObservation{ResourceExists: false}, nil
	}

	e.seenStored, e.newcomer = cr.Status.AccountDisabledSeenAt.DeepCopy(), nil
	storedDeactivatedAt, storedPhase := cr.Status.DeactivatedAt.DeepCopy(), cr.Status.Phase
	e.expireRemovedGroups(cr)

	if e.notListed != nil {
		return e.observeNotListed(ctx, cr), nil
	}
	e.saidOnce.Forget(cr.UID)
	if !e.endOn() {
		// Written while the hook was not listed: with the end of access off no pass writes this condition again.
		cr.Status.Conditions = slices.DeleteFunc(cr.Status.Conditions, func(c commonv1.Condition) bool {
			return c.Type == userlifecyclev1alpha1.TypeGrantsRemoved && c.Reason == userlifecyclev1alpha1.ReasonIdentityProviderNotListed
		})
	}

	if deletionFinished(cr) && e.retireOn() {
		take, err := e.newcomerAfterDeletion(ctx, cr)
		if err != nil {
			return reconciler.ExternalObservation{}, err
		}
		if take {
			return reconciler.ExternalObservation{ResourceExists: true, ResourceUpToDate: false, Diff: "another account has the username of the deleted account, and its access is to be ended"}, nil
		}
		return e.observeRetirement(cr), nil
	}

	e.noteFromConditions(ctx, cr)

	if cr.Spec.State != userlifecyclev1alpha1.StateDeactivated {
		e.answers.forget(cr.UID) // nothing is waiting for an answer for an active person
		e.back.forget(cr.UID)
		e.turns.drop(cr.UID)
		wasDeactivated := cr.Status.Phase != "" && cr.Status.Phase != userlifecyclev1alpha1.PhaseActive
		// The mark comes off before the names that find the person's namespaces leave the status: one that could not be taken
		// off is looked for again at the next pass.
		var marked []corev1.Namespace
		if e.markOn() {
			var err error
			if marked, err = e.markedOnActive(ctx, cr); err != nil {
				return reconciler.ExternalObservation{}, err
			}
		}
		if e.endDeactivation(cr) {
			wasDeactivated = false // no "no record of a disabling" for an account that was deleted
		}
		e.notFound = cr.Status.AccountNotFound.DeepCopy()
		e.pruneRemovedGroups(ctx, cr)
		cr.Status.GroupRemovalBegun = nil
		if len(marked) == 0 {
			cr.Status.Phase = userlifecyclev1alpha1.PhaseActive
			clearNames(cr)
		}
		cr.Status.Conditions = slices.DeleteFunc(cr.Status.Conditions, func(c commonv1.Condition) bool {
			// The names condition says how the person's namespaces are found: it stays until the mark is off.
			return c.Type == userlifecyclev1alpha1.TypeGrantsChecked || (c.Type == userlifecyclev1alpha1.TypeNamesChecked && len(marked) == 0)
		})
		if cr.Status.AccountDisabledAt == nil {
			cr.Status.AccountID, cr.Status.AccountUsername = "", ""
		}
		cr.SetConditions(commonv1.Available().WithMessage("user is active"))
		if b := cr.Status.UsernameBlock; b != nil {
			if b.Reason == userlifecyclev1alpha1.ReasonUsernameNotUnblocked || b.Reason == userlifecyclev1alpha1.ReasonUsernameRetired {
				cr.SetConditions(commonv1.Unavailable().WithMessage(b.Message))
			}
			if b.Reason == userlifecyclev1alpha1.ReasonUsernameBlockedBefore {
				cr.SetConditions(commonv1.Available().WithMessage("user is active; " + b.Message))
			}
			if blocksToLift(b) && cr.Status.AccountDisabledAt == nil {
				return reconciler.ExternalObservation{ResourceExists: true, ResourceUpToDate: false, Diff: "the block of the person's usernames is to be lifted"}, nil
			}
		}
		if cr.Status.AccountDisabledAt != nil {
			// This UserLifecycle disabled the account: Update enables it again.
			return reconciler.ExternalObservation{
				ResourceExists:   true,
				ResourceUpToDate: false,
				Diff:             "the account this lifecycle disabled is to be enabled again",
			}, nil
		}
		if wasDeactivated && cr.Spec.IdentityProvider != nil &&
			!slices.ContainsFunc(cr.Status.Conditions, func(c commonv1.Condition) bool {
				return c.Type == userlifecyclev1alpha1.TypeAccountEnabled
			}) {
			// Back to Active with no record that this lifecycle disabled the account: it was
			// deactivated before the record existed (a release without status.accountDisabledAt), or
			// the account was already disabled by someone else. Nothing proves it was this lifecycle
			// that disabled it, so it is left as it is; said once, kept until the next deactivation.
			cr.SetConditions(commonv1.Condition{Type: userlifecyclev1alpha1.TypeAccountEnabled, Status: metav1.ConditionFalse,
				LastTransitionTime: metav1.Now(), Reason: userlifecyclev1alpha1.ReasonNoDisableRecord,
				Message: "the account is left as it is: this lifecycle holds no record that it disabled it (deactivated before status.accountDisabledAt existed, or the account was already disabled by someone else)"})
		}
		if !wasDeactivated && cr.Spec.IdentityProvider != nil {
			e.sayAccountDisabled(ctx, cr, storedPhase == "")
		}
		if len(marked) > 0 {
			return reconciler.ExternalObservation{
				ResourceExists:   true,
				ResourceUpToDate: false,
				Diff:             fmt.Sprintf("the access mark of %d namespace(s) is to be taken off", len(marked)),
			}, nil
		}
		e.excluded.Add(ctx, auditing.ActionReconcile, auditing.ReasonUnchanged, 1)
		return reconciler.ExternalObservation{
			ResourceExists:   true,
			ResourceUpToDate: true,
		}, nil
	}

	// The account is deleted: nothing is read or written for it again (no AccountNotFound, no read of memberships, no record at each pass).
	if deletionFinished(cr) {
		cr.Status.RemovedGroups = nil
		e.observeDeleted(ctx, cr)
		e.excluded.Add(ctx, auditing.ActionReconcile, auditing.ReasonUnchanged, 1)
		return reconciler.ExternalObservation{ResourceExists: true, ResourceUpToDate: true}, nil
	}
	// A deletion that was recorded and not finished goes on: the account may be gone already, so it is not read.
	if d := cr.Status.AccountDeletion; d != nil && d.State == userlifecyclev1alpha1.AccountDeletionDeleting && d.IntentRecordedAt != nil && e.deletionOn() {
		e.deleteDue = true
		return reconciler.ExternalObservation{ResourceExists: true, ResourceUpToDate: false, Diff: "the deletion of the account is to be finished"}, nil
	}

	if goOn, err := e.observeNamedAccount(ctx, cr); err != nil {
		return reconciler.ExternalObservation{}, err
	} else if !goOn {
		e.excluded.Add(ctx, auditing.ActionReconcile, auditing.ReasonUnchanged, 1)
		return reconciler.ExternalObservation{ResourceExists: true, ResourceUpToDate: true}, nil
	}

	// Deactivated: a verdict of an earlier return to Active no longer holds.
	cr.Status.Conditions = slices.DeleteFunc(cr.Status.Conditions, func(c commonv1.Condition) bool {
		return c.Type == userlifecyclev1alpha1.TypeAccountEnabled
	})

	// By the noted id: an account that was renamed is not gone. Once the sign-out is recorded the open sessions are read in the same pass over
	// the account: one that is there is signed out again by Update, which takes the time anew (the recorded one is unset until then, the
	// state "sign-out pending": GrantsRemoved is not True, and a pass that is cut off is repeated by the next one).
	e.signedOutAsRead = cr.Status.SessionsLoggedOutAt.DeepCopy()
	wantSessions := cr.Spec.IdentityProvider != nil && cr.Status.SessionsLoggedOutAt != nil
	state, err := e.account(cr).AccountState(ctx, cr.Spec.Username, wantSessions)
	if err != nil {
		if wantSessions && e.endOn() {
			setGrantsRemoved(cr, verdict{status: metav1.ConditionFalse, reason: userlifecyclev1alpha1.ReasonWorking,
				message: "the account or its sessions could not be read at the identity provider, so it is not known whether the sign-out holds"}, metav1.NewTime(e.clock()))
		}
		return reconciler.ExternalObservation{}, errortext.With(err, "cannot query identity provider")
	}
	if !state.Gone && cr.Status.AccountID != "" && state.Username != "" {
		cr.Status.AccountUsername = state.Username
	}
	if e.deletionToFinish(cr, state) {
		e.deleteDue = true
		return reconciler.ExternalObservation{ResourceExists: true, ResourceUpToDate: false, Diff: "the deletion of an account that is gone is to be finished"}, nil
	}
	if err := e.lookForNewcomer(ctx, cr, state); err != nil {
		if state.Gone && wantSessions && e.endOn() {
			setGrantsRemoved(cr, verdict{status: metav1.ConditionFalse, reason: userlifecyclev1alpha1.ReasonWorking,
				message: "the account does not exist any more, and it could not be read who has the username now"}, metav1.NewTime(e.clock()))
		}
		return reconciler.ExternalObservation{}, err
	}
	disabled := state.Disabled
	// Only the sessions could not be read: the pass goes on (grants are searched and deleted as usual, the recorded sign-out stays as it
	// is), GrantsRemoved cannot be True, and the pass ends with the error, so that it is repeated with a back-off.
	sessionsUnread := wantSessions && state.SessionsErr != nil
	e.sessErr, e.outErr = nil, nil
	if sessionsUnread {
		e.log.Info("Cannot read the open sessions of the account", "username", cr.Spec.Username, "error", state.SessionsErr.Error())
		e.sessErr = &sessionsUnreadError{err: errortext.With(state.SessionsErr, "the open sessions of the account could not be read at the identity provider")}
	}
	if wantSessions && disabled && !sessionsUnread && state.Sessions > 0 {
		cr.Status.SessionsLoggedOutAt = nil
	}

	if !disabled && cr.Spec.IdentityProvider != nil {
		// An account that can sign in again has sessions that were never ended: the sign-out is made anew once it is disabled.
		cr.Status.SessionsLoggedOutAt = nil
	}

	// When the deactivation took effect: written once, at the first pass that sees the state, or the time the account was disabled when
	// an earlier release recorded it. Not removed by a change of reason; GrantsRemoved does not wait for it either.
	if cr.Status.DeactivatedAt == nil {
		at := metav1.NewTime(e.clock())
		if cr.Status.AccountDisabledAt != nil {
			at = *cr.Status.AccountDisabledAt
		}
		cr.Status.DeactivatedAt = &at
	}
	if e.providerGroupsOn() {
		e.classifyRemoval(cr, storedDeactivatedAt, storedPhase)
		e.removal = &removalMark{begun: cr.Status.GroupRemovalBegun, list: cr.Status.RemovedGroups.DeepCopy()}
	} else {
		cr.Status.GroupRemovalBegun = nil // removals go on without a list: none is made when the step is switched on
		e.warned.drop(pendingKey(cr))
	}
	e.setAccessEndsBy(cr, disabled)
	e.setGrantsRemovedNotBefore(cr, disabled)

	names, known := settledNames(cr, e.clock())
	if known && e.inWindow(cr) {
		known = false // a sign-in that was in progress may still finish: no answer from inside the window is settled
	}
	if end, ok := windowEnd(cr); known && ok && e.endOn() && cr.Status.PlatformUsernamesDeterminedAt != nil && cr.Status.PlatformUsernamesDeterminedAt.Time.Before(end) {
		known = false // the names were settled inside the window: asked once more after it
	}
	if n := e.newcomer; n != nil && !n.renamed && !e.leftAsItIs(cr, n.acc) {
		known = false // the settled names do not say anything of the account that has the username now
	}
	if known && !disabled {
		known = false // the account is enabled again
	}
	names.others = e.othersNames(cr)
	if n := e.newcomer; known && n != nil && n.renamed {
		theirs := namesGivenUp(cr)
		names.search, names.identity = without(names.search, theirs), without(names.identity, theirs)
	}
	if !known {
		names = e.platformNames(ctx, cr)
		setNames(cr, names, metav1.NewTime(e.clock()))
	}
	found, err := e.listGrantsOfPerson(ctx, cr, names)
	if err != nil {
		return reconciler.ExternalObservation{}, err
	}
	if known && found.count() > 0 {
		// Something is there again: whose it is, is asked anew before it is deleted (see Update).
		names = e.platformNames(ctx, cr)
		setNames(cr, names, metav1.NewTime(e.clock()))
		if found, err = e.listGrantsOfPerson(ctx, cr, names); err != nil {
			return reconciler.ExternalObservation{}, err
		}
	}
	if len(names.suspects) > 0 {
		// Named, not touched.
		other, err := e.listGrants(ctx, cr, names.suspects)
		if err != nil {
			return reconciler.ExternalObservation{}, err
		}
		if n := other.count(); n > 0 {
			said := fmt.Sprintf("%d grant(s) carry the username %s, %s, so they are left for an administrator to decide%s", n, quoted(names.suspects), names.why, notDone)
			if names.ok {
				names.ok, names.reason, names.message = false, userlifecyclev1alpha1.ReasonOwnerUnknown, said
			} else {
				names.message += "; " + said
			}
			setNames(cr, names, metav1.NewTime(e.clock()))
		}
	}
	e.notFound = cr.Status.AccountNotFound.DeepCopy()
	scope := setGrantsChecked(cr, found, e.searchEverywhere())
	e.groups = nil
	if e.providerGroupsOn() {
		e.groups = e.observeProviderGroups(ctx, cr, names)
	} else {
		clearProviderGroups(cr)
	}
	groupsDone := e.groups == nil || !e.groups.holds
	blocked := names.changed || !e.blockDue(cr)
	markMissing := false
	if e.endOn() {
		var err error
		if markMissing, err = e.observeEnd(ctx, cr, names, found, disabled, sessionsUnread); err != nil {
			return reconciler.ExternalObservation{}, err
		}
	}

	if e.gone {
		if ends, err := e.recordFoundGone(ctx, cr, names); err != nil {
			return reconciler.ExternalObservation{}, err
		} else if ends {
			return reconciler.ExternalObservation{ResourceExists: true, ResourceUpToDate: true}, nil
		}
	} else if e.deletionOn() {
		if due := e.observeDeletion(ctx, cr, names, disabled); due {
			e.deleteDue = true
			return reconciler.ExternalObservation{ResourceExists: true, ResourceUpToDate: false, Diff: "the account is to be deleted"}, nil
		}
	}

	// A sign-out keeps the consent the user gave each client (an agent): looked
	// for on every pass, so one that comes back is revoked too.
	clients, err := e.account(cr).ClientGrants(ctx, cr.Spec.Username)
	if err != nil {
		return reconciler.ExternalObservation{}, errortext.With(err, "cannot list client grants at identity provider")
	}

	// Make the layer-1 identity provider step explicit: with no
	// identityProvider hook the NopGateway reports the account disabled, so
	// SessionsRevoked stays true (backward compatible) but the distinct
	// `Skipped` outcome surfaces that NO session was revoked by this
	// controller (revocation happens out-of-band). With a hook, sessions are
	// Revoked only once the logout itself is recorded as done
	// (status.sessionsLoggedOutAt): a disabled account says nothing about
	// sessions still open, e.g. when the logout failed after the disable.
	revocation := userlifecyclev1alpha1.SessionsRevocationSkipped
	sessionsDone := disabled
	if cr.Spec.IdentityProvider != nil {
		revocation = userlifecyclev1alpha1.SessionsRevocationPending
		sessionsDone = disabled && cr.Status.SessionsLoggedOutAt != nil && len(clients) == 0
		if sessionsDone {
			revocation = userlifecyclev1alpha1.SessionsRevocationRevoked
		}
	}

	remaining := found.count()
	waiting := found.waiting()
	cr.Status.RemainingGrants = ptr.To(remaining)
	cr.Status.PendingDependentDeletions = ptr.To(len(waiting))
	cr.Status.SkippedForeignMatches = ptr.To(len(found.skipped))
	e.warnStuck(cr, found)
	for _, s := range found.skipped {
		if e.warned.first("foreign/" + s.uid) {
			e.rec.Event(cr, plumbingevent.Warning(reasonForeignMatch, actionRevokeGrant,
				fmt.Errorf("%s carries the label value %s of user %q (hashed form) but its %s annotation is %s: not deleted",
					s, userlifecyclev1alpha1.UserLabel, cr.Spec.Username, userlifecyclev1alpha1.UsernameAnnotation, annotationText(s.annotation))))
		}
	}
	if found.labelUnsafe && e.warned.first("label/"+string(cr.UID)+"/"+cr.Name) {
		e.rec.Event(cr, plumbingevent.Warning(reasonUsernameNotLabel, actionRevokeGrant, errors.New(labelUnsafeMessage(cr.Spec.Username))))
	}
	cr.Status.RemainingClientGrants = ptr.To(len(clients))
	cr.Status.SessionsRevoked = ptr.To(sessionsDone)
	cr.Status.SessionsRevocation = revocation

	if sessionsUnread && remaining == 0 && sessionsDone && names.ok && !markMissing && groupsDone && blocked {
		// Nothing changes in the status; Update runs so that the failure is returned and the pass is repeated.
		return reconciler.ExternalObservation{ResourceExists: true, ResourceUpToDate: false, Diff: "the open sessions of the account could not be read"}, nil
	}
	if remaining == 0 && sessionsDone && names.ok && !markMissing && groupsDone && blocked {
		cr.Status.Phase = userlifecyclev1alpha1.PhaseDeprovisioned
		if cr.Status.DeprovisionedAt == nil {
			now := metav1.NewTime(e.clock())
			cr.Status.DeprovisionedAt = &now
		}
		msg := "user fully de-provisioned"
		if scope.note != "" {
			// Said only as far as it was looked: the account is disabled and (with the hook) the sessions are revoked;
			// the RoleBindings that were not looked for are named.
			msg = "account disabled and sessions revoked"
		}
		if revocation == userlifecyclev1alpha1.SessionsRevocationSkipped {
			if scope.note != "" {
				msg = "account disabled"
			}
			msg += " (session revocation skipped: no identityProvider hook configured)"
		}
		if scope.note != "" {
			msg += "; " + scope.note
		}
		ready := commonv1.Available()
		if found.labelUnsafe {
			ready.Reason = ConditionReasonUsernameNotLabelSafe
			msg += "; " + labelUnsafeMessage(cr.Spec.Username)
		}
		msg += skippedText(found.skipped)
		if e.groups != nil && e.groups.note != "" {
			msg += "; " + e.groups.note
		}
		cr.SetConditions(ready.WithMessage(msg))
		if e.removedDue(cr, names) {
			return reconciler.ExternalObservation{ResourceExists: true, ResourceUpToDate: false, Diff: "the groups of the person are to be noted"}, nil
		}
		if len(e.blockedToRepeat(cr)) > 0 {
			return reconciler.ExternalObservation{ResourceExists: true, ResourceUpToDate: false, Diff: "the blocked usernames of the person are to be asked for again"}, nil
		}
		e.excluded.Add(ctx, auditing.ActionReconcile, auditing.ReasonUnchanged, 1)
		return reconciler.ExternalObservation{
			ResourceExists:   true,
			ResourceUpToDate: true,
		}, nil
	}

	cr.Status.Phase = userlifecyclev1alpha1.PhaseDeprovisioning
	msg := fmt.Sprintf("de-provisioning in progress: %d grant(s) left, %d client grant(s) left, session revocation: %s", remaining, len(clients), revocation)
	ready := commonv1.Unavailable()
	if len(waiting) > 0 {
		ready.Reason = ConditionReasonWaitingForDependents
		msg += fmt.Sprintf("; waiting for the objects owned by %s to be deleted (foreground deletion)", strings.Join(waiting, ", "))
	}
	if found.labelUnsafe {
		ready.Reason = ConditionReasonUsernameNotLabelSafe
		msg += "; " + labelUnsafeMessage(cr.Spec.Username)
	}
	if !names.ok {
		ready.Reason = names.reason
		msg += "; " + names.message
	}
	if markMissing {
		msg += "; a namespace of the person is not marked yet (access mark)"
	}
	if !groupsDone {
		msg += "; provider groups: " + e.groups.message
	}
	if !blocked {
		msg += "; " + notBlockedText(cr)
	}
	if len(found.owned) > 0 {
		msg += fmt.Sprintf("; GroupMembership(s) %s belong to something else and are waited for", refsTextNames(found.owned))
	}
	msg += skippedText(found.skipped)
	cr.SetConditions(ready.WithMessage(msg))
	return reconciler.ExternalObservation{
		ResourceExists:   true,
		ResourceUpToDate: false,
		Diff: fmt.Sprintf("remaining grants: %d (rolebindings: %d, clusterrolebindings: %d, identities: %d, waiting on dependents: %d), client grants: %d, session revocation: %s",
			remaining, len(found.roleBindings), len(found.clusterRoleBindings), len(found.identities), len(waiting), len(clients), revocation),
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
func (e *external) update(ctx context.Context, mg resource.Managed) error {
	cr, ok := mg.(*userlifecyclev1alpha1.UserLifecycle)
	if !ok {
		return errNotUserLifecycle
	}
	if e.retireDue {
		return e.retire(ctx, cr)
	}
	e.restoreMark(cr)
	if cr.Spec.State != userlifecyclev1alpha1.StateDeactivated {
		return e.reactivate(ctx, cr)
	}

	// Reconcile span: makes SpanContextFromContext(ctx) valid so the Logs SDK
	// stamps TraceId/SpanId onto every AuditEvent below (D19a join key).
	if e.deleteDue {
		err := e.deleteAccount(ctx, cr)
		if apierrors.IsConflict(err) || isStale(err) {
			return err
		}
		return both(err, e.blockAgain(ctx, cr, e.blockedToRepeat(cr))) // none once the account is deleted
	}
	ctx, end := e.span(ctx, "userlifecycle.deprovision")
	defer end()

	username := cr.Spec.Username

	// Another account has the username, and the one this deactivation was about is gone: it is about the new one from here on.
	taken, err := e.takeNewcomer(ctx, cr)
	if err != nil {
		return err
	}
	if !taken && deletionFinished(cr) {
		return nil // what was found does not hold any more: nothing is written for a deleted account
	}

	// Whose account the username is, is looked up again before anything is written: the last observation may be a poll old.
	names := e.platformNames(withoutLimit(ctx), cr)
	noteNames(cr, names) // stored with the first mark or deletion of this pass
	if names.err != nil {
		return errortext.With(names.err, "cannot query identity provider")
	}
	// Every call below finds the account by the noted id: the one this deactivation is about, renamed or not, and never another one (and
	// none where there was none).
	gw := e.account(cr)

	// 1. Identity provider hook points: disable the account, then fire the
	// OIDC back-channel logout so every active session dies at once. Each
	// write the gateway sends is one record, a failed one included; a call
	// that finds its effect already there sends nothing and is counted.
	disabled, err := gw.IsDisabled(ctx, username)
	if err != nil {
		return errortext.With(err, "cannot query identity provider")
	}
	if !disabled {
		w, err := gw.Disable(ctx, username)
		if err != nil {
			e.emitIdP(ctx, cr, auditActionDeactivateUser, "put", w, err)
			// The block does not wait for it; the sign-out and the deletions do.
			blockErr := e.keepBlocked(ctx, cr, names)
			if isStale(blockErr) {
				return blockErr
			}
			return both(errortext.With(err, "cannot disable user at identity provider"), blockErr)
		}
		// Until now the person could sign in for the first time and get a name: what authn said before is not used any more.
		e.answers.forget(cr.UID)
		if w.Sent() {
			// Recorded (persisted with the status after this Update) so that a
			// return to Active enables exactly what this lifecycle disabled.
			cr.Status.AccountDisabledAt = ptr.To(metav1.NewTime(e.clock()))
			// The account was enabled until now, so there may be sessions from after an earlier logout.
			cr.Status.SessionsLoggedOutAt = nil
			e.rec.Event(cr, plumbingevent.Normal(reasonUserDisabled, actionDeactivateUser,
				fmt.Sprintf("disabled user %q at the identity provider", username)))
			e.emitIdP(ctx, cr, auditActionDeactivateUser, "put", w, nil)
		} else {
			e.excluded.Add(ctx, auditActionDeactivateUser, auditing.ReasonAlreadyApplied, 1)
		}
		if w.Sent() {
			// That this lifecycle disabled the account is a fact the status must keep, whatever happens to the rest of the pass.
			if err := e.commitDisabled(ctx, cr); err != nil {
				return err
			}
		}
	}

	// The person's usernames at authn, once the account is disabled. What fails here is returned at the end of the pass: an authn that
	// does not answer holds back neither the sign-out nor the deletion of a grant, only GrantsRemoved.
	var blockErr error
	if e.blockOn() {
		if blockErr = e.keepBlocked(ctx, cr, names); isStale(blockErr) {
			return blockErr
		}
	}

	// The back-channel logout, until it is recorded as done: whether or not
	// the account was disabled by this pass, so a logout that failed after
	// the disable is retried. Recorded done (status.sessionsLoggedOutAt, which
	// the runtime writes after Update) only once the call succeeded, or on a
	// definitive "no such account": the username lookup succeeded and found
	// nobody, so there is no session (counted already_applied, no record). A
	// lookup that fails (an error, a timeout, a non-2xx) is an error: recorded
	// as the failure it is, the logout stays pending and is retried. Only with
	// a hook: the NopGateway logs nobody out.
	if cr.Spec.IdentityProvider != nil && cr.Status.SessionsLoggedOutAt == nil {
		if err := e.signOutDue(ctx, cr); err != nil {
			return err
		}
		w, err := gw.Logout(ctx, username)
		if err != nil {
			e.emitIdP(ctx, cr, auditActionLogout, "post", w, err)
			return errortext.With(err, "cannot fire back-channel logout")
		}
		if w.Sent() {
			e.rec.Event(cr, plumbingevent.Normal(reasonBackChannelLogoutFired, actionDeactivateUser,
				fmt.Sprintf("revoked all sessions of user %q (back-channel logout)", username)))
			e.emitIdP(ctx, cr, auditActionLogout, "post", w, nil)
		} else {
			e.excluded.Add(ctx, auditActionLogout, auditing.ReasonAlreadyApplied, 1)
		}
		cr.Status.SessionsLoggedOutAt = ptr.To(metav1.NewTime(e.clock()))
		if w.Sent() {
			if err := e.commitSignedOut(ctx, cr); err != nil {
				return err
			}
		}
	}

	// The clients that still hold the user's consent or an offline session
	// (agents, IDEs). The logout above makes older tokens stale, but keeps the
	// consent (enabled again, the user would not be asked), and a token issued
	// in the second of the logout. Each revocation is one record, a failed one
	// included; one already gone (404) is counted.
	clients, err := gw.ClientGrants(ctx, username)
	if err != nil {
		return errortext.With(err, "cannot list client grants at identity provider")
	}
	for _, clientID := range clients {
		w, err := gw.RevokeClientGrant(ctx, username, clientID)
		if err != nil {
			e.emitIdPOnce(ctx, cr, auditActionRevokeClient, "delete", clientID, w, err)
			return errortext.With(err, "cannot revoke client grant")
		}
		if !w.Sent() || w.Status == http.StatusNotFound {
			e.forgetFailure(cr, auditActionRevokeClient, clientID)
			e.excluded.Add(ctx, auditActionRevokeClient, auditing.ReasonAlreadyApplied, 1)
			continue
		}
		e.log.Info("Revoked client grant", "clientId", clientID)
		e.rec.Event(cr, plumbingevent.Normal(reasonClientGrantRevoked, actionRevokeGrant,
			fmt.Sprintf("revoked client %q for user %q (consent and offline sessions)", clientID, username)))
		e.emitIdPOnce(ctx, cr, auditActionRevokeClient, "delete", clientID, w, nil)
	}

	if names.changed {
		return nil // the username is another account's now, so the grants under it may be too
	}

	// 2. Mark the person's namespaces, before anything is deleted: the policies that make bindings leave a marked namespace alone.
	// A mark that cannot be set does not stop the deletions: a leaver must not keep access for that reason. GrantsRemoved says
	// MarkMissing, with the answer, and the next pass tries again.
	var owned []corev1.Namespace
	marked := 0
	markFailed := false
	if e.markOn() {
		var err error
		if names, owned, marked, err = e.markNamespaces(ctx, cr, names); names.changed {
			return nil // as above
		}
		if err != nil {
			var stale *staleObjectError
			if errors.As(err, &stale) {
				return err // the object is not the stored one any more: nothing is done in this pass, as at the first deletion
			}
			setGrantsRemoved(cr, verdict{status: metav1.ConditionFalse, reason: userlifecyclev1alpha1.ReasonMarkMissing, message: actionable.Text(err)}, metav1.NewTime(e.clock()))
			markFailed = true
		}
		if marked > 0 {
			e.deletions.note(cr.UID, e.clock()) // the policies may answer the mark: the second look waits for them
		}
	}

	// 3. Revoke every grant still bound to the user. Each delete is one
	// record, a failed one included; one that finds the object already gone
	// changed nothing and is counted.
	found, err := e.listGrantsOfPerson(ctx, cr, names)
	if err != nil {
		return err
	}
	found, _ = e.splitShared(found, names.search) // a binding that names others too is left for an administrator
	if found.toDelete() > 0 {
		// Something is about to be deleted: authn is asked again whose the names are, however recent its last answer is.
		e.answers.forget(cr.UID)
		if names = e.platformNames(withoutLimit(ctx), cr); names.changed {
			return nil
		}
		noteNames(cr, names)
		if found, err = e.listGrantsOfPerson(ctx, cr, names); err != nil {
			return err
		}
		found, _ = e.splitShared(found, names.search)
	}

	// The time of the deletion is committed before the first one is sent: a pass that dies in between only makes the second look wait.
	// When every grant to delete was refused the last time, nothing is written before the try (a refusal that repeats changes nothing);
	// the time is then committed right after the first deletion that works, before the next one is sent.
	// Whatever happens next (a write that fails after a deletion that worked, an answer that is lost for one that was carried out), the
	// second look counts from this try: in memory only, no write. While a grant is there the verdict is False anyway.
	if found.toDelete() > 0 {
		e.deletions.note(cr.UID, e.clock())
	}
	committed := false
	commit := func() error {
		if committed || !e.endOn() {
			return nil
		}
		if err := e.commitLastDeletion(ctx, cr); err != nil {
			return err
		}
		committed = true
		return nil
	}
	if found.toDelete() > 0 && !e.onlyRefused(cr, found) {
		if err := commit(); err != nil {
			return err
		}
	}

	// Bindings are deleted with foreground propagation: a binding stays, with a
	// deletionTimestamp and the foregroundDeletion finalizer, until the objects
	// that name it as owner (blockOwnerDeletion: true) are gone, so it is still
	// listed and counted, and the user is not Deprovisioned meanwhile. One that
	// already has a deletionTimestamp is in progress: not deleted again.
	// Every grant is tried, whatever happened to the ones before it: the errors are collected and the pass ends with them.
	revoked := 0
	var errs []error
	foreground := client.PropagationPolicy(metav1.DeletePropagationForeground)

	for i := range found.roleBindings {
		rb := &found.roleBindings[i]
		if rb.DeletionTimestamp != nil {
			continue
		}
		ref := objectRef{group: rbacv1.GroupName, version: "v1", resource: "rolebindings", kind: "RoleBinding",
			namespace: rb.Namespace, name: rb.Name, uid: string(rb.UID), resourceVersion: rb.ResourceVersion}
		ref = bindingGrant(ref, rb.RoleRef, rb.Subjects)
		err := e.kube.Delete(ctx, rb, foreground, asSeen(rb))
		if apierrors.IsNotFound(err) {
			e.forgetFailure(cr, auditActionRevokeBinding, objectKey(ref))
			e.excluded.Add(ctx, auditActionRevokeBinding, auditing.ReasonAlreadyApplied, 1)
			continue
		}
		e.emitDelete(ctx, cr, auditActionRevokeBinding, ref, err)
		if err != nil {
			errs = append(errs, e.notDeleted(cr, "RoleBinding", rb.Namespace, rb.Name, string(rb.UID), err))
			continue
		}
		revoked++
		if err := commit(); err != nil {
			return err
		}
		e.log.Info("Revoked grant", "kind", "RoleBinding", "namespace", rb.Namespace, "name", rb.Name)
		e.rec.Event(cr, plumbingevent.Normal(reasonGrantRevoked, actionRevokeGrant,
			fmt.Sprintf("deleted RoleBinding %s/%s bound to user %q", rb.Namespace, rb.Name, username)))
	}

	for i := range found.clusterRoleBindings {
		crb := &found.clusterRoleBindings[i]
		if crb.DeletionTimestamp != nil {
			continue
		}
		ref := objectRef{group: rbacv1.GroupName, version: "v1", resource: "clusterrolebindings", kind: "ClusterRoleBinding",
			name: crb.Name, uid: string(crb.UID), resourceVersion: crb.ResourceVersion}
		ref = bindingGrant(ref, crb.RoleRef, crb.Subjects)
		err := e.kube.Delete(ctx, crb, foreground, asSeen(crb))
		if apierrors.IsNotFound(err) {
			e.forgetFailure(cr, auditActionRevokeBinding, objectKey(ref))
			e.excluded.Add(ctx, auditActionRevokeBinding, auditing.ReasonAlreadyApplied, 1)
			continue
		}
		e.emitDelete(ctx, cr, auditActionRevokeBinding, ref, err)
		if err != nil {
			errs = append(errs, e.notDeleted(cr, "ClusterRoleBinding", "", crb.Name, string(crb.UID), err))
			continue
		}
		revoked++
		if err := commit(); err != nil {
			return err
		}
		e.log.Info("Revoked grant", "kind", "ClusterRoleBinding", "name", crb.Name)
		e.rec.Event(cr, plumbingevent.Normal(reasonGrantRevoked, actionRevokeGrant,
			fmt.Sprintf("deleted ClusterRoleBinding %s bound to user %q", crb.Name, username)))
	}

	// The person's groups are noted and stored before anything that takes them out of one; while that cannot be done, and for a
	// limited time, the membership objects and the groups are left. Nothing above, and no other identity, waits for it.
	// When the object changed since it was read, they are left too, and the pass ends as a conflict.
	held, err := e.noteRemovedGroups(ctx, cr, names)
	if err != nil {
		errs = append(errs, err)
	}

	for _, item := range found.identities {
		if item.terminating || (held && e.membershipObject(item)) {
			continue // in progress: not deleted again; or held until the list of the groups is stored
		}
		ri := e.dyn.Resource(item.gvr)
		seen := metav1.DeleteOptions{Preconditions: &metav1.Preconditions{UID: ptr.To(types.UID(item.uid)), ResourceVersion: ptr.To(item.resourceVersion)}}
		var err error
		if item.namespace != "" {
			err = ri.Namespace(item.namespace).Delete(ctx, item.name, seen)
		} else {
			err = ri.Delete(ctx, item.name, seen)
		}
		ref := objectRef{group: item.gvr.Group, version: item.gvr.Version, resource: item.gvr.Resource, kind: item.kind,
			namespace: item.namespace, name: item.name, uid: item.uid, resourceVersion: item.resourceVersion}
		if apierrors.IsNotFound(err) {
			e.forgetFailure(cr, auditActionRevokeIdentity, objectKey(ref))
			e.excluded.Add(ctx, auditActionRevokeIdentity, auditing.ReasonAlreadyApplied, 1)
			continue
		}
		e.emitDelete(ctx, cr, auditActionRevokeIdentity, ref, err)
		if err != nil {
			errs = append(errs, e.notDeleted(cr, item.kind, item.namespace, item.name, item.uid, err))
			continue
		}
		revoked++
		if err := commit(); err != nil {
			return err
		}
		e.log.Info("De-provisioned identity", "gvr", item.gvr.String(), "namespace", item.namespace, "name", item.name)
		e.rec.Event(cr, plumbingevent.Normal(reasonIdentityDeprovisioned, actionRevokeGrant,
			fmt.Sprintf("deleted identity resource %s %s/%s of user %q; the owning adapter de-provisions the native identity",
				item.gvr.Resource, item.namespace, item.name, username)))
	}

	if revoked > 0 {
		e.rec.Event(cr, plumbingevent.Normal(reasonUserDeprovisioned, actionDeactivateUser,
			fmt.Sprintf("revoked %d grant(s) of user %q", revoked, username)))
		e.deletions.note(cr.UID, e.clock())
	}

	// Only with a setting on, and only over a verdict that is about the work itself: a reason about the names, or about the settings, that
	// Observe wrote is not hidden by what this pass did.
	if e.endOn() && !markFailed && (marked > 0 || revoked > 0 || len(errs) > 0) && workReason(cr) {
		text := fmt.Sprintf("marked %d namespace(s) and deleted %d grant(s); the search is repeated at least %s after the last change", marked, revoked, e.secondLook())
		if e.cameBack {
			text = joinSentences(text, "they had come back since the last deletion: something makes them again")
		}
		if len(errs) > 0 {
			text = joinSentences(text, "not deleted: "+collect(errs).Error())
		}
		setGrantsRemoved(cr, verdict{status: metav1.ConditionFalse, reason: userlifecyclev1alpha1.ReasonWorking, message: joinSentences(text, e.endNotes)}, metav1.NewTime(e.clock()))
	}
	// 4. (after the condition above, so that a trigger that fails does not hide what the pass did) A binding that was there again after an earlier deletion: the policies that make it are told to look at the namespace again.
	if e.cameBack && e.markOn() && revoked > 0 {
		if err := e.retrigger(ctx, owned); err != nil {
			errs = append(errs, err)
		}
	}
	// 5. The person's groups at the identity provider. Last, and also when a deletion above failed: nothing it does or fails to do
	// holds back the sign-out or the deletion of a grant, which have run.
	switch {
	case held:
		e.setProviderGroups(cr, leaveView{unread: errors.New(heldText)}, groupsVerdict{status: metav1.ConditionFalse,
			reason: userlifecyclev1alpha1.ReasonWorking, message: heldText, holds: true})
	case e.providerGroupsOn():
		if err := e.leaveProviderGroups(ctx, cr, names); err != nil {
			errs = append(errs, err)
		}
	}
	if blockErr != nil {
		errs = append(errs, blockErr)
	}
	if e.sessErr != nil {
		errs = append(errs, e.sessErr) // the pass did its work; it is repeated with a back-off
	}
	if e.outErr != nil {
		errs = append(errs, e.outErr) // the same
	}
	return collect(errs)
}

// notDeleted notes that the deletion of a grant failed (it is not a come back when it is still there), gives the failure its own log line
// with the full answer, and returns the error for the pass. The error says the kind, the name and the API's reason only: the text of
// the server stays in the log, so that a refusal that repeats says the same every time.
func (e *external) notDeleted(cr *userlifecyclev1alpha1.UserLifecycle, kind, namespace, name, uid string, err error) error {
	e.back.refuse(cr.UID, uid)
	e.log.Info("Cannot delete grant", "kind", kind, "namespace", namespace, "name", name, "error", err.Error())
	what := name
	if namespace != "" {
		what = namespace + "/" + name
	}
	return &grantNotDeleted{what: fmt.Sprintf("cannot delete %s %s", kind, what), err: err, public: errortext.With(err, "cannot delete a grant of the person")}
}

// grantNotDeleted is the refusal of the deletion of one grant (or of the write of one namespace's mark). In the condition of the object it says the kind and the name and the API's
// reason; to the runtime it is the public text (fixed words, the code and the reason), which has no name in it. The answer of the server
// is wrapped, not printed.
type grantNotDeleted struct {
	what   string
	err    error
	public error
}

func (g *grantNotDeleted) Error() string {
	reason := string(apierrors.ReasonForError(g.err))
	if reason == "" {
		reason = "failed"
	}
	return g.what + ": " + reason
}

func (g *grantNotDeleted) Unwrap() error { return g.public }

// onlyRefused says whether every grant that is to be deleted is one whose deletion was refused at an earlier pass.
func (e *external) onlyRefused(cr *userlifecyclev1alpha1.UserLifecycle, g grants) bool {
	n := 0
	for i := range g.roleBindings {
		if g.roleBindings[i].DeletionTimestamp != nil {
			continue
		}
		if n++; !e.back.wasRefused(cr.UID, string(g.roleBindings[i].UID)) {
			return false
		}
	}
	for i := range g.clusterRoleBindings {
		if g.clusterRoleBindings[i].DeletionTimestamp != nil {
			continue
		}
		if n++; !e.back.wasRefused(cr.UID, string(g.clusterRoleBindings[i].UID)) {
			return false
		}
	}
	for _, item := range g.identities {
		if item.terminating {
			continue
		}
		if n++; !e.back.wasRefused(cr.UID, item.uid) {
			return false
		}
	}
	return n > 0
}

// reactivate enables the account this UserLifecycle disabled (status.accountDisabledAt),
// once, when the user is Active again. An account the lifecycle did not disable is never
// touched. What deactivation deleted (grants, memberships, identity resources, client
// consents) is NOT restored: that comes back from whoever owns it.
//
// The audit record is emitted as every other one is (fire and forget): the enable is an
// un-revocation and is never held back by the audit sink.
func (e *external) reactivate(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle) error {
	if e.markOn() {
		// Taken away before the account is enabled: a person who can sign in again has no namespace that is still marked. The names
		// that find the namespaces stay in the status until the mark is off.
		ctx, end := e.span(ctx, "userlifecycle.unmark")
		defer end()
		nss, err := e.markedOnActive(ctx, cr)
		if err == nil {
			err = e.removeMarks(ctx, cr, nss)
		}
		if err != nil {
			return err
		}
		cr.Status.Phase = userlifecyclev1alpha1.PhaseActive
		clearNames(cr)
	}
	// The usernames at authn, before the account: when it can sign in again, the platform takes it. A block that cannot be lifted does
	// not keep the account disabled, and an account that cannot be enabled does not bring the block back: each is tried again alone.
	unblockErr := e.unblockUsernames(ctx, cr)
	if isStale(unblockErr) {
		return unblockErr
	}
	if cr.Status.AccountDisabledAt == nil {
		return unblockErr
	}
	ctx, end := e.span(ctx, "userlifecycle.reactivate")
	defer end()

	username := cr.Spec.Username
	w, err := e.account(cr).Enable(ctx, username)
	switch {
	case errors.Is(err, idp.ErrUserNotFound):
		// Nothing to enable: said once, and the record is dropped (no retry loop).
		e.rec.Event(cr, plumbingevent.Warning(reasonUserEnableNotFound, actionReactivateUser,
			fmt.Errorf("user %q is back to Active but the identity provider does not have the account any more: nothing to enable", username)))
		cr.SetConditions(commonv1.Condition{Type: userlifecyclev1alpha1.TypeAccountEnabled, Status: metav1.ConditionFalse,
			LastTransitionTime: metav1.Now(), Reason: userlifecyclev1alpha1.ReasonAccountNotFound,
			Message: "the identity provider does not have this user's account any more: nothing to enable"})
		cr.Status.AccountDisabledAt, cr.Status.AccountNotFound = nil, nil
		return unblockErr
	case err != nil:
		e.emitIdP(ctx, cr, auditActionReactivateUser, "put", w, err)
		if unblockErr != nil {
			return collect([]error{errortext.With(err, "cannot enable user at identity provider"), unblockErr})
		}
		return errortext.With(err, "cannot enable user at identity provider")
	}
	if w.Sent() {
		e.rec.Event(cr, plumbingevent.Normal(reasonUserEnabled, actionReactivateUser,
			fmt.Sprintf("enabled user %q at the identity provider (it was disabled by this lifecycle); grants, memberships and identity resources are not restored", username)))
		e.emitIdP(ctx, cr, auditActionReactivateUser, "put", w, nil)
	} else {
		// Already enabled (someone did it): changed nothing.
		e.excluded.Add(ctx, auditActionReactivateUser, auditing.ReasonAlreadyApplied, 1)
	}
	cr.SetConditions(commonv1.Condition{Type: userlifecyclev1alpha1.TypeAccountEnabled, Status: metav1.ConditionTrue,
		LastTransitionTime: metav1.Now(), Reason: userlifecyclev1alpha1.ReasonAccountEnabled,
		Message: "the account this lifecycle disabled is enabled again"})
	e.noteUnblocked(cr)
	cr.Status.AccountDisabledAt = nil
	return unblockErr
}

const noAccountOfUsername = "the identity provider has no account of this username"

// sayAccountDisabled says of a UserLifecycle that is Active from its start that its account is disabled, or gone: nothing enables
// it. The account is read at the first pass, and after that only while the status says it is not enabled or could not be read.
func (e *external) sayAccountDisabled(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle, first bool) {
	was := cr.Status.GetCondition(userlifecyclev1alpha1.TypeAccountEnabled)
	// UserNotFound is also what a return to Active says, once: only this look's own is read again.
	said := was.Reason == userlifecyclev1alpha1.ReasonAccountDisabled || was.Reason == userlifecyclev1alpha1.ReasonAccountNotRead ||
		(was.Reason == userlifecyclev1alpha1.ReasonAccountNotFound && was.Message == noAccountOfUsername)
	if !first && !said {
		return
	}
	set := func(status metav1.ConditionStatus, reason commonv1.ConditionReason, msg string) {
		cr.SetConditions(commonv1.Condition{Type: userlifecyclev1alpha1.TypeAccountEnabled, Status: status, LastTransitionTime: metav1.Now(), Reason: reason, Message: msg})
	}
	state, err := e.gw.AccountState(ctx, cr.Spec.Username, false)
	var acc idp.Account
	if err == nil && state.Disabled {
		acc, err = e.gw.Account(ctx, cr.Spec.Username)
	}
	switch {
	case errors.Is(err, idp.ErrNoAccounts):
	case err != nil:
		e.log.Info("Cannot read the account of an Active user; it is read again", "username", cr.Spec.Username, "error", err.Error())
		set(metav1.ConditionUnknown, userlifecyclev1alpha1.ReasonAccountNotRead, "the account could not be read at the identity provider, so it is not known whether it is enabled")
	case !state.Disabled:
		cr.Status.Conditions = slices.DeleteFunc(cr.Status.Conditions, func(c commonv1.Condition) bool { return c.Type == userlifecyclev1alpha1.TypeAccountEnabled })
	case !acc.Found:
		set(metav1.ConditionFalse, userlifecyclev1alpha1.ReasonAccountNotFound, noAccountOfUsername)
	default:
		set(metav1.ConditionFalse, userlifecyclev1alpha1.ReasonAccountDisabled, "the account is disabled at the identity provider: this UserLifecycle did not disable it and does not enable it")
		if b := cr.Status.UsernameBlock; b == nil || b.Reason != userlifecyclev1alpha1.ReasonUsernameRetired { // Ready says that already
			cr.SetConditions(commonv1.Available().WithMessage("user is active here; the account is disabled at the identity provider"))
		}
	}
}

// Delete has nothing to do: the grants belong to the user, not to this CR,
// and Observe reports a deleting UserLifecycle as gone, so the runtime does
// not call Delete. No write, so no audit record.
func (e *external) Delete(ctx context.Context, mg resource.Managed) error {
	if _, ok := mg.(*userlifecyclev1alpha1.UserLifecycle); !ok {
		return errNotUserLifecycle
	}
	return nil
}

// asSeen deletes the object only as it was when it was found to be this person's: one that was changed or made again since then may be
// somebody else's. The API server answers a conflict, and the next pass looks again.
func asSeen(o client.Object) client.Preconditions {
	return client.Preconditions{UID: ptr.To(o.GetUID()), ResourceVersion: ptr.To(o.GetResourceVersion())}
}

// listGrants finds the grants under each of the names, each object once.
func (e *external) listGrants(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle, names []string) (grants, error) {
	all, err := e.listGrantsByName(ctx, cr, names)
	if err != nil {
		return grants{}, err
	}
	if err := e.membershipsByID(ctx, cr, &all, names); err != nil {
		return grants{}, err
	}
	return all, nil
}

// listGrantsByName: the grants found under each of the names, without the memberships found by the id of the account.
func (e *external) listGrantsByName(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle, names []string) (grants, error) {
	var all grants
	for _, name := range names {
		g, err := e.listGrantsOf(ctx, cr, name)
		if err != nil {
			return grants{}, err
		}
		all.merge(g)
	}
	return all, nil
}

// listGrantsOfPerson finds the grants of a person: bindings and identity resources under the names that are theirs on the platform, and,
// under the names that are theirs only at the identity provider, the identity resources alone.
func (e *external) listGrantsOfPerson(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle, n personNames) (grants, error) {
	all, err := e.listGrantsByName(ctx, cr, n.search)
	if err != nil {
		return grants{}, err
	}
	for _, name := range n.identity {
		if slices.Contains(n.search, name) {
			continue
		}
		g, err := e.listGrantsOf(ctx, cr, name)
		if err != nil {
			return grants{}, err
		}
		g.roleBindings, g.clusterRoleBindings = nil, nil
		g.skipped = slices.DeleteFunc(g.skipped, func(s skippedMatch) bool { return s.kind == "RoleBinding" || s.kind == "ClusterRoleBinding" })
		all.merge(g)
	}
	// Once, after every name: the memberships found by the id of the account are decided over what the names found, and the names
	// only link an object to the person there (this is an identity-resource lookup: both lists count, never for bindings).
	if err := e.membershipsByID(ctx, cr, &all, append(slices.Clone(n.search), n.identity...)); err != nil {
		return grants{}, err
	}
	all.identities = slices.DeleteFunc(all.identities, func(it identityItem) bool {
		if it.owned {
			all.owned = append(all.owned, it.namespace+"/"+it.name)
		}
		return it.owned
	})
	sort.Strings(all.owned)
	return all, nil
}

func (e *external) listGrantsOf(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle, username string) (grants, error) {
	out := grants{}

	// The label selects with a set of values (labelForms): the username when
	// it is a valid label value, and its usernames.Bounded form when that is.
	// An object carrying the hashed form is matched only if its
	// identity.krateo.io/username annotation names this exact username; one
	// that does not is recorded in out.skipped, never deleted. Objects carrying
	// the plain username, or bound by RBAC `User` subject, need no annotation.
	// When neither form is valid, label selection is skipped, and visibly:
	// out.labelUnsafe becomes the UsernameNotLabelSafe condition. What is
	// matched by RBAC `User` subject is still found: ClusterRoleBindings
	// always, RoleBindings within the target namespaces, or, with none,
	// cluster-wide (listed unfiltered and matched client-side). No identity
	// custom resource is found: only the label selects those.
	forms := labelForms(username)
	out.labelUnsafe = len(forms) == 0
	m := userMatcher{username: username, forms: forms}
	var sel labels.Selector
	if !out.labelUnsafe {
		var err error
		if sel, err = userSelector(forms); err != nil {
			return out, errortext.With(err, "cannot build the label selector")
		}
	}

	// RoleBindings. Within explicitly listed target namespaces every binding
	// is listed (a bounded, per-namespace scan) and matched client-side by
	// RBAC `User` subject or by the well-known identity label. With no
	// target namespaces the scan is cluster-wide: instead of transferring
	// every RoleBinding in the cluster on each reconcile, the list is
	// filtered server-side by the `identity.krateo.io/user=<username>`
	// label — the same server-side selection used for identity custom
	// resources below. Subject-only bindings (no label) are therefore
	// matched only within explicit target namespaces.
	if e.searchEverywhere() {
		// Every RoleBinding of the cluster, matched by subject and by label; the target namespaces are inside it.
		all := &rbacv1.RoleBindingList{}
		if err := e.kube.List(ctx, all); err != nil {
			return out, errortext.With(err, "cannot list rolebindings")
		}
		for i := range all.Items {
			rb := &all.Items[i]
			switch m.classify(rb.Subjects, rb.Labels, rb.Annotations) {
			case matchYes:
				out.roleBindings = append(out.roleBindings, *rb)
			case matchForeign:
				out.skipped = append(out.skipped, skippedOf("RoleBinding", rb.Namespace, rb.Name, string(rb.UID), rb.Annotations))
			}
		}
	} else if len(cr.Spec.TargetNamespaces) == 0 {
		all := &rbacv1.RoleBindingList{}
		if out.labelUnsafe {
			if err := e.kube.List(ctx, all); err != nil {
				return out, errortext.With(err, "cannot list rolebindings")
			}
			for i := range all.Items {
				if m.classify(all.Items[i].Subjects, nil, nil) == matchYes {
					out.roleBindings = append(out.roleBindings, all.Items[i])
				}
			}
		} else {
			if err := e.kube.List(ctx, all, client.MatchingLabelsSelector{Selector: sel}); err != nil {
				return out, errortext.With(err, "cannot list rolebindings")
			}
			for i := range all.Items {
				rb := &all.Items[i]
				switch m.classify(rb.Subjects, rb.Labels, rb.Annotations) {
				case matchYes:
					out.roleBindings = append(out.roleBindings, *rb)
				case matchForeign:
					out.skipped = append(out.skipped, skippedOf("RoleBinding", rb.Namespace, rb.Name, string(rb.UID), rb.Annotations))
				}
			}
		}
	}
	for _, ns := range cr.Spec.TargetNamespaces {
		if e.searchEverywhere() {
			break // listed above, with all the others
		}
		all := &rbacv1.RoleBindingList{}
		if err := e.kube.List(ctx, all, client.InNamespace(ns)); err != nil {
			e.log.Info("Cannot list rolebindings", "namespace", ns, "error", err.Error())
			return out, errortext.With(err, "cannot list rolebindings in a namespace")
		}
		for i := range all.Items {
			rb := &all.Items[i]
			switch m.classify(rb.Subjects, rb.Labels, rb.Annotations) {
			case matchYes:
				out.roleBindings = append(out.roleBindings, *rb)
			case matchForeign:
				out.skipped = append(out.skipped, skippedOf("RoleBinding", rb.Namespace, rb.Name, string(rb.UID), rb.Annotations))
			}
		}
	}

	// ClusterRoleBindings.
	crbs := &rbacv1.ClusterRoleBindingList{}
	if err := e.kube.List(ctx, crbs); err != nil {
		return out, errortext.With(err, "cannot list clusterrolebindings")
	}
	for i := range crbs.Items {
		crb := &crbs.Items[i]
		switch m.classify(crb.Subjects, crb.Labels, crb.Annotations) {
		case matchYes:
			out.clusterRoleBindings = append(out.clusterRoleBindings, *crb)
		case matchForeign:
			out.skipped = append(out.skipped, skippedOf("ClusterRoleBinding", "", crb.Name, string(crb.UID), crb.Annotations))
		}
	}

	// Downstream identity custom resources, matched by the well-known label.
	selector := ""
	if sel != nil {
		selector = sel.String()
	}
	for _, ref := range cr.Spec.IdentityResources {
		if out.labelUnsafe {
			break
		}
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
			e.log.Info("Cannot list identity resources", "resource", gvr.String(), "error", err.Error())
			return out, errortext.With(err, "cannot list identity resources")
		}
		for i := range list.Items {
			switch m.classify(nil, list.Items[i].GetLabels(), list.Items[i].GetAnnotations()) {
			case matchForeign:
				out.skipped = append(out.skipped, skippedOf(list.Items[i].GetKind(), list.Items[i].GetNamespace(), list.Items[i].GetName(),
					string(list.Items[i].GetUID()), list.Items[i].GetAnnotations()))
				continue
			case matchNo:
				continue
			}
			out.identities = append(out.identities, identityItem{
				gvr:             gvr,
				kind:            list.Items[i].GetKind(),
				namespace:       list.Items[i].GetNamespace(),
				name:            list.Items[i].GetName(),
				uid:             string(list.Items[i].GetUID()),
				resourceVersion: list.Items[i].GetResourceVersion(),
				created:         list.Items[i].GetCreationTimestamp().Time,
				terminating:     list.Items[i].GetDeletionTimestamp() != nil,
				owned:           gvr == groupmembershipv1alpha1.GroupMembershipGroupVersionResource && e.heldByOwner(list.Items[i].GetLabels()),
			})
		}
	}

	return out, nil
}

// How an object relates to the user.
type matchKind int

const (
	matchNo      matchKind = iota // not the user's
	matchYes                      // the user's: delete it
	matchForeign                  // the hashed label form without the annotation that vouches for it: never delete
)

// userMatcher decides whether an object is the user's.
type userMatcher struct {
	username string
	forms    []string // labelForms(username)
}

// classify: an RBAC `User` subject with the username, or the label carrying
// the username itself, is a match as it always was. The label carrying the
// other form (usernames.Bounded, hashed) is a match only with the
// identity.krateo.io/username annotation equal to the exact username;
// otherwise it is foreign, whoever it belongs to.
func (m userMatcher) classify(subjects []rbacv1.Subject, lbls, annotations map[string]string) matchKind {
	for _, s := range subjects {
		if s.Kind == rbacv1.UserKind && s.Name == m.username {
			return matchYes
		}
	}
	v, ok := lbls[userlifecyclev1alpha1.UserLabel]
	if !ok {
		return matchNo
	}
	if v == m.username {
		return matchYes
	}
	for _, f := range m.forms {
		if f == v {
			if annotations[userlifecyclev1alpha1.UsernameAnnotation] == m.username {
				return matchYes
			}
			return matchForeign
		}
	}
	return matchNo
}

func skippedOf(kind, ns, name, uid string, annotations map[string]string) skippedMatch {
	return skippedMatch{kind: kind, namespace: ns, name: name, uid: uid, annotation: annotations[userlifecyclev1alpha1.UsernameAnnotation]}
}

// grantsNotCheckedText is what is not looked for when spec.targetNamespaces is empty.
var grantsNotCheckedText = fmt.Sprintf("RoleBindings that name the user without the label %s are not checked: spec.targetNamespaces is empty", userlifecyclev1alpha1.UserLabel)

// grantsScope is how far the RoleBindings were looked for: note is what Ready says about the rest ("" when everything was).
type grantsScope struct{ note string }

// setGrantsChecked writes the GrantsChecked condition from what listGrants really did. With target namespaces only those are
// scanned (every RoleBinding of each, matched by subject or label); with none, RoleBindings are listed cluster-wide by the label
// only, unless the username is not a valid label value, when all are listed and matched by subject. ClusterRoleBindings are always
// listed.
func setGrantsChecked(cr *userlifecyclev1alpha1.UserLifecycle, found grants, everywhere bool) grantsScope {
	cond := commonv1.Condition{Type: userlifecyclev1alpha1.TypeGrantsChecked, LastTransitionTime: metav1.Now()}
	var scope grantsScope
	switch n := len(cr.Spec.TargetNamespaces); {
	case everywhere:
		cond.Status, cond.Reason = metav1.ConditionTrue, userlifecyclev1alpha1.ReasonSearchedEverywhere
		cond.Message = fmt.Sprintf("every RoleBinding and ClusterRoleBinding in the cluster was listed and matched by subject or by the label %s", userlifecyclev1alpha1.UserLabel)
	case n > 0:
		cond.Status, cond.Reason = metav1.ConditionTrue, userlifecyclev1alpha1.ReasonTargetNamespaces
		cond.Message = fmt.Sprintf("RoleBindings that name the user or carry the label %s were looked for in the %d target namespace(s); RoleBindings in other namespaces are not checked; ClusterRoleBindings that name the user or carry the label were looked for", userlifecyclev1alpha1.UserLabel, n)
		scope.note = fmt.Sprintf("no grants left in the %d target namespace(s), RoleBindings in other namespaces are not checked", n)
	case found.labelUnsafe:
		cond.Status, cond.Reason = metav1.ConditionTrue, userlifecyclev1alpha1.ReasonGrantsChecked
		cond.Message = "the username is not a valid label value: every RoleBinding in the cluster was listed and matched by subject; ClusterRoleBindings that name the user were looked for"
	default:
		cond.Status, cond.Reason = metav1.ConditionFalse, userlifecyclev1alpha1.ReasonNoTargetNamespaces
		cond.Message = grantsNotCheckedText
		scope.note = grantsNotCheckedText
	}
	cr.SetConditions(cond)
	return scope
}

// labelUnsafeMessage explains the limit of a username neither of whose label
// forms is a valid label value.
func labelUnsafeMessage(username string) string {
	return fmt.Sprintf("username %q is not a valid label value, and neither is its bounded form %q (usernames.Bounded, %d characters), "+
		"so objects matched only by the %s label cannot be found for it: "+
		"identity custom resources are not looked up, and RoleBindings and ClusterRoleBindings are matched by their User subject only",
		username, usernames.Bounded(username, userlifecyclev1alpha1.BoundedLabelMaxLen), userlifecyclev1alpha1.BoundedLabelMaxLen,
		userlifecyclev1alpha1.UserLabel)
}

func annotationText(a string) string {
	if a == "" {
		return "missing"
	}
	return fmt.Sprintf("%q", a)
}

// skippedText names the objects left alone because their label carries the
// hashed form of the username without a matching annotation.
func skippedText(sk []skippedMatch) string {
	if len(sk) == 0 {
		return ""
	}
	names := make([]string, 0, len(sk))
	for _, s := range sk {
		names = append(names, s.String())
	}
	sort.Strings(names)
	return fmt.Sprintf("; %d object(s) skipped, not deleted: the %s label has the hashed form of this username but the %s annotation does not name it: %s",
		len(sk), userlifecyclev1alpha1.UserLabel, userlifecyclev1alpha1.UsernameAnnotation, strings.Join(names, ", "))
}

// limitedPoll shortens the wait of a deactivated person whose mandatory question could not be asked for want of room; nobody else.
func limitedPoll(answers *nameAnswers, mg resource.Managed, poll time.Duration) time.Duration {
	if c, ok := mg.(*userlifecyclev1alpha1.UserLifecycle); ok && c.Spec.State == userlifecyclev1alpha1.StateDeactivated && answers.wasLimited(mg.GetUID()) && limitedRetry < poll {
		return limitedRetry
	}
	return poll
}

// sessionsUnreadError is the failed read of the open sessions of an account, in fixed words; the answer of the server is wrapped, not
// printed (it is in the log), so that the same failure says the same at every pass.
type sessionsUnreadError struct{ err error }

func (s *sessionsUnreadError) Error() string {
	return "the open sessions of the account could not be read at the identity provider"
}

func (s *sessionsUnreadError) Unwrap() error { return s.err }

// sinkOf is the audit trail that confirms a record; nil without an emitter and the acknowledgements of the exporter.
func sinkOf(o option.SetupOptions) confirmer {
	if o.Audit == nil || o.AuditAcks == nil {
		return nil
	}
	return auditing.AckedSink{Em: o.Audit, Acks: o.AuditAcks, Flush: o.AuditFlush}
}
