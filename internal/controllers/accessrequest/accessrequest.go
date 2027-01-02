// Package accessrequest reconciles AccessRequests: a request for a platform
// account, filed by the public intake and decided by an administrator. On an
// attributed approval the controller checks that the username is free,
// creates the Keycloak user, has a GroupMembership (written by the keycloak KOG,
// the only writer of memberships) put it in the tenants group and, once that
// reads it a member, has Keycloak email the set-password link; each step is persisted in the status from the
// answer of its own write, so a failed step is retried without redoing the
// ones before it. The CRM holds a copy of the request, which never blocks it.
//
// The controller reads no Secret and no binding of its own (authn's username
// check answers for those) and never writes an authn claim. Deleting a
// request never deletes the Keycloak user.
package accessrequest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"

	"github.com/krateo-platformops/identity-lifecycle/internal/actionable"
	"github.com/krateo-platformops/identity-lifecycle/internal/ownconflict"
	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"
	"github.com/krateo-platformops/provider-runtime/pkg/meta"
	"github.com/krateo-platformops/provider-runtime/pkg/ratelimiter"
	"github.com/krateo-platformops/provider-runtime/pkg/reconciler"
	"github.com/krateo-platformops/provider-runtime/pkg/resource"

	"github.com/krateo-platformops/audit"
	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	provisioningv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/provisioning/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/authn"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/mail"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/finalizer"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/option"
	"github.com/krateo-platformops/identity-lifecycle/internal/naming"
	"github.com/krateo-platformops/identity-lifecycle/internal/provisioning"
	"github.com/krateo-platformops/plumbing/kubeutil/errortext"
	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	"github.com/krateo-platformops/plumbing/kubeutil/eventrecorder"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/trace"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/util/retry"
)

var errNotAccessRequest = errors.New("managed resource is not an AccessRequest custom resource")

const tracerName = "github.com/krateo-platformops/identity-lifecycle/internal/controllers/accessrequest"

// Defaults.
const (
	DefaultGroup                 = "/tenants"
	DefaultEmailLifespan         = 72 * time.Hour
	DefaultClientConfigNamespace = "krateo-system"
)

// Event reasons and actions.
const (
	reasonUserCreated             plumbingevent.Reason = "IdentityProviderUserCreated"
	reasonUserAdopted             plumbingevent.Reason = "IdentityProviderUserAdopted"
	reasonEmailQueued             plumbingevent.Reason = "SetPasswordEmailQueued"
	reasonUsernameTaken           plumbingevent.Reason = "UsernameTaken"
	reasonUserMismatch            plumbingevent.Reason = "IdentityProviderUserMismatch"
	reasonProvisioningInterrupted plumbingevent.Reason = "ProvisioningInterrupted"
	reasonEmailFailed             plumbingevent.Reason = "SetPasswordEmailFailed"

	actionCreateUser plumbingevent.Action = "CreateUser"
	actionJoinGroup  plumbingevent.Action = "JoinGroup"
	actionSendEmail  plumbingevent.Action = "SendEmail"
)

// CRM retry backoff: doubling from crmBackoffBase up to crmBackoffMax.
const (
	crmBackoffBase = 30 * time.Second
	crmBackoffMax  = time.Hour
)

// Setup adds a controller that reconciles AccessRequests. It does nothing
// when the controller is not configured (o.AccessRequest nil).
func Setup(mgr ctrl.Manager, o option.SetupOptions) error {
	if o.AccessRequest == nil {
		return nil
	}
	name := reconciler.ControllerName(accessrequestv1alpha1.AccessRequestGroupKind)
	log := o.Controller.Logger.WithValues("controller", name)

	recorder, err := eventrecorder.Create(context.Background(), mgr.GetConfig(), name, nil)
	if err != nil {
		return fmt.Errorf("failed to create event recorder: %w", err)
	}

	c := newConnector(mgr.GetClient(), mgr.GetAPIReader(), *o.AccessRequest, log, plumbingevent.NewAPIRecorder(recorder), o.Audit, o.Excluded)
	if c.emails, err = newEmailFailures(o.MeterProvider); err != nil {
		return err
	}
	if c.cap, err = newCapWatch(mgr.GetAPIReader(), plumbingevent.NewAPIRecorder(recorder),
		o.AccessRequest.Namespace, o.AccessRequest.QuotaName, o.MeterProvider); err != nil {
		return err
	}
	r := reconciler.NewReconciler(mgr,
		resource.ManagedKind(accessrequestv1alpha1.AccessRequestGroupVersionKind),
		reconciler.WithExternalConnecter(c),
		finalizer.Option(mgr.GetClient()),
		reconciler.WithPollInterval(o.Controller.PollInterval),
		reconciler.WithPollIntervalHook(c.pollHook(time.Now)),
		reconciler.WithLogger(log),
		reconciler.WithRecorder(plumbingevent.NewAPIRecorder(recorder)),
		reconciler.WithTimeout(o.Controller.Timeout),
	)

	if err := ctrl.NewControllerManagedBy(mgr).
		Named(name).
		WithOptions(o.Controller.ForControllerRuntime()).
		For(&accessrequestv1alpha1.AccessRequest{}).
		// The join GroupMembership has no ownerReference to the request, so it is watched
		// and mapped back by annotation: a membership turning Member wakes the request
		// at once, not at the next poll.
		Watches(&groupmembershipv1alpha1.GroupMembership{},
			handler.EnqueueRequestsFromMapFunc(membershipRequest(o.AccessRequest.Namespace)),
			builder.WithPredicates(membershipReported())).
		Complete(ratelimiter.New(name, r, o.Controller.GlobalRateLimiter)); err != nil {
		return err
	}

	// The confirmation of submissions, the step before a request exists.
	cf := o.AccessRequest.Confirmation
	settings := ConfirmationSettings{LinkBaseURL: cf.LinkBaseURL, TTL: cf.TTL, MaxNameChecks: cf.MaxNameChecks, MaxFinalSubmits: cf.MaxFinalSubmits, ResultTTL: cf.ResultTTL, MaxResends: cf.MaxResends, ResendDisabled: cf.ResendDisabled, ResendInterval: cf.ResendInterval,
		PortalURL: cf.RepeatNoticeSignInURL, DisableRepeatNotice: cf.RepeatNoticeDisabled, RepeatNoticeWindow: cf.RepeatNoticeWindow,
		RefusedNames: o.AccessRequest.RefusedNames}
	subs := NewSubmissionReconciler(mgr.GetClient(), mgr.GetAPIReader(), mail.New(cf.Mail), settings,
		log.WithValues("controller", name+"-submissions"), plumbingevent.NewAPIRecorder(recorder), o.Audit)
	if err := SetupSubmissions(mgr, subs, name+"-submissions"); err != nil {
		return err
	}
	confs, err := NewConfirmationReconciler(mgr.GetClient(), mgr.GetAPIReader(), c.gateway, c.names, settings,
		log.WithValues("controller", name+"-confirmations"), plumbingevent.NewAPIRecorder(recorder), o.Audit, o.MeterProvider)
	if err != nil {
		return err
	}
	if err := SetupConfirmations(mgr, confs, name+"-confirmations"); err != nil {
		return err
	}
	if err := SetupResends(mgr, NewResendReconciler(subs), name+"-resends"); err != nil {
		return err
	}
	// The retention of decided requests, when set (off by default), and the end of a request with its account.
	c.withAccounts = o.UserLifecycle != nil && o.UserLifecycle.AccountDeletion.On()
	ret, err := newRetention(c, o.Controller.PollInterval, ackedSink{Em: o.Audit, Acks: o.AuditAcks, Flush: o.AuditFlush},
		o.MeterProvider, log.WithValues("controller", name+"-retention"))
	if err != nil {
		return err
	}
	c.ret = ret
	if ret != nil && o.AccessRequest.RetentionUndecidedAfter > 0 {
		log.Info("Expiry of undecided requests is ON: a request nobody decided is cleaned up and deleted, permanently, after the period, once its expiry record is confirmed in the audit trail",
			"undecidedAfter", o.AccessRequest.RetentionUndecidedAfter.String())
	}
	if ret != nil && o.AccessRequest.RetentionAfterDecision > 0 {
		log.Info("Retention of decided requests is ON: a request is deleted, permanently, after its decision plus the window, once its decision record is confirmed in the audit trail",
			"afterDecision", o.AccessRequest.RetentionAfterDecision.String())
	}
	if ret != nil {
		if o.AuditAcks == nil {
			log.Info("Retention is on but the audit plane is off (OTEL_ENABLED is unset): no decision record can be confirmed, so NOTHING WILL BE DELETED; every request past its window is kept and warned about")
		}
		if err := mgr.Add(ret); err != nil {
			return err
		}
		if w := newSubscriberWatch(ret, o.AccessRequest.SubscriberLookEvery); w != nil {
			log.Info("Contacts kept for the newsletter after a refusal are watched until their owner unsubscribed",
				"lookEvery", w.every.String())
			if err := mgr.Add(w); err != nil {
				return err
			}
		}
	}
	// The adoption of the members of the join group, on the poll interval.
	return mgr.Add(newAdopter(c, o.Controller.PollInterval, log.WithValues("controller", name+"-adoption")))
}

// CacheByObject restricts the manager's cache of AccessRequests to their one
// namespace: a request anywhere else is never acted on, and the controller
// needs no cluster-wide right on them. Every key's type must be in the
// manager's scheme when the manager is created (apis.NewScheme).
func CacheByObject(namespace string) map[client.Object]cache.ByObject {
	ns := map[string]cache.Config{namespace: {}}
	return map[client.Object]cache.ByObject{
		&accessrequestv1alpha1.AccessRequest{}:             {Namespaces: ns},
		&accessrequestv1alpha1.AccessRequestSubmission{}:   {Namespaces: ns},
		&accessrequestv1alpha1.AccessRequestConfirmation{}: {Namespaces: ns},
	}
}

// pollHook is PollIntervalHook plus the wake at the margin before the end of a request's retention window, when the newsletter step is
// still wanted: that pass is the one that says the step is given up (see newsletterHandOverDue).
func (c *connector) pollHook(now func() time.Time) reconciler.PollIntervalHook {
	base := PollIntervalHook(now)
	return func(mg resource.Managed, poll time.Duration) time.Duration {
		next := base(mg, poll)
		cr, ok := mg.(*accessrequestv1alpha1.AccessRequest)
		if !ok || c.crm == nil || c.ret == nil || cr.Status.DecidedAt == nil {
			return next
		}
		e := &external{crm: c.crm, ret: c.ret}
		if !e.newsletterPending(cr) {
			return next
		}
		margin := cr.Status.DecidedAt.Add(c.ret.after).Add(-crmMargin(c.crm))
		if d := margin.Sub(now()) + time.Second; d > 0 && d < next {
			next = d
		}
		return next
	}
}

// PollIntervalHook shortens the poll to the next CRM retry and to the next
// backed-off re-check of a Conflict, so that each runs on its own backoff and
// not only on the next poll.
func PollIntervalHook(now func() time.Time) reconciler.PollIntervalHook {
	return func(mg resource.Managed, poll time.Duration) time.Duration {
		cr, ok := mg.(*accessrequestv1alpha1.AccessRequest)
		if !ok {
			return poll
		}
		next := poll
		if cr.Status.CRM != nil && cr.Status.CRM.NextAttemptAt != nil {
			if d := cr.Status.CRM.NextAttemptAt.Sub(now()) + time.Second; d > 0 && d < next {
				next = d
			}
		}
		if due, ok := contactLookAt(cr.Status.CRM); ok {
			if d := due.Sub(now()) + time.Second; d > 0 && d < next {
				next = d
			}
		}
		if due, ok := newsletterAt(cr.Status.CRM); ok && cr.Status.CRM.NewsletterNextAttemptAt != nil {
			if d := due.Sub(now()) + time.Second; d > 0 && d < next {
				next = d
			}
		}
		// The next step of a replacement, or of an account that waits for one.
		if p := cr.Status.Replacement; p != nil {
			d := replacePoll
			switch {
			case p.Removed && cr.Status.KeycloakUserID == "":
				d = time.Second // the old account is gone: the new one is made next
			case !p.Removed && p.DisabledAt != nil:
				if left := p.DisabledAt.Add(provisioning.SignInSettle).Sub(now()); left > 0 {
					d = min(d, left+time.Second)
				}
			}
			next = min(next, d)
		}
		// A new email asked for within a minute of the last one: when the minute is over.
		if at := cr.Status.EmailQueuedAt; at != nil && cr.Status.Replacement == nil && cr.Status.OnboardedAt == nil && resendValue(cr) != "" {
			if left := at.Add(resendInterval).Sub(now()); left > 0 {
				next = min(next, left+time.Second)
			}
		}
		if a := cr.Status.MailAttempt; a != nil && a.RetryAt != nil {
			if d := a.RetryAt.Sub(now()) + time.Second; d > 0 && d < next {
				next = d
			}
		}
		// The next backed-off re-check of a Conflict.
		if d, ok := conflictResume(cr, now()); ok && d > 0 && d < next {
			next = d
		}
		return next
	}
}

type connector struct {
	kube   client.Client
	reader client.Reader // uncached: the conflict refresh
	opts   option.AccessRequestOptions
	log    logging.Logger
	rec    plumbingevent.Recorder

	audit    *audit.Emitter
	excluded *auditing.Excluded
	tracer   trace.Tracer
	now      func() time.Time
	emails   *emailFailures
	cap      *capWatch
	jitter   func() float64 // nil: math/rand (tests fix it)

	// newGateway and names are replaced by tests.
	newGateway func(idp.KeycloakOpts) idp.UserGateway
	// newMembers reads the members of the join group (adoption).
	newMembers func(idp.KeycloakOpts) idp.GroupMemberReader
	crm        crm.Provider
	// ret is the retention sweep; its cleanup of the CRM copy is also the one a deletion by hand runs. Nil when retention is off and no
	// account is deleted.
	ret *retention
	// withAccounts: accounts are deleted (userLifecycle.accountDeletion), and a request can end with its account.
	withAccounts bool
	names        NameChecker
	// unknownSignedIn makes the log line about an authn that does not say signedIn appear once, not on every poll.
	unknownSignedIn sync.Once
}

// A NameChecker is authn's username check (authn.Client).
type NameChecker = provisioning.NameChecker

func newConnector(kube client.Client, reader client.Reader, opts option.AccessRequestOptions, log logging.Logger,
	rec plumbingevent.Recorder, em *audit.Emitter, excluded *auditing.Excluded) *connector {
	if opts.Group == "" {
		opts.Group = DefaultGroup
	}
	if opts.EmailLifespan <= 0 {
		opts.EmailLifespan = DefaultEmailLifespan
	}
	c := &connector{
		kube: kube, reader: reader, opts: opts, log: log, rec: rec,
		audit: em, excluded: excluded, tracer: otel.Tracer(tracerName), now: time.Now,
		newGateway: func(o idp.KeycloakOpts) idp.UserGateway { return idp.NewKeycloak(o) },
		newMembers: func(o idp.KeycloakOpts) idp.GroupMemberReader { return idp.NewKeycloak(o) },
		names:      authn.New(authn.Config{URL: opts.Authn.URL, TokenFile: opts.Authn.TokenFile, CAFile: opts.Authn.CAFile, UsernameReserve: opts.Authn.UsernameReserve}),
	}
	if opts.CRM != nil {
		c.crm = opts.CRM
	}
	return c
}

func (c *connector) Connect(ctx context.Context, mg resource.Managed) (reconciler.ExternalClient, error) {
	cr, ok := mg.(*accessrequestv1alpha1.AccessRequest)
	if !ok {
		return nil, errNotAccessRequest
	}
	gw, err := c.gateway()
	if err != nil {
		return nil, actionable.Ready(mg, err)
	}
	return &external{
		kube:            c.kube,
		reader:          c.reader,
		opts:            c.opts,
		gw:              gw,
		idpAddress:      c.opts.KeycloakBaseURL,
		crm:             c.crm,
		ret:             c.ret,
		accountEnds:     c.accountEnds,
		names:           c.names,
		unknownSignedIn: &c.unknownSignedIn,
		log:             c.log.WithValues("name", cr.Name, "namespace", cr.Namespace),
		rec:             c.rec,
		audit:           c.audit,
		excluded:        c.excluded,
		emails:          c.emails,
		cap:             c.cap,
		tracer:          c.tracer,
		now:             c.now,
		jitter:          c.jitter,
	}, nil
}

func (c *connector) Disconnect(context.Context) error { return nil }

// gateway is the identity provider's client, its secret read from the
// mounted file on every call (a rotated Secret is picked up): no Secret is
// read through the API.
func (c *connector) gateway() (idp.UserGateway, error) {
	o, err := c.keycloakOpts()
	if err != nil {
		return nil, err
	}
	return c.newGateway(o), nil
}

// keycloakOpts are the options of the identity provider's client, its secret
// read from the mounted file now.
func (c *connector) keycloakOpts() (idp.KeycloakOpts, error) {
	raw, err := os.ReadFile(c.opts.KeycloakSecretFile)
	secret := strings.TrimSpace(string(raw))
	if err != nil || secret == "" {
		// Name the file, never the value.
		return idp.KeycloakOpts{}, actionable.With(errortext.New("the identity provider client secret file is unreadable or empty"),
			fmt.Sprintf("the identity provider client secret file %s is unreadable or empty", c.opts.KeycloakSecretFile))
	}
	return idp.KeycloakOpts{
		BaseURL:      c.opts.KeycloakBaseURL,
		Realm:        c.opts.KeycloakRealm,
		ClientID:     c.opts.KeycloakClient,
		ClientSecret: secret,
		Insecure:     c.opts.KeycloakInsecure,
	}, nil
}

// A plan is what Observe found left to do. The Keycloak steps run in order
// and stop at the first failure; the CRM step is decided again after
// them, and never fails the reconcile.
type plan struct {
	// adopt is the id of a user this request created whose creation answer
	// was lost (it carries the request's UID): persisted instead of a create.
	adopt      string
	createUser bool
	join       bool
	email      bool
	// resend is the access.krateo.io/resend value this email, or this replacement, answers.
	resend string
	// replace begins the replacement of the account, or goes on with it.
	replace bool
	// rejoin asks for the membership again, of an account enabled after a replacement.
	rejoin bool
	crm    bool
}

func (p plan) keycloak() bool {
	return p.adopt != "" || p.createUser || p.join || p.email || p.replace || p.rejoin
}

type external struct {
	kube   client.Client
	reader client.Reader
	opts   option.AccessRequestOptions
	gw     idp.UserGateway
	// idpAddress is the identity provider's base URL; the records keep its
	// host[:port] only (server.address).
	idpAddress string
	crm        crm.Provider
	ret        *retention
	// accountEnds is the connector's (nil: no account is deleted).
	accountEnds func(context.Context, *accessrequestv1alpha1.AccessRequest) (time.Time, bool, error)
	names       NameChecker
	// unknownSignedIn is the connector's, shared by every pass.
	unknownSignedIn *sync.Once
	log             logging.Logger
	rec             plumbingevent.Recorder
	audit           *audit.Emitter
	excluded        *auditing.Excluded
	tracer          trace.Tracer
	now             func() time.Time
	emails          *emailFailures
	cap             *capWatch
	jitter          func() float64

	plan plan
	// priorTrial is the choice Observe found to carry out first, or nil.
	priorTrial *priorTrialPlan
	// observed is the status Observe computed. The runtime's finalizer
	// update on a first pass reloads the object (and so its status) from
	// the apiserver; Update puts the observation back.
	observed *accessrequestv1alpha1.AccessRequestStatus
	// read is the status as this pass last knew the apiserver to hold it: what Observe was given, then what each write answered. A write
	// carries what this pass changed since then, never the whole status (see persist).
	read *accessrequestv1alpha1.AccessRequestStatus
	// crmHeld is why this pass did not write to the CRM copy (see crmHandedOver); empty when it did.
	crmHeld string
}

// steps are the provisioning steps with this controller's clients.
func (e *external) steps() *provisioning.Steps {
	return &provisioning.Steps{Gateway: e.gw, Address: e.idpAddress, Realm: e.opts.KeycloakRealm, Names: e.names, Kube: e.kube, Reader: e.reader, Audit: e.audit, Excluded: e.excluded}
}

// provisioningRequest is the person the request asks an account for, on behalf of the
// request at the generation reconciled.
func provisioningRequest(cr *accessrequestv1alpha1.AccessRequest) provisioning.Request {
	gvk := accessrequestv1alpha1.AccessRequestGroupVersionKind
	return provisioning.Request{
		Cause: audit.CauseRef{
			Group:      gvk.Group,
			Version:    gvk.Version,
			Resource:   accessrequestv1alpha1.AccessRequestResource,
			Namespace:  cr.Namespace,
			Name:       cr.Name,
			UID:        string(cr.UID),
			Generation: cr.Generation,
		},
		UIDAttribute: AttributeAccessRequestUID,
		Origin:       provisioning.OriginAccessRequest,
		Username:     cr.Spec.Username,
		Email:        cr.Spec.Email,
		FirstName:    cr.Spec.FirstName,
		LastName:     cr.Spec.LastName,
	}
}

func (e *external) span(ctx context.Context, name string) (context.Context, func()) {
	tr := e.tracer
	if tr == nil {
		tr = otel.Tracer(tracerName)
	}
	ctx, sp := tr.Start(ctx, name)
	return ctx, func() { sp.End() }
}

// Observe decides what is left to do. The request exists for the runtime
// while it is not being deleted: nothing external is created through Create
// (a request owns no external object), every step runs through Update. On
// deletion it reports no external resource, so the finalizer comes off
// without any call: deleting a request never deletes the Keycloak user.
func (e *external) Observe(ctx context.Context, mg resource.Managed) (reconciler.ExternalObservation, error) {
	obs, err := e.observe(ctx, mg)
	return obs, actionable.Ready(mg, err)
}

func (e *external) observe(ctx context.Context, mg resource.Managed) (reconciler.ExternalObservation, error) {
	cr, ok := mg.(*accessrequestv1alpha1.AccessRequest)
	if !ok {
		return reconciler.ExternalObservation{}, errNotAccessRequest
	}
	e.read = cr.Status.DeepCopy()
	if meta.WasDeleted(cr) {
		cr.SetConditions(commonv1.Deleting())
		// A request whose copy is in the CRM and not cleaned up yet is not released: Delete cleans the copy up first.
		return reconciler.ExternalObservation{ResourceExists: e.crmCleanupDue(cr)}, nil
	}
	e.cap.check(ctx)
	e.plan = plan{}
	e.priorTrial = nil
	now := e.now()
	st := &cr.Status
	st.RejectReason = ""
	// A date that says when the request expires is shown only while that is true: not once the period is off, nor once somebody decided.
	if st.Expiry == nil && st.UndecidedExpiresAt != nil &&
		(e.opts.RetentionUndecidedAfter <= 0 || (cr.Spec.Decision != "" && cr.Spec.Decision != accessrequestv1alpha1.DecisionPending)) {
		st.UndecidedExpiresAt, st.UndecidedShownAt = nil, nil
	}

	var ready commonv1.Condition
	decision := cr.Spec.Decision
	stamp, stampOK, stampWhy := decisionStamp(cr)
	switch {
	case st.Expiry != nil:
		// The expiry is final: a decision that is written all the same is not acted on (no user, no outcome). The sweep reports it.
		st.Phase = accessrequestv1alpha1.PhasePending
		ready = notReady(accessrequestv1alpha1.ReasonAwaitingDecision, "expired undecided: the request is being cleaned up and deleted, and takes no decision")

	case decision == "" || decision == accessrequestv1alpha1.DecisionPending:
		st.Phase = accessrequestv1alpha1.PhasePending
		ready = notReady(accessrequestv1alpha1.ReasonAwaitingDecision, "awaiting an administrator's decision")
		e.observePriorTrial(ctx, cr)

	case !stampOK:
		// Fail closed: a decision without its own stamp is never acted on.
		if st.Phase == "" {
			st.Phase = accessrequestv1alpha1.PhasePending
		}
		ready = stampWhy

	case decision == accessrequestv1alpha1.DecisionRejected:
		attribute(cr, stamp, now)
		st.Phase = accessrequestv1alpha1.PhaseRejected
		st.RejectReason = cr.Spec.RejectReason
		msg := "rejected; nothing was written to the identity provider"
		if st.KeycloakUserID != "" {
			msg = "rejected after an approval: the identity-provider user created then is kept (deprovision it with a UserLifecycle)"
		}
		// A replacement under way may have disabled the account without having stored
		// that: the account is asked.
		if p := st.Replacement; p != nil && !p.Removed {
			st.AccountDisabled = true
		}
		if st.AccountDisabled {
			if err := e.lookEnabled(ctx, cr); err != nil {
				return reconciler.ExternalObservation{}, err
			}
		}
		if st.AccountDisabled {
			msg += "; a replacement of that account was under way, which left it disabled"
		}
		ready = commonv1.Available().WithMessage(msg)
		if st.KeycloakUserID != "" {
			mismatch, err := e.drift(ctx, cr)
			if err != nil {
				return reconciler.ExternalObservation{}, err
			}
			if mismatch != nil {
				ready = *mismatch
			}
		}

	case decision == accessrequestv1alpha1.DecisionApproved:
		attribute(cr, stamp, now)
		var err error
		if ready, err = e.observeApproved(ctx, cr, now); err != nil {
			if reconciler.IsReadyAssessed(err) {
				cr.SetConditions(ready) // the runtime keeps it (fail closed, visibly)
				derive(cr)
			}
			return reconciler.ExternalObservation{}, err
		}

	default:
		ready = notReady(accessrequestv1alpha1.ReasonAwaitingDecision, fmt.Sprintf("unknown decision %q", decision))
	}
	if st.Phase != accessrequestv1alpha1.PhaseConflict {
		st.Conflict = nil
	}
	cr.SetConditions(ready)
	derive(cr)
	e.duplicates(ctx, cr)

	e.plan.crm = e.crmDue(cr, now) || e.contactLookDue(cr, now) || e.newsletterDue(cr, now) || e.newsletterHandOverDue(cr, now)
	e.observed = cr.Status.DeepCopy()
	if len(cr.GetFinalizers()) == 0 {
		// First pass: the runtime adds its finalizer, which reloads the
		// status; an Update pass writes the observation back.
		return reconciler.ExternalObservation{ResourceExists: true, ResourceUpToDate: false}, nil
	}
	if !e.plan.keycloak() && !e.plan.crm {
		reason := auditing.ReasonUnchanged
		if ready.Status != metav1.ConditionTrue {
			reason = auditing.ReasonWaiting
		}
		e.excluded.Add(ctx, auditing.ActionReconcile, reason, 1)
		return reconciler.ExternalObservation{ResourceExists: true, ResourceUpToDate: true}, nil
	}
	return reconciler.ExternalObservation{ResourceExists: true, ResourceUpToDate: false}, nil
}

// decisionStamp is the decider of the current spec.decision: the
// decided-by stamp, when decided-value (stamped in the same server-side
// update) is the current decision. An annotation is history: a stamp left by
// an earlier decision never attributes a later one. ok is false, with the
// Ready condition saying why, when the decision has no stamp of its own.
func decisionStamp(cr *accessrequestv1alpha1.AccessRequest) (by string, ok bool, why commonv1.Condition) {
	ann := cr.GetAnnotations()
	by, value := ann[accessrequestv1alpha1.AnnotationDecidedBy], ann[accessrequestv1alpha1.AnnotationDecidedValue]
	switch {
	case by == "" || value == "":
		return "", false, notReady(accessrequestv1alpha1.ReasonDecisionNotAttributed, fmt.Sprintf(
			"decision %s carries no %s and %s stamp (set server-side by the update that sets the decision); not acted on",
			cr.Spec.Decision, accessrequestv1alpha1.AnnotationDecidedBy, accessrequestv1alpha1.AnnotationDecidedValue))
	case strings.HasPrefix(by, "system:serviceaccount:"):
		return "", false, notReady(accessrequestv1alpha1.ReasonDecisionByServiceAccount, fmt.Sprintf(
			"the decision %s is stamped by a ServiceAccount (%s), which never decides; not acted on", cr.Spec.Decision, by))
	case value != cr.Spec.Decision:
		return "", false, notReady(accessrequestv1alpha1.ReasonDecisionStampStale, fmt.Sprintf(
			"the stamp attributes decision %s, not the current %s (the decision changed without the server-side stamp); not acted on",
			value, cr.Spec.Decision))
	}
	return by, true, commonv1.Condition{}
}

// attributed reports whether the current decision carries its own stamp.
func attributed(cr *accessrequestv1alpha1.AccessRequest) bool {
	_, ok, _ := decisionStamp(cr)
	return ok
}

// attribute copies the server-side decided-by stamp into the status, and
// dates the decision when it is new: a first decision, another decider, or a
// switch between approval and rejection.
func attribute(cr *accessrequestv1alpha1.AccessRequest, stamp string, now time.Time) {
	st := &cr.Status
	wasRejected := st.Phase == accessrequestv1alpha1.PhaseRejected
	isRejected := cr.Spec.Decision == accessrequestv1alpha1.DecisionRejected
	if st.DecidedAt == nil || st.DecidedBy != stamp || wasRejected != isRejected {
		st.DecidedAt = &metav1.Time{Time: now}
	}
	st.DecidedBy = stamp
}

// observeApproved maps the persisted progress of an approved request to its
// phase and next steps. Each step is "done" only when the status holds the
// answer of its successful write.
func (e *external) observeApproved(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest, now time.Time) (commonv1.Condition, error) {
	st := &cr.Status
	if st.KeycloakUserID == "" {
		// The username rules again, before anything is created: authn
		// checks no shape, so these rules are the only gate on one.
		err := naming.CheckUsername(cr.Spec.Username)
		if err == nil && (st.Replacement == nil || !st.Replacement.Removed) {
			// The installation's lists are for names nobody holds: the account a replacement
			// makes again, or a user this request made and whose id was not stored, keeps
			// its name.
			if listed := e.opts.RefusedNames.CheckUsername(cr.Spec.Username); listed != nil {
				own, oerr := e.ownUser(ctx, cr)
				if oerr != nil {
					return commonv1.Condition{}, errortext.With(oerr, "cannot check the username's availability")
				}
				if own == nil {
					err = listed
				}
			}
		}
		if err != nil {
			why := fmt.Sprintf("username %q is refused: %v", cr.Spec.Username, err)
			if st.Phase != accessrequestv1alpha1.PhaseConflict {
				e.rec.Event(cr, plumbingevent.Warning(reasonUsernameTaken, actionCreateUser, errors.New(why)))
			}
			st.Phase = accessrequestv1alpha1.PhaseConflict
			return notReady(accessrequestv1alpha1.ReasonInvalidUsername, why+"; nothing was written"), nil
		}
		adopt, why, err := e.unavailable(ctx, cr)
		if _, isNameCheck := authn.AsError(err); isNameCheck {
			// Fail closed, visibly: Ready names the class, NameCheck the
			// cause; the runtime retries with backoff.
			return nameCheckReady(err), reconciler.ReadyAssessed(errortext.With(err, "the username check failed"))
		}
		if err != nil {
			return commonv1.Condition{}, errortext.With(err, "cannot check the username's availability")
		}
		if why != "" {
			if st.Phase != accessrequestv1alpha1.PhaseConflict {
				e.rec.Event(cr, plumbingevent.Warning(reasonUsernameTaken, actionCreateUser, errors.New(why)))
			}
			return e.conflicted(cr, accessrequestv1alpha1.ReasonUsernameTaken, why+"; nothing was written", now), nil
		}
		// An expired trial of this name: the administrator's choice is carried
		// out first, and without one nothing is created. A request whose account is
		// being replaced had that choice made when its first account was.
		st.Phase = accessrequestv1alpha1.PhaseApproved
		if st.Replacement == nil || !st.Replacement.Removed {
			wait, err := e.priorTrialGate(ctx, cr)
			if wait != nil {
				return *wait, err
			}
			if err != nil {
				return commonv1.Condition{}, err
			}
		}
		if adopt != "" {
			// The user this request created on a pass whose answer was lost.
			e.plan.adopt, e.plan.join, e.plan.email = adopt, true, true
			return notReady(accessrequestv1alpha1.ReasonProvisioning, "adopting the identity-provider user this request created"), nil
		}
		e.plan.createUser, e.plan.join, e.plan.email = true, true, true
		return notReady(accessrequestv1alpha1.ReasonProvisioning, "creating the identity-provider user"), nil
	}
	// A replacement under way goes before anything else: its account may be gone already.
	if p := st.Replacement; p != nil && !p.Removed {
		e.plan.replace = true
		return standing(cr, notReady(accessrequestv1alpha1.ReasonReplacingAccount, "the account is being replaced by a new one, which gets the email")), nil
	}
	if st.AccountDisabled && cr.GetCondition(commonv1.TypeReady).Reason != accessrequestv1alpha1.ReasonSignedInDuringReplacement {
		if err := e.lookEnabled(ctx, cr); err != nil {
			return commonv1.Condition{}, err
		}
	}
	// Before drift, which would say something else of an account that is gone.
	if st.OnboardedAt != nil && cr.GetCondition(commonv1.TypeReady).Reason == accessrequestv1alpha1.ReasonSignedInDuringReplacement {
		st.Phase = accessrequestv1alpha1.PhaseOnboarded
		return e.onboarded(ctx, cr)
	}
	// A created request: the user the request created must still hold the
	// name (the OIDC sub is its id).
	if mismatch, err := e.drift(ctx, cr); err != nil || mismatch != nil {
		if err != nil {
			return commonv1.Condition{}, err
		}
		return *mismatch, nil // no automatic action
	}
	switch {
	case st.Group == "":
		st.Phase = accessrequestv1alpha1.PhaseUserCreated
		e.plan.join, e.plan.email = true, true
		return notReady(accessrequestv1alpha1.ReasonProvisioning, fmt.Sprintf("adding the user to group %q", e.opts.Group)), nil

	case st.OnboardedAt != nil:
		st.Phase = accessrequestv1alpha1.PhaseOnboarded
		return e.onboarded(ctx, cr)

	case st.EmailQueuedAt == nil:
		st.Phase = accessrequestv1alpha1.PhaseUserCreated
		return e.observeUnsent(ctx, cr, now), nil
	}

	// Onboarded means THIS request's user signed in: authn holds the name as
	// claimed by this user (the realm issuer + status.keycloakUserId), never
	// merely claimed by someone.
	if e.signedIn(ctx, cr) {
		st.OnboardedAt = &metav1.Time{Time: now}
		st.MailAttempt, st.Replacement = nil, nil
		st.Phase = accessrequestv1alpha1.PhaseOnboarded
		return commonv1.Available().WithMessage("the user signed in"), nil
	}

	st.Phase = accessrequestv1alpha1.PhaseEmailQueued
	if v := resendValue(cr); v != "" && !now.Before(st.EmailQueuedAt.Add(resendInterval)) {
		e.plan.replace, e.plan.resend = true, v
		return notReady(accessrequestv1alpha1.ReasonReplacingAccount, "the account is being replaced by a new one, which gets the email"), nil
	}
	return standing(cr, commonv1.Available().WithMessage("set-password email queued by the identity provider; awaiting the first sign-in")), nil
}

// Create is never called: Observe reports the request as existing. It is a
// safety net that behaves as Update.
func (e *external) Create(ctx context.Context, mg resource.Managed) error { return e.Update(ctx, mg) }

// Update runs the planned steps in order. A failed Keycloak step returns the
// error (the runtime retries with backoff) after persisting every step done
// before it; the CRM copy runs after the Keycloak steps and never fails
// the reconcile.
func (e *external) Update(ctx context.Context, mg resource.Managed) error {
	return ownconflict.Keep(actionable.Say(mg, e.update(ctx, mg)), accessrequestv1alpha1.AccessRequestGroupVersionResource.GroupResource(), mg.GetName())
}

func (e *external) update(ctx context.Context, mg resource.Managed) error {
	cr, ok := mg.(*accessrequestv1alpha1.AccessRequest)
	if !ok {
		return errNotAccessRequest
	}
	if e.observed != nil {
		cr.Status = *e.observed.DeepCopy()
	}
	defer derive(cr) // the runtime writes the status after this pass as well
	p := e.plan
	if e.priorTrial != nil {
		if err := e.resolvePriorTrial(ctx, cr, e.priorTrial.choice); err != nil {
			return err
		}
		if e.withdrawn(cr, "resolving the prior trial") {
			return nil
		}
	}
	if p.rejoin && !p.replace {
		if err := e.rejoin(ctx, cr); err != nil {
			return err
		}
	}
	if p.replace {
		// The plan was made from what the cache holds: what is done to an account is
		// decided from what is stored.
		fresh := &accessrequestv1alpha1.AccessRequest{}
		if err := e.reader.Get(ctx, client.ObjectKeyFromObject(cr), fresh); err != nil {
			return client.IgnoreNotFound(err)
		}
		if fresh.UID != cr.UID || fresh.ResourceVersion != cr.ResourceVersion {
			return errors.New("the access request changed while it was looked at; looked at again")
		}
		if cr.Status.Replacement == nil || cr.Status.Replacement.Removed {
			goOn, err := e.begin(ctx, cr, fresh, p.resend)
			if err != nil || !goOn {
				return err
			}
		}
		if err := e.replace(ctx, cr); err != nil {
			return err
		}
		e.syncCRM(ctx, cr)
		return nil
	}
	if p.adopt != "" {
		if err := e.persist(ctx, cr, func(st *accessrequestv1alpha1.AccessRequestStatus) {
			st.KeycloakUserID = p.adopt
			st.Phase = accessrequestv1alpha1.PhaseUserCreated
		}); err != nil {
			e.log.Info("Cannot persist the adopted identity-provider user", "userId", p.adopt)
			return errortext.With(err, "cannot persist the adopted identity-provider user")
		}
		e.log.Info("Adopted the identity-provider user this request created", "userId", p.adopt)
		e.rec.Event(cr, plumbingevent.Normal(reasonUserAdopted, actionCreateUser,
			fmt.Sprintf("adopted identity-provider user %q, created by this request on an earlier pass", cr.Spec.Username)))
		if e.withdrawn(cr, "adopting the user") {
			return nil
		}
	}
	if p.createUser {
		created, err := e.createUser(ctx, cr)
		if err != nil {
			return err
		}
		if !created {
			return nil // the name was taken in between: Conflict, nothing else written
		}
		if e.withdrawn(cr, "creating the user") {
			return nil
		}
	}
	if p.join {
		joined, err := e.join(ctx, cr)
		if err != nil {
			return err
		}
		if !joined {
			// Waiting for the membership to be in effect (or refused as a
			// conflict): no email goes out before the user is in the group.
			e.syncCRM(ctx, cr)
			return nil
		}
		if e.withdrawn(cr, "adding the user to the group") {
			return nil
		}
	}
	if p.email {
		if err := e.sendEmail(ctx, cr); err != nil {
			return err
		}
	}
	e.syncCRM(ctx, cr)
	return nil
}

// withdrawn reports whether the decision this pass acts on is gone: after a
// step's persist, cr holds the request as the apiserver does (a status write
// answers with the whole object, and a conflict reloads it), so a decision an
// administrator changed or withdrew during the step shows here. The steps left
// are then not sent; what was done stays as it is, and is surfaced: a user
// created stays, identifiable by its krateo-access-request-uid attribute.
func (e *external) withdrawn(cr *accessrequestv1alpha1.AccessRequest, after string) bool {
	if _, ok, _ := decisionStamp(cr); ok && cr.Spec.Decision == accessrequestv1alpha1.DecisionApproved {
		return false
	}
	msg := fmt.Sprintf("the decision changed to %s while provisioning; stopped after %s, nothing further sent", cr.Spec.Decision, after)
	if id := cr.Status.KeycloakUserID; id != "" {
		msg += fmt.Sprintf("; the identity-provider user %s (attribute %s=%s) is left as created", id, AttributeAccessRequestUID, cr.UID)
	}
	cr.SetConditions(commonv1.Condition{
		Type: accessrequestv1alpha1.TypeProvisioningInterrupted, Status: metav1.ConditionTrue,
		LastTransitionTime: metav1.Now(), Reason: accessrequestv1alpha1.ReasonDecisionWithdrawn, Message: msg,
	})
	e.log.Info("Decision withdrawn while provisioning; remaining steps not sent", "after", after, "keycloakUserId", cr.Status.KeycloakUserID)
	e.rec.Event(cr, plumbingevent.Warning(reasonProvisioningInterrupted, actionCreateUser, errors.New(msg)))
	return true
}

// Delete runs only for a request being deleted that has a CRM copy: a request owns nothing else that its deletion removes. It runs when a request that has a CRM copy is being deleted and the copy is not cleaned up yet: the one cleanup of retention,
// before the finalizer comes off. Deleting a request still never deletes the Keycloak user.
func (e *external) Delete(ctx context.Context, mg resource.Managed) error {
	return ownconflict.Keep(e.cleanUp(ctx, mg), accessrequestv1alpha1.AccessRequestGroupVersionResource.GroupResource(), mg.GetName())
}

func (e *external) cleanUp(ctx context.Context, mg resource.Managed) error {
	cr, ok := mg.(*accessrequestv1alpha1.AccessRequest)
	if !ok {
		return errNotAccessRequest
	}
	if (e.crm == nil || e.ret == nil) && cr.Status.CRM != nil && cr.Status.CRM.RecreatePhase != "" {
		// The CRM was switched off in the middle of the sequence that erases a contact and makes it again: the person is missing from the CRM
		// until it is switched on again, and the request holds the only link to the contact.
		return errortext.New("the contact of this request is being erased and made again and the CRM copy is switched off: the request is kept until it is switched on again")
	}
	if !e.crmCleanupDue(cr) {
		return nil
	}
	if err := e.ret.cleanOnDeletion(ctx, cr); err != nil {
		cr.SetConditions(commonv1.Condition{
			Type: accessrequestv1alpha1.TypeCRMSynced, Status: metav1.ConditionFalse, LastTransitionTime: metav1.Now(),
			Reason: accessrequestv1alpha1.ReasonCRMCleanupPending, Message: err.Error(),
		})
		return err
	}
	return nil
}

// crmCleanupDue reports whether a request being deleted still has a CRM copy to clean up: the CRM is on (with retention, which it
// requires), the copy was attempted or the request's outcome was written (or an earlier cleanup began), and the cleanup is not done and
// recorded. A request never copied, a CRM that is off, and a cleanup already done are released at once.
func (e *external) crmCleanupDue(cr *accessrequestv1alpha1.AccessRequest) bool {
	st := cr.Status.CRM
	if e.crm == nil || e.ret == nil || st == nil {
		return false
	}
	if st.RetentionDoneAt != nil && st.RetentionRecordedAt != nil {
		return false
	}
	return st.CopyAttemptedAt != nil || st.CopiedAt != nil || st.Access != "" || st.SyncedAt != nil || st.RetentionIntentAt != nil || st.RetentionContactID != ""
}

func (e *external) createUser(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest) (bool, error) {
	ctx, end := e.span(ctx, "accessrequest.create_user")
	defer end()

	id, exists, err := e.steps().CreateUser(ctx, provisioningRequest(cr))
	if exists {
		why := fmt.Sprintf("the identity provider answered 409: a user named %q exists", cr.Spec.Username)
		cr.SetConditions(e.conflicted(cr, accessrequestv1alpha1.ReasonUsernameTaken, why+"; nothing was written", e.now()))
		e.rec.Event(cr, plumbingevent.Warning(reasonUsernameTaken, actionCreateUser, errors.New(why)))
		return false, nil
	}
	if err != nil {
		return false, errortext.With(err, "cannot create the identity-provider user")
	}
	// The id is persisted before anything else is sent: every later step
	// addresses this user, and a retry never creates a second one.
	if err := e.persist(ctx, cr, func(st *accessrequestv1alpha1.AccessRequestStatus) {
		st.KeycloakUserID = id
		st.Phase = accessrequestv1alpha1.PhaseUserCreated
	}); err != nil {
		e.log.Info("Created the identity-provider user, but cannot persist its id", "userId", id)
		return false, errortext.With(err, "created the identity-provider user, but cannot persist its id")
	}
	e.log.Info("Created identity-provider user", "userId", id)
	e.rec.Event(cr, plumbingevent.Normal(reasonUserCreated, actionCreateUser,
		fmt.Sprintf("created identity-provider user %q", cr.Spec.Username)))
	return true, nil
}

// sendEmail asks for the set-password email of an account no other one may have gone to.
// The attempt is stored before it is made, in a write that is refused if the request changed:
// after a crash in between nobody can tell whether the email went out, and no other one goes
// to this account.
func (e *external) sendEmail(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest) error {
	ctx, end := e.span(ctx, "accessrequest.actions_email")
	defer end()

	id := cr.Status.KeycloakUserID
	if a := cr.Status.MailAttempt; a != nil && a.AccountID == id && a.Outcome != provisioningv1alpha1.MailNotSent {
		return nil // observeUnsent decides
	}
	cr.Status.MailAttempt = &provisioningv1alpha1.MailAttempt{AccountID: id, At: metav1.NewTime(e.now())}
	derive(cr)
	if err := e.kube.Status().Update(ctx, cr); err != nil {
		return fmt.Errorf("the attempt to send the set-password email cannot be recorded: %w", err)
	}
	e.read = cr.Status.DeepCopy()

	w, err := e.steps().SendMail(ctx, provisioningRequest(cr), id, idp.ActionsEmail{
		Actions:     append([]string(nil), e.opts.EmailActions...),
		Lifespan:    e.opts.EmailLifespan,
		ClientID:    e.opts.EmailClientID,
		RedirectURI: e.opts.EmailRedirectURI,
	})
	outcome := provisioning.OutcomeOfMail(w, err)
	if outcome != provisioning.MailAccepted {
		// The phase stays where it was (an email not queued is not EmailQueued).
		reason := emailFailureReason(w)
		e.emails.add(ctx, reason)
		msg := "the identity provider did not accept the set-password email"
		if w.Status != 0 {
			msg += fmt.Sprintf(" (HTTP %d)", w.Status)
		} else {
			msg += " (" + reason + ")"
		}
		why := accessrequestv1alpha1.ReasonEmailFailed
		var retryAt *metav1.Time
		switch outcome {
		case provisioning.MailRefused:
			msg += "; retried with backoff"
		case provisioning.MailBroke:
			retryAt = &metav1.Time{Time: e.now().Add(provisioning.ReplaceBackoff(cr.Status.AutomaticReplacements))}
			msg += "; the account is replaced by a new one, which gets the email"
		default:
			why = accessrequestv1alpha1.ReasonMailOutcomeUnknown
			msg = emailMayHaveGone
		}
		if outcome == provisioning.MailBroke && cr.Status.AutomaticReplacements >= provisioning.MaxAutomaticReplacements {
			retryAt, msg = nil, fmt.Sprintf("the identity provider answered the set-password email with a server error, also after %d new accounts: to try once more, %s", cr.Status.AutomaticReplacements, provisioning.AskAgain)
		}
		cr.SetConditions(notReady(why, msg))
		over := outcome == provisioning.MailUnsure || outcome == provisioning.MailBroke && retryAt == nil
		if perr := e.persist(ctx, cr, func(st *accessrequestv1alpha1.AccessRequestStatus) {
			if st.MailAttempt != nil {
				st.MailAttempt.Outcome, st.MailAttempt.RetryAt = outcome.Recorded(), retryAt
			}
			if over {
				st.Replacement = nil // what is left is the question of the email
			}
		}); perr != nil {
			return fmt.Errorf("cannot persist what became of the set-password email: %w", perr)
		}
		e.rec.Event(cr, plumbingevent.Warning(reasonEmailFailed, actionSendEmail, errors.New(msg)))
		return errortext.With(err, "cannot send the set-password email")
	}
	// A resend asked before this email is answered by it.
	resend := cr.GetAnnotations()[accessrequestv1alpha1.AnnotationResend]
	at := metav1.Time{Time: e.now()}
	if err := e.persist(ctx, cr, func(st *accessrequestv1alpha1.AccessRequestStatus) {
		st.EmailQueuedAt = &at
		st.Phase = accessrequestv1alpha1.PhaseEmailQueued
		st.MailAttempt, st.Replacement = nil, nil
		if resend != "" {
			st.LastResend = resend
		}
	}); err != nil {
		return errortext.With(err, "sent the set-password email, but cannot persist it")
	}
	cr.SetConditions(commonv1.Available().WithMessage("set-password email queued by the identity provider; awaiting the first sign-in"))
	e.rec.Event(cr, plumbingevent.Normal(reasonEmailQueued, actionSendEmail, "the identity provider accepted the set-password email"))
	return nil
}

// persist writes the status with mutate applied, at once: a step is done only once its answer is in the apiserver.
//
// On a conflict the write is NOT this pass's whole status over the fresh object. Other writers own other fields of the same status: the
// retention sweep's audit record and its cleanup of the CRM copy (status.crm.retention*, cleanupStartedBy). A copy of those that this
// pass read earlier, put back, makes the sweep (or a deletion) repeat a cleanup it has done. What is carried over the fresh object is
// what THIS pass changed since it last knew the stored status (e.read: what Observe was given, then what each write answered): the
// planned changes of Observe, the conditions, and mutate, as a JSON merge patch applied to the fresh status. A field this pass did not
// change stays as the apiserver has it. Without a conflict nothing differs: the write is the update at the resourceVersion read. Either
// way the answer replaces cr: it is the request as the apiserver holds it, so a decision changed meanwhile shows (withdrawn). What two
// writers both change is the later write's (the conditions are one list).
func (e *external) persist(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest, mutate func(*accessrequestv1alpha1.AccessRequestStatus)) error {
	base := e.read
	if base == nil { // not observed (a caller outside a pass): what mutate changes
		base = cr.Status.DeepCopy()
	}
	mutate(&cr.Status)
	derive(cr)
	was := cr.DeepCopy()
	was.Status = *base.DeepCopy()
	changes, err := client.MergeFrom(was).Data(cr)
	if err != nil {
		return errortext.With(err, "cannot work out what this pass changed in the status")
	}
	uid := cr.UID // from before the first write: a refused one may leave cr changed
	err = e.kube.Status().Update(ctx, cr)
	if err == nil {
		e.read = cr.Status.DeepCopy()
		return nil
	}
	if !kerrors.IsConflict(err) {
		return err
	}
	err = retry.RetryOnConflict(retry.DefaultRetry, func() error {
		fresh := &accessrequestv1alpha1.AccessRequest{}
		if gerr := e.reader.Get(ctx, client.ObjectKeyFromObject(cr), fresh); gerr != nil {
			return gerr
		}
		if fresh.UID != uid { // another request of the same name: nothing of this one is written to it
			return kerrors.NewNotFound(accessrequestv1alpha1.SchemeGroupVersion.WithResource(accessrequestv1alpha1.AccessRequestResource).GroupResource(), cr.Name)
		}
		merged, merr := applyMergePatch(fresh, changes)
		if merr != nil {
			return merr
		}
		if uerr := e.kube.Status().Update(ctx, merged); uerr != nil {
			return uerr
		}
		*cr = *merged
		return nil
	})
	if err == nil {
		e.read = cr.Status.DeepCopy()
	}
	return err
}

// applyMergePatch returns obj with the JSON merge patch (RFC 7386) applied: an object member is merged, null deletes, anything else
// (a list too) is replaced.
func applyMergePatch(obj *accessrequestv1alpha1.AccessRequest, patch []byte) (*accessrequestv1alpha1.AccessRequest, error) {
	raw, err := json.Marshal(obj)
	if err != nil {
		return nil, err
	}
	var doc, p map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(patch, &p); err != nil {
		return nil, err
	}
	mergeInto(doc, p)
	raw, err = json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	out := &accessrequestv1alpha1.AccessRequest{}
	if err := json.Unmarshal(raw, out); err != nil {
		return nil, err
	}
	return out, nil
}

func mergeInto(dst, patch map[string]any) {
	for k, v := range patch {
		switch pv := v.(type) {
		case nil:
			delete(dst, k)
		case map[string]any:
			if dm, ok := dst[k].(map[string]any); ok {
				mergeInto(dm, pv)
			} else {
				dst[k] = pv
			}
		default:
			dst[k] = v
		}
	}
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
