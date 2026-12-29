// Package groupmembership reconciles GroupMembership resources: a user's
// direct membership of an identity-provider (Keycloak) group, added while the
// resource exists and removed when it is deleted (joiner and leaver).
//
// The controller writes no membership itself. It creates one
// KeycloakUserGroupMembership of keycloak-config-kog (>= 0.23.0) per
// GroupMembership, which is the only writer of memberships to Keycloak, and
// derives the GroupMembership's status from that object's.
package groupmembership

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	kerrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/krateo-platformops/identity-lifecycle/internal/actionable"
	"github.com/krateo-platformops/identity-lifecycle/internal/ownconflict"
	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"
	"github.com/krateo-platformops/provider-runtime/pkg/meta"
	"github.com/krateo-platformops/provider-runtime/pkg/ratelimiter"
	"github.com/krateo-platformops/provider-runtime/pkg/reconciler"
	"github.com/krateo-platformops/provider-runtime/pkg/resource"

	"github.com/krateo-platformops/audit"
	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/finalizer"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/option"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/said"
	"github.com/krateo-platformops/plumbing/kubeutil/errortext"
	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	"github.com/krateo-platformops/plumbing/kubeutil/eventrecorder"
	"github.com/krateo-platformops/plumbing/ptr"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/trace"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

var errNotGroupMembership error = errortext.New("managed resource is not a GroupMembership custom resource")

// Event reasons/actions: joining and leaving a group are audited.
const (
	reasonGroupJoined plumbingevent.Reason = "IdentityProviderGroupJoined"
	reasonGroupLeft   plumbingevent.Reason = "IdentityProviderGroupLeft"
	reasonGroupKept   plumbingevent.Reason = "IdentityProviderGroupKept"
	// reasonNotAdmitted: the API server refused to create the KOG object.
	reasonNotAdmitted plumbingevent.Reason = "KOGObjectNotAdmitted"

	actionJoinGroup  plumbingevent.Action = "JoinGroup"
	actionLeaveGroup plumbingevent.Action = "LeaveGroup"
)

const tracerName = "github.com/krateo-platformops/identity-lifecycle/internal/controllers/groupmembership"

// Setup adds the controller to the manager once the cluster serves the
// KeycloakUserGroupMembership kind (see gate). It adds nothing, and says why,
// when the controller is disabled, and fails when it is enabled without its KOG configuration (never a silent stop).
func Setup(mgr ctrl.Manager, o option.SetupOptions) error {
	name := reconciler.ControllerName(groupmembershipv1alpha1.GroupMembershipGroupKind)
	log := o.Controller.Logger.WithValues("controller", name)

	opts := o.GroupMembership
	if opts == nil {
		opts = OptionsFromEnv()
	}
	if !opts.Enabled {
		log.Info("GroupMembership controller disabled (" + EnvPrefix + "ENABLED is not true; chart: groupMemberships.enabled): " +
			"no GroupMembership is reconciled, and none is removed when its user leaves")
		return nil
	}
	if opts.KOGConfigurationName == "" || opts.KOGConfigurationNamespace == "" {
		// Never a silent stop: an enabled controller without the configuration the memberships are written
		// with would neither join nor remove anyone, so the process refuses to start.
		return fmt.Errorf("GroupMembership controller is enabled but %sKOG_CONFIGURATION_NAME and %sKOG_CONFIGURATION_NAMESPACE "+
			"(chart: groupMemberships.kog.configurationRef) are not both set", EnvPrefix, EnvPrefix)
	}

	recorder, err := eventrecorder.Create(context.Background(), mgr.GetConfig(), name, nil)
	if err != nil {
		return fmt.Errorf("failed to create event recorder: %w", err)
	}

	requestGroup := ""
	if o.AccessRequest != nil {
		requestGroup = o.AccessRequest.Group
	}
	start := func(context.Context) error {
		r := reconciler.NewReconciler(mgr,
			resource.ManagedKind(groupmembershipv1alpha1.GroupMembershipGroupVersionKind),
			reconciler.WithExternalConnecter(&connector{
				kube:         mgr.GetClient(),
				nsReader:     mgr.GetAPIReader(),
				requestGroup: requestGroup,
				opts:         opts,
				log:          log,
				rec:          plumbingevent.NewAPIRecorder(recorder),
				addresses:    o.IdentityProviderAddresses,
				ownSecret:    o.OwnNamespaceSecretOnly,
				saidOnce:     &said.Said{},
				audit:        o.Audit,
				excluded:     o.Excluded,
				tracer:       otel.Tracer(tracerName),
			}),
			finalizer.Option(mgr.GetClient()),
			reconciler.WithPollInterval(o.Controller.PollInterval),
			reconciler.WithLogger(log),
			reconciler.WithRecorder(plumbingevent.NewAPIRecorder(recorder)),
			reconciler.WithTimeout(o.Controller.Timeout),
		)
		// The controller watches the objects it owns, so a membership the KOG
		// has joined shows in the status at once, not at the next poll.
		return ctrl.NewControllerManagedBy(mgr).
			Named(name).
			WithOptions(o.Controller.ForControllerRuntime()).
			For(&groupmembershipv1alpha1.GroupMembership{}).
			Owns(newKOG(opts)).
			Complete(ratelimiter.New(name, r, o.Controller.GlobalRateLimiter))
	}
	return mgr.Add(&gate{mapper: mgr.GetRESTMapper(), gvk: kogGVK(opts), interval: gateInterval, log: log, start: start})
}

type connector struct {
	kube     client.Client
	nsReader client.Reader // uncached Namespace reads, for the records' preview key
	// requestGroup is the group the AccessRequest controller joins approved users to ("" when it is off):
	// a membership claiming to come from a request is believed only when it is in this group.
	requestGroup string
	opts         *option.GroupMembershipOptions
	log          logging.Logger
	rec          plumbingevent.Recorder
	addresses    idp.AddressList    // empty: every identity provider a resource names is used
	ownSecret    bool               // only a client Secret of the object's own namespace is used
	saidOnce     *said.Said         // the refusals already reported by an event
	audit        *audit.Emitter     // OTLP AuditEvent system of record (D19a); nil => no-op
	excluded     *auditing.Excluded // writes the AUDIT-7 predicate keeps out of the trail
	tracer       trace.Tracer
}

func (c *connector) Connect(ctx context.Context, mg resource.Managed) (reconciler.ExternalClient, error) {
	cr, ok := mg.(*groupmembershipv1alpha1.GroupMembership)
	if !ok {
		return nil, errNotGroupMembership
	}
	// Connect is the one hook that runs on every pass, before Observe and for
	// every GroupMembership, whoever created it: it ensures the label the
	// leaver finds the membership by. A failure is reported and retried on the
	// next pass (a poll, or the next event), and never blocks the membership.
	if err := c.ensureUserLabel(ctx, cr); err != nil {
		c.log.Info("Cannot ensure the user label; the membership is reconciled regardless", "error", err.Error())
		c.rec.Event(cr, plumbingevent.Warning(reasonUserLabelSet, actionLabelUser, err))
	}
	return &external{
		kube:         c.kube,
		nsReader:     c.nsReader,
		requestGroup: c.requestGroup,
		opts:         c.opts,
		resolver:     func(ctx context.Context) (idp.GroupResolver, error) { return c.resolver(ctx, cr) },
		log:          c.log.WithValues("name", cr.Name, "namespace", cr.Namespace, "username", cr.DeclaredUsername(), "accountId", cr.Spec.AccountID, "group", cr.Spec.Group),
		rec:          c.rec,
		saidOnce:     c.saidOnce,
		audit:        c.audit,
		excluded:     c.excluded,
		tracer:       c.tracer,
	}, nil
}

// resolver builds the read-only client that resolves a bare group name, from
// the credentials the GroupMembership carries (deprecated: only a bare name
// needs them).
func (c *connector) resolver(ctx context.Context, cr *groupmembershipv1alpha1.GroupMembership) (idp.GroupResolver, error) {
	hook := cr.Spec.IdentityProvider
	if hook.ClientSecretRef == nil || hook.BaseURL == "" || hook.ClientID == "" {
		return nil, errortext.New("spec.identityProvider.baseURL, clientID and clientSecretRef are required to resolve a group given by bare name; give the group as a path to omit them")
	}
	// Before the Secret is read.
	if err := idp.OwnNamespaceSecret(c.ownSecret, cr.Namespace, hook.ClientSecretRef.Namespace); err != nil {
		return nil, err
	}
	baseURL, err := c.addresses.Use(idp.AddressUse{BaseURL: hook.BaseURL, Realm: hook.Realm, Insecure: hook.Insecure,
		SecretNamespace: hook.ClientSecretRef.Namespace, SecretName: hook.ClientSecretRef.Name, SecretKey: hook.ClientSecretRef.Key})
	if err != nil {
		return nil, err
	}
	clientSecret, err := resource.GetSecret(ctx, c.kube, hook.ClientSecretRef)
	if err != nil {
		return nil, errortext.With(err, "cannot get identity provider client secret")
	}
	if clientSecret == "" {
		// Name the reference, never the value.
		return nil, actionable.With(errortext.New("the identity provider client secret has no value at the key the reference names"),
			fmt.Sprintf("identity provider client secret %s/%s has no value at key %q",
				hook.ClientSecretRef.Namespace, hook.ClientSecretRef.Name, hook.ClientSecretRef.Key))
	}
	return idp.NewKeycloak(idp.KeycloakOpts{
		BaseURL:      baseURL,
		Realm:        hook.Realm,
		ClientID:     hook.ClientID,
		ClientSecret: clientSecret,
		Insecure:     hook.Insecure,
	}), nil
}

type external struct {
	kube     client.Client
	nsReader client.Reader
	// requestGroup: see connector.
	requestGroup string
	opts         *option.GroupMembershipOptions
	// resolver builds the lookup of a bare group name, on first use.
	resolver func(context.Context) (idp.GroupResolver, error)
	log      logging.Logger
	rec      plumbingevent.Recorder
	saidOnce *said.Said
	audit    *audit.Emitter
	excluded *auditing.Excluded
	tracer   trace.Tracer
	previews *auditing.Previews

	// path is the group path Observe settled on, which Create uses.
	path string
	// kog is the object Observe found, which Delete acts on.
	kog *unstructured.Unstructured
}

func (e *external) span(ctx context.Context, name string) (context.Context, func()) {
	tr := e.tracer
	if tr == nil {
		tr = otel.Tracer(tracerName)
	}
	ctx, sp := tr.Start(ctx, name)
	return ctx, func() { sp.End() }
}

// groupPath is the path of the group the membership is for: spec.group when
// it is a path, else the path the one group with that bare name has. ok is
// false while no group has the name (the controller waits for it).
func (e *external) groupPath(ctx context.Context, cr *groupmembershipv1alpha1.GroupMembership) (path string, ok bool, err error) {
	if strings.HasPrefix(cr.Spec.Group, "/") {
		return cr.Spec.Group, true, nil
	}
	r, err := e.resolver(ctx)
	if err != nil {
		return "", false, err
	}
	path, found, err := r.ResolveGroupPath(ctx, cr.Spec.Group)
	if err != nil {
		e.log.Info("Cannot resolve the group to its path", "error", actionable.Text(err))
		return "", false, errortext.With(err, "cannot resolve the group to its path")
	}
	if found && !leadsTo(path, cr.Spec.Group) {
		return "", false, actionable.With(errortext.New("the identity provider answered the lookup of the group with the path of a group that has another name; nothing is requested"),
			fmt.Sprintf("the identity provider answered the lookup of the group %q with the path %q, which is a group of another name; nothing is requested", cr.Spec.Group, path))
	}
	return path, found, nil
}

// leadsTo reports whether path is the full path of a group called name: the name is the last part of the path. Keycloak writes a "/" within a
// name as "~/", so a "/" after a "~" does not begin a part.
func leadsTo(path, name string) bool {
	parent, ok := strings.CutSuffix(path, "/"+strings.ReplaceAll(name, "/", "~/"))
	return ok && !strings.HasSuffix(parent, "~") && (parent == "" || strings.HasPrefix(parent, "/"))
}

// Observe reads the KeycloakUserGroupMembership of this GroupMembership. The
// answer maps onto the reconciler as follows:
//
//   - the object does not exist: the reconciler calls Create (Ready NotMember
//     until the KOG reports), unless a group given by bare name does not exist
//     yet, which is waited for like a missing user: reported as existing and
//     up to date, with phase WaitingForGroup;
//   - the object exists: its status says the rest (member: Ready Available;
//     status.reason names a missing user or group: WaitingForUser,
//     WaitingForGroup; neither: Pending), always up to date: nothing is ever
//     updated in it;
//   - being deleted: the membership exists while the object does, so the
//     finalizer is released when it is gone.
func (e *external) Observe(ctx context.Context, mg resource.Managed) (reconciler.ExternalObservation, error) {
	obs, err := e.observe(ctx, mg)
	return obs, actionable.Ready(mg, err)
}

func (e *external) observe(ctx context.Context, mg resource.Managed) (reconciler.ExternalObservation, error) {
	cr, ok := mg.(*groupmembershipv1alpha1.GroupMembership)
	if !ok {
		return reconciler.ExternalObservation{}, errNotGroupMembership
	}
	realm := cr.Spec.IdentityProvider.Realm
	if meta.WasDeleted(cr) {
		e.saidOnce.Forget(cr.UID) // nothing is kept for an object that is going
	}

	kog := newKOG(e.opts)
	err := e.kube.Get(ctx, types.NamespacedName{Namespace: cr.Namespace, Name: cr.Name}, kog)
	switch {
	case err == nil:
		if !ours(kog, cr) {
			return reconciler.ExternalObservation{}, actionable.With(
				errortext.New("a membership object of the same name exists and was not created for this GroupMembership; it is left alone"),
				fmt.Sprintf("a %s named %s/%s exists and was not created for this GroupMembership; it is left alone", e.opts.KOGKind, cr.Namespace, cr.Name))
		}
		e.kog = kog
		cr.Status.GroupPath, _, _ = unstructured.NestedString(kog.Object, "spec", "group")
		st := readStatus(kog)
		if st.userID != "" || st.groupID != "" {
			changed := cr.Status.UserID != st.userID
			cr.Status.UserID, cr.Status.GroupID = st.userID, st.groupID
			// The time the id was read, refreshed at most every userIDObservedEvery (each write of the status wakes this
			// controller again), and at once when the id changes.
			if st.userID != "" && (changed || cr.Status.UserIDObservedAt == nil || time.Since(cr.Status.UserIDObservedAt.Time) >= userIDObservedEvery) {
				cr.Status.UserIDObservedAt = ptr.To(metav1.Now())
			}
		}
		if st.member != nil {
			cr.Status.Member = ptr.To(*st.member)
		}
		// What the account is called now: the name a membership by name asks for, or what the provider reports.
		switch {
		case cr.Spec.Username != "":
			cr.Status.Username = cr.Spec.Username
		case st.name != "":
			cr.Status.Username = st.name
		}
		if meta.WasDeleted(cr) {
			// Ready reads Deleting on the deletion path (the runtime writes it too).
			cr.SetConditions(commonv1.Deleting())
			return reconciler.ExternalObservation{ResourceExists: true, ResourceUpToDate: true}, nil
		}
		lostExpected := lostExpectedUserID(cr, kog)
		if want, have := cr.Spec.ExpectedUserID, expectedUserIDOf(kog); want != have && !lostExpected {
			// (Deleting never gets here: it must always work, whatever the object carries.)
			// The object is immutable: it was created without the id (or with another), by an earlier
			// release or a provider that does not have the field. It is said, never ignored.
			return reconciler.ExternalObservation{}, actionable.With(
				errortext.New("the membership object does not carry spec.expectedUserId of this GroupMembership (it is immutable there): delete the membership object to have it created again with the id"),
				fmt.Sprintf("the %s %s/%s does not carry spec.expectedUserId of this GroupMembership (it is immutable there): delete the %s to have it created again with the id", e.opts.KOGKind, cr.Namespace, cr.Name, e.opts.KOGKind))
		}
		lostID := lostAccountID(cr, kog)
		if want, have := cr.Spec.AccountID, accountIDOf(kog); want != have && !lostID {
			if have != "" {
				// The object binds another account than the id this membership names. It is immutable there: nothing is rebound, and
				// the object is never to be deleted for it (that would take the person out of the group).
				return reconciler.ExternalObservation{}, actionable.With(
					errortext.New("the membership object binds another account than spec.accountId of this GroupMembership (it is immutable there): nothing is changed and the membership stays as the provider has it"),
					fmt.Sprintf("the %s %s/%s binds another account than spec.accountId of this GroupMembership (it is immutable there): nothing is changed and the membership stays as the provider has it", e.opts.KOGKind, cr.Namespace, cr.Name))
			}
			return reconciler.ExternalObservation{}, actionable.With(
				errortext.New("the membership object does not carry spec.accountId of this GroupMembership (it is immutable there): delete the membership object to have it created again"),
				fmt.Sprintf("the %s %s/%s does not carry spec.accountId of this GroupMembership (it is immutable there): delete the %s to have it created again", e.opts.KOGKind, cr.Namespace, cr.Name, e.opts.KOGKind))
		}
		if cr.GetCondition(groupmembershipv1alpha1.TypeAdmitted).Status == metav1.ConditionFalse {
			// The object exists: the API server admitted it.
			cr.SetConditions(commonv1.Condition{
				Type: groupmembershipv1alpha1.TypeAdmitted, Status: metav1.ConditionTrue,
				LastTransitionTime: metav1.Now(), Reason: groupmembershipv1alpha1.ReasonAdmitted,
				Message: "the API server admits the " + e.opts.KOGKind,
			})
		}
		e.derive(ctx, cr, st, realm)
		if lostExpected {
			cr.SetConditions(notReady(groupmembershipv1alpha1.ReasonExpectedUserIDMissing, msgExpectedUserIDMissing))
		}
		if lostID {
			// Nothing is joined or left because of it: the phase, Member and the KOG object stay as they are, and Ready says what is
			// missing and how to put it back. The id is not in the message.
			cr.SetConditions(notReady(groupmembershipv1alpha1.ReasonAccountIDMissing, msgAccountIDMissing))
		}
		return reconciler.ExternalObservation{ResourceExists: true, ResourceUpToDate: true}, nil

	case !kerrors.IsNotFound(err):
		return reconciler.ExternalObservation{}, errortext.With(err, "cannot read the membership object")
	}

	// No object. When deleting, the membership is gone with it.
	if meta.WasDeleted(cr) {
		cr.SetConditions(commonv1.Deleting())
		return reconciler.ExternalObservation{ResourceExists: false}, nil
	}

	if cr.Spec.Username == "" && cr.Spec.AccountID == "" {
		// Nothing names the person: no object is made (and none is made by a guess). The way back is the same.
		return reconciler.ExternalObservation{}, errortext.New("this membership has neither spec.username nor spec.accountId, so no membership object is made for it: set spec.accountId to the value of status.userId (the only change a membership without a username or an accountId accepts)")
	}

	path, found, err := e.groupPath(ctx, cr)
	if idp.IsRefused(err) {
		e.notListed(cr, err)
		return reconciler.ExternalObservation{ResourceExists: true, ResourceUpToDate: true}, nil
	}
	if err != nil {
		return reconciler.ExternalObservation{}, err
	}
	e.saidOnce.Forget(cr.UID)
	if !found {
		cr.Status.Phase = groupmembershipv1alpha1.PhaseWaitingForGroup
		cr.SetConditions(notReady(groupmembershipv1alpha1.ReasonGroupNotFound,
			fmt.Sprintf("no group named %q exists in realm %q yet; retried every poll", cr.Spec.Group, realm)))
		e.excluded.Add(ctx, auditing.ActionReconcile, auditing.ReasonWaiting, 1)
		return reconciler.ExternalObservation{ResourceExists: true, ResourceUpToDate: true}, nil
	}
	e.path = path
	cr.Status.GroupPath = path
	if isMember(cr) {
		// An existing membership keeps its status through the creation of the
		// object (the upgrade of a GroupMembership that is a member already):
		// it does not leave Member while the KOG reads it for the first time.
		cr.SetConditions(commonv1.Available().WithMessage(
			fmt.Sprintf("%s is a member of group %q (as observed before the membership was handed to the KOG)", who(cr), path)))
	} else {
		cr.Status.Phase = groupmembershipv1alpha1.PhasePending
		cr.SetConditions(notReady(groupmembershipv1alpha1.ReasonNotMember,
			fmt.Sprintf("the membership of %s in group %q is not requested yet", who(cr), path)))
	}
	return reconciler.ExternalObservation{ResourceExists: false}, nil
}

// notListed records that the group is not looked up, because the settings do not let the controller use what spec.identityProvider
// asks for.
// The object is reported as up to date by the caller: it is looked at again at the next poll, not retried.
func (e *external) notListed(cr *groupmembershipv1alpha1.GroupMembership, err error) {
	msg := "the group is not looked up and the membership is not requested: " + err.Error()
	reason := userlifecyclev1alpha1.ReasonIdentityProviderNotListed
	if !idp.IsNotListed(err) {
		reason = userlifecyclev1alpha1.ReasonSecretNamespaceNotAllowed
	}
	if old := cr.GetCondition(commonv1.TypeReady); old.Reason != reason || old.Message != msg {
		if e.saidOnce.First(cr.UID, msg) {
			e.rec.Event(cr, plumbingevent.Warning(plumbingevent.Reason(reason), "CheckIdentityProvider", errors.New(msg)))
		}
	}
	if !isMember(cr) {
		cr.Status.Phase = groupmembershipv1alpha1.PhasePending
	}
	cr.SetConditions(notReady(reason, msg))
}

func isMember(cr *groupmembershipv1alpha1.GroupMembership) bool {
	return cr.Status.Member != nil && *cr.Status.Member && cr.Status.Phase == groupmembershipv1alpha1.PhaseMember
}

// derive sets the phase and the conditions from the KOG's status.
func (e *external) derive(ctx context.Context, cr *groupmembershipv1alpha1.GroupMembership, st kogStatus, realm string) {
	group := cr.Status.GroupPath
	switch {
	case st.member != nil && *st.member:
		cr.Status.Phase = groupmembershipv1alpha1.PhaseMember
		cr.SetConditions(commonv1.Available().WithMessage(
			fmt.Sprintf("%s is a member of group %q", who(cr), group)))
		e.excluded.Add(ctx, auditing.ActionReconcile, auditing.ReasonUnchanged, 1)

	case st.member == nil && isMember(cr):
		// The object was created this pass for a membership that was in effect
		// (status written by the previous release); the KOG has not observed
		// it yet. Keep Member until it says otherwise.
		cr.SetConditions(commonv1.Available().WithMessage(
			fmt.Sprintf("%s is a member of group %q (as observed before the membership was handed to the KOG)", who(cr), group)))

	case strings.HasPrefix(st.reason, reasonUserPrefix):
		cr.Status.Phase = groupmembershipv1alpha1.PhaseWaitingForUser
		msg := fmt.Sprintf("user %q does not exist in realm %q yet (e.g. before the first login); retried every poll", cr.Spec.Username, realm)
		if cr.Spec.AccountID != "" {
			msg = fmt.Sprintf("no account with id %q exists in realm %q yet; retried every poll", cr.Spec.AccountID, realm)
		}
		cr.SetConditions(notReady(groupmembershipv1alpha1.ReasonUserNotFound, msg))
		e.excluded.Add(ctx, auditing.ActionReconcile, auditing.ReasonWaiting, 1)

	case strings.HasPrefix(st.reason, reasonMismatchPrefix):
		// An account holds the name with another id than spec.expectedUserId. No id is in the message.
		cr.Status.Phase = groupmembershipv1alpha1.PhaseWaitingForUser
		cr.SetConditions(notReady(groupmembershipv1alpha1.ReasonUserIDMismatch,
			fmt.Sprintf("the account found in realm %q for this membership is not the one it is for (spec.expectedUserId); nothing is joined", realm)))
		e.excluded.Add(ctx, auditing.ActionReconcile, auditing.ReasonWaiting, 1)

	case strings.HasPrefix(st.reason, reasonGroupPrefix):
		cr.Status.Phase = groupmembershipv1alpha1.PhaseWaitingForGroup
		cr.SetConditions(notReady(groupmembershipv1alpha1.ReasonGroupNotFound,
			fmt.Sprintf("group %q does not exist in realm %q yet; retried every poll", group, realm)))
		e.excluded.Add(ctx, auditing.ActionReconcile, auditing.ReasonWaiting, 1)

	default:
		cr.Status.Phase = groupmembershipv1alpha1.PhasePending
		cr.SetConditions(notReady(groupmembershipv1alpha1.ReasonNotMember,
			fmt.Sprintf("%s is not a member of group %q yet", who(cr), group)))
	}
}

// Create asks the KOG to add the membership, by creating its object.
func (e *external) Create(ctx context.Context, mg resource.Managed) error {
	return ownconflict.Keep(e.create(ctx, mg), groupmembershipv1alpha1.GroupMembershipGroupVersionResource.GroupResource(), mg.GetName())
}

func (e *external) create(ctx context.Context, mg resource.Managed) error {
	cr, ok := mg.(*groupmembershipv1alpha1.GroupMembership)
	if !ok {
		return errNotGroupMembership
	}
	ctx, end := e.span(ctx, "groupmembership.join")
	defer end()
	if e.path == "" {
		return errortext.New("no group path was settled by the observation")
	}

	kog := buildKOG(cr, e.opts, e.path)
	if cr.Spec.ExpectedUserID != "" {
		// A provider whose CRD has no spec.expectedUserId would prune the field and join by name alone: the
		// guard would be silently gone. A dry-run create shows what the API server keeps, before anything exists.
		probe := kog.DeepCopy()
		if err := e.kube.Create(ctx, probe, client.DryRunAll); err == nil && expectedUserIDOf(probe) != cr.Spec.ExpectedUserID {
			return errortext.New("the installed membership kind does not have spec.expectedUserId (keycloak-provider-kog 0.29.0 or later has it): not created, so that the membership is never joined by name alone")
		}
	}
	if cr.Spec.AccountID != "" {
		// The same guard for the account id: a provider whose CRD has no spec.accountId would prune it and
		// leave an object that names nobody. Refused here, never created by a name.
		probe := kog.DeepCopy()
		err := e.kube.Create(ctx, probe, client.DryRunAll)
		if (err == nil && accountIDOf(probe) != cr.Spec.AccountID) || wantsUsername(err) {
			return errortext.New("the installed membership kind does not have spec.accountId (a keycloak-provider-kog that binds memberships to an account id has it): not created, so that the membership is never made by a name")
		}
	}
	if err := e.kube.Create(ctx, kog); err != nil {
		if kerrors.IsAlreadyExists(err) {
			return nil // created since Observe: the next observation reads it
		}
		e.emitKOG(ctx, cr, kog, auditActionJoinGroup, "create", "POST", err)
		if isNotAdmitted(err) {
			// The API server refused the object: Forbidden (an admission policy that
			// does not admit this namespace, missing RBAC, ...) or Invalid (validation).
			// Say so on Ready, with its answer verbatim, and on an event. The error is
			// still returned, so the reconciler retries with backoff and the condition
			// clears when the object is admitted.
			msg := fmt.Sprintf("the API server refused to create the %s %s/%s (an admission policy that does not admit this namespace, missing RBAC, or validation), so the membership is not requested; retried with backoff: %s",
				e.opts.KOGKind, kog.GetNamespace(), kog.GetName(), err.Error())
			cr.Status.Phase = groupmembershipv1alpha1.PhaseNotAdmitted
			cr.SetConditions(commonv1.Condition{
				Type: groupmembershipv1alpha1.TypeAdmitted, Status: metav1.ConditionFalse,
				LastTransitionTime: metav1.Now(), Reason: groupmembershipv1alpha1.ReasonNotAdmitted, Message: msg,
			})
			e.rec.Event(cr, plumbingevent.Warning(reasonNotAdmitted, actionJoinGroup, errors.New(msg)))
			// Persist it here: when Create fails, provider-runtime re-reads the object into
			// the managed resource (UpdateCriticalAnnotations, api.go:45), which drops what
			// Create set only in memory, and then sets Ready=Creating (a Ready NotAdmitted
			// would be replaced): hence its own condition type, Admitted, that the runtime
			// never writes.
			if uerr := e.kube.Status().Update(ctx, cr); uerr != nil {
				e.log.Info("Cannot record NotAdmitted in the status", "error", uerr.Error())
			}
		}
		return errortext.With(err, "cannot create the membership object")
	}
	if cr.GetCondition(groupmembershipv1alpha1.TypeAdmitted).Status == metav1.ConditionFalse {
		cr.SetConditions(commonv1.Condition{
			Type: groupmembershipv1alpha1.TypeAdmitted, Status: metav1.ConditionTrue,
			LastTransitionTime: metav1.Now(), Reason: groupmembershipv1alpha1.ReasonAdmitted,
			Message: "the API server admits the " + e.opts.KOGKind,
		})
	}
	if isMember(cr) {
		// The user was a member already (the object is new, the membership is
		// not): the KOG observes the new object first and finds it up to date
		// (status.member true), so it only reads: no PUT. Nothing changes, nothing is recorded.
		e.excluded.Add(ctx, auditActionJoinGroup, auditing.ReasonAlreadyApplied, 1)
		e.log.Info("Handed an existing membership to the KOG", "group", e.path)
		return nil
	}
	msg := fmt.Sprintf("asked the KOG to add %s to group %q", who(cr), e.path)
	e.log.Info("Requested group membership", "group", e.path)
	e.rec.Event(cr, plumbingevent.Normal(reasonGroupJoined, actionJoinGroup, msg))
	e.emitKOG(ctx, cr, kog, auditActionJoinGroup, "create", "POST", nil)
	return nil
}

// Update is never called: Observe reports an existing object as up to date,
// because nothing in it can change (username, group and realm are immutable).
func (e *external) Update(context.Context, resource.Managed) error { return nil }

// Delete asks the KOG to remove the membership, by deleting its object. The
// KOG leaves the group, verifies it, and only then lets the object go; Observe
// reports it existing until then, so the finalizer is held for exactly that
// long. A membership that is not in effect (the KOG says it is not a member
// and why: the user or the group is not found) changes nothing and is not
// recorded; every other report is treated as a membership that may be in effect
// (kogStatus.notInEffect).
//
// The object is deleted only once the KOG has reported on it (status.member is
// set): an object the KOG has not processed yet carries no finalizer of its
// own, so deleting it would be immediate, no leave would reach Keycloak, and
// the finalizer here would be released with the user still in the group. This
// holds a freshly created object (the hand-over of a membership written by the
// previous release) and any time the KOG is not running. While held, Delete
// returns an error (the finalizer stays, the pass is retried), Ready says why,
// and nothing is recorded. No object at all means nothing to leave.
func (e *external) Delete(ctx context.Context, mg resource.Managed) error {
	return ownconflict.Keep(e.leave(ctx, mg), groupmembershipv1alpha1.GroupMembershipGroupVersionResource.GroupResource(), mg.GetName())
}

func (e *external) leave(ctx context.Context, mg resource.Managed) error {
	cr, ok := mg.(*groupmembershipv1alpha1.GroupMembership)
	if !ok {
		return errNotGroupMembership
	}
	ctx, end := e.span(ctx, "groupmembership.leave")
	defer end()

	kog := e.kog
	if kog == nil || !kog.GetDeletionTimestamp().IsZero() {
		return nil // nothing to delete, or the KOG is leaving the group already
	}
	// e.kog is what Observe of this same pass read, from the API server: the client does not cache unstructured objects.
	st := readStatus(kog)
	if st.member == nil {
		msg := fmt.Sprintf("the leave waits for the KOG's first report (status.member) on the %s %s/%s; the membership is kept until then",
			e.opts.KOGKind, kog.GetNamespace(), kog.GetName())
		cr.SetConditions(commonv1.Deleting().WithMessage(msg))
		return errortext.New("the leave waits for the KOG's first report (status.member); the membership is kept until then")
	}
	// Another GroupMembership that is not being deleted may declare the same membership: then this object goes
	// and the membership stays. Decided again on every attempt, and the annotation follows the decision.
	var keeper *groupmembershipv1alpha1.GroupMembership
	if !st.notInEffect() {
		var err error
		if keeper, err = e.coveredBy(ctx, cr, kog); err != nil {
			msg := fmt.Sprintf("the leave waits: %s; the membership is kept until it can be told", actionable.Text(err))
			cr.SetConditions(commonv1.Deleting().WithMessage(msg))
			return errortext.With(err, "the leave waits; the membership is kept until it can be told")
		}
	}
	if err := e.setOrphan(ctx, kog, keeper != nil); err != nil {
		cr.SetConditions(commonv1.Deleting().WithMessage(actionable.Text(err)))
		return err
	}
	uid := kog.GetUID()
	err := e.kube.Delete(ctx, kog, client.Preconditions{UID: &uid})
	if kerrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		e.emitKOG(ctx, cr, kog, auditActionLeaveGroup, "delete", "DELETE", err)
		return errortext.With(err, "cannot delete the membership object")
	}
	if keeper != nil {
		// The person stays in the group: no "left the group" record, and the delete write is counted as excluded.
		msg := fmt.Sprintf("the membership of %s in group %q stays: GroupMembership %s/%s, which is not being deleted, declares it too; only this object is removed",
			who(cr), cr.Status.GroupPath, keeper.Namespace, keeper.Name)
		cr.SetConditions(commonv1.Deleting().WithMessage(msg))
		e.log.Info("Membership kept: another GroupMembership declares it", "other", keeper.Namespace+"/"+keeper.Name)
		e.rec.Event(cr, plumbingevent.Normal(reasonGroupKept, actionLeaveGroup, msg))
		e.excluded.Add(ctx, auditActionLeaveGroup, auditing.ReasonAlreadyApplied, 1)
		return nil
	}
	if st.notInEffect() {
		e.excluded.Add(ctx, auditActionLeaveGroup, auditing.ReasonAlreadyApplied, 1)
		e.log.Info("Membership was not in effect")
		return nil
	}
	msg := fmt.Sprintf("asked the KOG to remove %s from group %q", who(cr), cr.Status.GroupPath)
	e.log.Info("Requested leaving the group")
	e.rec.Event(cr, plumbingevent.Normal(reasonGroupLeft, actionLeaveGroup, msg))
	e.emitKOG(ctx, cr, kog, auditActionLeaveGroup, "delete", "DELETE", nil)
	return nil
}

// isNotAdmitted: the API server refused the object itself: Forbidden (admission,
// RBAC) or Invalid (validation).
func isNotAdmitted(err error) bool { return kerrors.IsForbidden(err) || kerrors.IsInvalid(err) }

func notReady(reason commonv1.ConditionReason, msg string) commonv1.Condition {
	return commonv1.Condition{
		Type:               commonv1.TypeReady,
		Status:             metav1.ConditionFalse,
		LastTransitionTime: metav1.Now(),
		Reason:             reason,
		Message:            msg,
	}
}

// gateInterval is how often the gate looks again for the kind.
const gateInterval = 30 * time.Second

// userIDObservedEvery is how often status.userIdObservedAt is refreshed while the id stays the same.
const userIDObservedEvery = 2 * time.Minute

// who names the person of a membership in a message: the name when it is known
// (spec.username, or what the provider reported for an account id), otherwise
// the account id and that its name is not known yet. Never a placeholder name.
func who(cr *groupmembershipv1alpha1.GroupMembership) string {
	if n := cr.DeclaredUsername(); n != "" {
		return fmt.Sprintf("user %q", n)
	}
	if cr.Spec.AccountID == "" {
		return "the account of this membership (its name is not known yet)"
	}
	return fmt.Sprintf("the account with id %q (its name is not known yet)", cr.Spec.AccountID)
}

// wantsUsername: the API server refused an object that has only an account id because spec.username is
// required, which is what a provider whose CRD has not got spec.accountId says (it pruned the field).
func wantsUsername(err error) bool {
	var se *kerrors.StatusError
	if !errors.As(err, &se) || !kerrors.IsInvalid(se) || se.ErrStatus.Details == nil {
		return false
	}
	for _, c := range se.ErrStatus.Details.Causes {
		if c.Field == "spec.username" && c.Type == metav1.CauseTypeFieldValueRequired {
			return true
		}
	}
	return false
}

// msgAccountIDMissing is the Ready message of a membership that has neither spec.username nor spec.accountId. It names no id.
const msgAccountIDMissing = "spec.accountId is missing from this membership (it has neither spec.username nor spec.accountId), but the " +
	"membership object of the provider still binds the account and the person stays in the group. Put it back: set spec.accountId to the value of " +
	"status.userId (the only change a membership without a username or an accountId accepts); nothing else is needed, and nothing is removed meanwhile."

// lostAccountID: the membership has neither spec.username nor spec.accountId while the object the provider reads is bound to an
// account by id. Nothing in the membership is touched because of it: Observe says it on Ready (and never asks to delete that object,
// which would take the person out of the group).
func lostAccountID(cr *groupmembershipv1alpha1.GroupMembership, kog *unstructured.Unstructured) bool {
	return cr.Spec.Username == "" && cr.Spec.AccountID == "" && accountIDOf(kog) != ""
}

// msgExpectedUserIDMissing is the Ready message of a membership by name without spec.expectedUserId while the provider's object carries
// it. No id is in it. spec.expectedUserId cannot be put back (it can be given only when the membership is made).
const msgExpectedUserIDMissing = "spec.expectedUserId is missing from this membership, but the membership object of the provider still carries it and the " +
	"person stays in the group. It cannot be added to an existing membership: create a second GroupMembership for the same person, group and realm " +
	"with spec.expectedUserId, wait until it is a Member, and then delete this one (the person stays). Never delete the provider's object."

// lostExpectedUserID: a membership by name without spec.expectedUserId while the object the provider reads carries one.
func lostExpectedUserID(cr *groupmembershipv1alpha1.GroupMembership, kog *unstructured.Unstructured) bool {
	return cr.Spec.Username != "" && cr.Spec.ExpectedUserID == "" && expectedUserIDOf(kog) != ""
}
