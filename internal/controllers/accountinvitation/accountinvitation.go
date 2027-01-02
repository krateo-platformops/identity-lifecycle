// Package accountinvitation reconciles AccountInvitations: an administrator invites a
// person, and the controller creates the account, joins its groups and has the identity
// provider mail the person a link to set their password.
//
// An account gets one mail: asked to send it again, the controller replaces the account
// (replace.go).
//
// Every step is stored in the status before the next one is sent, so a pass that starts
// again repeats none that is done. A step that fails is tried again at a time that is
// stored too: whatever wakes the controller, nothing is sent before it.
//
// The object is trusted only as the admission policy leaves it: without the stamp of the
// inviting person nothing is done, and nobody is asked anything.
package accountinvitation

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/trace"
	"k8s.io/apimachinery/pkg/api/equality"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/identity-lifecycle/internal/actionable"
	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"

	"github.com/krateo-platformops/identity-lifecycle/apis/accountinvitation/v1alpha1"
	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	provisioningv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/provisioning/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/authn"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/krateo-platformops/identity-lifecycle/internal/naming"
	"github.com/krateo-platformops/identity-lifecycle/internal/provisioning"
)

const tracerName = "github.com/krateo-platformops/identity-lifecycle/internal/controllers/accountinvitation"

// AttributeInvitationUID is the user attribute that carries the invitation's UID: the
// proof that an account is this invitation's. It is the attribute access requests use, on
// purpose: the realm's user profile declares it already (edit and view for admins only),
// so that no realm is without it, and a UID says by itself which object it means. In a
// realm that drops it, an account whose creation lost its answer is never recognised.
const AttributeInvitationUID = "krateo-access-request-uid"

// Defaults.
const (
	DefaultBackoffBase    = 30 * time.Second
	DefaultBackoffMax     = 15 * time.Minute
	DefaultResendInterval = time.Minute
	// membershipPoll is the least often a pending group is looked at; its GroupMembership
	// wakes the invitation earlier.
	membershipPoll = time.Minute
	// replacePoll is that while an account is being replaced, which leaves it disabled or
	// without its mail meanwhile.
	replacePoll = 10 * time.Second
)

// Event reasons and actions.
const (
	reasonAccountCreated    plumbingevent.Reason = "AccountCreated"
	reasonAccountLeft       plumbingevent.Reason = "AccountLeftBehind"
	reasonMailSent          plumbingevent.Reason = "InvitationMailSent"
	reasonSignedIn          plumbingevent.Reason = "SignedIn"
	reasonWithdrawn         plumbingevent.Reason = "InvitationWithdrawn"
	reasonKept              plumbingevent.Reason = "AccountKept"
	reasonSignedInMeanwhile plumbingevent.Reason = "SignedInDuringWithdrawal"
	reasonReplacing         plumbingevent.Reason = "ReplacingAccount"

	actionProvision plumbingevent.Action = "Provision"
	actionWithdraw  plumbingevent.Action = "Withdraw"
	actionReplace   plumbingevent.Action = "ReplaceAccount"
)

// Accounts closes an account (idp.Gateway).
type Accounts interface {
	Disable(ctx context.Context, username string) (idp.Write, error)
	Logout(ctx context.Context, username string) (idp.Write, error)
}

// Remover deletes an account for good and reads what decides whether it may (idp.Keycloak).
// A withdrawal and a replacement use it, for an account of this invitation that nobody ever
// signed in to.
type Remover interface {
	provisioning.Inspector
	// Credentials are the types of the account's credentials; the retention deletes no account that has one.
	Credentials(ctx context.Context, id string) ([]string, error)
	DeleteUser(ctx context.Context, id string) (idp.Write, error)
}

// Groups tells whether a group exists (idp.Keycloak).
type Groups interface {
	GroupExists(ctx context.Context, path string) (bool, error)
}

// Settings of the controller.
type Settings struct {
	Rules GroupRules
	// RefusedNames are the lists of names no new account may have.
	RefusedNames naming.Refused
	// Realm the memberships are written in; Issuer as in its ID tokens.
	Realm, Issuer string
	// NamesReserved: usernames are reserved at authn before the first sign-in.
	NamesReserved bool
	// Mail is what the person is asked to do, and where the link leads.
	Mail idp.ActionsEmail
	// BackoffBase and BackoffMax: the wait after a failed attempt doubles from the base
	// up to the maximum.
	BackoffBase, BackoffMax time.Duration
	// ResendInterval is the least time between two mails to one person.
	ResendInterval time.Duration
	// PollInterval is how often a person who has not signed in yet is looked for.
	PollInterval time.Duration
	// Retention is how long after its creation an invitation is deleted; zero is never.
	Retention time.Duration
}

// Reconciler reconciles AccountInvitations.
type Reconciler struct {
	kube     client.Client
	reader   client.Reader // uncached: every decision is on the stored status
	steps    *provisioning.Steps
	accounts Accounts
	remover  Remover
	groups   Groups
	opts     Settings
	log      logging.Logger
	rec      plumbingevent.Recorder
	audit    *audit.Emitter
	tracer   trace.Tracer
	now      func() time.Time
}

// NewReconciler builds the reconciler. steps carries the clients.
func NewReconciler(steps *provisioning.Steps, accounts Accounts, remover Remover, groups Groups, s Settings, log logging.Logger, rec plumbingevent.Recorder) *Reconciler {
	if s.BackoffBase <= 0 {
		s.BackoffBase = DefaultBackoffBase
	}
	if s.BackoffMax < s.BackoffBase {
		s.BackoffMax = max(s.BackoffBase, DefaultBackoffMax)
	}
	if s.ResendInterval <= 0 {
		s.ResendInterval = DefaultResendInterval
	}
	if s.PollInterval <= 0 {
		s.PollInterval = membershipPoll
	}
	return &Reconciler{kube: steps.Kube, reader: steps.Reader, steps: steps, accounts: accounts, remover: remover, groups: groups, opts: s,
		log: log, rec: rec, audit: steps.Audit, tracer: otel.Tracer(tracerName), now: time.Now}
}

// again asks for another pass after d.
func again(d time.Duration) (reconcile.Result, error) {
	return reconcile.Result{RequeueAfter: max(d, time.Second)}, nil
}

// Reconcile implements reconcile.Reconciler.
func (r *Reconciler) Reconcile(ctx context.Context, req reconcile.Request) (reconcile.Result, error) {
	ctx, span := r.tracer.Start(ctx, "accountinvitation.reconcile")
	defer span.End()

	inv := &v1alpha1.AccountInvitation{}
	if err := r.reader.Get(ctx, req.NamespacedName, inv); err != nil {
		return reconcile.Result{}, client.IgnoreNotFound(err)
	}
	owned := controllerutil.ContainsFinalizer(inv, v1alpha1.Finalizer)
	if !inv.DeletionTimestamp.IsZero() {
		if !owned {
			return reconcile.Result{}, nil
		}
		return r.withdraw(ctx, inv)
	}

	// Finished objects included: every stored object gets its resendEffect.
	// An object never looked at gets it with its first write.
	if inv.Status.Phase != "" && inv.Status.ResendEffect == "" {
		if err := r.store(ctx, inv, func(*v1alpha1.AccountInvitationStatus) {}); err != nil {
			return reconcile.Result{}, err
		}
	}

	// With the period off nothing says any more when this one is deleted.
	if r.opts.Retention <= 0 && inv.Status.Retention != nil {
		if err := r.noRetention(ctx, inv); err != nil {
			return reconcile.Result{}, err
		}
	}

	// The stamp is the admission policy's. A ServiceAccount never invites; the policy
	// refuses it too.
	by := inv.GetAnnotations()[v1alpha1.AnnotationInvitedBy]
	if by == "" || strings.HasPrefix(by, "system:serviceaccount:") {
		return r.fail(ctx, inv, v1alpha1.ReasonNotAttributed, "the invitation does not say who invited; nothing was done", true)
	}
	switch inv.Status.Phase {
	case v1alpha1.PhaseSignedIn:
		if inv.Status.AccountDisabled {
			return r.disabledAfterSignIn(ctx, inv)
		}
		return reconcile.Result{}, r.release(ctx, inv)
	case v1alpha1.PhaseFailed:
		if owned && inv.Status.KeycloakUserID == "" {
			return r.lateAccount(ctx, inv)
		}
		return reconcile.Result{}, nil
	}
	if p := inv.Status.Replacement; p != nil && !p.Removed {
		return r.replace(ctx, inv)
	}
	if inv.Status.AccountDisabled {
		if err := r.lookEnabled(ctx, inv); err != nil {
			return reconcile.Result{}, err
		}
	}
	if inv.Status.MailSentAt != nil {
		return r.await(ctx, inv)
	}
	// An account that was not replaced, or that a replacement left disabled, with no mail
	// known to have gone out: nothing is reserved or asked for it again, and what is said
	// of it stands until somebody asks for a mail.
	if a := inv.Status.MailAttempt; a != nil && a.AccountID == inv.Status.KeycloakUserID && r.notAdmitted(inv) == "" &&
		(inv.Status.AccountDisabled || inv.GetCondition(commonv1.TypeReady).Reason == v1alpha1.ReasonNotReplaced) {
		return r.unmailed(ctx, inv)
	}
	if d := r.untilNext(inv); d > 0 {
		return again(d)
	}
	inv.Status.InvitedBy = by // stored with the first write below
	return r.provision(ctx, inv)
}

// provision brings the invitation to its first mail.
func (r *Reconciler) provision(ctx context.Context, inv *v1alpha1.AccountInvitation) (reconcile.Result, error) {
	// A finalizer and no id: a creation was started, and nobody learned what came of it.
	unanswered := inv.Status.KeycloakUserID == "" && controllerutil.ContainsFinalizer(inv, v1alpha1.Finalizer)
	if unanswered {
		// A pass stopped around the creation of the account. What came of it is found
		// before anything else is asked: whatever the answers are now, an account that
		// exists has to be known, or nobody would ever close it.
		own, err := r.ownAccount(ctx, inv)
		if err == nil && own != nil {
			err = r.created(ctx, inv, own.ID)
		}
		if err != nil {
			return r.later(ctx, inv, v1alpha1.ReasonIdentityProviderUnavailable, "the identity provider could not be asked for the account", err)
		}
	}
	if g := r.notAdmitted(inv); g != "" {
		if inv.Status.KeycloakUserID == "" {
			return r.fail(ctx, inv, v1alpha1.ReasonGroupNotAllowed, fmt.Sprintf("group %s is not allowed; no account was created", g), !unanswered)
		}
		return r.narrowed(ctx, inv, g)
	}
	if inv.Status.KeycloakUserID == "" {
		if done, res, err := r.account(ctx, inv, unanswered); !done || err != nil {
			return res, err
		}
	}
	if inv.Status.UsernameReservedAt == nil {
		if done, res, err := r.reserve(ctx, inv); !done || err != nil {
			return res, err
		}
	}
	if done, res, err := r.join(ctx, inv); !done || err != nil {
		return res, err
	}
	return r.firstMail(ctx, inv)
}

// notAdmitted is the first group of the invitation the settings do not allow now, "" when
// there is none.
func (r *Reconciler) notAdmitted(inv *v1alpha1.AccountInvitation) string {
	for _, g := range inv.Spec.Groups {
		if !r.opts.Rules.Admits(g) {
			return g
		}
	}
	return ""
}

// narrowed ends an invitation whose group the settings allowed when it was admitted and do
// not allow now: the account does not stay open. The rules hold until the first sign-in,
// and a sign-in that came first wins.
func (r *Reconciler) narrowed(ctx context.Context, inv *v1alpha1.AccountInvitation, group string) (reconcile.Result, error) {
	mailed := inv.Status.MailSentAt != nil
	unavailable := func(err error) (reconcile.Result, error) {
		msg := fmt.Sprintf("group %s is not allowed any more, and the account could not be disabled", group)
		if !mailed {
			return r.later(ctx, inv, v1alpha1.ReasonIdentityProviderUnavailable, msg, err)
		}
		// A next attempt in the status belongs to phase Creating: here the queue tries again.
		if serr := r.store(ctx, inv, func(st *v1alpha1.AccountInvitationStatus) {
			r.ready(st, metav1.ConditionFalse, v1alpha1.ReasonIdentityProviderUnavailable, explained(msg+"; it is tried again", err))
		}); serr != nil {
			return reconcile.Result{}, serr
		}
		return reconcile.Result{}, fmt.Errorf("%s: %w", msg, err)
	}
	own, err := r.ownAccount(ctx, inv)
	if err != nil {
		return unavailable(err)
	}
	if own == nil {
		return r.fail(ctx, inv, v1alpha1.ReasonGroupNotAllowed, fmt.Sprintf("group %s is not allowed any more; the account no longer exists", group), true)
	}
	// Always asked, under the name the account has now as well. A mail that is not in the
	// status may have gone out all the same: its answer was lost, or this process was
	// replaced before it was stored, which is what a change of the settings does.
	switch signIn, err := r.askSignedIn(ctx, inv, own); signIn {
	case provisioning.HasSignedIn:
		return r.signedIn(ctx, inv)
	case provisioning.SignInUnknown:
		if !mailed {
			return r.later(ctx, inv, v1alpha1.ReasonNameCheckUnavailable, fmt.Sprintf("group %s is not allowed any more, and it could not be checked whether the person has signed in", group), err)
		}
		r.log.Info("A group is not allowed any more, but authn does not say whether the person signed in; asked again", "invitation", inv.Name, "error", err)
		return again(r.opts.PollInterval)
	}
	if err := r.closeAccount(ctx, inv, own.Username, own.ID); err != nil {
		return unavailable(err)
	}
	return r.fail(ctx, inv, v1alpha1.ReasonGroupNotAllowed, fmt.Sprintf("group %s is not allowed any more; the account is disabled", group), true)
}

// account checks the name and the groups and creates the account. unanswered says that an
// earlier creation may still come to something. done is false when the pass ends here,
// with res and err as its answer.
func (r *Reconciler) account(ctx context.Context, inv *v1alpha1.AccountInvitation, unanswered bool) (done bool, res reconcile.Result, err error) {
	stop := func(res reconcile.Result, err error) (bool, reconcile.Result, error) { return false, res, err }
	p := request(inv)

	refuse := func(reason commonv1.ConditionReason, msg string) (bool, reconcile.Result, error) {
		return stop(r.fail(ctx, inv, reason, msg+"; no account was created", !unanswered))
	}
	// taken answers for a username somebody has: a stranger, or this invitation itself,
	// when an earlier creation came to something only now.
	taken := func() (bool, reconcile.Result, error) {
		if unanswered {
			own, err := r.ownAccount(ctx, inv)
			if err == nil && own != nil {
				err = r.created(ctx, inv, own.ID)
			}
			if err != nil {
				return stop(r.later(ctx, inv, v1alpha1.ReasonIdentityProviderUnavailable, "the identity provider could not be asked for the account", err))
			}
			if own != nil {
				return true, reconcile.Result{}, nil
			}
		}
		return refuse(v1alpha1.ReasonUsernameTaken, "the username is taken")
	}

	// The account a replacement makes again is not a new name: the person holds it.
	check := r.opts.RefusedNames.CheckUsername
	if p := inv.Status.Replacement; p != nil && p.Removed {
		check = naming.CheckUsername
	}
	if err := check(inv.Spec.Username); err != nil {
		return refuse(v1alpha1.ReasonInvalidUsername, err.Error())
	}
	for _, g := range inv.Spec.Groups {
		ok, err := r.groups.GroupExists(ctx, g)
		if err != nil {
			return stop(r.later(ctx, inv, v1alpha1.ReasonIdentityProviderUnavailable, "the identity provider could not be asked for a group", err))
		}
		if !ok {
			return refuse(v1alpha1.ReasonGroupNotFound, fmt.Sprintf("group %s does not exist", g))
		}
	}
	holder, err := r.steps.Gateway.LookupUserID(ctx, p.Username)
	if err != nil {
		return stop(r.later(ctx, inv, v1alpha1.ReasonIdentityProviderUnavailable, "the identity provider could not be asked for the username", err))
	}
	if holder != "" {
		return taken()
	}
	v, err := r.steps.CheckName(ctx, p, nil, true)
	if err != nil {
		return stop(r.later(ctx, inv, v1alpha1.ReasonNameCheckUnavailable, "the username could not be checked", err))
	}
	switch {
	case v.Available:
	case v.Reason == authn.ReasonReserved, v.Reason == authn.ReasonInvalid:
		return refuse(v1alpha1.ReasonInvalidUsername, fmt.Sprintf("the username is refused (%s)", v.Reason))
	default:
		return refuse(v1alpha1.ReasonUsernameTaken, "the username is taken")
	}

	// From here on there may be an account: deleting the invitation has to close it.
	held, err := r.hold(ctx, inv)
	if err != nil {
		return stop(reconcile.Result{}, err)
	}
	if !held {
		r.log.Info("The invitation was deleted before its account was created; none is", "invitation", inv.Name)
		return stop(reconcile.Result{}, nil)
	}
	id, exists, err := r.steps.CreateUser(ctx, p)
	if err == nil && exists {
		// A 409 names neither the username nor the address: look who has the name.
		if holder, err = r.steps.Gateway.LookupUserID(ctx, p.Username); err == nil {
			if holder != "" {
				return taken()
			}
			return refuse(v1alpha1.ReasonEmailAlreadyUsed, "the e-mail address is already used")
		}
	}
	if err != nil {
		// The account may exist all the same: the next pass looks for it first.
		return stop(r.later(ctx, inv, v1alpha1.ReasonIdentityProviderUnavailable, "the identity provider did not confirm the account", err))
	}
	if err := r.created(ctx, inv, id); err != nil {
		return stop(reconcile.Result{}, err)
	}
	return true, reconcile.Result{}, nil
}

// created stores the id of the account, before anything else is sent: every later step
// addresses this account.
func (r *Reconciler) created(ctx context.Context, inv *v1alpha1.AccountInvitation, id string) error {
	if err := r.store(ctx, inv, func(st *v1alpha1.AccountInvitationStatus) {
		st.KeycloakUserID, st.Phase = id, v1alpha1.PhaseCreating
		st.Failures, st.NextAttemptAt = 0, nil
		r.ready(st, metav1.ConditionFalse, commonv1.ReasonCreating, "the account is being set up")
	}); err != nil {
		if kerrors.IsNotFound(err) {
			// Gone in spite of the finalizer: somebody took it off by hand. The error below is
			// logged once, with the id, and nothing comes after it: it is said here as well.
			r.rec.Event(inv, plumbingevent.Warning(reasonAccountLeft, actionProvision, errors.New("an account was created, but its invitation is gone and nobody closes the account: disable or delete it at the identity provider (its id is in the log)")))
		}
		return fmt.Errorf("the account %s exists, but its id cannot be stored: %w", id, err)
	}
	r.log.Info("Account created", "invitation", inv.Name, "userId", id)
	r.rec.Event(inv, plumbingevent.Normal(reasonAccountCreated, actionProvision, "the account exists at the identity provider"))
	return nil
}

// reserve holds the username at authn for the account, before any right is given to it.
func (r *Reconciler) reserve(ctx context.Context, inv *v1alpha1.AccountInvitation) (done bool, res reconcile.Result, err error) {
	if !r.opts.NamesReserved {
		return true, reconcile.Result{}, nil
	}
	a := r.steps.Reserve(ctx, request(inv), *r.claimant(inv))
	switch {
	case a.Done():
		return true, reconcile.Result{}, r.store(ctx, inv, func(st *v1alpha1.AccountInvitationStatus) {
			st.UsernameReservedAt = &metav1.Time{Time: r.now()}
			st.Failures, st.NextAttemptAt = 0, nil
		})
	case a.Final():
		// Somebody got the name after the check. The account does not stay open: where
		// the realm allows a forgotten password, its owner could get in.
		if err := r.closeOwn(ctx, inv); err != nil {
			res, err = r.later(ctx, inv, v1alpha1.ReasonIdentityProviderUnavailable, "the account could not be disabled", err)
			return false, res, err
		}
		reason := v1alpha1.ReasonUsernameTaken
		if a.Outcome == authn.Invalid {
			reason = v1alpha1.ReasonInvalidUsername
		}
		res, err = r.fail(ctx, inv, reason, a.Message()+"; the account is disabled", true)
		return false, res, err
	case a.RetrySlowly():
		if err := r.store(ctx, inv, func(st *v1alpha1.AccountInvitationStatus) {
			st.Failures++
			st.NextAttemptAt = &metav1.Time{Time: r.now().Add(r.opts.BackoffMax)}
			r.ready(st, metav1.ConditionFalse, v1alpha1.ReasonNameReservationRefused, a.Message())
		}); err != nil {
			return false, reconcile.Result{}, err
		}
		res, err = again(r.untilNext(inv))
		return false, res, err
	}
	res, err = r.later(ctx, inv, v1alpha1.ReasonNameCheckUnavailable, "the username could not be reserved", errors.New(a.Cause))
	return false, res, err
}

// join asks for every membership and goes on once each is in effect.
func (r *Reconciler) join(ctx context.Context, inv *v1alpha1.AccountInvitation) (done bool, res reconcile.Result, err error) {
	if inv.Status.KeycloakUserID == "" {
		// The id cannot be added to a membership later: none is created without it.
		return false, reconcile.Result{}, errors.New("no membership is asked for before the id of the account is stored")
	}
	waiting := ""
	reason := commonv1.ReasonCreating
	for _, want := range r.memberships(inv) {
		j, err := r.steps.Join(ctx, request(inv), want)
		if err != nil {
			r.log.Info("Cannot create or read a GroupMembership of the invitation", "groupMembership", want.Name, "group", want.Spec.Group, "error", err.Error())
			return false, reconcile.Result{}, err
		}
		group := want.Spec.Group
		if j.State == provisioning.JoinPending && waits(j.Membership, groupmembershipv1alpha1.ReasonUserIDMismatch) {
			// The same for every group.
			waiting, reason = fmt.Sprintf("the account found for the username %q is not the one this invitation is for; the person was not added to group %s and no mail is sent. Withdraw the invitation, or restore the person's own account", inv.Spec.Username, group), v1alpha1.ReasonUserIDMismatch
			break
		}
		switch {
		case j.State == provisioning.JoinMember:
		case j.State == provisioning.JoinConflict:
			waiting = fmt.Sprintf("GroupMembership %s exists with another membership; it is not overwritten and no mail is sent. If the account it is for is gone, a cluster administrator deletes it and the invitation goes on", want.Name)
		case j.State == provisioning.JoinNotAdmitted:
			waiting = fmt.Sprintf("GroupMembership %s for group %s is not admitted by the API server; no mail is sent until it is", want.Name, group)
		case waits(j.Membership, groupmembershipv1alpha1.ReasonGroupNotFound):
			// It existed before the account was created. The account stays, and so does
			// the wish: the KOG asks again.
			waiting, reason = fmt.Sprintf("group %s does not exist any more; no mail is sent until it does", group), v1alpha1.ReasonGroupNotFound
		default:
			waiting = fmt.Sprintf("waiting for group %s to have the person as a member", group)
		}
	}
	if waiting == "" {
		return true, reconcile.Result{}, nil
	}
	if err := r.store(ctx, inv, func(st *v1alpha1.AccountInvitationStatus) {
		st.Phase = v1alpha1.PhaseCreating
		st.Failures, st.NextAttemptAt = 0, nil
		if reason != commonv1.ReasonCreating {
			st.NextAttemptAt = &metav1.Time{Time: r.now().Add(membershipPoll)}
		}
		r.ready(st, metav1.ConditionFalse, reason, waiting)
	}); err != nil {
		return false, reconcile.Result{}, err
	}
	wait := membershipPoll
	if inv.Status.Replacement != nil {
		wait = replacePoll
	}
	res, err = again(wait)
	return false, res, err
}

// waits reports whether a membership waits for this reason.
func waits(gm *groupmembershipv1alpha1.GroupMembership, reason commonv1.ConditionReason) bool {
	for _, c := range gm.Status.Conditions {
		if c.Status == metav1.ConditionFalse && c.Reason == reason {
			return true
		}
	}
	return false
}

// firstMail mails the account, unless a mail was asked for it before and may have gone out.
// The attempt is stored before it is made, in a write that is refused if the object changed:
// after a crash in between nobody can tell whether the mail went out, and no other one goes
// to this account.
func (r *Reconciler) firstMail(ctx context.Context, inv *v1alpha1.AccountInvitation) (reconcile.Result, error) {
	id := inv.Status.KeycloakUserID
	if a := inv.Status.MailAttempt; a != nil && a.AccountID == id && a.Outcome != provisioningv1alpha1.MailNotSent {
		return r.unmailed(ctx, inv)
	}
	if inv.Status.MailAttempt == nil && (inv.Status.Failures > 0 || inv.GetCondition(commonv1.TypeReady).Reason == v1alpha1.ReasonMailFailed) {
		// A mail that failed, or a count of attempts that no step before this one left
		// behind, without a record of the attempt: what became of it is not known.
		if err := r.store(ctx, inv, func(st *v1alpha1.AccountInvitationStatus) {
			st.MailAttempt = &provisioningv1alpha1.MailAttempt{AccountID: id, At: metav1.NewTime(r.now())}
		}); err != nil {
			return reconcile.Result{}, err
		}
		return r.unmailed(ctx, inv)
	}
	r.attempt(&inv.Status)
	inv.Status.MailAttempt = &provisioningv1alpha1.MailAttempt{AccountID: id, At: metav1.NewTime(r.now())}
	derive(inv)
	if err := r.kube.Status().Update(ctx, inv); err != nil {
		return reconcile.Result{}, fmt.Errorf("the attempt to send the mail cannot be recorded: %w", err)
	}
	w, why, err := r.send(ctx, inv)
	outcome := provisioning.OutcomeOfMail(w, err)
	if outcome == provisioning.MailAccepted {
		// A mail asked for again before the first one went out is answered by it.
		return r.mailed(ctx, inv, inv.GetAnnotations()[v1alpha1.AnnotationResend])
	}
	wait := r.opts.PollInterval
	if serr := r.store(ctx, inv, func(st *v1alpha1.AccountInvitationStatus) {
		if st.MailAttempt == nil {
			return
		}
		st.MailAttempt.Outcome = outcome.Recorded()
		switch outcome {
		case provisioning.MailRefused:
			r.ready(st, metav1.ConditionFalse, v1alpha1.ReasonMailFailed, fmt.Sprintf("the identity provider did not accept the mail (%s, attempt %d); it is tried again", why, st.Failures))
		case provisioning.MailBroke:
			if st.AutomaticReplacements >= provisioning.MaxAutomaticReplacements {
				st.NextAttemptAt, st.Replacement = nil, nil
				r.ready(st, metav1.ConditionFalse, v1alpha1.ReasonMailFailed, tooManyServerErrors(st.AutomaticReplacements))
				return
			}
			d := provisioning.ReplaceBackoff(st.AutomaticReplacements)
			st.NextAttemptAt = &metav1.Time{Time: r.now().Add(d)}
			st.MailAttempt.RetryAt = st.NextAttemptAt
			r.ready(st, metav1.ConditionFalse, v1alpha1.ReasonMailFailed, fmt.Sprintf("the identity provider did not accept the mail (%s); the account is replaced by a new one, which gets the mail", why))
		default:
			st.NextAttemptAt, st.Replacement = nil, nil
			r.ready(st, metav1.ConditionFalse, v1alpha1.ReasonMailOutcomeUnknown, mailMayHaveGone)
		}
	}); serr != nil {
		return reconcile.Result{}, serr
	}
	if inv.Status.NextAttemptAt != nil {
		wait = r.untilNext(inv)
	}
	return again(wait)
}

// send asks the identity provider for the mail and answers why it was not accepted.
func (r *Reconciler) send(ctx context.Context, inv *v1alpha1.AccountInvitation) (w idp.Write, why string, err error) {
	w, err = r.steps.SendMail(ctx, request(inv), inv.Status.KeycloakUserID, r.opts.Mail)
	if err != nil {
		why = provisioning.MailFailureReason(w)
		r.log.Info("The mail was not accepted", "invitation", inv.Name, "why", why)
		r.rec.Event(inv, plumbingevent.Warning(plumbingevent.Reason(v1alpha1.ReasonMailFailed), actionProvision, fmt.Errorf("the identity provider did not accept the mail (%s)", why)))
	}
	return w, why, err
}

// mailed stores that the identity provider accepted a mail.
func (r *Reconciler) mailed(ctx context.Context, inv *v1alpha1.AccountInvitation, resend string) (reconcile.Result, error) {
	if err := r.store(ctx, inv, func(st *v1alpha1.AccountInvitationStatus) {
		st.MailSentAt = &metav1.Time{Time: r.now()}
		st.Phase = v1alpha1.PhaseMailSent
		st.Failures, st.NextAttemptAt = 0, nil
		st.MailAttempt, st.Replacement = nil, nil
		if resend != "" {
			st.LastResend = resend
		}
		r.ready(st, metav1.ConditionTrue, commonv1.ReasonAvailable, "the mail was accepted by the identity provider; waiting for the first sign-in")
	}); err != nil {
		return reconcile.Result{}, fmt.Errorf("the mail was sent, but that cannot be stored: %w", err)
	}
	r.rec.Event(inv, plumbingevent.Normal(reasonMailSent, actionProvision, "the identity provider accepted the mail"))
	return again(r.opts.PollInterval)
}

// signedIn ends the invitation well: nothing about the account is its business any more.
func (r *Reconciler) signedIn(ctx context.Context, inv *v1alpha1.AccountInvitation) (reconcile.Result, error) {
	if err := r.store(ctx, inv, func(st *v1alpha1.AccountInvitationStatus) {
		st.SignedInAt = &metav1.Time{Time: r.now()}
		st.Phase = v1alpha1.PhaseSignedIn
		st.Failures, st.NextAttemptAt = 0, nil
		st.MailAttempt, st.Replacement = nil, nil
		r.ready(st, metav1.ConditionTrue, commonv1.ReasonAvailable, "the person signed in")
	}); err != nil {
		return reconcile.Result{}, err
	}
	r.rec.Event(inv, plumbingevent.Normal(reasonSignedIn, actionProvision, "the person signed in for the first time"))
	return reconcile.Result{}, r.release(ctx, inv)
}

// await looks for the first sign-in, and replaces the account when the mail is asked for
// again.
func (r *Reconciler) await(ctx context.Context, inv *v1alpha1.AccountInvitation) (reconcile.Result, error) {
	v, err := r.steps.CheckName(ctx, request(inv), r.claimant(inv), false)
	signIn := provisioning.SignedIn(v, err, r.opts.NamesReserved)
	if signIn == provisioning.HasSignedIn {
		return r.signedIn(ctx, inv)
	}
	if signIn == provisioning.SignInUnknown {
		r.log.Info("authn does not say whether the person signed in; asked again", "invitation", inv.Name, "error", err)
	}
	if signIn == provisioning.NotSignedIn {
		if g := r.notAdmitted(inv); g != "" {
			return r.narrowed(ctx, inv, g)
		}
	}
	resend := inv.GetAnnotations()[v1alpha1.AnnotationResend]
	if signIn == provisioning.SignInUnknown && resend != "" && resend != inv.Status.LastResend {
		return r.notKnown(ctx, inv, err, provisioning.NotKnownMessage)
	}
	if resend == "" || resend == inv.Status.LastResend || signIn == provisioning.SignInUnknown {
		// Without an answer about the sign-in no mail goes out: none after the first one.
		return again(r.opts.PollInterval)
	}
	if wait := inv.Status.MailSentAt.Add(r.opts.ResendInterval).Sub(r.now()); wait > 0 {
		return again(min(wait, r.opts.PollInterval))
	}
	return r.begin(ctx, inv, resend)
}

func (r *Reconciler) claimant(inv *v1alpha1.AccountInvitation) *authn.Claimant {
	return r.claimantOf(inv.Status.KeycloakUserID)
}

func (r *Reconciler) claimantOf(id string) *authn.Claimant {
	return &authn.Claimant{Strategy: "oidc", Issuer: r.opts.Issuer, Subject: id}
}

// fail ends the invitation: an administrator has to act. Without an account the
// finalizer goes too, so that a new invitation can take its place at once, unless a
// creation never answered (settled false): then lateAccount goes on looking.
func (r *Reconciler) fail(ctx context.Context, inv *v1alpha1.AccountInvitation, reason commonv1.ConditionReason, msg string, settled bool) (reconcile.Result, error) {
	before := inv.GetCondition(commonv1.TypeReady).Reason
	msg = noAccountLeft(inv, msg)
	if err := r.store(ctx, inv, func(st *v1alpha1.AccountInvitationStatus) {
		st.Phase = v1alpha1.PhaseFailed
		st.Failures, st.NextAttemptAt = 0, nil
		r.ready(st, metav1.ConditionFalse, reason, msg)
	}); err != nil {
		return reconcile.Result{}, err
	}
	if before != reason {
		r.rec.Event(inv, plumbingevent.Warning(plumbingevent.Reason(reason), actionProvision, errors.New(msg)))
	}
	switch {
	case inv.Status.KeycloakUserID != "":
		return reconcile.Result{}, nil
	case settled:
		return reconcile.Result{}, r.release(ctx, inv)
	}
	return again(lateAccountWait)
}

// lateAccount looks, for a failed invitation, whether a creation that never answered came
// to something after all. Such an account is stored and disabled. Until the invitation is
// deleted nobody can say that none will come, so it keeps looking.
func (r *Reconciler) lateAccount(ctx context.Context, inv *v1alpha1.AccountInvitation) (reconcile.Result, error) {
	own, err := r.ownAccount(ctx, inv)
	if err != nil {
		return reconcile.Result{}, err
	}
	if own == nil {
		return again(lateAccountWait)
	}
	if err := r.closeAccount(ctx, inv, own.Username, own.ID); err != nil {
		return reconcile.Result{}, err
	}
	return reconcile.Result{}, r.store(ctx, inv, func(st *v1alpha1.AccountInvitationStatus) { st.KeycloakUserID = own.ID })
}

// explained adds to msg what an operator has to do, where the cause says it. No other
// cause gets into a condition: it may name the person.
func explained(msg string, cause error) string {
	if errors.Is(cause, idp.ErrAdminAPIRefusesToken) {
		return msg + " (" + idp.ErrAdminAPIRefusesToken.Error() + ")"
	}
	// A CA bundle that cannot be used: the file is named.
	if m, ok := actionable.Message(cause); ok {
		return msg + " (" + m + ")"
	}
	return msg
}

// later stores a failed attempt and the time of the next one.
func (r *Reconciler) later(ctx context.Context, inv *v1alpha1.AccountInvitation, reason commonv1.ConditionReason, msg string, cause error) (reconcile.Result, error) {
	r.log.Info(msg+"; the next attempt is stored", "invitation", inv.Name, "error", cause.Error())
	if err := r.store(ctx, inv, func(st *v1alpha1.AccountInvitationStatus) {
		if st.Phase == "" {
			st.Phase = v1alpha1.PhaseCreating
		}
		r.attempt(st)
		r.ready(st, metav1.ConditionFalse, reason, explained(msg+"; it is tried again", cause))
	}); err != nil {
		return reconcile.Result{}, err
	}
	return again(r.untilNext(inv))
}

// attempt counts an attempt and stores when the next one may be made. Only the steps up
// to the first mail (phase Creating) have a next attempt.
func (r *Reconciler) attempt(st *v1alpha1.AccountInvitationStatus) {
	d := r.opts.BackoffBase
	for i := int32(0); i < st.Failures && d < r.opts.BackoffMax; i++ {
		d *= 2
	}
	st.Failures++
	st.NextAttemptAt = &metav1.Time{Time: r.now().Add(min(d, r.opts.BackoffMax))}
}

// untilNext is the wait until the stored next attempt; not positive when it is due.
func (r *Reconciler) untilNext(inv *v1alpha1.AccountInvitation) time.Duration {
	if inv.Status.NextAttemptAt == nil {
		return 0
	}
	return inv.Status.NextAttemptAt.Sub(r.now())
}

// ready sets the Ready condition; its LastTransitionTime moves only with its status.
func (r *Reconciler) ready(st *v1alpha1.AccountInvitationStatus, status metav1.ConditionStatus, reason commonv1.ConditionReason, msg string) {
	at := metav1.NewTime(r.now())
	if old := st.GetCondition(commonv1.TypeReady); old.Status == status && !old.LastTransitionTime.IsZero() {
		at = old.LastTransitionTime
	}
	st.SetConditions(commonv1.Condition{Type: commonv1.TypeReady, Status: status, LastTransitionTime: at, Reason: reason, Message: msg})
}

// Three functions write to an invitation: store, hold and release. Each reads it again by
// its name when it has to, and compares the UID before it writes: an invitation's name is
// the username, so a corrected one has the name of the last. A fourth has to do the same.

// store writes the status, if change changes it. On a conflict the object is read again
// and the change made on what it says now: only this controller writes the status.
func (r *Reconciler) store(ctx context.Context, inv *v1alpha1.AccountInvitation, change func(*v1alpha1.AccountInvitationStatus)) error {
	// Kept from before the first write: a refused one may leave inv changed.
	uid, invitedBy := inv.UID, inv.Status.InvitedBy
	first := true
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		if !first {
			fresh := &v1alpha1.AccountInvitation{}
			if err := r.reader.Get(ctx, client.ObjectKeyFromObject(inv), fresh); err != nil {
				return err
			}
			if fresh.UID != uid {
				// Deleted and written again under the same name: what this pass found out
				// is not about that one, which gets its own.
				return kerrors.NewNotFound(v1alpha1.AccountInvitationGroupVersionResource.GroupResource(), inv.Name)
			}
			*inv = *fresh
			inv.Status.InvitedBy = invitedBy
		}
		first = false
		before := inv.Status.DeepCopy()
		change(&inv.Status)
		derive(inv)
		if equality.Semantic.DeepEqual(before, &inv.Status) {
			return nil
		}
		return r.kube.Status().Update(ctx, inv)
	})
}

// hold sets the finalizer, right before the account is created. held is false when there
// is nothing to hold any more: the invitation is deleted, or another one has its name. An
// account created then would be nobody's to close.
func (r *Reconciler) hold(ctx context.Context, inv *v1alpha1.AccountInvitation) (held bool, err error) {
	status := inv.Status.DeepCopy()
	err = retry.RetryOnConflict(retry.DefaultRetry, func() error {
		held = false
		fresh := &v1alpha1.AccountInvitation{}
		if err := r.reader.Get(ctx, client.ObjectKeyFromObject(inv), fresh); err != nil {
			return err
		}
		if fresh.UID != inv.UID || !fresh.DeletionTimestamp.IsZero() {
			return nil
		}
		if controllerutil.AddFinalizer(fresh, v1alpha1.Finalizer) {
			if err := r.kube.Update(ctx, fresh); err != nil {
				return err
			}
		}
		*inv, held = *fresh, true
		return nil
	})
	inv.Status = *status // what this pass knows, stored or not
	return held, client.IgnoreNotFound(err)
}

// release takes the finalizer off. The object may be gone after it, or before: then there
// is nothing left to do.
func (r *Reconciler) release(ctx context.Context, inv *v1alpha1.AccountInvitation) error {
	status := inv.Status.DeepCopy()
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		fresh := &v1alpha1.AccountInvitation{}
		if err := r.reader.Get(ctx, client.ObjectKeyFromObject(inv), fresh); err != nil {
			return err
		}
		if fresh.UID != inv.UID {
			return nil // another object of the same name
		}
		if controllerutil.RemoveFinalizer(fresh, v1alpha1.Finalizer) {
			if err := r.kube.Update(ctx, fresh); err != nil {
				return err
			}
		}
		*inv = *fresh
		return nil
	})
	inv.Status = *status // what this pass knows, stored or not
	return client.IgnoreNotFound(err)
}

// request is the person the invitation asks an account for, on its behalf.
func request(inv *v1alpha1.AccountInvitation) provisioning.Request {
	gvk := v1alpha1.AccountInvitationGroupVersionKind
	return provisioning.Request{
		Cause: audit.CauseRef{
			Group: gvk.Group, Version: gvk.Version, Resource: v1alpha1.AccountInvitationResource,
			Namespace: inv.Namespace, Name: inv.Name, UID: string(inv.UID), Generation: inv.Generation,
		},
		UIDAttribute: AttributeInvitationUID,
		Origin:       provisioning.OriginInvitation,
		Username:     inv.Spec.Username,
		Email:        inv.Spec.Email,
		FirstName:    inv.Spec.FirstName,
		LastName:     inv.Spec.LastName,
	}
}
