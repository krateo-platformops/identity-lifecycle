package accessrequest

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	provisioningv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/provisioning/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/authn"
	"github.com/krateo-platformops/identity-lifecycle/internal/provisioning"
)

// An account gets one set-password email. When another one is due, the account is replaced:
// disabled, signed out, taken out of the group, deleted and made again for this request, and
// the new account gets the email (provisioning/replace.go). status.replacement says how far
// that is; it is written before anything is changed, and every step can be repeated. Nobody
// who has signed in, or whose account the request cannot prove to be its own, is touched.

const (
	// resendInterval is the least time between two emails for one request.
	resendInterval = time.Minute
	// replacePoll is how soon a replacement that waits for something is looked at again.
	replacePoll = 10 * time.Second

	actionReplace   plumbingevent.Action = "ReplaceAccount"
	reasonReplacing plumbingevent.Reason = "ReplacingAccount"

	approveAnew      = "delete this access request and have the person ask again"
	emailMayHaveGone = "the set-password email may have been sent, so none follows it to this account: to replace the account, " + provisioning.AskAgain
)

// derive sets what follows from the rest of the status, before it is written.
func derive(cr *accessrequestv1alpha1.AccessRequest) {
	st := &cr.Status
	ready := cr.GetCondition(commonv1.TypeReady)
	over := cr.DeletionTimestamp != nil || st.Phase == accessrequestv1alpha1.PhaseConflict ||
		st.Phase == accessrequestv1alpha1.PhaseRejected || st.Phase == accessrequestv1alpha1.PhaseOnboarded
	// While an account is being replaced the reason says that, whatever the step at hand
	// waits for; the message keeps saying what.
	if st.Replacement != nil && !over && ready.Status == metav1.ConditionFalse {
		switch ready.Reason {
		case accessrequestv1alpha1.ReasonReplacingAccount, accessrequestv1alpha1.ReasonMailOutcomeUnknown,
			accessrequestv1alpha1.ReasonNotReplaced, accessrequestv1alpha1.ReasonKeycloakUserMismatch:
		default:
			ready.Reason = accessrequestv1alpha1.ReasonReplacingAccount
			cr.SetConditions(ready)
		}
	}
	if ready.Reason != accessrequestv1alpha1.ReasonNotReplaced {
		st.NotReplacedCause = ""
	}
	st.ResendEffect = provisioningv1alpha1.ResendEffectNone
	a := st.MailAttempt
	mailAsked := st.EmailQueuedAt != nil ||
		a != nil && a.AccountID == st.KeycloakUserID && a.Outcome != provisioningv1alpha1.MailNotSent ||
		a == nil && ready.Reason == accessrequestv1alpha1.ReasonEmailFailed
	if !over && cr.Spec.Decision == accessrequestv1alpha1.DecisionApproved && st.KeycloakUserID != "" && st.Replacement == nil && mailAsked &&
		ready.Reason != accessrequestv1alpha1.ReasonKeycloakUserMismatch && st.NotReplacedCause != provisioningv1alpha1.CauseGone {
		st.ResendEffect = provisioningv1alpha1.ResendEffectReplace
	}
}

// accounts is what a replacement does to an account (idp.Keycloak).
type accounts interface {
	provisioning.Inspector
	provisioning.AccountCloser
	provisioning.AccountRemover
}

func (e *external) accounts() (accounts, error) {
	a, ok := e.gw.(accounts)
	if !ok {
		return nil, errors.New("the identity provider client cannot replace an account")
	}
	return a, nil
}

// signInState asks authn whether this request's user signed in.
func (e *external) signInState(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest, record bool) (provisioning.SignIn, error) {
	id := cr.Status.KeycloakUserID
	if id == "" || e.opts.KeycloakIssuer == "" {
		return provisioning.NotSignedIn, nil
	}
	v, err := e.nameCheck(ctx, cr, &authn.Claimant{Strategy: "oidc", Issuer: e.opts.KeycloakIssuer, Subject: id}, record)
	s := provisioning.SignedIn(v, err, e.opts.Authn.UsernameReserve)
	if s == provisioning.SignInUnknown && err == nil {
		if e.unknownSignedIn != nil {
			e.unknownSignedIn.Do(func() {
				e.log.Info("authn.usernameReserve is on, but authn's username check does not say signedIn: no one counts as signed in. " +
					"It needs an authn whose check has that field (>= 0.82.0)")
			})
		}
		err = errors.New("authn does not say signedIn")
	}
	return s, err
}

// replaceState is signInState before the account is replaced: it says NotSignedIn only when
// something shows it (provisioning.MayReplace).
func (e *external) replaceState(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest) (provisioning.SignIn, error) {
	id := cr.Status.KeycloakUserID
	if id == "" || e.opts.KeycloakIssuer == "" {
		return provisioning.SignInUnknown, errors.New("no account id or no issuer to ask authn about")
	}
	v, err := e.nameCheck(ctx, cr, &authn.Claimant{Strategy: "oidc", Issuer: e.opts.KeycloakIssuer, Subject: id}, true)
	s := provisioning.MayReplace(v, err, e.opts.Authn.UsernameReserve)
	if s == provisioning.SignInUnknown && err == nil {
		err = errors.New("authn's answer does not show whether the person has signed in")
		if provisioning.HeldByAnother(v) {
			err = provisioning.ErrNameHeldByAnother
		}
	}
	return s, err
}

// notKnown says why no replacement starts. The condition keeps the status and the reason
// stored, and the resend value stays: it is answered once it is known.
func (e *external) notKnown(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest, was commonv1.Condition, phase string, cause error) error {
	e.log.Info("It is not known whether the person signed in; the account is not replaced yet", "request", cr.Name, "error", cause)
	return e.persist(ctx, cr, func(st *accessrequestv1alpha1.AccessRequestStatus) {
		st.Phase = phase
		cr.SetConditions(was)
	})
}

// nameRefusal asks whether a new account could have the request's username. A request
// never reserves it.
func (e *external) nameRefusal(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest) (string, error) {
	return provisioning.NameRefusal(ctx, func() (authn.Verdict, error) { return e.nameCheck(ctx, cr, nil, true) }, false)
}

// errNameGranted stops a replacement that what holds the name keeps from going on.
type errNameGranted struct{ why string }

func (e errNameGranted) Error() string { return "a new account could not have the name: " + e.why }

// disabledBy reports whether the replacement under way has disabled the account and not
// deleted it.
func disabledBy(p *provisioningv1alpha1.Replacement) bool {
	return p != nil && p.DisabledAt != nil && !p.Removed
}

// lookEnabled takes status.accountDisabled away once the account a replacement left
// disabled is enabled, or gone.
func (e *external) lookEnabled(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest) error {
	acc, err := e.accounts()
	if err != nil {
		return err
	}
	a, err := e.steps().Inspect(ctx, provisioningRequest(cr), acc, cr.Status.KeycloakUserID)
	if err != nil {
		return fmt.Errorf("cannot read the identity-provider user: %w", err)
	}
	switch {
	case a.Found && !a.Enabled:
	case a.Found && a.Obstacle.KeepsGroups() && cr.Spec.Decision == accessrequestv1alpha1.DecisionApproved:
		e.plan.rejoin = true // the field goes once the membership is asked for
	default:
		cr.Status.AccountDisabled = false
		if a.Found && cr.Spec.Decision == accessrequestv1alpha1.DecisionApproved {
			note := provisioning.NotRejoinedMessage(a.Obstacle)
			c := cr.GetCondition(commonv1.TypeReady)
			c.Message = strings.Replace(c.Message, ". The account was disabled by this replacement and stays so", "", 1) + ". " + note
			cr.SetConditions(c)
			e.rec.Event(cr, plumbingevent.Warning(plumbingevent.Reason(accessrequestv1alpha1.ReasonNotReplaced), actionReplace, errors.New(note)))
		}
	}
	return nil
}

// rejoin asks again for the membership that a replacement deleted, of an account that was
// enabled by hand since.
func (e *external) rejoin(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest) error {
	if _, err := e.steps().Join(ctx, provisioningRequest(cr), e.newMembership(cr)); err != nil {
		return err
	}
	return e.persist(ctx, cr, func(st *accessrequestv1alpha1.AccessRequestStatus) { st.AccountDisabled = false })
}

// resendValue is the resend annotation when it asks for something not done yet, "" otherwise.
func resendValue(cr *accessrequestv1alpha1.AccessRequest) string {
	if v := cr.GetAnnotations()[accessrequestv1alpha1.AnnotationResend]; v != cr.Status.LastResend {
		return v
	}
	return ""
}

// standing keeps the condition that says why the account was not replaced, over passes that
// find nothing new to do.
func standing(cr *accessrequestv1alpha1.AccessRequest, or commonv1.Condition) commonv1.Condition {
	if c := cr.GetCondition(commonv1.TypeReady); c.Reason == accessrequestv1alpha1.ReasonNotReplaced {
		return c
	}
	return or
}

// observeUnsent decides about the email of a user that has none accepted: whether to send it,
// to replace the account first, or to wait for the administrator.
func (e *external) observeUnsent(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest, now time.Time) commonv1.Condition {
	st := &cr.Status
	a := st.MailAttempt
	if a == nil && cr.GetCondition(commonv1.TypeReady).Reason == accessrequestv1alpha1.ReasonEmailFailed {
		// A failed email without a record of the attempt: what became of it is not known.
		a = &provisioningv1alpha1.MailAttempt{AccountID: st.KeycloakUserID, At: metav1.NewTime(now)}
		st.MailAttempt = a
	}
	if a == nil || a.AccountID != st.KeycloakUserID || a.Outcome == provisioningv1alpha1.MailNotSent {
		e.plan.email = true
		return notReady(accessrequestv1alpha1.ReasonProvisioning, "sending the set-password email")
	}
	signIn, _ := e.signInState(ctx, cr, false)
	if signIn == provisioning.SignInUnknown && (resendValue(cr) != "" ||
		a.Outcome == provisioningv1alpha1.MailServerError && st.AutomaticReplacements < provisioning.MaxAutomaticReplacements) {
		return standing(cr, notReady(accessrequestv1alpha1.ReasonProvisioning, provisioning.NotKnownMessage))
	}
	if signIn == provisioning.HasSignedIn {
		st.OnboardedAt = &metav1.Time{Time: now}
		st.MailAttempt, st.Replacement = nil, nil
		st.Phase = accessrequestv1alpha1.PhaseOnboarded
		return commonv1.Available().WithMessage("the user signed in")
	}
	automatic := a.Outcome == provisioningv1alpha1.MailServerError && st.AutomaticReplacements < provisioning.MaxAutomaticReplacements
	if signIn == provisioning.NotSignedIn {
		if automatic && (a.RetryAt == nil || !now.Before(a.RetryAt.Time)) {
			e.plan.replace = true
			return notReady(accessrequestv1alpha1.ReasonReplacingAccount, "the account is being replaced by a new one, which gets the email")
		}
		if v := resendValue(cr); v != "" && !now.Before(a.At.Add(resendInterval)) {
			e.plan.replace, e.plan.resend = true, v
			return notReady(accessrequestv1alpha1.ReasonReplacingAccount, "the account is being replaced by a new one, which gets the email")
		}
	}
	if !automatic {
		st.Replacement = nil // what is left is the question of the email
	}
	switch {
	case automatic:
		return standing(cr, notReady(accessrequestv1alpha1.ReasonEmailFailed, "the identity provider answered the set-password email with a server error; the account is replaced by a new one, which gets the email"))
	case a.Outcome == provisioningv1alpha1.MailServerError:
		return standing(cr, notReady(accessrequestv1alpha1.ReasonEmailFailed, fmt.Sprintf(
			"the identity provider answered the set-password email with a server error, also after %d new accounts: to try once more, %s", st.AutomaticReplacements, provisioning.AskAgain)))
	}
	return standing(cr, notReady(accessrequestv1alpha1.ReasonMailOutcomeUnknown,
		emailMayHaveGone))
}

// notReplaced says why no new account and no email come of this. The resend value is used up.
func (e *external) notReplaced(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest, value, cause, msg string) error {
	if err := e.persist(ctx, cr, func(st *accessrequestv1alpha1.AccessRequestStatus) {
		if value != "" {
			st.LastResend = value
		}
		if disabledBy(st.Replacement) && cause != provisioningv1alpha1.CauseGone && cause != provisioningv1alpha1.CauseDisabled {
			st.AccountDisabled = true
		}
		st.Replacement = nil
		st.NotReplacedCause = cause
		// Without a confirmation nothing else changes; otherwise an automatic replacement
		// that cannot be made is not tried over and over.
		if st.MailAttempt != nil && cause != provisioningv1alpha1.CauseNotConfirmed {
			st.MailAttempt.Outcome, st.MailAttempt.RetryAt = "", nil
		}
		cr.SetConditions(notReady(accessrequestv1alpha1.ReasonNotReplaced, msg))
	}); err != nil {
		return err
	}
	e.rec.Event(cr, plumbingevent.Warning(plumbingevent.Reason(accessrequestv1alpha1.ReasonNotReplaced), actionReplace, errors.New(msg)))
	return nil
}

// begin records that the account is replaced, if nothing stands against it. goOn says to go
// on with it in this pass.
func (e *external) begin(ctx context.Context, cr, stored *accessrequestv1alpha1.AccessRequest, value string) (goOn bool, err error) {
	// cr is what the API server holds (Update reads it again), and the record below is
	// written only if it has not changed since.
	if value != "" && cr.GetAnnotations()[accessrequestv1alpha1.AnnotationResendConfirmed] != value {
		return false, e.notReplaced(ctx, cr, value, provisioningv1alpha1.CauseNotConfirmed, provisioning.NotConfirmedMessage)
	}
	acc, err := e.accounts()
	if err != nil {
		return false, err
	}
	id := cr.Status.KeycloakUserID
	a, err := e.steps().Inspect(ctx, provisioningRequest(cr), acc, id)
	if err != nil {
		return false, fmt.Errorf("the account could not be read: %w", err)
	}
	obstacle := a.Obstacle
	if obstacle == provisioning.NoObstacle && !a.Enabled {
		obstacle = provisioning.AccountDisabled
	}
	if obstacle != provisioning.NoObstacle {
		return false, e.notReplaced(ctx, cr, value, obstacle.Cause(), provisioning.NotReplacedMessage(a, obstacle, "access request", approveAnew))
	}
	switch signIn, err := e.replaceState(ctx, cr); signIn {
	case provisioning.HasSignedIn:
		return false, nil // the next pass says so
	case provisioning.SignInUnknown:
		if errors.Is(err, provisioning.ErrNameHeldByAnother) {
			return false, e.notReplaced(ctx, cr, value, provisioningv1alpha1.CauseNameUnavailable, provisioning.NameUnavailableMessage(provisioning.AnotherHolds, "then "+provisioning.AskAgain))
		}
		// An answer about the name that is not a claim says why no new account could have it.
		if why, nerr := e.nameRefusal(ctx, cr); nerr == nil && provisioning.NotAClaim(why) {
			return false, e.notReplaced(ctx, cr, value, provisioningv1alpha1.CauseNameUnavailable, provisioning.NameUnavailableMessage(why, "then "+provisioning.AskAgain))
		}
		// Nothing is changed on a guess.
		was := stored.GetCondition(commonv1.TypeReady)
		was.Message = provisioning.NotKnownMessage
		return false, e.notKnown(ctx, cr, was, stored.Status.Phase, err)
	}
	// A list of refused names that has the name: no new account is made for it, so this one
	// is not touched.
	if e.opts.RefusedNames.Names(cr.Spec.Username) {
		return false, e.notReplaced(ctx, cr, value, provisioningv1alpha1.CauseNameUnavailable, provisioning.NameUnavailableMessage(provisioning.NameReserved, "then "+provisioning.AskAgain))
	}
	if !e.opts.Authn.UsernameReserve {
		why, err := e.nameRefusal(ctx, cr)
		if err != nil {
			was := stored.GetCondition(commonv1.TypeReady)
			was.Message = provisioning.NameNotKnownMessage
			return false, e.notKnown(ctx, cr, was, stored.Status.Phase, err)
		}
		if why != "" {
			why = provisioning.WhyNotFree(why, e.opts.Authn.UsernameReserve, "access request")
			return false, e.notReplaced(ctx, cr, value, provisioningv1alpha1.CauseNameUnavailable, provisioning.NameUnavailableMessage(why, "then "+provisioning.AskAgain))
		}
	}
	// One write, refused if the request changed since it was read: nothing is changed on the
	// strength of an old one.
	cr.Status.Replacement = &provisioningv1alpha1.Replacement{AccountID: id, StartedAt: metav1.NewTime(e.now())}
	cr.Status.AccountDisabled = false
	if value != "" {
		cr.Status.LastResend = value
	} else {
		cr.Status.AutomaticReplacements++
	}
	cr.Status.Phase = accessrequestv1alpha1.PhaseUserCreated
	cr.SetConditions(notReady(accessrequestv1alpha1.ReasonReplacingAccount, "the account is being replaced by a new one, which gets the email"))
	derive(cr)
	if err := e.kube.Status().Update(ctx, cr); err != nil {
		return false, fmt.Errorf("the replacement cannot be recorded: %w", err)
	}
	e.read = cr.Status.DeepCopy()
	e.rec.Event(cr, plumbingevent.Normal(reasonReplacing, actionReplace, "the account is replaced by a new one"))
	return true, nil
}

// replace goes on with a recorded replacement until the old account is deleted. A pass that
// ends without an error and leaves status.replacement in place waits for something.
func (e *external) replace(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest) error {
	ctx, end := e.span(ctx, "accessrequest.replace_account")
	defer end()
	acc, err := e.accounts()
	if err != nil {
		return err
	}
	r := provisioningRequest(cr)
	id := cr.Status.Replacement.AccountID
	a, err := e.steps().Inspect(ctx, r, acc, id)
	if err != nil {
		return fmt.Errorf("the account could not be read: %w", err)
	}
	const stays = ". The account was disabled by this replacement and stays so"
	switch a.Obstacle {
	case provisioning.NoObstacle:
	case provisioning.AccountGone:
		// Deleted already: by this replacement, before that was stored, or by hand.
		if left, err := e.leave(ctx, cr, id); err != nil || left {
			return err
		}
		switch signIn, err := e.replaceState(ctx, cr); signIn {
		case provisioning.HasSignedIn:
			return e.notReplaced(ctx, cr, "", provisioningv1alpha1.CauseGone, "the account does not exist any more and the person had signed in: no new one is made")
		case provisioning.SignInUnknown:
			if errors.Is(err, provisioning.ErrNameHeldByAnother) {
				return e.notReplaced(ctx, cr, "", provisioningv1alpha1.CauseGone, "the account does not exist any more and "+provisioning.AnotherHolds+": no new one is made")
			}
			return fmt.Errorf("it could not be checked whether the person has signed in: %w", err)
		}
		return e.forget(ctx, cr)
	default:
		// Only an enabled account is begun on: a disabled one was disabled by this
		// replacement, whether or not the time of that was stored.
		if a.Found && !a.Enabled && cr.Status.Replacement.DisabledAt == nil {
			at := metav1.NewTime(e.now())
			if err := e.persist(ctx, cr, func(st *accessrequestv1alpha1.AccessRequestStatus) {
				if st.Replacement != nil {
					st.Replacement.DisabledAt = &at
				}
			}); err != nil {
				return err
			}
		}
		msg, cause := provisioning.NotReplacedMessage(a, a.Obstacle, "access request", approveAnew), a.Obstacle.Cause()
		switch {
		case !a.Found:
			// Deleted already, and a UserLifecycle names the username now.
			msg, cause = provisioning.GoneAndNamedMessage(a, approveAnew), provisioningv1alpha1.CauseGone
		case cr.Status.Replacement.DisabledAt != nil:
			msg += stays
		}
		return e.notReplaced(ctx, cr, "", cause, msg)
	}

	// The lists may have been set since the replacement was recorded. Nothing is changed yet
	// while its account is enabled and no disable is stored; after that the person's name is
	// held and the replacement is finished.
	if cr.Status.Replacement.DisabledAt == nil && a.Enabled && e.opts.RefusedNames.Names(cr.Spec.Username) {
		return e.notReplaced(ctx, cr, "", provisioningv1alpha1.CauseNameUnavailable, provisioning.NameUnavailableMessage(provisioning.NameReserved, "then "+provisioning.AskAgain))
	}
	if cr.Status.Replacement.DisabledAt == nil || a.Enabled {
		if err := e.steps().CloseAccount(ctx, r, acc, cr.Spec.Username, id); err != nil {
			return fmt.Errorf("the account could not be disabled: %w", err)
		}
		at := metav1.NewTime(e.now())
		if err := e.persist(ctx, cr, func(st *accessrequestv1alpha1.AccessRequestStatus) {
			if st.Replacement != nil {
				st.Replacement.DisabledAt = &at
			}
		}); err != nil {
			return err
		}
		if e.withdrawn(cr, "disabling the account that is replaced") {
			return nil
		}
	}
	nameUnavailable := func(why string) error {
		return e.notReplaced(ctx, cr, "", provisioningv1alpha1.CauseNameUnavailable,
			provisioning.NameUnavailableMessage(why, "enable the account and "+provisioning.AskAgain)+stays)
	}
	signedIn := func() (bool, error) {
		signIn, err := e.replaceState(ctx, cr)
		if signIn == provisioning.SignInUnknown {
			if errors.Is(err, provisioning.ErrNameHeldByAnother) {
				return false, errNameGranted{provisioning.AnotherHolds}
			}
			if why, nerr := e.nameRefusal(ctx, cr); nerr == nil && provisioning.NotAClaim(why) {
				return false, errNameGranted{why}
			}
			if perr := e.persist(ctx, cr, func(*accessrequestv1alpha1.AccessRequestStatus) {
				cr.SetConditions(notReady(accessrequestv1alpha1.ReasonReplacingAccount,
					"the account is disabled; it is not known whether the person has signed in, so nothing is deleted until authn answers"))
			}); perr != nil {
				return false, perr
			}
			return false, fmt.Errorf("the account is disabled; it could not be checked whether the person has signed in, so nothing is deleted: %w", err)
		}
		return signIn == provisioning.HasSignedIn, nil
	}
	var granted errNameGranted
	yes, err := signedIn()
	if errors.As(err, &granted) {
		return nameUnavailable(granted.why)
	}
	if err != nil {
		return err
	}
	if yes {
		return e.keepSignedIn(ctx, cr)
	}
	// The membership first: it names the old account and cannot be changed.
	if left, err := e.leave(ctx, cr, id); err != nil || left {
		return err
	}
	if cr.Status.Replacement.DisabledAt.Add(provisioning.SignInSettle).After(e.now()) {
		return nil
	}
	// Asked once more, right before what cannot be undone.
	if yes, err = signedIn(); errors.As(err, &granted) {
		return nameUnavailable(granted.why)
	} else if err != nil {
		return err
	}
	if yes {
		return e.keepSignedIn(ctx, cr)
	}
	if ul, err := e.steps().LifecycleNaming(ctx, cr.Spec.Username); err != nil {
		return err
	} else if ul != "" {
		return e.notReplaced(ctx, cr, "", provisioningv1alpha1.CauseHasLifecycle, provisioning.NotReplacedMessage(provisioning.Account{Lifecycle: ul}, provisioning.NamedByLifecycle, "access request", approveAnew)+stays)
	}
	why, err := e.nameRefusal(ctx, cr)
	if err != nil {
		if perr := e.persist(ctx, cr, func(*accessrequestv1alpha1.AccessRequestStatus) {
			cr.SetConditions(notReady(accessrequestv1alpha1.ReasonReplacingAccount, "the account is disabled; "+provisioning.NameNotKnownMessage))
		}); perr != nil {
			return perr
		}
		return fmt.Errorf("authn does not say whether the name can be had again: %w", err)
	}
	if why != "" {
		return nameUnavailable(provisioning.WhyNotFree(why, e.opts.Authn.UsernameReserve, "access request"))
	}
	if err := e.steps().RemoveAccount(ctx, r, acc, id); err != nil {
		return fmt.Errorf("the account could not be deleted: %w", err)
	}
	return e.forget(ctx, cr)
}

// leave deletes the request's GroupMembership of the old account; left says that it is
// still there.
func (e *external) leave(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest, id string) (left bool, err error) {
	key := client.ObjectKey{Namespace: cr.Namespace, Name: joinName(cr)}
	gm := &groupmembershipv1alpha1.GroupMembership{}
	if err := e.reader.Get(ctx, key, gm); err != nil {
		return false, client.IgnoreNotFound(err)
	}
	if gm.Spec.ExpectedUserID != id && gm.Annotations[AnnotationAccessRequestUID] != string(cr.UID) {
		return false, nil // not this request's: the join says what to do
	}
	if gm.DeletionTimestamp.IsZero() {
		if err := e.steps().Leave(ctx, provisioningRequest(cr), gm); err != nil && !kerrors.IsNotFound(err) {
			return false, fmt.Errorf("the group membership could not be deleted: %w", err)
		}
	}
	err = e.reader.Get(ctx, key, gm)
	if kerrors.IsNotFound(err) {
		return false, nil
	}
	return err == nil, err
}

// forget takes the deleted account out of the status in one write; the request then makes
// its account as it did the first time.
func (e *external) forget(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest) error {
	return e.persist(ctx, cr, func(st *accessrequestv1alpha1.AccessRequestStatus) {
		st.KeycloakUserID, st.Group, st.EmailQueuedAt, st.MailAttempt = "", "", nil, nil
		st.Phase = accessrequestv1alpha1.PhaseApproved
		if st.Replacement != nil {
			st.Replacement.AccountID, st.Replacement.DisabledAt, st.Replacement.Removed = "", nil, true
		}
		st.AccountDisabled = false
		cr.SetConditions(notReady(accessrequestv1alpha1.ReasonReplacingAccount, "the old account is deleted; a new one is being made"))
	})
}

const signedInDuringReplacement = "the person signed in while the account was being replaced: nothing was deleted and no email was sent. The account is disabled: enable it at the identity provider"

// keepSignedIn ends a replacement that a sign-in overtook: nothing is deleted, the group is
// asked for again, and no email is sent. The account stays disabled: who disabled an account
// cannot be read, so it is never enabled from here.
func (e *external) keepSignedIn(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest) error {
	if _, err := e.steps().Join(ctx, provisioningRequest(cr), e.newMembership(cr)); err != nil {
		return err
	}
	at := metav1.NewTime(e.now())
	if err := e.persist(ctx, cr, func(st *accessrequestv1alpha1.AccessRequestStatus) {
		st.OnboardedAt = &at
		st.Phase = accessrequestv1alpha1.PhaseOnboarded
		st.Replacement, st.MailAttempt = nil, nil
		st.AccountDisabled = true
		if st.EmailQueuedAt == nil {
			st.EmailQueuedAt = &at
		}
		cr.SetConditions(notReady(accessrequestv1alpha1.ReasonSignedInDuringReplacement, signedInDuringReplacement))
	}); err != nil {
		return err
	}
	e.rec.Event(cr, plumbingevent.Warning(plumbingevent.Reason(accessrequestv1alpha1.ReasonSignedInDuringReplacement), actionReplace, errors.New(signedInDuringReplacement)))
	return nil
}

// onboarded is the condition of a request whose user signed in. Where a replacement left the
// account disabled, it is looked for until somebody enabled it, and never enabled from here.
func (e *external) onboarded(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest) (commonv1.Condition, error) {
	c := cr.GetCondition(commonv1.TypeReady)
	signedIn := commonv1.Available().WithMessage("the user signed in")
	if c.Reason != accessrequestv1alpha1.ReasonSignedInDuringReplacement {
		return signedIn, nil
	}
	if !cr.Status.AccountDisabled {
		return c, nil // the account is gone: said, and not looked for again
	}
	acc, err := e.accounts()
	if err != nil {
		return c, err
	}
	found, enabled, err := acc.AccountEnabled(ctx, cr.Status.KeycloakUserID)
	switch {
	case err != nil:
		return c, fmt.Errorf("cannot read the identity-provider user: %w", err)
	case !found:
		cr.Status.AccountDisabled = false
		return notReady(accessrequestv1alpha1.ReasonSignedInDuringReplacement, provisioning.SignedInGone), nil
	case !enabled:
		return c, nil
	}
	cr.Status.AccountDisabled = false
	return signedIn, nil
}

// noAccountLeft is added to a refusal that comes after the replaced account was deleted.
func noAccountLeft(cr *accessrequestv1alpha1.AccessRequest, msg string) string {
	if p := cr.Status.Replacement; p != nil && p.Removed && cr.Status.KeycloakUserID == "" {
		msg += ". The account this request had was deleted to be replaced, so it has no account any more: free the username or address, or " + approveAnew
	}
	return msg
}
