package accountinvitation

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"

	"github.com/krateo-platformops/identity-lifecycle/apis/accountinvitation/v1alpha1"
	provisioningv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/provisioning/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/authn"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/krateo-platformops/identity-lifecycle/internal/provisioning"
)

// An account gets one mail. When another one is due, the account is replaced: disabled,
// signed out, taken out of its groups, deleted and made again under this invitation, and
// the new account gets the mail. status.replacement says how far that is; it is written
// before anything is changed, and every step can be repeated. Nobody who has signed in, or
// whose account this invitation cannot prove to be its own, is touched.

const (
	startOver       = "delete this invitation and create it again"
	mailMayHaveGone = "the mail may have been sent, so none follows it to this account: to replace the account, " + provisioning.AskAgain
)

// begin starts the replacement, if nothing stands against it. value is the resend value it
// answers, "" for a replacement nobody asked for.
func (r *Reconciler) begin(ctx context.Context, inv *v1alpha1.AccountInvitation, value string) (reconcile.Result, error) {
	// inv is read from the API server, and the record below is written only if it has not
	// changed since.
	if value != "" && inv.GetAnnotations()[v1alpha1.AnnotationResendConfirmed] != value {
		return r.notReplaced(ctx, inv, value, provisioningv1alpha1.CauseNotConfirmed, provisioning.NotConfirmedMessage)
	}
	for _, g := range inv.Spec.Groups {
		ok, err := r.groups.GroupExists(ctx, g)
		if err != nil {
			return reconcile.Result{}, fmt.Errorf("the identity provider could not be asked for a group: %w", err)
		}
		if !ok {
			return r.notReplaced(ctx, inv, value, provisioningv1alpha1.CauseGroupNotFound, fmt.Sprintf("no new mail was sent: group %s does not exist", g))
		}
	}
	id := inv.Status.KeycloakUserID
	a, err := r.steps.Inspect(ctx, request(inv), r.remover, id)
	if err != nil {
		return reconcile.Result{}, fmt.Errorf("the account could not be read: %w", err)
	}
	obstacle := a.Obstacle
	if obstacle == provisioning.NoObstacle && !a.Enabled {
		obstacle = provisioning.AccountDisabled
	}
	if obstacle != provisioning.NoObstacle {
		return r.notReplaced(ctx, inv, value, obstacle.Cause(), provisioning.NotReplacedMessage(a, obstacle, "invitation", startOver))
	}
	switch signIn, err := r.askReplaceable(ctx, inv, &idp.User{ID: id, Username: inv.Spec.Username}); signIn {
	case provisioning.HasSignedIn:
		return r.signedIn(ctx, inv)
	case provisioning.SignInUnknown:
		if errors.Is(err, provisioning.ErrNameHeldByAnother) {
			return r.notReplaced(ctx, inv, value, provisioningv1alpha1.CauseNameUnavailable, provisioning.NameUnavailableMessage(provisioning.AnotherHolds, "then "+provisioning.AskAgain))
		}
		// An answer about the name that is not a claim says why no new account could have it.
		if why, nerr := r.nameRefusal(ctx, inv, false); nerr == nil && provisioning.NotAClaim(why) {
			return r.notReplaced(ctx, inv, value, provisioningv1alpha1.CauseNameUnavailable, provisioning.NameUnavailableMessage(why, "then "+provisioning.AskAgain))
		}
		return r.notKnown(ctx, inv, err, provisioning.NotKnownMessage)
	}
	// A list of refused names that has the name: no new account is made for it, so this one
	// is not touched.
	if r.opts.RefusedNames.Names(inv.Spec.Username) {
		return r.notReplaced(ctx, inv, value, provisioningv1alpha1.CauseNameUnavailable, provisioning.NameUnavailableMessage(provisioning.NameReserved, "then "+provisioning.AskAgain))
	}
	// Where the name is reserved for the account, authn shows only that, so it is asked after
	// the release.
	if !r.opts.NamesReserved {
		why, err := r.nameRefusal(ctx, inv, false)
		if err != nil {
			return r.notKnown(ctx, inv, err, provisioning.NameNotKnownMessage)
		}
		if why != "" {
			why = provisioning.WhyNotFree(why, r.opts.NamesReserved, "invitation")
			return r.notReplaced(ctx, inv, value, provisioningv1alpha1.CauseNameUnavailable, provisioning.NameUnavailableMessage(why, "then "+provisioning.AskAgain))
		}
	}
	// One write, refused if the object changed since it was read: nothing is changed on the
	// strength of an old one.
	now := metav1.NewTime(r.now())
	inv.Status.Replacement = &provisioningv1alpha1.Replacement{AccountID: id, StartedAt: now}
	inv.Status.AccountDisabled = false
	if value != "" {
		inv.Status.LastResend = value
	} else {
		inv.Status.AutomaticReplacements++
	}
	inv.Status.NextAttemptAt = nil
	r.ready(&inv.Status, metav1.ConditionFalse, v1alpha1.ReasonReplacingAccount, "the account is being replaced by a new one, which gets the mail")
	derive(inv)
	if err := r.kube.Status().Update(ctx, inv); err != nil {
		return reconcile.Result{}, fmt.Errorf("the replacement cannot be recorded: %w", err)
	}
	r.rec.Event(inv, plumbingevent.Normal(reasonReplacing, actionReplace, "the account is replaced by a new one"))
	return r.replace(ctx, inv)
}

// nameRefusal asks whether a new account could have the invitation's username.
func (r *Reconciler) nameRefusal(ctx context.Context, inv *v1alpha1.AccountInvitation, released bool) (string, error) {
	return provisioning.NameRefusal(ctx, func() (authn.Verdict, error) { return r.steps.CheckName(ctx, request(inv), nil, true) }, released)
}

// nameUnavailable ends a replacement that has disabled the account and will not delete it.
func (r *Reconciler) nameUnavailable(ctx context.Context, inv *v1alpha1.AccountInvitation, why string) (reconcile.Result, error) {
	again := "enable the account and " + provisioning.AskAgain
	if r.opts.NamesReserved {
		again = "enable the account (its name is not reserved until the new account has it) and " + provisioning.AskAgain
	}
	return r.notReplaced(ctx, inv, "", provisioningv1alpha1.CauseNameUnavailable,
		provisioning.NameUnavailableMessage(why, again)+". The account was disabled by this replacement and stays so")
}

// disabledBy reports whether the replacement under way has disabled the account and not
// deleted it.
func disabledBy(p *provisioningv1alpha1.Replacement) bool {
	return p != nil && p.DisabledAt != nil && !p.Removed
}

// lookEnabled takes status.accountDisabled away once the account a replacement left
// disabled is enabled, or gone. An enabled one gets its memberships asked for again
// first: the replacement deleted them, and the person may sign in now.
func (r *Reconciler) lookEnabled(ctx context.Context, inv *v1alpha1.AccountInvitation) error {
	a, err := r.steps.Inspect(ctx, request(inv), r.remover, inv.Status.KeycloakUserID)
	if err != nil {
		return fmt.Errorf("the account could not be read: %w", err)
	}
	if a.Found && !a.Enabled {
		return nil
	}
	note := ""
	switch {
	case !a.Found:
	case a.Obstacle.KeepsGroups():
		for _, want := range r.memberships(inv) {
			if !r.opts.Rules.Admits(want.Spec.Group) {
				continue
			}
			if _, err := r.steps.Join(ctx, request(inv), want); err != nil {
				return err
			}
		}
	default:
		note = provisioning.NotRejoinedMessage(a.Obstacle)
		r.rec.Event(inv, plumbingevent.Warning(plumbingevent.Reason(v1alpha1.ReasonNotReplaced), actionReplace, errors.New(note)))
	}
	return r.store(ctx, inv, func(st *v1alpha1.AccountInvitationStatus) {
		st.AccountDisabled = false
		if note != "" {
			c := st.GetCondition(commonv1.TypeReady)
			r.ready(st, c.Status, c.Reason, strings.Replace(c.Message, ". The account was disabled by this replacement and stays so", "", 1)+". "+note)
		}
	})
}

// notKnown says why no replacement starts. The reason and the status of the condition stay,
// and so does the resend value: it is answered once it is known.
func (r *Reconciler) notKnown(ctx context.Context, inv *v1alpha1.AccountInvitation, cause error, msg string) (reconcile.Result, error) {
	r.log.Info("It is not known whether the person signed in; the account is not replaced yet", "invitation", inv.Name, "error", cause)
	if err := r.store(ctx, inv, func(st *v1alpha1.AccountInvitationStatus) {
		c := st.GetCondition(commonv1.TypeReady)
		r.ready(st, c.Status, c.Reason, msg)
	}); err != nil {
		return reconcile.Result{}, err
	}
	return again(r.opts.PollInterval)
}

// replace goes on with a recorded replacement until the old account is deleted.
func (r *Reconciler) replace(ctx context.Context, inv *v1alpha1.AccountInvitation) (reconcile.Result, error) {
	id := inv.Status.Replacement.AccountID
	own := &idp.User{ID: id, Username: inv.Spec.Username}
	a, err := r.steps.Inspect(ctx, request(inv), r.remover, id)
	if err != nil {
		return reconcile.Result{}, fmt.Errorf("the account could not be read: %w", err)
	}
	switch a.Obstacle {
	case provisioning.NoObstacle:
	case provisioning.AccountGone:
		// Deleted already: by this replacement, before that was stored, or by hand. Its
		// memberships go and the name may still be held for it.
		left, err := r.leave(ctx, inv)
		if err != nil {
			return reconcile.Result{}, fmt.Errorf("a group membership could not be deleted: %w", err)
		}
		if left {
			return again(replacePoll)
		}
		yes, msg, err := r.signedInMeanwhile(ctx, inv, own, r.askReplaceable)
		if errors.Is(err, provisioning.ErrNameHeldByAnother) {
			return r.notReplaced(ctx, inv, "", provisioningv1alpha1.CauseGone, "the account does not exist any more and "+provisioning.AnotherHolds+": no new one is made")
		}
		if err != nil {
			return reconcile.Result{}, fmt.Errorf("%s: %w", msg, err)
		}
		if yes {
			return r.notReplaced(ctx, inv, "", provisioningv1alpha1.CauseGone, "the account does not exist any more and the person had signed in: no new one is made")
		}
		return r.forget(ctx, inv)
	default:
		// Only an enabled account is begun on: a disabled one was disabled by this
		// replacement, whether or not the time of that was stored.
		if a.Found && !a.Enabled && inv.Status.Replacement.DisabledAt == nil {
			at := metav1.NewTime(r.now())
			if err := r.store(ctx, inv, func(st *v1alpha1.AccountInvitationStatus) {
				if st.Replacement != nil {
					st.Replacement.DisabledAt = &at
				}
			}); err != nil {
				return reconcile.Result{}, err
			}
		}
		msg, cause := provisioning.NotReplacedMessage(a, a.Obstacle, "invitation", startOver), a.Obstacle.Cause()
		switch {
		case !a.Found:
			// Deleted already, and a UserLifecycle names the username now.
			msg, cause = provisioning.GoneAndNamedMessage(a, startOver), provisioningv1alpha1.CauseGone
		case inv.Status.Replacement.DisabledAt != nil:
			msg += ". The account was disabled by this replacement and stays so"
		}
		return r.notReplaced(ctx, inv, "", cause, msg)
	}

	// The lists may have been set since the replacement was recorded. Nothing is changed yet
	// while its account is enabled and no disable is stored; after that the person's name is
	// held and the replacement is finished.
	if inv.Status.Replacement.DisabledAt == nil && a.Enabled && r.opts.RefusedNames.Names(inv.Spec.Username) {
		return r.notReplaced(ctx, inv, "", provisioningv1alpha1.CauseNameUnavailable, provisioning.NameUnavailableMessage(provisioning.NameReserved, "then "+provisioning.AskAgain))
	}
	if inv.Status.Replacement.DisabledAt == nil || a.Enabled {
		if err := r.closeAccount(ctx, inv, own.Username, own.ID); err != nil {
			return reconcile.Result{}, fmt.Errorf("the account could not be disabled: %w", err)
		}
		at := metav1.NewTime(r.now())
		if err := r.store(ctx, inv, func(st *v1alpha1.AccountInvitationStatus) {
			if st.Replacement != nil {
				st.Replacement.DisabledAt = &at
			}
		}); err != nil {
			return reconcile.Result{}, err
		}
	}
	switch signIn, err := r.askReplaceable(ctx, inv, own); signIn {
	case provisioning.HasSignedIn:
		return r.keepSignedIn(ctx, inv)
	case provisioning.SignInUnknown:
		if errors.Is(err, provisioning.ErrNameHeldByAnother) {
			return r.nameUnavailable(ctx, inv, provisioning.AnotherHolds)
		}
		if why, nerr := r.nameRefusal(ctx, inv, false); nerr == nil && provisioning.NotAClaim(why) {
			return r.nameUnavailable(ctx, inv, why)
		}
		r.log.Info("authn does not say whether the person signed in; the replacement waits", "invitation", inv.Name, "error", err)
		if err := r.store(ctx, inv, func(st *v1alpha1.AccountInvitationStatus) {
			r.ready(st, metav1.ConditionFalse, v1alpha1.ReasonReplacingAccount,
				"the account is disabled; it is not known whether the person has signed in, so nothing is deleted until authn answers")
		}); err != nil {
			return reconcile.Result{}, err
		}
		return again(r.opts.PollInterval)
	}
	// The memberships of this invitation first: they name the old account and cannot be changed.
	left, err := r.leave(ctx, inv)
	if err != nil {
		return reconcile.Result{}, fmt.Errorf("a group membership could not be deleted: %w", err)
	}
	if left {
		return again(replacePoll)
	}
	if d := inv.Status.Replacement.DisabledAt.Add(provisioning.SignInSettle).Sub(r.now()); d > 0 {
		return again(d)
	}
	// Asked once more, and the name released, before what cannot be undone.
	yes, msg, err := r.signedInMeanwhile(ctx, inv, own, r.askReplaceable)
	if errors.Is(err, provisioning.ErrNameHeldByAnother) {
		return r.nameUnavailable(ctx, inv, provisioning.AnotherHolds)
	}
	if err != nil {
		return reconcile.Result{}, fmt.Errorf("%s: %w", msg, err)
	}
	if yes {
		return r.keepSignedIn(ctx, inv)
	}
	if r.opts.NamesReserved {
		// Released: what is stored says so.
		if err := r.store(ctx, inv, func(st *v1alpha1.AccountInvitationStatus) { st.UsernameReservedAt = nil }); err != nil {
			return reconcile.Result{}, err
		}
	}
	if ul, err := r.steps.LifecycleNaming(ctx, inv.Spec.Username); err != nil {
		return reconcile.Result{}, err
	} else if ul != "" {
		named := provisioning.Account{Lifecycle: ul}
		return r.notReplaced(ctx, inv, "", provisioningv1alpha1.CauseHasLifecycle, provisioning.NotReplacedMessage(named, provisioning.NamedByLifecycle, "invitation", startOver)+
			". The account was disabled by this replacement and stays so")
	}
	why, err := r.nameRefusal(ctx, inv, r.opts.NamesReserved)
	if err != nil {
		r.log.Info("authn does not say whether the name can be had again; the replacement waits", "invitation", inv.Name, "error", err)
		if err := r.store(ctx, inv, func(st *v1alpha1.AccountInvitationStatus) {
			r.ready(st, metav1.ConditionFalse, v1alpha1.ReasonReplacingAccount, "the account is disabled; "+provisioning.NameNotKnownMessage)
		}); err != nil {
			return reconcile.Result{}, err
		}
		return again(r.opts.PollInterval)
	}
	if why != "" {
		return r.nameUnavailable(ctx, inv, provisioning.WhyNotFree(why, r.opts.NamesReserved, "invitation"))
	}
	if err := r.remove(ctx, inv, id); err != nil {
		return reconcile.Result{}, fmt.Errorf("the account could not be deleted: %w", err)
	}
	return r.forget(ctx, inv)
}

// forget takes the deleted account out of the status in one write; the invitation then makes
// its account as it did the first time.
func (r *Reconciler) forget(ctx context.Context, inv *v1alpha1.AccountInvitation) (reconcile.Result, error) {
	if err := r.store(ctx, inv, func(st *v1alpha1.AccountInvitationStatus) {
		st.KeycloakUserID, st.UsernameReservedAt, st.MailSentAt, st.MailAttempt = "", nil, nil, nil
		st.Phase, st.Failures, st.NextAttemptAt = v1alpha1.PhaseCreating, 0, nil
		if st.Replacement != nil {
			st.Replacement.AccountID, st.Replacement.DisabledAt, st.Replacement.Removed = "", nil, true
		}
		st.AccountDisabled = false
		r.ready(st, metav1.ConditionFalse, v1alpha1.ReasonReplacingAccount, "the old account is deleted; a new one is being made")
	}); err != nil {
		return reconcile.Result{}, err
	}
	return again(time.Second)
}

// keepSignedIn ends a replacement that a sign-in overtook: nothing is deleted, the groups are
// asked for again, and no mail is sent. The account stays disabled: who disabled an account
// cannot be read, so it is never enabled from here.
func (r *Reconciler) keepSignedIn(ctx context.Context, inv *v1alpha1.AccountInvitation) (reconcile.Result, error) {
	for _, want := range r.memberships(inv) {
		if _, err := r.steps.Join(ctx, request(inv), want); err != nil {
			return reconcile.Result{}, err
		}
	}
	const msg = "the person signed in while the account was being replaced: nothing was deleted and no mail was sent. The account is disabled: enable it at the identity provider"
	if err := r.store(ctx, inv, func(st *v1alpha1.AccountInvitationStatus) {
		st.SignedInAt = &metav1.Time{Time: r.now()}
		st.Phase, st.Failures, st.NextAttemptAt = v1alpha1.PhaseSignedIn, 0, nil
		st.Replacement, st.MailAttempt = nil, nil
		st.AccountDisabled = true
		r.ready(st, metav1.ConditionFalse, v1alpha1.ReasonSignedInDuringReplacement, msg)
	}); err != nil {
		return reconcile.Result{}, err
	}
	r.rec.Event(inv, plumbingevent.Warning(plumbingevent.Reason(v1alpha1.ReasonSignedInDuringReplacement), actionReplace, errors.New(msg)))
	if err := r.release(ctx, inv); err != nil {
		return reconcile.Result{}, err
	}
	return again(r.opts.PollInterval)
}

// disabledAfterSignIn looks for the enabling of an account that a replacement left disabled
// when the person signed in. It never enables it.
func (r *Reconciler) disabledAfterSignIn(ctx context.Context, inv *v1alpha1.AccountInvitation) (reconcile.Result, error) {
	if err := r.release(ctx, inv); err != nil {
		return reconcile.Result{}, err
	}
	found, enabled, err := r.remover.AccountEnabled(ctx, inv.Status.KeycloakUserID)
	if err != nil {
		return reconcile.Result{}, fmt.Errorf("the account could not be read: %w", err)
	}
	if found && !enabled {
		return again(r.opts.PollInterval)
	}
	return reconcile.Result{}, r.store(ctx, inv, func(st *v1alpha1.AccountInvitationStatus) {
		st.AccountDisabled = false
		if found {
			r.ready(st, metav1.ConditionTrue, commonv1.ReasonAvailable, "the person signed in")
		} else {
			r.ready(st, metav1.ConditionFalse, v1alpha1.ReasonSignedInDuringReplacement, provisioning.SignedInGone)
		}
	})
}

// notReplaced says why no new account and no mail come of this. The resend value is used up.
func (r *Reconciler) notReplaced(ctx context.Context, inv *v1alpha1.AccountInvitation, value, cause, msg string) (reconcile.Result, error) {
	if err := r.store(ctx, inv, func(st *v1alpha1.AccountInvitationStatus) {
		if value != "" {
			st.LastResend = value
		}
		if disabledBy(st.Replacement) && cause != provisioningv1alpha1.CauseGone && cause != provisioningv1alpha1.CauseDisabled {
			st.AccountDisabled = true
		}
		st.Replacement, st.NextAttemptAt = nil, nil
		st.NotReplacedCause = cause
		// Without a confirmation nothing else changes; otherwise an automatic replacement
		// that cannot be made is not tried over and over.
		if st.MailAttempt != nil && cause != provisioningv1alpha1.CauseNotConfirmed {
			st.MailAttempt.Outcome, st.MailAttempt.RetryAt = "", nil
		}
		r.ready(st, metav1.ConditionFalse, v1alpha1.ReasonNotReplaced, msg)
	}); err != nil {
		return reconcile.Result{}, err
	}
	r.rec.Event(inv, plumbingevent.Warning(plumbingevent.Reason(v1alpha1.ReasonNotReplaced), actionReplace, errors.New(msg)))
	return again(r.opts.PollInterval)
}

// unmailed looks after an account that a mail was asked for, without knowing that it went
// out. No other mail goes to it: it is replaced, by itself after a server error and only so
// often, and otherwise when the administrator asks.
func (r *Reconciler) unmailed(ctx context.Context, inv *v1alpha1.AccountInvitation) (reconcile.Result, error) {
	a := inv.Status.MailAttempt
	v, err := r.steps.CheckName(ctx, request(inv), r.claimant(inv), false)
	signIn := provisioning.SignedIn(v, err, r.opts.NamesReserved)
	if signIn == provisioning.HasSignedIn {
		return r.signedIn(ctx, inv)
	}
	if signIn == provisioning.SignInUnknown {
		value := inv.GetAnnotations()[v1alpha1.AnnotationResend]
		if inv.GetCondition(commonv1.TypeReady).Status != "" && (value != "" && value != inv.Status.LastResend ||
			a.Outcome == provisioningv1alpha1.MailServerError && inv.Status.AutomaticReplacements < provisioning.MaxAutomaticReplacements) {
			return r.notKnown(ctx, inv, err, provisioning.NotKnownMessage)
		}
	}
	if signIn == provisioning.NotSignedIn {
		if a.Outcome == provisioningv1alpha1.MailServerError && inv.Status.AutomaticReplacements < provisioning.MaxAutomaticReplacements {
			return r.begin(ctx, inv, "")
		}
		if value := inv.GetAnnotations()[v1alpha1.AnnotationResend]; value != "" && value != inv.Status.LastResend {
			if wait := a.At.Add(r.opts.ResendInterval).Sub(r.now()); wait > 0 {
				return again(min(wait, r.opts.PollInterval))
			}
			return r.begin(ctx, inv, value)
		}
	}
	if inv.GetCondition(commonv1.TypeReady).Reason != v1alpha1.ReasonNotReplaced {
		reason, msg := v1alpha1.ReasonMailOutcomeUnknown, mailMayHaveGone
		if a.Outcome == provisioningv1alpha1.MailServerError {
			reason = v1alpha1.ReasonMailFailed
			msg = tooManyServerErrors(inv.Status.AutomaticReplacements)
		}
		if err := r.store(ctx, inv, func(st *v1alpha1.AccountInvitationStatus) {
			st.Phase, st.NextAttemptAt = v1alpha1.PhaseCreating, nil
			st.Replacement = nil // what is left is the question of the mail
			r.ready(st, metav1.ConditionFalse, reason, msg)
		}); err != nil {
			return reconcile.Result{}, err
		}
	}
	return again(r.opts.PollInterval)
}

func tooManyServerErrors(replaced int32) string {
	return fmt.Sprintf("the identity provider answered the mail with a server error, also after %d new accounts: to try once more, %s", replaced, provisioning.AskAgain)
}

// derive sets what follows from the rest of the status, before it is written.
func derive(inv *v1alpha1.AccountInvitation) {
	st := &inv.Status
	ready := st.GetCondition(commonv1.TypeReady)
	over := !inv.DeletionTimestamp.IsZero() || st.Phase == v1alpha1.PhaseFailed || st.Phase == v1alpha1.PhaseWithdrawn
	// While an account is being replaced the reason says that, whatever the step at hand
	// waits for; the message keeps saying what.
	if st.Replacement != nil && !over && ready.Status == metav1.ConditionFalse &&
		ready.Reason != v1alpha1.ReasonReplacingAccount && ready.Reason != v1alpha1.ReasonMailOutcomeUnknown &&
		ready.Reason != v1alpha1.ReasonNotReplaced {
		ready.Reason = v1alpha1.ReasonReplacingAccount
		st.SetConditions(ready)
	}
	if ready.Reason != v1alpha1.ReasonNotReplaced {
		st.NotReplacedCause = ""
	}
	st.ResendEffect = provisioningv1alpha1.ResendEffectNone
	a := st.MailAttempt
	mailAsked := st.MailSentAt != nil ||
		a != nil && a.AccountID == st.KeycloakUserID && a.Outcome != provisioningv1alpha1.MailNotSent ||
		a == nil && ready.Reason == v1alpha1.ReasonMailFailed
	if !over && st.Phase != v1alpha1.PhaseSignedIn && st.KeycloakUserID != "" && st.Replacement == nil && mailAsked &&
		st.NotReplacedCause != provisioningv1alpha1.CauseGone {
		st.ResendEffect = provisioningv1alpha1.ResendEffectReplace
	}
}

// noAccountLeft is added to a failure that comes after the replaced account was deleted.
func noAccountLeft(inv *v1alpha1.AccountInvitation, msg string) string {
	if p := inv.Status.Replacement; p != nil && p.Removed && inv.Status.KeycloakUserID == "" && !strings.Contains(msg, "has no account any more") {
		msg += ". The account this invitation had was deleted to be replaced, so it has no account any more: delete the invitation and create it again, with another username or address if that is what is taken"
	}
	return msg
}
