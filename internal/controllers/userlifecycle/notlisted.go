package userlifecycle

import (
	"context"
	"errors"
	"slices"

	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	"github.com/krateo-platformops/plumbing/ptr"
	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	"github.com/krateo-platformops/provider-runtime/pkg/reconciler"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
)

const (
	reasonProviderNotListed plumbingevent.Reason = "IdentityProviderAddressNotAllowed"
	actionCheckProvider     plumbingevent.Action = "CheckIdentityProvider"
)

// addressUse is what the hook asks the controller to use.
func addressUse(hook *userlifecyclev1alpha1.IdentityProviderHook) idp.AddressUse {
	u := idp.AddressUse{BaseURL: hook.BaseURL, Realm: hook.Realm, Insecure: hook.Insecure}
	if ref := hook.ClientSecretRef; ref != nil {
		u.SecretNamespace, u.SecretName, u.SecretKey = ref.Namespace, ref.Name, ref.Key
	}
	return u
}

// notListed: the last pass found that what the object's identity provider hook asks for is not listed.
func notListed(cr *userlifecyclev1alpha1.UserLifecycle) bool {
	return cr.GetCondition(commonv1.TypeReady).Reason == userlifecyclev1alpha1.ReasonIdentityProviderNotListed
}

// deletionBegun: the deletion of the account is recorded or made. Access had ended by then, and finishing the deletion needs what
// the status holds.
func deletionBegun(cr *userlifecyclev1alpha1.UserLifecycle) bool {
	d := cr.Status.AccountDeletion
	return deletionFinished(cr) || (d != nil && d.IntentRecordedAt != nil)
}

// observeNotListed is the whole pass for an object whose identity provider hook is not in the allowed addresses: nothing is read or
// written, and the status says so. A Deactivated person's end of access is not carried out, so nothing in the status may read as
// done, whatever an earlier pass wrote; only once the deletion of the account has begun does the status stay as it is, beside
// Ready. The object is reported as up to date: it is looked at again at the next poll, not retried.
func (e *external) observeNotListed(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle) reconciler.ExternalObservation {
	e.answers.forget(cr.UID)
	e.back.forget(cr.UID)

	deactivated := cr.Spec.State == userlifecyclev1alpha1.StateDeactivated
	begun := deletionBegun(cr)
	const until = "; nothing is read or written for this person until spec.identityProvider matches a listed entry or the list is changed"
	msg := "nothing is read or written for this person: " + e.notListed.Error()
	switch {
	case !deactivated || deletionFinished(cr):
	case begun:
		msg = "the deletion of the account is NOT being carried out: " + e.notListed.Error() + until
	default:
		msg = "the end of access is NOT being carried out: " + e.notListed.Error() + until
	}
	if old := cr.GetCondition(commonv1.TypeReady); old.Reason != userlifecyclev1alpha1.ReasonIdentityProviderNotListed || old.Message != msg {
		if e.saidOnce.First(cr.UID, msg) {
			e.rec.Event(cr, plumbingevent.Warning(reasonProviderNotListed, actionCheckProvider, errors.New(msg)))
		}
	}
	now := metav1.NewTime(e.clock())
	cr.SetConditions(commonv1.Condition{Type: commonv1.TypeReady, Status: metav1.ConditionFalse, LastTransitionTime: now,
		Reason: userlifecyclev1alpha1.ReasonIdentityProviderNotListed, Message: msg})

	// A date of deletion that is only planned is not shown while nothing can be deleted; it is worked out again later.
	if d := cr.Status.AccountDeletion; d != nil && !begun &&
		(d.State == userlifecyclev1alpha1.AccountDeletionWaiting || d.State == userlifecyclev1alpha1.AccountDeletionBlocked) {
		cr.Status.AccountDeletion = nil
	}

	if !deactivated {
		// The deactivation is over, as in a pass that can act. What needs the identity provider or the cluster waits for one, and
		// so does the account, which is still disabled. The mark about the groups stays false after an earlier deactivation, so
		// that the next one is not taken for it.
		earlier := cr.Status.GroupRemovalBegun != nil || (cr.Status.Phase != "" && cr.Status.Phase != userlifecyclev1alpha1.PhaseActive)
		if e.endDeactivation(cr) {
			cr.Status.Phase = userlifecyclev1alpha1.PhaseActive // nothing of the deleted account is left to say otherwise
		}
		if earlier {
			cr.Status.GroupRemovalBegun = ptr.To(false)
			e.warned.first(pendingKey(cr))
		}
		return reconciler.ExternalObservation{ResourceExists: true, ResourceUpToDate: true}
	}
	if begun {
		return reconciler.ExternalObservation{ResourceExists: true, ResourceUpToDate: true}
	}

	// A deactivation that a refused pass is the first to see has removed no membership. It is marked so, and gets its list of
	// groups once the address is listed: without the mark the phase written below reads as a deactivation that may have removed some.
	if cr.Status.GroupRemovalBegun == nil && cr.Status.DeactivatedAt == nil &&
		(cr.Status.Phase == "" || cr.Status.Phase == userlifecyclev1alpha1.PhaseActive) {
		cr.Status.GroupRemovalBegun = ptr.To(false)
		e.warned.first(pendingKey(cr))
	}

	cr.Status.Phase = userlifecyclev1alpha1.PhaseDeprovisioning
	cr.Status.DeprovisionedAt, cr.Status.AccessEndsBy, cr.Status.GrantsRemovedNotBefore = nil, nil, nil
	cr.Status.RemainingGrants, cr.Status.PendingDependentDeletions, cr.Status.SkippedForeignMatches, cr.Status.RemainingClientGrants = nil, nil, nil, nil
	cr.Status.Left, cr.Status.LeftTotal = nil, nil
	cr.Status.SessionsRevoked = ptr.To(false)
	cr.Status.SessionsRevocation = userlifecyclev1alpha1.SessionsRevocationPending
	cr.Status.Conditions = slices.DeleteFunc(cr.Status.Conditions, func(c commonv1.Condition) bool {
		return c.Type == userlifecyclev1alpha1.TypeGrantsChecked || c.Type == userlifecyclev1alpha1.TypeAccountEnabled
	})
	has := func(t commonv1.ConditionType) bool {
		return slices.ContainsFunc(cr.Status.Conditions, func(c commonv1.Condition) bool { return c.Type == t })
	}
	if has(userlifecyclev1alpha1.TypeProviderGroupsRemoved) {
		cr.SetConditions(commonv1.Condition{Type: userlifecyclev1alpha1.TypeProviderGroupsRemoved, Status: metav1.ConditionFalse, LastTransitionTime: now,
			Reason: userlifecyclev1alpha1.ReasonIdentityProviderNotListed, Message: msg})
	}
	if e.endOn() || has(userlifecyclev1alpha1.TypeGrantsRemoved) {
		v := verdict{status: metav1.ConditionFalse, reason: userlifecyclev1alpha1.ReasonIdentityProviderNotListed, message: msg}
		cr.Status.GrantsRemovedObservedGeneration = cr.Generation
		setGrantsRemoved(cr, v, now)
		e.reportNotRemoved(ctx, cr, v, now.Time)
	}
	return reconciler.ExternalObservation{ResourceExists: true, ResourceUpToDate: true}
}
