package accessrequest

import (
	"context"
	"strings"
	"time"

	"github.com/krateo-platformops/plumbing/kubeutil/errortext"
	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/declared"
)

// A request ends with its account (userLifecycle.accountDeletion): when a UserLifecycle has recorded the deletion of the account the request
// made, and the person never signed in, the sweep deletes the request first, by the way of retention: the record of the decision, the CRM copy,
// the record of the deletion, the delete. It does not wait for the window, and runs without one as well. Neither authn nor the identity
// provider is called for it. The UserLifecycle waits until the request is gone.

// startedWithAccount starts the cleanup of the CRM copy as the sweep does; its records have the texts of a deletion, not of retention.
const startedWithAccount = "account"

const bodyDeletedWithAccount = "access request data deleted before the account it is about"

// EndsWithAccount: the approved request made this very account (its id and its username), its decision is settled, nobody has signed in, the
// account is neither being made nor replaced, and nothing would make the request again.
func EndsWithAccount(cr *accessrequestv1alpha1.AccessRequest, accountID, username string) bool {
	st := &cr.Status
	return accountID != "" && st.KeycloakUserID == accountID && strings.EqualFold(cr.Spec.Username, username) &&
		cr.Spec.Decision == accessrequestv1alpha1.DecisionApproved && decided(cr) &&
		st.OnboardedAt == nil && st.Phase == accessrequestv1alpha1.PhaseEmailQueued &&
		st.Replacement == nil && !st.AccountDisabled && st.Expiry == nil && declared.By(cr) == ""
}

// accountEnds: a UserLifecycle is deleting the account of this request and waits for the request. It is decided on the UserLifecycle as the
// API server holds it; the cache only says which one to read. since is when the deletion was recorded.
func (c *connector) accountEnds(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest) (since time.Time, ok bool, err error) {
	if !c.withAccounts || !EndsWithAccount(cr, cr.Status.KeycloakUserID, cr.Spec.Username) {
		return time.Time{}, false, nil
	}
	l := &userlifecyclev1alpha1.UserLifecycleList{}
	if err := c.kube.List(ctx, l); err != nil {
		return time.Time{}, false, errortext.With(err, "cannot list the UserLifecycles")
	}
	for i := range l.Items {
		if l.Items[i].Status.AccountID != cr.Status.KeycloakUserID {
			continue
		}
		ul := &userlifecyclev1alpha1.UserLifecycle{}
		if err := c.reader.Get(ctx, client.ObjectKeyFromObject(&l.Items[i]), ul); err != nil {
			if client.IgnoreNotFound(err) == nil {
				continue
			}
			return time.Time{}, false, errortext.With(err, "cannot read the UserLifecycle of the account")
		}
		if deletesAccountOf(ul, cr) {
			return ul.Status.AccountDeletion.IntentRecordedAt.Time, true, nil
		}
	}
	return time.Time{}, false, nil
}

// deletesAccountOf: the deletion is recorded and nothing but this request is waited for.
func deletesAccountOf(ul *userlifecyclev1alpha1.UserLifecycle, cr *accessrequestv1alpha1.AccessRequest) bool {
	d := ul.Status.AccountDeletion
	return d != nil && d.IntentRecordedAt != nil && d.DeletedAt == nil && ul.DeletionTimestamp.IsZero() &&
		ul.Spec.State == userlifecyclev1alpha1.StateDeactivated && !ul.Spec.AccountDeletionPaused &&
		d.State == userlifecyclev1alpha1.AccountDeletionBlocked && d.Reason == userlifecyclev1alpha1.ReasonDeletionRequestEnding &&
		EndsWithAccount(cr, ul.Status.AccountID, ul.Spec.Username)
}

// endsNow: accountEnds, and a write to the CRM copy that was under way when the deletion was recorded has ended (the reconciler sends none
// after it, see crmHandedOver).
func (r *retention) endsNow(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest, now time.Time) (bool, error) {
	since, ok, err := r.c.accountEnds(ctx, cr)
	if err != nil || !ok {
		return false, err
	}
	return r.c.crm == nil || !now.Before(since.Add(crmMargin(r.c.crm))), nil
}

// holdWithAccount is hold for a request that ends with its account.
func (r *retention) holdWithAccount(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest, _ time.Time,
	reason commonv1.ConditionReason, why string) error {
	return r.block(ctx, cr, reason, "the account of this request is being deleted and this request before it, but it is kept: "+why+"; retried each pass")
}

// Waiting is why a request that ends with its account is still there, "" when nothing holds it back.
func Waiting(cr *accessrequestv1alpha1.AccessRequest) string {
	if c := cr.GetCondition(accessrequestv1alpha1.TypeRetentionBlocked); c.Status == metav1.ConditionTrue {
		return string(c.Reason) + ": " + c.Message
	}
	if c := cr.GetCondition(accessrequestv1alpha1.TypeCRMSynced); !cr.DeletionTimestamp.IsZero() && c.Status == metav1.ConditionFalse {
		return string(c.Reason) + ": " + c.Message
	}
	return ""
}
