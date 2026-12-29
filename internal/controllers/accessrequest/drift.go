package accessrequest

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/plumbing/kubeutil/errortext"
	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
)

// drift compares the user the request created (status.keycloakUserId) with
// the live user holding the name. A mismatch (the user was deleted, or
// deleted and recreated: the OIDC sub moved) returns the Ready condition that
// says so; the controller then takes no automatic action (no join, no email,
// no resend, no onboarding) and records a Warning Event once. nil means the
// user is the request's own.
func (e *external) drift(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest) (*commonv1.Condition, error) {
	live, err := e.gw.LookupUserID(ctx, cr.Spec.Username)
	if err != nil {
		return nil, errortext.With(err, "cannot check the identity-provider user")
	}
	if live == cr.Status.KeycloakUserID {
		return nil, nil
	}
	why := fmt.Sprintf("the identity-provider user this request created (%s) no longer holds the name %q", cr.Status.KeycloakUserID, cr.Spec.Username)
	if live == "" {
		why += ": no user has it"
	} else {
		why += fmt.Sprintf(": user %s does (recreated: the OIDC sub moved)", live)
	}
	why += "; no automatic action, an administrator decides"
	if cr.GetCondition(commonv1.TypeReady).Reason != accessrequestv1alpha1.ReasonKeycloakUserMismatch {
		e.log.Info("Identity-provider user mismatch", "keycloakUserId", cr.Status.KeycloakUserID, "liveUserId", live)
		e.rec.Event(cr, plumbingevent.Warning(reasonUserMismatch, actionCreateUser, errors.New(why)))
	}
	c := notReady(accessrequestv1alpha1.ReasonKeycloakUserMismatch, why)
	return &c, nil
}

// maxListedDuplicates caps the request names a DuplicateUsername message lists.
const maxListedDuplicates = 5

// duplicates sets DuplicateUsername: whether another request in the namespace
// that is not rejected asks for the same username. It is informational and
// acts on nothing: approving one request never acts on another, and the
// strict availability check at approval decides. A list failure leaves the
// condition as it was.
func (e *external) duplicates(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest) {
	all := &accessrequestv1alpha1.AccessRequestList{}
	if err := e.kube.List(ctx, all, client.InNamespace(cr.Namespace)); err != nil {
		e.log.Info("Cannot list the namespace's requests for duplicate usernames", "error", err.Error())
		return
	}
	var others []string
	for i := range all.Items {
		o := &all.Items[i]
		if o.UID == cr.UID || o.Name == cr.Name || o.Spec.Username != cr.Spec.Username ||
			o.Spec.Decision == accessrequestv1alpha1.DecisionRejected || o.DeletionTimestamp != nil {
			continue
		}
		others = append(others, o.Name)
	}
	if len(others) == 0 {
		if cr.GetCondition(accessrequestv1alpha1.TypeDuplicateUsername).Status == metav1.ConditionTrue {
			cr.SetConditions(commonv1.Condition{
				Type: accessrequestv1alpha1.TypeDuplicateUsername, Status: metav1.ConditionFalse,
				LastTransitionTime: metav1.Now(), Reason: accessrequestv1alpha1.ReasonUniqueUsername,
				Message: "no other request asks for this username",
			})
		}
		return
	}
	sort.Strings(others)
	listed := others
	if len(listed) > maxListedDuplicates {
		listed = listed[:maxListedDuplicates]
	}
	msg := fmt.Sprintf("%d other request(s) ask for username %q: %s", len(others), cr.Spec.Username, strings.Join(listed, ", "))
	if len(others) > len(listed) {
		msg += ", ..."
	}
	cr.SetConditions(commonv1.Condition{
		Type: accessrequestv1alpha1.TypeDuplicateUsername, Status: metav1.ConditionTrue,
		LastTransitionTime: metav1.Now(), Reason: accessrequestv1alpha1.ReasonDuplicateUsername,
		Message: msg + "; approving one never acts on another, and the availability check at approval decides",
	})
}
