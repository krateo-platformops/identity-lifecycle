package provisioning

import (
	"context"

	"github.com/krateo-platformops/audit"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"

	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
)

// The record that ties a GroupMembership to the invitation or request that made it.
//
// The GroupMembership controller records the write it makes (the object the KOG joins the person with), with the GroupMembership as the
// cause. Nothing recorded which controller made the GroupMembership itself. These records are that write: the GroupMembership in
// object_ref, as the API server answered it, and the invitation or request in cause_ref, so that the trail can be joined by uid from the
// one to the other and on to the records of the GroupMembership controller. Every write sent is recorded, a refused one included; a
// create that finds the object there, or a delete of what is already gone, sends nothing and is counted under auditing.MetricExcluded.
// The member is the affected user, never in the body.

// The krateo.action logical verbs of the records are the audit library's (audit.ActionMembershipRequest, audit.ActionMembershipWithdraw).
const (
	ActionMembershipRequest  = audit.ActionMembershipRequest
	ActionMembershipWithdraw = audit.ActionMembershipWithdraw
)

// The closed-set record bodies: no name, no address, no error text.
const (
	BodyMembershipObjectCreated      = "membership object created"
	BodyMembershipObjectCreateFailed = "membership object creation failed"
	BodyMembershipObjectDeleted      = "membership object deleted"
	BodyMembershipObjectDeleteFailed = "membership object deletion failed"
)

// MembershipBody is the closed-set text of a record.
func MembershipBody(action, outcome string) string {
	switch {
	case action == ActionMembershipRequest && outcome == audit.OutcomeSuccess:
		return BodyMembershipObjectCreated
	case action == ActionMembershipRequest:
		return BodyMembershipObjectCreateFailed
	case outcome == audit.OutcomeSuccess:
		return BodyMembershipObjectDeleted
	}
	return BodyMembershipObjectDeleteFailed
}

// Leave deletes the GroupMembership gm, only if it is still the object that was read (the uid is a precondition). An object that is gone
// already sends nothing, is counted as excluded and is no error. The delete is recorded with r.Cause as the cause, a refused one included.
func (s *Steps) Leave(ctx context.Context, r Request, gm *groupmembershipv1alpha1.GroupMembership) error {
	uid := gm.UID
	err := s.Kube.Delete(ctx, gm, client.Preconditions{UID: &uid})
	if kerrors.IsNotFound(err) {
		s.Excluded.Add(ctx, ActionMembershipWithdraw, auditing.ReasonAlreadyApplied, 1)
		return nil
	}
	s.recordMembership(ctx, r, gm, ActionMembershipWithdraw, "delete", "DELETE", err)
	return err
}

// originName and originNamespace are the invitation's own name and namespace: written for an invitation only (the library leaves them out of an
// access request, whose name is a person's).
func originName(r Request) string {
	if r.Origin == OriginInvitation {
		return r.Cause.Name
	}
	return ""
}

func originNamespace(r Request) string {
	if r.Origin == OriginInvitation {
		return r.Cause.Namespace
	}
	return ""
}

// recordMembership writes the record of a create or a delete of the GroupMembership gm, as the API server answered it.
func (s *Steps) recordMembership(ctx context.Context, r Request, gm *groupmembershipv1alpha1.GroupMembership, action, verb, method string, err error) {
	if s.Audit == nil {
		return
	}
	outcome, status := auditing.KubeOutcome(err)
	errorType := auditing.KubeErrorType(err) // "" on success; the library drops it unless the outcome is failure or unknown
	gvk := groupmembershipv1alpha1.GroupMembershipGroupVersionKind
	s.Audit.Emit(ctx, audit.Event{
		Message:      MembershipBody(action, outcome),
		AffectedUser: gm.DeclaredUsername(),
		// The group as it is stored: a full path is written, a bare name is left out by the library, which then names the gap
		// (marker membership_group). Nothing here turns a name into a path.
		MembershipGroup:       gm.Spec.Group,
		MembershipOrigin:      r.Origin,
		OriginRefAPIGroup:     r.Cause.Group,
		OriginRefResource:     r.Cause.Resource,
		OriginRefUID:          r.Cause.UID,
		OriginRefNamespace:    originNamespace(r),
		OriginRefName:         originName(r),
		ErrorType:             errorType,
		Namespace:             gm.Namespace,
		Group:                 gvk.Group,
		Version:               gvk.Version,
		Resource:              groupmembershipv1alpha1.GroupMembershipResource,
		Kind:                  gvk.Kind,
		ObjectName:            gm.Name,
		ObjectUID:             string(gm.UID),
		ObjectResourceVersion: gm.ResourceVersion,
		Preview:               (&auditing.Previews{}).Get(ctx, s.Reader, gm.Namespace),
		Cause:                 r.Cause,
		Action:                action,
		Verb:                  verb,
		HTTPMethod:            method,
		StatusCode:            status,
		Outcome:               outcome,
	})
}
