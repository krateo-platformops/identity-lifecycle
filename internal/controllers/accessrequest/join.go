package accessrequest

import (
	"context"
	"errors"
	"fmt"
	"time"

	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/provisioning"
)

// The group of an approved user is joined through a GroupMembership, the kind
// whose KeycloakUserGroupMembership of keycloak-config-kog is the only writer
// of memberships to the identity provider: this controller writes none itself.
//
// The GroupMembership is named after the request (joinName), so a pass that
// lost its answer finds it again. It carries NO ownerReference to the request:
// a request owns nothing its deletion removes, and the user must stay in the
// group. It is labelled with the user (identity.krateo.io/user, the bounded
// form, with the exact username as annotation) so that a UserLifecycle listing
// `groupmemberships` in identityResources removes it when the user leaves, and
// annotated with the request it was made for.

const (
	// AnnotationAccessRequest names the AccessRequest a GroupMembership was
	// created for. It is information, never a binding: nothing is owned by it.
	AnnotationAccessRequest = "access.krateo.io/access-request"

	// AnnotationAccessRequestUID says which one of that name: a request deleted
	// and made again under the same name is another request. Memberships made
	// before this annotation existed do not carry it and are not patched.
	AnnotationAccessRequestUID = "access.krateo.io/access-request-uid"

	// joinWait is how long a created GroupMembership may stay short of Member
	// before the request says so with a Warning event; it keeps waiting, and
	// the set-password email is not sent, until the membership is in effect.
	joinWait = 5 * time.Minute

	reasonGroupMembershipCreated plumbingevent.Reason = "GroupMembershipCreated"
	reasonGroupMembershipWaiting plumbingevent.Reason = "GroupMembershipNotMember"
	reasonGroupMembershipClash   plumbingevent.Reason = "GroupMembershipConflict"

	reasonGroupMembershipNotAdmitted plumbingevent.Reason = "GroupMembershipNotAdmitted"
)

// joinName is the name of the GroupMembership of a request: deterministic, so
// a retry addresses the same object.
func joinName(cr *accessrequestv1alpha1.AccessRequest) string { return cr.Name + "-join" }

// join makes sure the request's GroupMembership exists and reports done only
// when it says the user is a member, as read from the identity provider by the
// KOG. Not done and no error means waiting (or a conflict): the status carries
// the condition, nothing further is sent, and the next pass looks again.
func (e *external) join(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest) (bool, error) {
	ctx, end := e.span(ctx, "accessrequest.join_group")
	defer end()

	want := e.newMembership(cr)
	name, group := want.Name, want.Spec.Group
	j, err := e.steps().Join(ctx, provisioningRequest(cr), want)
	if j.Created {
		e.log.Info("Created the GroupMembership of the request", "groupMembership", name, "group", group)
		e.rec.Event(cr, plumbingevent.Normal(reasonGroupMembershipCreated, actionJoinGroup,
			fmt.Sprintf("asked for the user to join group %q through GroupMembership %s", group, name)))
	}
	if err != nil {
		e.log.Info("Cannot create or read the GroupMembership of the request", "groupMembership", name, "group", group, "error", err.Error())
		return false, err
	}
	gm := j.Membership

	switch j.State {
	case provisioning.JoinConflict:
		msg := fmt.Sprintf("GroupMembership %s exists with another membership (user %q, group %q, realm %q); it is not overwritten and no email is sent",
			name, gm.Spec.Username, gm.Spec.Group, gm.Spec.IdentityProvider.Realm)
		// A request's name comes from the e-mail address: a person who left and asks again
		// finds the membership of then. User, group and realm are the same; the account is not.
		if have := gm.Spec; have.ExpectedUserID != "" {
			have.ExpectedUserID = ""
			if provisioning.SameMembership(have, want.Spec) {
				msg = fmt.Sprintf("GroupMembership %s was made for an earlier account with the username %q; it is not overwritten and no email is sent. If that account is gone, a cluster administrator deletes it and the request goes on",
					name, gm.Spec.Username)
			}
		}
		cr.SetConditions(notReady(accessrequestv1alpha1.ReasonGroupMembershipConflict, msg))
		e.rec.Event(cr, plumbingevent.Warning(reasonGroupMembershipClash, actionJoinGroup, errors.New(msg)))
		return false, nil

	case provisioning.JoinMember:
		return true, e.persist(ctx, cr, func(st *accessrequestv1alpha1.AccessRequestStatus) { st.Group = group })

	case provisioning.JoinNotAdmitted:
		// The membership cannot even be requested: say why now, not after joinWait.
		rc := gm.GetCondition(groupmembershipv1alpha1.TypeAdmitted)
		msg := fmt.Sprintf("GroupMembership %s is %s: the API server refused the object that adds the user to group %q (an admission policy that does not admit this namespace, missing RBAC, or validation); it is retried and no email is sent until it is admitted: %s",
			name, rc.Reason, group, rc.Message)
		cr.SetConditions(notReady(accessrequestv1alpha1.ReasonGroupMembershipNotAdmitted, msg))
		e.rec.Event(cr, plumbingevent.Warning(reasonGroupMembershipNotAdmitted, actionJoinGroup, errors.New(msg)))
		return false, nil
	}

	phase := gm.Status.Phase
	if phase == "" {
		phase = "Unobserved"
	}
	msg := fmt.Sprintf("waiting for GroupMembership %s to report the user a member of group %q (phase %s); the set-password email is sent once it does",
		name, group, phase)
	cr.SetConditions(notReady(accessrequestv1alpha1.ReasonGroupMembershipPending, msg))
	if age := e.now().Sub(gm.CreationTimestamp.Time); age > joinWait {
		e.rec.Event(cr, plumbingevent.Warning(reasonGroupMembershipWaiting, actionJoinGroup,
			fmt.Errorf("GroupMembership %s is not a member after %s (phase %s)", name, age.Round(time.Second), phase)))
	}
	return false, nil
}

// newMembership is the GroupMembership a request asks for.
func (e *external) newMembership(cr *accessrequestv1alpha1.AccessRequest) *groupmembershipv1alpha1.GroupMembership {
	gm := provisioning.NewMembership(cr.Namespace, joinName(cr), groupmembershipv1alpha1.GroupMembershipSpec{
		Username:         cr.Spec.Username,
		Group:            e.opts.Group,
		IdentityProvider: groupmembershipv1alpha1.GroupMembershipIdentityProvider{Realm: e.opts.KeycloakRealm},
		// The account this request made: a name that later belongs to somebody else is never joined.
		ExpectedUserID: cr.Status.KeycloakUserID,
	})
	gm.Annotations[AnnotationAccessRequest] = cr.Name
	gm.Annotations[AnnotationAccessRequestUID] = string(cr.UID)
	return gm
}
