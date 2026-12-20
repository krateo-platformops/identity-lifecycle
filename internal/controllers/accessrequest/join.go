package accessrequest

import (
	"context"
	"errors"
	"fmt"
	"time"

	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	"github.com/krateo-platformops/plumbing/usernames"
	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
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

// joinSpec is the membership a request asks for.
func (e *external) joinSpec(cr *accessrequestv1alpha1.AccessRequest) groupmembershipv1alpha1.GroupMembershipSpec {
	return groupmembershipv1alpha1.GroupMembershipSpec{
		Username:         cr.Spec.Username,
		Group:            e.opts.Group,
		IdentityProvider: groupmembershipv1alpha1.GroupMembershipIdentityProvider{Realm: e.opts.KeycloakRealm},
	}
}

// sameMembership reports whether an existing GroupMembership asks for exactly
// the membership wanted: user, group and realm.
func sameMembership(have, want groupmembershipv1alpha1.GroupMembershipSpec) bool {
	return have.Username == want.Username && have.Group == want.Group && have.IdentityProvider.Realm == want.IdentityProvider.Realm
}

// join makes sure the request's GroupMembership exists and reports done only
// when it says the user is a member, as read from the identity provider by the
// KOG. Not done and no error means waiting (or a conflict): the status carries
// the condition, nothing further is sent, and the next pass looks again.
func (e *external) join(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest) (bool, error) {
	ctx, end := e.span(ctx, "accessrequest.join_group")
	defer end()

	want := e.joinSpec(cr)
	key := client.ObjectKey{Namespace: cr.Namespace, Name: joinName(cr)}
	gm := &groupmembershipv1alpha1.GroupMembership{}
	err := e.reader.Get(ctx, key, gm)
	if kerrors.IsNotFound(err) {
		created := e.newMembership(cr, want)
		switch err = e.kube.Create(ctx, created); {
		case err == nil:
			e.log.Info("Created the GroupMembership of the request", "groupMembership", key.Name, "group", want.Group)
			e.rec.Event(cr, plumbingevent.Normal(reasonGroupMembershipCreated, actionJoinGroup,
				fmt.Sprintf("asked for the user to join group %q through GroupMembership %s", want.Group, key.Name)))
		case kerrors.IsAlreadyExists(err):
			err = nil // another pass created it in between
		}
		if err == nil {
			// Read it as the apiserver holds it: the answer to a create carries no status.
			err = e.reader.Get(ctx, key, gm)
		}
	}
	if err != nil {
		return false, fmt.Errorf("cannot create or read the GroupMembership %s: %w", key.Name, err)
	}

	if !sameMembership(gm.Spec, want) {
		msg := fmt.Sprintf("GroupMembership %s exists with another membership (user %q, group %q, realm %q); it is not overwritten and no email is sent",
			key.Name, gm.Spec.Username, gm.Spec.Group, gm.Spec.IdentityProvider.Realm)
		cr.SetConditions(notReady(accessrequestv1alpha1.ReasonGroupMembershipConflict, msg))
		e.rec.Event(cr, plumbingevent.Warning(reasonGroupMembershipClash, actionJoinGroup, errors.New(msg)))
		return false, nil
	}

	if m := gm.Status.Member; m != nil && *m && gm.Status.Phase == groupmembershipv1alpha1.PhaseMember {
		return true, e.persist(ctx, cr, func(st *accessrequestv1alpha1.AccessRequestStatus) { st.Group = want.Group })
	}

	if rc := gm.GetCondition(commonv1.TypeReady); rc.Reason == groupmembershipv1alpha1.ReasonNotAdmitted {
		// The membership cannot even be requested: say why now, not after joinWait.
		msg := fmt.Sprintf("GroupMembership %s is %s: the API server refuses the object that adds the user to group %q (is namespace %q admitted by the KOG's admission policy?); it is retried and no email is sent until it is admitted. GroupMembership says: %s",
			key.Name, rc.Reason, want.Group, cr.Namespace, rc.Message)
		cr.SetConditions(notReady(accessrequestv1alpha1.ReasonGroupMembershipNotAdmitted, msg))
		e.rec.Event(cr, plumbingevent.Warning(reasonGroupMembershipNotAdmitted, actionJoinGroup, errors.New(msg)))
		return false, nil
	}

	phase := gm.Status.Phase
	if phase == "" {
		phase = "Unobserved"
	}
	msg := fmt.Sprintf("waiting for GroupMembership %s to report the user a member of group %q (phase %s); the set-password email is sent once it does",
		key.Name, want.Group, phase)
	cr.SetConditions(notReady(accessrequestv1alpha1.ReasonGroupMembershipPending, msg))
	if age := e.now().Sub(gm.CreationTimestamp.Time); age > joinWait {
		e.rec.Event(cr, plumbingevent.Warning(reasonGroupMembershipWaiting, actionJoinGroup,
			fmt.Errorf("GroupMembership %s is not a member after %s (phase %s)", key.Name, age.Round(time.Second), phase)))
	}
	return false, nil
}

func (e *external) newMembership(cr *accessrequestv1alpha1.AccessRequest, spec groupmembershipv1alpha1.GroupMembershipSpec) *groupmembershipv1alpha1.GroupMembership {
	gm := &groupmembershipv1alpha1.GroupMembership{
		ObjectMeta: metav1.ObjectMeta{
			Name:        joinName(cr),
			Namespace:   cr.Namespace,
			Labels:      membershipLabels(spec.Username),
			Annotations: membershipAnnotations(spec.Username),
		},
		Spec: spec,
	}
	gm.Annotations[AnnotationAccessRequest] = cr.Name
	return gm
}

// membershipLabels is the label that binds a GroupMembership to its user, for
// the leaver (the bounded form of the username).
func membershipLabels(username string) map[string]string {
	return map[string]string{userlifecyclev1alpha1.UserLabel: usernames.Bounded(username, userlifecyclev1alpha1.BoundedLabelMaxLen)}
}

// membershipAnnotations carries the exact username the label is the bounded
// form of.
func membershipAnnotations(username string) map[string]string {
	return map[string]string{userlifecyclev1alpha1.UsernameAnnotation: username}
}
