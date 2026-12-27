package provisioning

import (
	"context"

	"github.com/krateo-platformops/plumbing/usernames"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
	"github.com/krateo-platformops/plumbing/kubeutil/errortext"
)

// A group is joined through a GroupMembership, the kind whose
// KeycloakUserGroupMembership of keycloak-config-kog is the only writer of memberships
// to the identity provider: nothing here writes one itself.

// A JoinState is what a GroupMembership says about the join.
type JoinState int

const (
	// JoinPending: not a member yet; look again.
	JoinPending JoinState = iota
	// JoinMember: the user is a member, as read from the identity provider by the KOG.
	JoinMember
	// JoinNotAdmitted: the API server refuses the object that adds the user.
	JoinNotAdmitted
	// JoinConflict: a GroupMembership of this name asks for another membership. It is
	// not overwritten.
	JoinConflict
)

// A Join is the answer of Steps.Join.
type Join struct {
	State JoinState
	// Created: this call created the GroupMembership.
	Created bool
	// Membership as the API server holds it.
	Membership *groupmembershipv1alpha1.GroupMembership
}

// Join makes sure the GroupMembership want exists and answers what it says. Its name
// must be the same on every pass, so that one that lost its answer finds it again.
//
// A create that was sent is recorded (ActionMembershipRequest), a refused one included, with the invitation or request it was made for (r.Cause)
// as the cause of the record. One that finds the object there already, at the read or because another pass created it in between, sends
// nothing and is counted as excluded.
func (s *Steps) Join(ctx context.Context, r Request, want *groupmembershipv1alpha1.GroupMembership) (Join, error) {
	j := Join{}
	key := client.ObjectKeyFromObject(want)
	gm := &groupmembershipv1alpha1.GroupMembership{}
	err := s.Reader.Get(ctx, key, gm)
	if kerrors.IsNotFound(err) {
		created := want.DeepCopy() // the create fills in the uid and the resourceVersion of the object it made
		switch err = s.Kube.Create(ctx, created); {
		case err == nil:
			j.Created = true
			s.recordMembership(ctx, r, created, ActionMembershipRequest, "create", "POST", nil)
		case kerrors.IsAlreadyExists(err):
			err = nil // another pass created it in between: nothing was written by this call
			s.Excluded.Add(ctx, ActionMembershipRequest, auditing.ReasonAlreadyApplied, 1)
		default:
			s.recordMembership(ctx, r, created, ActionMembershipRequest, "create", "POST", err)
		}
		if err == nil {
			// Read it as the apiserver holds it: the answer to a create carries no status.
			err = s.Reader.Get(ctx, key, gm)
		}
	}
	if err != nil {
		return j, errortext.With(err, "cannot create or read the GroupMembership")
	}
	j.Membership = gm
	admitted := gm.GetCondition(groupmembershipv1alpha1.TypeAdmitted)
	switch m := gm.Status.Member; {
	case !SameMembership(gm.Spec, want.Spec):
		j.State = JoinConflict
	case !gm.DeletionTimestamp.IsZero():
		// It still says member, but it is on its way out: wait until it is gone.
	case m != nil && *m && gm.Status.Phase == groupmembershipv1alpha1.PhaseMember:
		j.State = JoinMember
	case admitted.Status == metav1.ConditionFalse && admitted.Reason == groupmembershipv1alpha1.ReasonNotAdmitted:
		j.State = JoinNotAdmitted
	}
	return j, nil
}

// SameMembership reports whether a GroupMembership asks for exactly the membership
// wanted: user, group and realm, and the id the user must have.
//
// An existing object WITHOUT an expected id is the same membership whatever is wanted: it
// is what the last release made, and it keeps exactly the protection it has had (so a request
// that was only waiting for its group does not turn into a conflict on upgrade). One WITH an
// id is the same only when the wanted id is that id: another id, or none wanted, is a conflict.
func SameMembership(have, want groupmembershipv1alpha1.GroupMembershipSpec) bool {
	return have.Username == want.Username && have.AccountID == want.AccountID && have.Group == want.Group && have.IdentityProvider.Realm == want.IdentityProvider.Realm &&
		(have.ExpectedUserID == "" || have.ExpectedUserID == want.ExpectedUserID)
}

// NewMembership is a GroupMembership without an ownerReference: the user stays in the
// group when the object it was made for goes. It is labelled with the user (the bounded
// form, the exact username as annotation), so that a UserLifecycle listing
// `groupmemberships` in identityResources removes it when the user leaves.
func NewMembership(namespace, name string, spec groupmembershipv1alpha1.GroupMembershipSpec) *groupmembershipv1alpha1.GroupMembership {
	return &groupmembershipv1alpha1.GroupMembership{
		ObjectMeta: metav1.ObjectMeta{
			Name:        name,
			Namespace:   namespace,
			Labels:      map[string]string{userlifecyclev1alpha1.UserLabel: usernames.Bounded(spec.Username, userlifecyclev1alpha1.BoundedLabelMaxLen)},
			Annotations: map[string]string{userlifecyclev1alpha1.UsernameAnnotation: spec.Username},
		},
		Spec: spec,
	}
}
