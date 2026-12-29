package groupmembership

import (
	"context"
	"fmt"
	"sort"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"

	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/actionable"
	"github.com/krateo-platformops/plumbing/kubeutil/errortext"
)

// Two GroupMemberships can declare one membership (a person once by username and once by account id, or the
// same declaration in two namespaces). Deleting one must not take the person out of the group while the other
// one, which is not being deleted, still declares it and is a Member.
//
// Why the annotation on the own object. Deleting the KeycloakUserGroupMembership is what makes the provider
// leave the group; the provider honours krateo.io/deletion-policy=orphan on that delete, which removes the object and
// leaves the membership. The alternatives are worse: keeping the object (not deleting it) would leave a second
// object for the same membership that nobody owns or ever removes, and that would put the person back after the other
// GroupMembership is gone; letting the garbage collector remove it would be the same delete, without the
// provider's verified leave. So the annotation is set on the object this controller owns, immediately before the delete.
// It costs one more right, patch on that one kind.
//
// The decision is made again on EVERY attempt, from fresh (uncached) reads, and the annotation is brought to it
// before the delete: set when another object covers the membership, REMOVED when none does (the other one was
// deleted or stopped being a Member since). So a restart between the annotation and the delete, or a delete that failed,
// never leaves a stale annotation that would make the last object keep the person in the group.
// Two objects deleted at the same time cannot both stay: the one that reads the other as
// not being deleted did its read before that one's deletion timestamp existed, which means the other one's read happens
// after this one's, and sees it.

// orphanAnnotation is the provider-runtime deletion policy annotation.
const (
	orphanAnnotation = "krateo.io/deletion-policy"
	orphanValue      = "orphan"
)

// errCannotTell: whether another GroupMembership holds the membership could not be decided. Nothing is
// removed and nothing is released; the pass is retried.
var errCannotTell error = errortext.New("cannot tell whether another GroupMembership declares the same membership")

// coveredBy returns the GroupMembership, other than cr, that is not being deleted and declares the same membership
// as cr: same realm, same group path, same person (status.userId, whatever each one was written with), and is a
// Member. nil when there is none: a declaration that is not a Member yet does not keep the membership, it brings
// the person back itself. An error when it cannot be told: only when another object COULD declare the same
// membership (a Member of this realm that is not being deleted) and its person or group cannot be compared with
// this one's, because this one has not got them yet. With no such other object the answer is "none", as it
// always was, whatever the provider reported.
func (e *external) coveredBy(ctx context.Context, cr *groupmembershipv1alpha1.GroupMembership, kog *unstructured.Unstructured) (*groupmembershipv1alpha1.GroupMembership, error) {
	if e.nsReader == nil {
		return nil, errortext.With(errCannotTell, "no uncached reader")
	}
	list := &groupmembershipv1alpha1.GroupMembershipList{}
	if err := e.nsReader.List(ctx, list); err != nil {
		return nil, errortext.With(errCannotTell, "cannot list the GroupMemberships")
	}
	self := person{declared: firstOf(cr.Spec.AccountID, cr.Spec.ExpectedUserID), observed: firstOf(cr.Status.UserID, readStatus(kog).userID), account: cr.Spec.AccountID}
	path := cr.Status.GroupPath
	if path == "" {
		path, _, _ = unstructured.NestedString(kog.Object, "spec", "group")
	}
	var cover []*groupmembershipv1alpha1.GroupMembership
	var maybe *groupmembershipv1alpha1.GroupMembership
	for i := range list.Items {
		o := &list.Items[i]
		switch {
		case o.UID == cr.UID || (o.Namespace == cr.Namespace && o.Name == cr.Name):
			continue
		case !o.DeletionTimestamp.IsZero():
			continue
		case o.Spec.IdentityProvider.Realm != cr.Spec.IdentityProvider.Realm:
			continue
		case o.Status.Member == nil || !*o.Status.Member || o.Status.Phase != groupmembershipv1alpha1.PhaseMember:
			continue
		}
		// o is a Member of this realm that is not being deleted. What is known on BOTH sides decides; only what
		// is missing on one side, with nothing known that tells them apart, leaves it open.
		other := person{declared: firstOf(o.Spec.AccountID, o.Spec.ExpectedUserID), observed: o.Status.UserID, account: o.Spec.AccountID}
		if path != "" && o.Status.GroupPath != "" && path != o.Status.GroupPath {
			continue // another group
		}
		if self.account != "" && other.account != "" && self.account != other.account {
			continue // two account ids that differ: two people
		}
		a, b := self.id(), other.id()
		if a != "" && b != "" && a != b {
			continue // two ids that differ: two people
		}
		if path != "" && o.Status.GroupPath != "" && a != "" && b != "" {
			cover = append(cover, o) // the same group and the same person
			continue
		}
		if maybe == nil {
			maybe = o // not told apart, and a part is missing
		}
	}
	if len(cover) == 0 {
		if maybe != nil {
			e.log.Info("Another GroupMembership is not told apart from this one", "namespace", maybe.Namespace, "name", maybe.Name)
			return nil, actionable.With(
				errortext.With(errCannotTell, "the id of the person or the path of the group is not known on both sides yet, and another GroupMembership, a Member of this realm that is not being deleted, is not told apart from this one"),
				fmt.Sprintf("%s: the id of the person or the path of the group is not known on both sides yet, and GroupMembership %s/%s, a Member of this realm that is not being deleted, is not told apart from this one", errCannotTell.Error(), maybe.Namespace, maybe.Name))
		}
		return nil, nil
	}
	sort.Slice(cover, func(i, j int) bool {
		if cover[i].Namespace != cover[j].Namespace {
			return cover[i].Namespace < cover[j].Namespace
		}
		return cover[i].Name < cover[j].Name
	})
	return cover[0], nil
}

// setOrphan brings the annotation of the owned object to want, with a merge patch of that one annotation. Nothing
// is written when it is right already.
func (e *external) setOrphan(ctx context.Context, kog *unstructured.Unstructured, want bool) error {
	have := kog.GetAnnotations()[orphanAnnotation] == orphanValue
	if have == want {
		return nil
	}
	before := kog.DeepCopy()
	a := kog.GetAnnotations()
	if want {
		if a == nil {
			a = map[string]string{}
		}
		a[orphanAnnotation] = orphanValue
	} else {
		delete(a, orphanAnnotation)
	}
	kog.SetAnnotations(a)
	if err := e.kube.Patch(ctx, kog, client.MergeFrom(before)); err != nil {
		before.DeepCopyInto(kog)
		return actionable.With(errortext.With(err, "cannot set the annotation of the membership object"),
			fmt.Sprintf("cannot set the %s annotation of the %s %s/%s: %s", orphanAnnotation, e.opts.KOGKind, kog.GetNamespace(), kog.GetName(),
				errortext.PublicText(err, errortext.Object{}, "")))
	}
	return nil
}

// person is what a GroupMembership says about who it is for: an id it declares (spec.accountId or spec.expectedUserId,
// which decide alone), and the id the provider observed (status.userId, an observation).
type person struct{ declared, observed, account string }

// id is the id to compare: the declared one, else the observed one; "" when neither is known.
func (p person) id() string { return firstOf(p.declared, p.observed) }

func firstOf(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}
