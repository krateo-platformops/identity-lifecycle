package groupmembership

import (
	"context"
	"fmt"
	"slices"

	"sigs.k8s.io/controller-runtime/pkg/client"

	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/plumbing/kubeutil/errortext"
	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	"github.com/krateo-platformops/provider-runtime/pkg/meta"
)

const (
	reasonUserLabelSet plumbingevent.Reason = "UserLabelSet"
	actionLabelUser    plumbingevent.Action = "LabelUser"
)

// ensureUserLabel makes sure the GroupMembership carries the label the leaver
// finds it by (userlifecyclev1alpha1.UserLabel), whoever created it. A label
// is right when its value is any of userlifecyclev1alpha1.LabelForms(username)
// (the raw username, which the realm chart stamps, or its bounded form), the
// very set the leaver selects by. Missing, or a value outside the set, it is
// set to the bounded form, plus the username annotation whenever that form
// differs from the username (the leaver deletes a hashed label only when the
// annotation vouches for it).
//
// It is a metadata merge patch (labels and annotations only), never an update
// of the object. It names the UID, which the API server never changes, so it
// is refused when the object is another one of the name now, and it does not
// collide with the other writers of a new GroupMembership. It does nothing
// when the label is right, or while the GroupMembership is being deleted.
// A membership by account id is labelled with the name the provider reports,
// once known, and relabelled when it changes. spec.username is immutable, so a wrong
// value can only come from a hand edit: it is corrected, and the Event says so.
// No audit record: it is bookkeeping on the object this controller owns, not a
// change to a user's access.
func (c *connector) ensureUserLabel(ctx context.Context, cr *groupmembershipv1alpha1.GroupMembership) error {
	if meta.WasDeleted(cr) {
		return nil
	}
	// The name the leaver selects by: spec.username, or, for a membership by account id, the name the provider
	// reported (it follows a rename). Nothing until it is known.
	username := cr.DeclaredUsername()
	forms := userlifecyclev1alpha1.LabelForms(username)
	if username == "" || len(forms) == 0 {
		return nil // nothing the leaver could select by; the leaver reports a label-unsafe name itself
	}
	// The leaver accepts every form in the set (the realm chart stamps the raw username, adapters the bounded
	// one), so a label in the set is right and is never rewritten. A hashed (bounded) value is matched only
	// with the annotation that names the username.
	want := forms[len(forms)-1] // the bounded form: what is written when the label is missing or foreign
	have, hasLabel := cr.Labels[userlifecyclev1alpha1.UserLabel]
	if hasLabel && slices.Contains(forms, have) &&
		(have == username || cr.Annotations[userlifecyclev1alpha1.UsernameAnnotation] == username) {
		return nil
	}
	if hasLabel && slices.Contains(forms, have) {
		want = have // right label, missing annotation: add the annotation only
	}
	needAnnotation := want != username

	before := cr.DeepCopy()
	if cr.Labels == nil {
		cr.Labels = map[string]string{}
	}
	cr.Labels[userlifecyclev1alpha1.UserLabel] = want
	if needAnnotation {
		if cr.Annotations == nil {
			cr.Annotations = map[string]string{}
		}
		cr.Annotations[userlifecyclev1alpha1.UsernameAnnotation] = username
	}
	base := before.DeepCopy()
	base.UID = "" // so that the patch says which UID it is for
	if err := c.kube.Patch(ctx, cr, client.MergeFrom(base)); err != nil {
		before.DeepCopyInto(cr) // what was not written is not what the pass goes on with
		return errortext.With(err, "cannot set the label that names the person")
	}

	msg := fmt.Sprintf("set the %s label to %q so that deactivating user %q removes this membership", userlifecyclev1alpha1.UserLabel, want, username)
	if hasLabel && !slices.Contains(forms, have) {
		msg = fmt.Sprintf("corrected the %s label from %q to %q (the username is %q) so that deactivating the user removes this membership",
			userlifecyclev1alpha1.UserLabel, have, want, username)
	}
	c.log.Info("Ensured the user label", "label", want, "was", have)
	c.rec.Event(cr, plumbingevent.Normal(reasonUserLabelSet, actionLabelUser, msg))
	return nil
}
