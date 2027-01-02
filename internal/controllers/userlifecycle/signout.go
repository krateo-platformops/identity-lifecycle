package userlifecycle

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/krateo-platformops/plumbing/kubeutil/errortext"
	"github.com/krateo-platformops/provider-runtime/pkg/resource"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/ownconflict"
)

// Update carries the difference out (see update). The status holds what the pass did (the sign-out), so only a conflict about this
// object ends the pass as one (see ownconflict).
func (e *external) Update(ctx context.Context, mg resource.Managed) error {
	err := e.update(ctx, mg)
	if cr, ok := mg.(*userlifecyclev1alpha1.UserLifecycle); ok {
		e.noteEnded(cr)
	}
	return ownconflict.Keep(err, resourceOfUserLifecycles, mg.GetName())
}

var resourceOfUserLifecycles = userlifecyclev1alpha1.SchemeGroupVersion.WithResource("userlifecycles").GroupResource()

// newerStored is the end of a pass that does not hold the stored object: a conflict about this object, which the runtime answers by
// reading again, with nothing written.
func newerStored(cr *userlifecyclev1alpha1.UserLifecycle) error {
	return apierrors.NewConflict(resourceOfUserLifecycles, cr.Name,
		errors.New("the object is not the stored one any more; the pass ends here"))
}

// signOutDue reads the object from the API server, never from the cache, before a sign-out: a pass that started from an older object
// does not know whether the sign-out was made already. A change of the object that is not about the sign-out does not put it off; a
// stored time of a sign-out other than the one this pass read ends the pass, and so does another object, generation or account.
//
// Where the read fails, the sign-out is sent: one too many is better than one that waits for the API server.
func (e *external) signOutDue(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle) error {
	stored := &userlifecyclev1alpha1.UserLifecycle{}
	if err := e.apiReader.Get(ctx, client.ObjectKeyFromObject(cr), stored); err != nil {
		if apierrors.IsNotFound(err) {
			return newerStored(cr)
		}
		e.log.Info("Cannot read the stored object before the sign-out; it is sent all the same", "username", cr.Spec.Username, "error", err.Error())
		return nil
	}
	signedOut := stored.Status.SessionsLoggedOutAt
	if stored.GetUID() != cr.GetUID() || stored.GetGeneration() != cr.GetGeneration() ||
		(stored.Status.AccountID != "" && stored.Status.AccountID != cr.Status.AccountID) ||
		(signedOut != nil && !signedOut.Equal(e.signedOutAsRead)) {
		return newerStored(cr)
	}
	return nil
}

// commitSignedOut stores status.sessionsLoggedOutAt at once after a sign-out that was sent, so that it is not sent again.
//
// As commitDisabled does, first on the object as it was read. When the stored object is newer, it is read from the API server and written
// only if it is the same object, still the same deactivation (generation, account) and nothing was disabled after this sign-out; then the
// pass ends. A write that fails for another reason does not end the pass: the person's grants are taken away all the same, the failure
// is returned at the end (outErr), and the status that the runtime writes then carries the time too. Where the time is stored by neither,
// a later pass signs the person out again: one sign-out too many, never one too few.
func (e *external) commitSignedOut(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle) error {
	at := cr.Status.SessionsLoggedOutAt
	write := func(version string) (string, error) {
		body, err := json.Marshal(map[string]any{"status": map[string]any{"sessionsLoggedOutAt": at}, "metadata": map[string]any{"resourceVersion": version}})
		if err != nil {
			return "", err
		}
		written := &userlifecyclev1alpha1.UserLifecycle{ObjectMeta: metav1.ObjectMeta{Name: cr.Name, Namespace: cr.Namespace}}
		err = e.kube.Status().Patch(ctx, written, client.RawPatch(types.MergePatchType, body))
		return written.GetResourceVersion(), err
	}
	newRV, err := write(cr.GetResourceVersion())
	if err == nil {
		cr.SetResourceVersion(newRV)
		return nil
	}
	if !apierrors.IsConflict(err) {
		e.outErr = errortext.With(err, "cannot record the sign-out")
		return nil
	}
	for try := 0; try < disabledTries; try++ {
		fresh := &userlifecyclev1alpha1.UserLifecycle{}
		if err := e.apiReader.Get(ctx, client.ObjectKeyFromObject(cr), fresh); err != nil {
			return errortext.With(err, "cannot record the sign-out: the stored object cannot be read")
		}
		disabled := fresh.Status.AccountDisabledAt
		if fresh.GetUID() != cr.GetUID() || fresh.GetGeneration() != cr.GetGeneration() || (fresh.Status.AccountID != "" && fresh.Status.AccountID != cr.Status.AccountID) ||
			(disabled != nil && at != nil && disabled.Time.After(at.Time)) {
			break
		}
		if _, err := write(fresh.GetResourceVersion()); !apierrors.IsConflict(err) {
			if err != nil {
				return errortext.With(err, "cannot record the sign-out")
			}
			break
		}
	}
	return newerStored(cr)
}
