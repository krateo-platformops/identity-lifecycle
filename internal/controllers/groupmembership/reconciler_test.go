package groupmembership

import (
	"context"
	"testing"
	"time"

	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp/idptest"
	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"
	"github.com/krateo-platformops/provider-runtime/pkg/meta"
	"github.com/krateo-platformops/provider-runtime/pkg/reconciler"
	"github.com/krateo-platformops/provider-runtime/pkg/resource"
	prfake "github.com/krateo-platformops/provider-runtime/pkg/resource/fake"
	corev1 "k8s.io/api/core/v1"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

// These tests drive provider-runtime's real Reconciler (finalizer, create
// handshake, status writes) over a fake API server and the fake Keycloak, so
// the mapping of Observe's answers onto Create/Delete/finalizer is proven on
// the path the controller runs, not only on the ExternalClient methods.

const pollInterval = 3 * time.Minute

type harness struct {
	t    *testing.T
	fk   *idptest.Keycloak
	kube client.Client
	r    *reconciler.Reconciler
	key  client.ObjectKey
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	fk := idptest.New(t)

	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := groupmembershipv1alpha1.SchemeBuilder.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}

	cr := newGroupMembership(fk.URL())
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      cr.Spec.IdentityProvider.ClientSecretRef.Name,
			Namespace: cr.Spec.IdentityProvider.ClientSecretRef.Namespace,
		},
		Data: map[string][]byte{cr.Spec.IdentityProvider.ClientSecretRef.Key: []byte(idptest.ClientSecret)},
	}
	kube := fake.NewClientBuilder().
		WithScheme(scheme).
		WithStatusSubresource(&groupmembershipv1alpha1.GroupMembership{}).
		WithObjects(secret, cr).
		Build()

	r := reconciler.NewReconciler(&prfake.Manager{Client: kube, Scheme: scheme},
		resource.ManagedKind(groupmembershipv1alpha1.GroupMembershipGroupVersionKind),
		reconciler.WithExternalConnecter(&connector{
			kube: kube,
			log:  logging.NewNopLogger(),
			rec:  plumbingevent.NewNopRecorder(),
		}),
		reconciler.WithPollInterval(pollInterval),
		reconciler.WithLogger(logging.NewNopLogger()),
	)
	return &harness{t: t, fk: fk, kube: kube, r: r, key: client.ObjectKeyFromObject(cr)}
}

func (h *harness) reconcile() reconcile.Result {
	h.t.Helper()
	res, err := h.r.Reconcile(context.Background(), reconcile.Request{NamespacedName: h.key})
	if err != nil {
		h.t.Fatalf("reconcile: %v", err)
	}
	return res
}

func (h *harness) get() *groupmembershipv1alpha1.GroupMembership {
	h.t.Helper()
	cr := &groupmembershipv1alpha1.GroupMembership{}
	if err := h.kube.Get(context.Background(), h.key, cr); err != nil {
		h.t.Fatalf("get: %v", err)
	}
	return cr
}

func TestReconcileJoinsThenStaysUpToDate(t *testing.T) {
	h := newHarness(t)
	uid := h.fk.AddUser(testUser)
	gid := h.fk.AddGroup(testGroup, "")

	h.reconcile() // finalizer + Create (PUT)
	if got := h.fk.Calls(idptest.CallJoin); got != 1 {
		t.Fatalf("want 1 PUT, got %d", got)
	}
	if !h.fk.IsMember(uid, gid) {
		t.Fatal("user must be a member after the create pass")
	}

	if res := h.reconcile(); res.RequeueAfter != pollInterval {
		t.Fatalf("member: want a poll requeue, got %+v", res)
	}
	cr := h.get()
	if cr.Status.Phase != groupmembershipv1alpha1.PhaseMember || cr.Status.UserID != uid || cr.Status.GroupID != gid {
		t.Fatalf("want persisted Member with ids, got %+v", cr.Status)
	}
	if c := cr.GetCondition(commonv1.TypeReady); c.Reason != commonv1.ReasonAvailable {
		t.Fatalf("want Ready Available, got %s %q", c.Reason, c.Message)
	}
	if got := h.fk.Calls(idptest.CallJoin); got != 1 {
		t.Fatalf("up to date: no further PUT, got %d", got)
	}
}

func TestReconcileWaitsForUserWithoutCreatingOrFailing(t *testing.T) {
	h := newHarness(t)
	gid := h.fk.AddGroup(testGroup, "")

	for i := 0; i < 3; i++ {
		if res := h.reconcile(); res.RequeueAfter != pollInterval {
			t.Fatalf("waiting for the user: want a plain poll requeue, got %+v", res)
		}
	}
	cr := h.get()
	if cr.Status.Phase != groupmembershipv1alpha1.PhaseWaitingForUser {
		t.Fatalf("want phase WaitingForUser, got %q", cr.Status.Phase)
	}
	if c := cr.GetCondition(commonv1.TypeReady); c.Status != metav1.ConditionFalse || c.Reason != groupmembershipv1alpha1.ReasonUserNotFound {
		t.Fatalf("want Ready False UserNotFound, got %s %s", c.Status, c.Reason)
	}
	if c := cr.GetCondition(commonv1.TypeSynced); c.Status != metav1.ConditionTrue {
		t.Fatalf("waiting is not an error: want Synced True, got %s %q", c.Status, c.Message)
	}
	if meta.GetExternalCreatePending(cr) != (time.Time{}) {
		t.Fatal("no create must be attempted while the user is missing")
	}
	if got := h.fk.Calls(idptest.CallJoin); got != 0 {
		t.Fatalf("no PUT without a user, got %d", got)
	}

	// First login: the user appears and the next poll joins.
	uid := h.fk.AddUser(testUser)
	h.reconcile()
	if !h.fk.IsMember(uid, gid) {
		t.Fatal("the poll after the user appears must add the membership")
	}
}

func TestReconcileDeleteRemovesMembershipAndFinalizer(t *testing.T) {
	h := newHarness(t)
	uid := h.fk.AddUser(testUser)
	gid := h.fk.AddGroup(testGroup, "")
	h.reconcile()
	h.reconcile()
	if !h.fk.IsMember(uid, gid) {
		t.Fatal("precondition: member")
	}
	if len(h.get().GetFinalizers()) == 0 {
		t.Fatal("precondition: finalizer set")
	}

	// The runtime trusts a "does not exist" only once the creation grace
	// period (30s) after a successful create has passed; age the create
	// handshake markers (pending before succeeded, as the runtime writes
	// them) so the test does not wait it out.
	cr := h.get()
	meta.SetExternalCreatePending(cr, time.Now().Add(-time.Hour-time.Minute))
	meta.SetExternalCreateSucceeded(cr, time.Now().Add(-time.Hour))
	if err := h.kube.Update(context.Background(), cr); err != nil {
		t.Fatal(err)
	}

	if err := h.kube.Delete(context.Background(), h.get()); err != nil {
		t.Fatal(err)
	}
	h.reconcile() // DELETE
	if got := h.fk.Calls(idptest.CallLeave); got != 1 {
		t.Fatalf("want 1 DELETE, got %d", got)
	}
	if h.fk.IsMember(uid, gid) {
		t.Fatal("membership must be removed")
	}
	h.reconcile() // membership gone: finalizer released
	err := h.kube.Get(context.Background(), h.key, &groupmembershipv1alpha1.GroupMembership{})
	if !kerrors.IsNotFound(err) {
		t.Fatalf("want the GroupMembership gone, got %v", err)
	}
}

func TestReconcileDeleteWhenUserIsGoneReleasesFinalizer(t *testing.T) {
	h := newHarness(t)
	h.fk.AddGroup(testGroup, "")
	h.reconcile() // waiting for the user; finalizer added
	if len(h.get().GetFinalizers()) == 0 {
		t.Fatal("precondition: finalizer set")
	}

	if err := h.kube.Delete(context.Background(), h.get()); err != nil {
		t.Fatal(err)
	}
	h.reconcile()
	err := h.kube.Get(context.Background(), h.key, &groupmembershipv1alpha1.GroupMembership{})
	if !kerrors.IsNotFound(err) {
		t.Fatalf("no user, no membership: want the GroupMembership gone, got %v", err)
	}
	if got := h.fk.Calls(idptest.CallLeave); got != 0 {
		t.Fatalf("no DELETE without a user, got %d", got)
	}
}
