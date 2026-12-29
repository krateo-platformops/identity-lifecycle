package groupmembership

import (
	"context"
	"testing"
	"time"

	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/finalizer"
	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"
	"github.com/krateo-platformops/provider-runtime/pkg/meta"
	"github.com/krateo-platformops/provider-runtime/pkg/reconciler"
	"github.com/krateo-platformops/provider-runtime/pkg/resource"
	prfake "github.com/krateo-platformops/provider-runtime/pkg/resource/fake"
	prtest "github.com/krateo-platformops/provider-runtime/pkg/test"
	corev1 "k8s.io/api/core/v1"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

// These tests drive provider-runtime's real Reconciler (finalizer, create
// handshake, status writes) over a fake API server, with the test playing the
// KOG (it writes the status the KOG would), so the mapping of Observe's
// answers onto Create/Delete/finalizer is proven on the path the controller
// runs, not only on the ExternalClient methods.

const pollInterval = 3 * time.Minute

type harness struct {
	t    *testing.T
	kube client.Client
	r    *reconciler.Reconciler
	key  client.ObjectKey
	cr   *groupmembershipv1alpha1.GroupMembership

	kogDeletes *int // how many times the external object was asked to be deleted
}

func newHarness(t *testing.T, mutate func(*groupmembershipv1alpha1.GroupMembership)) *harness {
	t.Helper()
	cr := newGroupMembership("http://unused")
	if mutate != nil {
		mutate(cr)
	}
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "keycloak-client", Namespace: "krateo-system"}}
	kogDeletes := new(int)
	kogKind := newKOG(testOpts()).GetKind()
	kube := prtest.TypedStatusWrites(fake.NewClientBuilder().
		WithScheme(testScheme(t)).
		WithStatusSubresource(&groupmembershipv1alpha1.GroupMembership{}).
		WithObjects(secret, cr).
		WithInterceptorFuncs(interceptor.Funcs{
			Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
				if u, ok := obj.(*unstructured.Unstructured); ok && u.GetKind() == kogKind {
					*kogDeletes++
				}
				return c.Delete(ctx, obj, opts...)
			},
		}).
		Build())

	r := reconciler.NewReconciler(&prfake.Manager{Client: kube, Scheme: testScheme(t)},
		resource.ManagedKind(groupmembershipv1alpha1.GroupMembershipGroupVersionKind),
		reconciler.WithExternalConnecter(&connector{
			kube: kube, nsReader: kube, opts: testOpts(),
			log: logging.NewNopLogger(), rec: plumbingevent.NewNopRecorder(),
		}),
		finalizer.Option(kube),
		reconciler.WithPollInterval(pollInterval),
		reconciler.WithLogger(logging.NewNopLogger()),
	)
	return &harness{t: t, kube: kube, r: r, key: client.ObjectKeyFromObject(cr), cr: cr, kogDeletes: kogDeletes}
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

func (h *harness) kog() (*unstructured.Unstructured, error) {
	u := newKOG(testOpts())
	return u, h.kube.Get(context.Background(), h.key, u)
}

// kogReports plays the KOG: it writes what it observed in Keycloak.
func (h *harness) kogReports(status map[string]any) {
	h.t.Helper()
	setKOGStatus(h.t, h.kube, h.cr, status)
}

func (h *harness) ageCreateHandshake() {
	h.t.Helper()
	// The runtime trusts a "does not exist" only once the creation grace
	// period after a successful create has passed; age the create handshake
	// markers so the test does not wait it out.
	cr := h.get()
	meta.SetExternalCreatePending(cr, time.Now().Add(-time.Hour-time.Minute))
	meta.SetExternalCreateSucceeded(cr, time.Now().Add(-time.Hour))
	if err := h.kube.Update(context.Background(), cr); err != nil {
		h.t.Fatal(err)
	}
}

func TestReconcileCreatesTheObjectThenFollowsItsStatus(t *testing.T) {
	h := newHarness(t, nil)

	h.reconcile() // finalizer + Create
	kog, err := h.kog()
	if err != nil {
		t.Fatalf("the create pass must create the object: %v", err)
	}
	if !ours(kog, h.get()) {
		t.Fatal("the object must be owned by the GroupMembership")
	}

	h.reconcile() // the KOG has not reported
	if cr := h.get(); cr.Status.Phase != groupmembershipv1alpha1.PhasePending {
		t.Fatalf("before the KOG reports: phase %q, want Pending", cr.Status.Phase)
	}

	h.kogReports(map[string]any{"member": true, "userId": "u1", "groupId": "g1", "reason": ""})
	if res := h.reconcile(); res.RequeueAfter != pollInterval {
		t.Fatalf("member: want a poll requeue, got %+v", res)
	}
	cr := h.get()
	if cr.Status.Phase != groupmembershipv1alpha1.PhaseMember || cr.Status.UserID != "u1" || cr.Status.GroupID != "g1" || cr.Status.GroupPath != testGroup {
		t.Fatalf("want persisted Member with ids and path, got %+v", cr.Status)
	}
	if c := cr.GetCondition(commonv1.TypeReady); c.Reason != commonv1.ReasonAvailable {
		t.Fatalf("want Ready Available, got %s %q", c.Reason, c.Message)
	}
	// Positive and negative control: an unchanged reconcile creates nothing more and changes no spec.
	before, _ := h.kog()
	h.reconcile()
	after, _ := h.kog()
	if before.GetResourceVersion() != after.GetResourceVersion() {
		t.Fatal("a reconcile of a settled membership must not write the object")
	}
}

func TestReconcileWaitsForTheUserWithoutFailing(t *testing.T) {
	h := newHarness(t, nil)
	h.reconcile()
	h.kogReports(map[string]any{"member": false, "reason": "user not found in realm r: alice"})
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
	// First login: the KOG joins, the next poll reports it.
	h.kogReports(map[string]any{"member": true, "userId": "u1", "groupId": "g1", "reason": ""})
	h.reconcile()
	if got := h.get().Status.Phase; got != groupmembershipv1alpha1.PhaseMember {
		t.Fatalf("phase %q once the KOG joined", got)
	}
}

// The leaver: deleting the GroupMembership deletes the object, the finalizer is held
// while the KOG leaves the group (the object lingers), and released when it is gone.
func TestReconcileDeleteHoldsTheFinalizerUntilTheObjectIsGone(t *testing.T) {
	h := newHarness(t, nil)
	h.reconcile()
	h.kogReports(map[string]any{"member": true, "userId": "u1", "groupId": "g1", "reason": ""})
	h.reconcile()
	h.ageCreateHandshake()
	// The KOG holds its own finalizer on the object while it leaves the group.
	kog, _ := h.kog()
	kog.SetFinalizers([]string{"example.org/kog"})
	if err := h.kube.Update(context.Background(), kog); err != nil {
		t.Fatal(err)
	}

	if err := h.kube.Delete(context.Background(), h.get()); err != nil {
		t.Fatal(err)
	}
	h.reconcile() // Delete: the object is deleted, and lingers
	kog, err := h.kog()
	if err != nil || kog.GetDeletionTimestamp().IsZero() {
		t.Fatalf("the object must be deleted (terminating while the KOG leaves): %v", err)
	}
	h.reconcile() // still there: the finalizer is held
	if err := h.kube.Get(context.Background(), h.key, &groupmembershipv1alpha1.GroupMembership{}); err != nil {
		t.Fatalf("the GroupMembership must stay while the KOG has not left: %v", err)
	}
	if c := h.get().GetCondition(commonv1.TypeReady); c.Reason != commonv1.ReasonDeleting {
		t.Fatalf("want Ready Deleting, got %s", c.Reason)
	}

	// The KOG left and released the object.
	kog.SetFinalizers(nil)
	if err := h.kube.Update(context.Background(), kog); err != nil {
		t.Fatal(err)
	}
	h.reconcile()
	if err := h.kube.Get(context.Background(), h.key, &groupmembershipv1alpha1.GroupMembership{}); !kerrors.IsNotFound(err) {
		t.Fatalf("want the GroupMembership gone once the object is, got %v", err)
	}
}

// The object is gone already (deleted by hand, or the user left earlier): nothing to leave,
// so the finalizer is released.
func TestReconcileDeleteWhenTheObjectIsGoneReleasesTheFinalizer(t *testing.T) {
	h := newHarness(t, nil)
	h.reconcile()
	h.ageCreateHandshake()
	kog, err := h.kog()
	if err != nil {
		t.Fatal(err)
	}
	if err := h.kube.Delete(context.Background(), kog); err != nil {
		t.Fatal(err)
	}
	if len(h.get().GetFinalizers()) == 0 {
		t.Fatal("precondition: finalizer set")
	}
	if err := h.kube.Delete(context.Background(), h.get()); err != nil {
		t.Fatal(err)
	}
	h.reconcile()
	if err := h.kube.Get(context.Background(), h.key, &groupmembershipv1alpha1.GroupMembership{}); !kerrors.IsNotFound(err) {
		t.Fatalf("no object, no membership: want the GroupMembership gone, got %v", err)
	}
}

// Upgrade: a GroupMembership the previous release left Member keeps its status through the
// hand-over, and the object is created.
func TestReconcileUpgradeKeepsAMemberMember(t *testing.T) {
	h := newHarness(t, nil)
	cr := h.get()
	cr.Status.Phase, cr.Status.Member = groupmembershipv1alpha1.PhaseMember, boolp(true)
	cr.Status.UserID, cr.Status.GroupID = "u1", "g1"
	cr.Status.SetConditions(commonv1.Available())
	if err := h.kube.Status().Update(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		h.reconcile()
		got := h.get()
		if got.Status.Phase != groupmembershipv1alpha1.PhaseMember || got.Status.Member == nil || !*got.Status.Member {
			t.Fatalf("pass %d: the membership flickered out of Member: %s %v", i, got.Status.Phase, got.Status.Member)
		}
	}
	if _, err := h.kog(); err != nil {
		t.Fatalf("the object must be created by the upgrade: %v", err)
	}
}

// The reconciler keeps the earlier finalizer name (the way back to the previous release stays open): a new object gets only that name.
func TestAReconcilerWithTheOptionAddsOnlyTheEarlierFinalizerName(t *testing.T) {
	h := newHarness(t, nil)
	h.reconcile()
	got := h.get().GetFinalizers()
	if len(got) != 1 || got[0] != reconciler.FinalizerName {
		t.Fatalf("finalizers %v, want only %q", got, reconciler.FinalizerName)
	}
}

// The way back: an object that carries BOTH finalizer names (one a newer release swapped in, one the option keeps) is deleted through
// the real reconciler: the external object is deleted, and the GroupMembership is freed, not left in deletion for good.
func TestReconcileDeleteFreesAnObjectWithBothFinalizerNames(t *testing.T) {
	h := newHarness(t, nil)
	h.reconcile()
	h.kogReports(map[string]any{"member": true, "userId": "u1", "groupId": "g1", "reason": ""})
	h.reconcile()
	h.ageCreateHandshake()

	cr := h.get()
	cr.SetFinalizers([]string{reconciler.FinalizerName, reconciler.QualifiedFinalizerName})
	if err := h.kube.Update(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	if _, err := h.kog(); err != nil {
		t.Fatalf("precondition: the external object exists: %v", err)
	}

	if err := h.kube.Delete(context.Background(), h.get()); err != nil {
		t.Fatal(err)
	}
	if h.get().GetDeletionTimestamp().IsZero() {
		t.Fatal("precondition: the object is in deletion")
	}
	for i := 0; i < 3; i++ {
		h.reconcile()
	}
	if _, err := h.kog(); !kerrors.IsNotFound(err) {
		t.Fatalf("the external object must be deleted: %v", err)
	}
	if *h.kogDeletes != 1 {
		t.Fatalf("the external object was asked to be deleted %d times, want once", *h.kogDeletes)
	}
	if err := h.kube.Get(context.Background(), h.key, &groupmembershipv1alpha1.GroupMembership{}); !kerrors.IsNotFound(err) {
		t.Fatalf("want the GroupMembership gone with both finalizer names on it, got %v", err)
	}
}
