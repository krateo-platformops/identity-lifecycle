package userlifecycle

import (
	"context"
	"strings"
	"testing"
	"time"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

const foregroundFinalizer = metav1.FinalizerDeleteDependents

// eventLog is a Recorder that keeps what it is given.
type eventLog struct{ events []plumbingevent.Event }

func (l *eventLog) Event(_ runtime.Object, e plumbingevent.Event) { l.events = append(l.events, e) }

func (l *eventLog) count(r plumbingevent.Reason) int {
	n := 0
	for _, e := range l.events {
		if e.Reason == r {
			n++
		}
	}
	return n
}

// fgFixture is a fake cluster that behaves like the apiserver for foreground
// deletion: Delete with propagationPolicy Foreground leaves the object with a
// deletionTimestamp and the foregroundDeletion finalizer (any other policy
// removes it), and Delete on one that is already terminating changes nothing.
type fgFixture struct {
	e        *external
	kube     client.Client
	events   *eventLog
	policies []metav1.DeletionPropagation // one per Delete call that reached the apiserver
	deletes  map[string]int               // Delete calls per kind/name
	now      time.Time
}

func newFGFixture(t *testing.T, objs ...client.Object) *fgFixture {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := rbacv1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	f := &fgFixture{
		events:  &eventLog{},
		deletes: map[string]int{},
		now:     time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC),
	}
	funcs := interceptor.Funcs{
		Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			o := &client.DeleteOptions{}
			o.ApplyOptions(opts)
			policy := metav1.DeletePropagationBackground
			if o.PropagationPolicy != nil {
				policy = *o.PropagationPolicy
			}
			f.policies = append(f.policies, policy)
			f.deletes[obj.GetObjectKind().GroupVersionKind().Kind+"/"+obj.GetName()]++
			if policy == metav1.DeletePropagationForeground {
				// What the apiserver does: add the finalizer, then set the timestamp.
				cur, ok := obj.DeepCopyObject().(client.Object)
				if !ok {
					t.Fatal("not a client.Object")
				}
				if err := c.Get(ctx, client.ObjectKeyFromObject(obj), cur); err != nil {
					return err
				}
				if cur.GetDeletionTimestamp() != nil {
					return nil
				}
				cur.SetFinalizers(append(cur.GetFinalizers(), foregroundFinalizer))
				if err := c.Update(ctx, cur); err != nil {
					return err
				}
			}
			return c.Delete(ctx, obj)
		},
	}
	f.kube = fake.NewClientBuilder().WithScheme(withUL(scheme)).WithStatusSubresource(&userlifecyclev1alpha1.UserLifecycle{}).WithObjects(objs...).WithInterceptorFuncs(funcs).Build()
	f.e = &external{
		kube:        f.kube,
		apiReader:   f.kube,
		gw:          idp.NopGateway{},
		log:         logging.NewNopLogger(),
		rec:         f.events,
		warned:      &onceSet{},
		fgWarnAfter: 10 * time.Minute,
		now:         func() time.Time { return f.now },
	}
	return f
}

// release removes the finalizer of a terminating object: what garbage
// collection does once the dependents are gone.
func (f *fgFixture) release(t *testing.T, obj client.Object) {
	t.Helper()
	if err := f.kube.Get(context.Background(), client.ObjectKeyFromObject(obj), obj); err != nil {
		t.Fatal(err)
	}
	obj.SetFinalizers(nil)
	if err := f.kube.Update(context.Background(), obj); err != nil {
		t.Fatal(err)
	}
}

func labelledRB(name string) *rbacv1.RoleBinding {
	return &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name: name, Namespace: "apps", UID: "uid-" + "rb",
			Labels: map[string]string{userlifecyclev1alpha1.UserLabel: testUser},
		},
		RoleRef: rbacv1.RoleRef{Kind: "ClusterRole", Name: "viewer"},
	}
}

func deactivatedUser() *userlifecyclev1alpha1.UserLifecycle {
	cr := newUserLifecycle(userlifecyclev1alpha1.StateDeactivated)
	cr.Spec.IdentityResources = nil
	return cr
}

func TestForegroundIsRequestedAndDeprovisionedWaitsForTheBinding(t *testing.T) {
	crb := &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "cluster-grant", UID: "uid-crb"},
		Subjects:   []rbacv1.Subject{{Kind: rbacv1.UserKind, Name: testUser}},
		RoleRef:    rbacv1.RoleRef{Kind: "ClusterRole", Name: "viewer"},
	}
	f := newFGFixture(t, labelledRB("grant"), crb)
	ctx := context.Background()
	cr := deactivatedUser()

	if err := f.e.Update(ctx, stored(t, f.e.kube, cr)); err != nil {
		t.Fatal(err)
	}
	if len(f.policies) != 2 {
		t.Fatalf("expected a Delete for the RoleBinding and the ClusterRoleBinding, got %d", len(f.policies))
	}
	for _, p := range f.policies {
		if p != metav1.DeletePropagationForeground {
			t.Fatalf("expected propagationPolicy Foreground, got %q", p)
		}
	}

	// Both are terminating (their dependents are not gone): still counted.
	obs, err := f.e.Observe(ctx, cr)
	if err != nil {
		t.Fatal(err)
	}
	if obs.ResourceUpToDate || cr.Status.Phase != userlifecyclev1alpha1.PhaseDeprovisioning {
		t.Fatalf("must not be Deprovisioned while bindings wait on dependents: phase %q", cr.Status.Phase)
	}
	if got := *cr.Status.RemainingGrants; got != 2 {
		t.Fatalf("remainingGrants = %d, want 2", got)
	}
	if got := *cr.Status.PendingDependentDeletions; got != 2 {
		t.Fatalf("pendingDependentDeletions = %d, want 2", got)
	}
	ready := cr.GetCondition(commonv1.TypeReady)
	if ready.Reason != ConditionReasonWaitingForDependents ||
		!strings.Contains(ready.Message, "RoleBinding apps/grant") ||
		!strings.Contains(ready.Message, "ClusterRoleBinding cluster-grant") {
		t.Fatalf("Ready condition must be WaitingForDependents and name the bindings, got %+v", ready)
	}

	// Another pass: the terminating bindings are not deleted again.
	before := len(f.policies)
	if err := f.e.Update(ctx, stored(t, f.e.kube, cr)); err != nil {
		t.Fatal(err)
	}
	if len(f.policies) != before {
		t.Fatalf("a binding in progress was deleted again: %d Delete call(s) more", len(f.policies)-before)
	}
	if got := *cr.Status.RemainingGrants; got != 2 {
		t.Fatalf("remainingGrants = %d, want 2", got)
	}

	// One goes (its dependents are gone), the other still holds the phase.
	f.release(t, &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "grant", Namespace: "apps"}})
	if _, err := f.e.Observe(ctx, cr); err != nil {
		t.Fatal(err)
	}
	if cr.Status.Phase != userlifecyclev1alpha1.PhaseDeprovisioning || *cr.Status.RemainingGrants != 1 || *cr.Status.PendingDependentDeletions != 1 {
		t.Fatalf("one binding left: phase %q remaining %d pending %d", cr.Status.Phase, *cr.Status.RemainingGrants, *cr.Status.PendingDependentDeletions)
	}

	// Both gone: Deprovisioned, only now.
	f.release(t, &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "cluster-grant"}})
	obs, err = f.e.Observe(ctx, cr)
	if err != nil {
		t.Fatal(err)
	}
	if !obs.ResourceUpToDate || cr.Status.Phase != userlifecyclev1alpha1.PhaseDeprovisioned {
		t.Fatalf("expected Deprovisioned once the bindings are gone, got phase %q", cr.Status.Phase)
	}
	if got := *cr.Status.PendingDependentDeletions; got != 0 {
		t.Fatalf("pendingDependentDeletions = %d, want 0", got)
	}
	if cr.GetCondition(commonv1.TypeReady).Reason != commonv1.ReasonAvailable {
		t.Fatalf("Ready reason must be Available once done, got %+v", cr.GetCondition(commonv1.TypeReady))
	}
	var gone rbacv1.RoleBinding
	if err := f.kube.Get(ctx, clientKey("apps", "grant"), &gone); !apierrors.IsNotFound(err) {
		t.Fatalf("binding must be gone, got err %v", err)
	}
}

func TestStuckBindingWarnsOnce(t *testing.T) {
	rb := labelledRB("grant")
	f := newFGFixture(t, rb)
	ctx := context.Background()
	cr := deactivatedUser()
	if err := f.e.Update(ctx, stored(t, f.e.kube, cr)); err != nil {
		t.Fatal(err)
	}

	// The apiserver stamps the real time on the deletionTimestamp; the test
	// clock starts at the same instant.
	var cur rbacv1.RoleBinding
	if err := f.kube.Get(ctx, clientKey("apps", "grant"), &cur); err != nil {
		t.Fatal(err)
	}
	f.now = cur.DeletionTimestamp.Add(9 * time.Minute)
	if _, err := f.e.Observe(ctx, cr); err != nil {
		t.Fatal(err)
	}
	if n := f.events.count(reasonDependentsStuck); n != 0 {
		t.Fatalf("warned before the bound: %d event(s)", n)
	}

	f.now = cur.DeletionTimestamp.Add(11 * time.Minute)
	for i := 0; i < 3; i++ {
		if _, err := f.e.Observe(ctx, cr); err != nil {
			t.Fatal(err)
		}
	}
	if n := f.events.count(reasonDependentsStuck); n != 1 {
		t.Fatalf("expected exactly one Warning past the bound, got %d", n)
	}
	for _, e := range f.events.events {
		if e.Reason == reasonDependentsStuck && (e.Type != plumbingevent.TypeWarning || !strings.Contains(e.Message, "apps/grant")) {
			t.Fatalf("the Warning must name the binding, got %+v", e)
		}
	}
	// Never forced: the finalizer is still there.
	if err := f.kube.Get(ctx, clientKey("apps", "grant"), &cur); err != nil || len(cur.Finalizers) == 0 {
		t.Fatalf("the controller must not remove finalizers: err %v finalizers %v", err, cur.Finalizers)
	}
}

func TestLabelUnsafeUsernameIsVisibleAndSubjectMatchesStillProcessed(t *testing.T) {
	const email = "_mario.rossi"
	bySubject := &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "by-subject", Namespace: "apps", UID: "uid-s"},
		Subjects:   []rbacv1.Subject{{Kind: rbacv1.UserKind, Name: email}},
		RoleRef:    rbacv1.RoleRef{Kind: "ClusterRole", Name: "viewer"},
	}
	other := &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "other", Namespace: "apps", UID: "uid-o"},
		Subjects:   []rbacv1.Subject{{Kind: rbacv1.UserKind, Name: "someone.else"}},
		RoleRef:    rbacv1.RoleRef{Kind: "ClusterRole", Name: "viewer"},
	}
	crb := &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "cluster-grant", UID: "uid-c"},
		Subjects:   []rbacv1.Subject{{Kind: rbacv1.UserKind, Name: email}},
		RoleRef:    rbacv1.RoleRef{Kind: "ClusterRole", Name: "viewer"},
	}

	for _, tc := range []struct {
		name       string
		username   string
		namespaces []string
	}{
		{"leading underscore, cluster-wide", email, nil},
		{"leading underscore, target namespaces", email, []string{"apps"}},
		{"64 uppercase characters, neither form valid", strings.Repeat("A", 64), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, c := bySubject.DeepCopy(), crb.DeepCopy()
			for _, s := range [](*[]rbacv1.Subject){&b.Subjects, &c.Subjects} {
				(*s)[0].Name = tc.username
			}
			f := newFGFixture(t, b, other.DeepCopy(), c)
			ctx := context.Background()
			cr := deactivatedUser()
			cr.Spec.Username = tc.username
			cr.Spec.TargetNamespaces = tc.namespaces

			obs, err := f.e.Observe(ctx, cr)
			if err != nil {
				t.Fatalf("an unsafe username must not fail the observation: %v", err)
			}
			if obs.ResourceUpToDate {
				t.Fatal("the subject-matched bindings are still there")
			}
			if got := *cr.Status.RemainingGrants; got != 2 {
				t.Fatalf("remainingGrants = %d, want 2 (RoleBinding and ClusterRoleBinding by subject)", got)
			}
			ready := cr.GetCondition(commonv1.TypeReady)
			if ready.Reason != ConditionReasonUsernameNotLabelSafe || !strings.Contains(ready.Message, "cannot be found") {
				t.Fatalf("expected the UsernameNotLabelSafe condition with a clear message, got %+v", ready)
			}
			if n := f.events.count(reasonUsernameNotLabel); n != 1 {
				t.Fatalf("expected one Warning event, got %d", n)
			}

			if err := f.e.Update(ctx, stored(t, f.e.kube, cr)); err != nil {
				t.Fatalf("an unsafe username must not fail the delete pass: %v", err)
			}
			if len(f.policies) != 2 {
				t.Fatalf("both subject-matched bindings must be deleted, got %d Delete call(s)", len(f.policies))
			}
			// Deleted (foreground, nothing owned): the condition stays visible
			// through Deprovisioned.
			f.release(t, &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "by-subject", Namespace: "apps"}})
			f.release(t, &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "cluster-grant"}})
			obs, err = f.e.Observe(ctx, cr)
			if err != nil {
				t.Fatal(err)
			}
			if !obs.ResourceUpToDate || cr.GetCondition(commonv1.TypeReady).Reason != ConditionReasonUsernameNotLabelSafe {
				t.Fatalf("expected Deprovisioned with the limitation still stated, got %+v", cr.GetCondition(commonv1.TypeReady))
			}
			var keep rbacv1.RoleBinding
			if err := f.kube.Get(ctx, clientKey("apps", "other"), &keep); err != nil {
				t.Fatalf("another user's binding must survive: %v", err)
			}
		})
	}
}

func TestLabelSafe(t *testing.T) {
	for name, want := range map[string]bool{
		"mario.rossi":           true,
		"a":                     true,
		"":                      true,
		strings.Repeat("a", 63): true,
		strings.Repeat("a", 64): false,
		"mario@example.com":     false,
		"mario rossi":           false,
		"-leading-dash":         false,
		"mario.rossi_":          false,
	} {
		if got := labelSafe(name); got != want {
			t.Errorf("labelSafe(%q) = %v, want %v", name, got, want)
		}
	}
}
