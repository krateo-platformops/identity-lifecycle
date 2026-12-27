package groupmembership

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	"github.com/krateo-platformops/plumbing/usernames"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"
	"k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

// recorder keeps the events it is given.
type recorder struct {
	mu     sync.Mutex
	events []plumbingevent.Event
}

func (r *recorder) Event(_ runtime.Object, e plumbingevent.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, e)
}

func (r *recorder) withReason(reason plumbingevent.Reason) []plumbingevent.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []plumbingevent.Event
	for _, e := range r.events {
		if e.Reason == reason {
			out = append(out, e)
		}
	}
	return out
}

// labelRig is a connector over a fake API server that counts every write.
type labelRig struct {
	c       *connector
	kube    client.Client
	rec     *recorder
	patches int
	updates int
	patchFn func() error // when set, the patch fails with its error
}

func newLabelRig(t *testing.T, cr *groupmembershipv1alpha1.GroupMembership) *labelRig {
	t.Helper()
	rig := &labelRig{rec: &recorder{}}
	rig.kube = fake.NewClientBuilder().WithScheme(testScheme(t)).WithObjects(cr).
		WithInterceptorFuncs(interceptor.Funcs{
			Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, p client.Patch, opts ...client.PatchOption) error {
				rig.patches++
				if rig.patchFn != nil {
					if err := rig.patchFn(); err != nil {
						return err
					}
				}
				return c.Patch(ctx, obj, p, opts...)
			},
			Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
				rig.updates++
				return c.Update(ctx, obj, opts...)
			},
		}).Build()
	rig.c = &connector{kube: rig.kube, nsReader: rig.kube, opts: testOpts(), log: logging.NewNopLogger(), rec: rig.rec}
	return rig
}

// gm is a GroupMembership as `kubectl apply` of a bare manifest would leave it.
func gm(username string, mutate func(*groupmembershipv1alpha1.GroupMembership)) *groupmembershipv1alpha1.GroupMembership {
	cr := newGroupMembership("http://unused")
	cr.Labels, cr.Annotations = nil, nil
	cr.Spec.Username = username
	if mutate != nil {
		mutate(cr)
	}
	return cr
}

func (r *labelRig) stored(t *testing.T, cr *groupmembershipv1alpha1.GroupMembership) *groupmembershipv1alpha1.GroupMembership {
	t.Helper()
	out := &groupmembershipv1alpha1.GroupMembership{}
	if err := r.kube.Get(context.Background(), client.ObjectKeyFromObject(cr), out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestUnlabelledGroupMembershipGetsTheLabel(t *testing.T) {
	cr := gm("alice", nil)
	rig := newLabelRig(t, cr)

	if _, err := rig.c.Connect(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	got := rig.stored(t, cr)
	if v := got.Labels[userlifecyclev1alpha1.UserLabel]; v != "alice" {
		t.Fatalf("want the label alice, got %q", v)
	}
	if _, ok := got.Annotations[userlifecyclev1alpha1.UsernameAnnotation]; ok {
		t.Fatal("a username that is its own bounded form needs no annotation")
	}
	if rig.patches != 1 || rig.updates != 0 {
		t.Fatalf("want one patch and no update, got %d and %d", rig.patches, rig.updates)
	}
	if ev := rig.rec.withReason(reasonUserLabelSet); len(ev) != 1 || ev[0].Type != plumbingevent.TypeNormal || strings.Contains(ev[0].Message, "corrected") {
		t.Fatalf("want one Normal UserLabelSet event that is not a correction, got %+v", ev)
	}
	// The spec and the other metadata are untouched (a metadata patch only).
	if !equality.Semantic.DeepEqual(got.Spec, cr.Spec) || got.Name != cr.Name {
		t.Fatal("the patch changed more than the metadata")
	}
}

func TestWrongLabelIsCorrected(t *testing.T) {
	cr := gm("alice", func(c *groupmembershipv1alpha1.GroupMembership) {
		c.Labels = map[string]string{userlifecyclev1alpha1.UserLabel: "bob", "keep": "me"}
	})
	rig := newLabelRig(t, cr)

	if _, err := rig.c.Connect(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	got := rig.stored(t, cr)
	if got.Labels[userlifecyclev1alpha1.UserLabel] != "alice" || got.Labels["keep"] != "me" {
		t.Fatalf("want the label corrected and the others kept, got %v", got.Labels)
	}
	ev := rig.rec.withReason(reasonUserLabelSet)
	if len(ev) != 1 || !strings.Contains(ev[0].Message, "corrected") || !strings.Contains(ev[0].Message, `"bob"`) {
		t.Fatalf("the event must say a wrong label was corrected, got %+v", ev)
	}
}

func TestCorrectLabelIsNotPatched(t *testing.T) {
	cr := gm("alice", func(c *groupmembershipv1alpha1.GroupMembership) {
		c.Labels = map[string]string{userlifecyclev1alpha1.UserLabel: "alice"}
	})
	rig := newLabelRig(t, cr)
	before := rig.stored(t, cr)

	for i := 0; i < 3; i++ {
		if _, err := rig.c.Connect(context.Background(), cr); err != nil {
			t.Fatal(err)
		}
	}
	if rig.patches != 0 || rig.updates != 0 {
		t.Fatalf("a correct label must write nothing, got %d patches and %d updates", rig.patches, rig.updates)
	}
	if after := rig.stored(t, cr); after.ResourceVersion != before.ResourceVersion {
		t.Fatal("the object changed")
	}
	if ev := rig.rec.withReason(reasonUserLabelSet); len(ev) != 0 {
		t.Fatalf("no event for an unchanged label, got %+v", ev)
	}

	// Positive control: the same rig does write when the label goes missing, and then settles.
	other := gm("alice", func(c *groupmembershipv1alpha1.GroupMembership) { c.Name = "other" })
	if err := rig.kube.Create(context.Background(), other); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, err := rig.c.Connect(context.Background(), other); err != nil {
			t.Fatal(err)
		}
	}
	if rig.patches != 1 {
		t.Fatalf("control: want exactly one patch for the unlabelled one over three passes, got %d", rig.patches)
	}
}

func TestLongUsernameGetsTheBoundedLabelAndTheAnnotation(t *testing.T) {
	long := strings.Repeat("a", 57)
	for _, username := range []string{long, "john.doe"} {
		cr := gm(username, nil)
		rig := newLabelRig(t, cr)
		if _, err := rig.c.Connect(context.Background(), cr); err != nil {
			t.Fatal(err)
		}
		got := rig.stored(t, cr)
		want := usernames.Bounded(username, userlifecyclev1alpha1.BoundedLabelMaxLen)
		if want == username {
			t.Fatalf("test setup: %q is its own bounded form", username)
		}
		if got.Labels[userlifecyclev1alpha1.UserLabel] != want || got.Annotations[userlifecyclev1alpha1.UsernameAnnotation] != username {
			t.Fatalf("%q: want label %q and the annotation naming the username, got %v / %v", username, want, got.Labels, got.Annotations)
		}
	}

	// A correct hashed label without the annotation is a foreign match to the
	// leaver: the annotation alone is added.
	cr := gm(long, func(c *groupmembershipv1alpha1.GroupMembership) {
		c.Labels = map[string]string{userlifecyclev1alpha1.UserLabel: usernames.Bounded(long, userlifecyclev1alpha1.BoundedLabelMaxLen)}
	})
	rig := newLabelRig(t, cr)
	if _, err := rig.c.Connect(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	if rig.patches != 1 || rig.stored(t, cr).Annotations[userlifecyclev1alpha1.UsernameAnnotation] != long {
		t.Fatal("want the missing annotation added with one patch")
	}
	if _, err := rig.c.Connect(context.Background(), cr); err != nil || rig.patches != 1 {
		t.Fatalf("a complete label and annotation must write nothing more (patches %d, err %v)", rig.patches, err)
	}
}

func TestGroupMembershipBeingDeletedIsNotPatched(t *testing.T) {
	cr := gm("alice", func(c *groupmembershipv1alpha1.GroupMembership) {
		now := metav1.Now()
		c.DeletionTimestamp = &now
		c.Finalizers = []string{"test/hold"}
	})
	rig := newLabelRig(t, cr)

	if _, err := rig.c.Connect(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	if rig.patches != 0 || rig.updates != 0 {
		t.Fatalf("a deleting GroupMembership must not be written, got %d patches", rig.patches)
	}
	if _, ok := rig.stored(t, cr).Labels[userlifecyclev1alpha1.UserLabel]; ok {
		t.Fatal("the label was set on a deleting GroupMembership")
	}
}

// A failure to patch is reported and does not stop the connection: the
// membership is reconciled, and the next pass tries again.
func TestLabelPatchFailureDoesNotBlockTheMembership(t *testing.T) {
	cr := gm("alice", nil)
	rig := newLabelRig(t, cr)
	rig.patchFn = func() error { return errors.New("boom") }

	ext, err := rig.c.Connect(context.Background(), cr)
	if err != nil || ext == nil {
		t.Fatalf("Connect must still succeed, got %v", err)
	}
	var warned bool
	for _, e := range rig.rec.events {
		warned = warned || (e.Type == plumbingevent.TypeWarning && strings.Contains(e.Message, "cannot set the label that names the person"))
	}
	if !warned {
		t.Fatalf("want a Warning event naming the failure, got %+v", rig.rec.events)
	}

	rig.patchFn = nil
	if _, err := rig.c.Connect(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	if rig.stored(t, cr).Labels[userlifecyclev1alpha1.UserLabel] != "alice" {
		t.Fatal("the next pass must set the label")
	}
}

// Through provider-runtime's real Reconciler: the patch in Connect does not
// make the same pass's finalizer and status writes conflict, and the
// membership proceeds as it did without it.
func TestReconcileLabelsAndStillReconciles(t *testing.T) {
	h := newHarness(t, func(cr *groupmembershipv1alpha1.GroupMembership) { cr.Labels = nil })
	if _, ok := h.get().Labels[userlifecyclev1alpha1.UserLabel]; ok {
		t.Fatal("test setup: the GroupMembership must start unlabelled")
	}

	h.reconcile() // finalizer + label + Create
	h.reconcile()
	cr := h.get()
	if cr.Labels[userlifecyclev1alpha1.UserLabel] != testUser {
		t.Fatalf("want the label set by the reconcile, got %v", cr.Labels)
	}
	if _, err := h.kog(); err != nil {
		t.Fatalf("the membership must be reconciled as before: %v", err)
	}
	if cr.Status.Phase != groupmembershipv1alpha1.PhasePending {
		t.Fatalf("want phase Pending, got %q", cr.Status.Phase)
	}
}

// The realm chart stamps the raw username; adapters the bounded form. The leaver accepts both, so neither is rewritten.
func TestEveryFormTheLeaverAcceptsIsLeftAlone(t *testing.T) {
	const username = "john.doe" // a valid label value, but not a DNS-1123 label: its bounded form differs
	bounded := usernames.Bounded(username, userlifecyclev1alpha1.BoundedLabelMaxLen)
	if bounded == username {
		t.Fatal("test setup: the bounded form must differ from the username")
	}
	for name, mutate := range map[string]func(*groupmembershipv1alpha1.GroupMembership){
		"raw": func(c *groupmembershipv1alpha1.GroupMembership) {
			c.Labels = map[string]string{userlifecyclev1alpha1.UserLabel: username}
		},
		"bounded": func(c *groupmembershipv1alpha1.GroupMembership) {
			c.Labels = map[string]string{userlifecyclev1alpha1.UserLabel: bounded}
			c.Annotations = map[string]string{userlifecyclev1alpha1.UsernameAnnotation: username}
		},
	} {
		cr := gm(username, mutate)
		rig := newLabelRig(t, cr)
		for i := 0; i < 3; i++ {
			if _, err := rig.c.Connect(context.Background(), cr); err != nil {
				t.Fatal(err)
			}
		}
		if rig.patches != 0 || len(rig.rec.withReason(reasonUserLabelSet)) != 0 {
			t.Fatalf("%s: a label the leaver accepts must not be written or announced (%d patches)", name, rig.patches)
		}
	}

	// Negative control: a value outside the set is corrected, on the same username.
	cr := gm(username, func(c *groupmembershipv1alpha1.GroupMembership) {
		c.Labels = map[string]string{userlifecyclev1alpha1.UserLabel: "someone-else"}
	})
	rig := newLabelRig(t, cr)
	if _, err := rig.c.Connect(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	got := rig.stored(t, cr)
	if rig.patches != 1 || got.Labels[userlifecyclev1alpha1.UserLabel] != bounded || got.Annotations[userlifecyclev1alpha1.UsernameAnnotation] != username {
		t.Fatalf("a foreign value must be corrected to the bounded form with the annotation, got %v %v (%d patches)", got.Labels, got.Annotations, rig.patches)
	}
}

// A username that is no label value at all can only be selected by its bounded form.
func TestUsernameThatIsNoLabelValueGetsTheBoundedFormAndTheAnnotation(t *testing.T) {
	const username = "jane@example.invalid"
	cr := gm(username, nil)
	rig := newLabelRig(t, cr)
	if _, err := rig.c.Connect(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	want := usernames.Bounded(username, userlifecyclev1alpha1.BoundedLabelMaxLen)
	got := rig.stored(t, cr)
	if want == username || got.Labels[userlifecyclev1alpha1.UserLabel] != want || got.Annotations[userlifecyclev1alpha1.UsernameAnnotation] != username {
		t.Fatalf("want label %q and the annotation, got %v %v", want, got.Labels, got.Annotations)
	}
	if _, err := rig.c.Connect(context.Background(), cr); err != nil || rig.patches != 1 {
		t.Fatalf("settled: want no further write (patches %d, err %v)", rig.patches, err)
	}
}
