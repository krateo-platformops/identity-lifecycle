package userlifecycle

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/krateo-platformops/provider-runtime/pkg/reconciler"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
)

// A binding that is there because the disabling does not work has not come back: no event, no text, no trigger.
func TestABindingThatIsStillThereHasNotComeBack(t *testing.T) {
	x := newEndFx(t, fullEnd(), func(cr *userlifecyclev1alpha1.UserLifecycle) {
		cr.Status.AccountDisabledAt, cr.Status.AccountDisabledSeenAt, cr.Status.SessionsLoggedOutAt = nil, nil, nil
	})
	g := x.gateway(t)
	g.disabled, g.disableErr = false, errors.New("the identity provider is down")
	x.makeBinding(t, "owned")
	x.pass(t)
	for i := 0; i < 6; i++ {
		x.clk.Advance(time.Minute)
		x.pass(t)
	}
	if n := x.ev.count(reasonGrantsCameBack); n != 0 {
		t.Fatalf("%d events that grants came back: nothing was deleted, so nothing came back", n)
	}
	cr, _ := x.get(t)
	if _, ok := x.ns(t, "owned").Annotations[trigger]; ok {
		t.Fatal("the policies were told to look again, although nothing was deleted")
	}
	if c := cr.GetCondition(userlifecyclev1alpha1.TypeGrantsRemoved); strings.Contains(c.Message, "come back") {
		t.Fatalf("message %q", c.Message)
	}
}

// With the mark off, grants that come back after the window never finish by themselves: Limited at every pass, never Working in turns.
func TestComingBackWithTheMarkOffIsLimitedAtEveryPass(t *testing.T) {
	ul := fullEnd()
	ul.AccessMark.Enabled = false
	x := newEndFx(t, ul)
	x.passes(t, 2)
	var since metav1.Time
	for i := 0; i < 8; i++ {
		x.clk.Advance(time.Minute)
		x.makeBinding(t, "owned") // what the policy does, every minute
		x.pass(t)
		x.pass(t)
		x.wantCond(t, "False", "Limited")
		cr, _ := x.get(t)
		c := cr.GetCondition(userlifecyclev1alpha1.TypeGrantsRemoved)
		if i == 0 {
			since = c.LastTransitionTime
		} else if !c.LastTransitionTime.Equal(&since) {
			t.Fatalf("pass %d: lastTransitionTime moved from %v to %v", i, since, c.LastTransitionTime)
		}
	}
}

// A conflict of the namespace itself is a mark that could not be set: the deletions go on.
func TestAConflictOfTheNamespaceDoesNotStopTheDeletions(t *testing.T) {
	x := newEndFx(t, fullEnd())
	x.makeBinding(t, "owned")
	x.conflictNS = true
	x.pass(t)
	x.wantCond(t, "False", "MarkMissing")
	if x.hasBinding(t, "owned", "generated") {
		t.Fatal("the binding was not deleted")
	}
}

// The id of the account is stored together with the fact that it was disabled.
func TestTheAccountIdIsStoredWithTheDisabling(t *testing.T) {
	x := newEndFx(t, fullEnd(), func(cr *userlifecyclev1alpha1.UserLifecycle) {
		cr.Status.AccountDisabledAt, cr.Status.AccountDisabledSeenAt, cr.Status.SessionsLoggedOutAt = nil, nil, nil
	})
	g := x.gateway(t)
	g.disabled = false
	cr, _ := x.get(t)
	cr.Status.AccountID = "id-77"
	if err := x.e.Update(context.Background(), stored(t, x.e.kube, cr)); err != nil {
		t.Fatal(err)
	}
	got, _ := x.get(t)
	if got.Status.AccountID != "id-77" || got.Status.AccountDisabledAt == nil {
		t.Fatalf("accountID %q, disabledAt %v", got.Status.AccountID, got.Status.AccountDisabledAt)
	}
}

// The disabling, when the object in hand is not the stored one.

type disablingFx struct {
	*endFx
	stale *userlifecyclev1alpha1.UserLifecycle // the object as the pass read it, with the disabling in it
}

func newDisablingFx(t *testing.T) *disablingFx {
	t.Helper()
	x := newEndFx(t, fullEnd())
	cr, _ := x.get(t)
	cr.Status.AccountID = "id-1"
	at := metav1.NewTime(x.clk.Now())
	cr.Status.AccountDisabledAt = &at
	return &disablingFx{endFx: x, stale: cr}
}

// change makes the stored object a newer version.
func (d *disablingFx) change(t *testing.T, f func(*userlifecyclev1alpha1.UserLifecycle)) {
	t.Helper()
	cur, err := d.get(t)
	if err != nil {
		t.Fatal(err)
	}
	f(cur)
	status := cur.Status.DeepCopy()
	if err := d.e.kube.Update(context.Background(), cur); err != nil {
		t.Fatal(err)
	}
	cur.Status = *status
	if err := d.e.kube.Status().Update(context.Background(), cur); err != nil {
		t.Fatal(err)
	}
}

func (d *disablingFx) commit(t *testing.T) error {
	t.Helper()
	return d.e.commitDisabled(context.Background(), d.stale)
}

func wantStale(t *testing.T, err error) {
	t.Helper()
	var s *staleObjectError
	if !errors.As(err, &s) {
		t.Fatalf("error %v, want the object-is-not-the-stored-one error", err)
	}
}

// Another object of the same name: nothing is written. The apiserver would not refuse a uid in the patch, so the code reads the object.
func TestTheDisablingIsNotWrittenToAnotherObjectOfTheSameName(t *testing.T) {
	d := newDisablingFx(t)
	ctx := context.Background()
	cur, _ := d.get(t)
	cur.Finalizers = nil
	if err := d.e.kube.Update(ctx, cur); err != nil {
		t.Fatal(err)
	}
	if err := d.e.kube.Delete(ctx, cur); err != nil {
		t.Fatal(err)
	}
	again := &userlifecyclev1alpha1.UserLifecycle{ObjectMeta: metav1.ObjectMeta{Name: d.stale.Name, UID: types.UID("another-uid")}, Spec: d.stale.Spec}
	if err := d.e.kube.Create(ctx, again); err != nil {
		t.Fatal(err)
	}
	d.change(t, func(*userlifecyclev1alpha1.UserLifecycle) {}) // its version is not the one in hand
	wantStale(t, d.commit(t))
	got, _ := d.get(t)
	if got.Status.AccountDisabledAt != nil || got.Status.AccountID != "" {
		t.Fatalf("the new object was written to: %+v", got.Status)
	}
}

// The same object, a newer version: written with that version, and the pass ends.
func TestTheDisablingIsWrittenToTheNewerVersion(t *testing.T) {
	d := newDisablingFx(t)
	d.change(t, func(cr *userlifecyclev1alpha1.UserLifecycle) { cr.Labels = map[string]string{"edited": "yes"} })
	wantStale(t, d.commit(t))
	got, _ := d.get(t)
	if got.Status.AccountDisabledAt == nil || !got.Status.AccountDisabledAt.Time.Equal(d.stale.Status.AccountDisabledAt.Time) || got.Status.AccountID != "id-1" || got.Labels["edited"] != "yes" {
		t.Fatalf("status %+v, labels %v", got.Status, got.Labels)
	}
}

// The object changes again while it is being written: read again, and written.
func TestTheDisablingIsWrittenAfterTwoConflicts(t *testing.T) {
	d := newDisablingFx(t)
	d.statusConflicts = 2
	wantStale(t, d.commit(t))
	if got, _ := d.get(t); got.Status.AccountDisabledAt == nil {
		t.Fatal("the disabling is not stored")
	}
}

// Tries used up: an error, nothing is silent.
func TestTheDisablingFailsWhenTheObjectKeepsChanging(t *testing.T) {
	d := newDisablingFx(t)
	d.statusConflicts = 100
	err := d.commit(t)
	var s *staleObjectError
	if err == nil || errors.As(err, &s) || !strings.Contains(err.Error(), "times in a row") {
		t.Fatalf("error %v", err)
	}
	if got, _ := d.get(t); got.Status.AccountDisabledAt != nil {
		t.Fatal("it was written")
	}
}

// The object is gone.
func TestTheDisablingOfAnObjectThatIsGoneIsNotWritten(t *testing.T) {
	d := newDisablingFx(t)
	cur, _ := d.get(t)
	cur.Finalizers = nil
	if err := d.e.kube.Update(context.Background(), cur); err != nil {
		t.Fatal(err)
	}
	if err := d.e.kube.Delete(context.Background(), cur); err != nil {
		t.Fatal(err)
	}
	wantStale(t, d.commit(t))
}

// The read goes to the API server's reader and not to the client with the cache: this reader says the object is gone.
func TestTheStoredObjectIsReadFromTheApiReader(t *testing.T) {
	d := newDisablingFx(t)
	d.change(t, func(*userlifecyclev1alpha1.UserLifecycle) {})
	d.e.apiReader = goneReader{}
	wantStale(t, d.commit(t))
	if got, _ := d.get(t); got.Status.AccountDisabledAt != nil {
		t.Fatal("it was written on what the cache had")
	}
}

type goneReader struct{ client.Reader }

func (goneReader) Get(_ context.Context, key client.ObjectKey, _ client.Object, _ ...client.GetOption) error {
	return apierrors.NewNotFound(schema.GroupResource{Group: "identity.krateo.io", Resource: "userlifecycles"}, key.Name)
}

// Another account at the stored object: nothing is written.
func TestTheDisablingIsNotWrittenToAnObjectOfAnotherAccount(t *testing.T) {
	d := newDisablingFx(t)
	d.change(t, func(cr *userlifecyclev1alpha1.UserLifecycle) { cr.Status.AccountID = "id-2" })
	err := d.commit(t)
	var s *staleObjectError
	if err == nil || errors.As(err, &s) {
		t.Fatalf("error %v, want an error about another account", err)
	}
	if got, _ := d.get(t); got.Status.AccountDisabledAt != nil || got.Status.AccountID != "id-2" {
		t.Fatalf("status %+v", got.Status)
	}
}

// A later disabling that is stored is kept, with its own sign-out time.
func TestALaterStoredDisablingIsKept(t *testing.T) {
	d := newDisablingFx(t)
	later := metav1.NewTime(d.stale.Status.AccountDisabledAt.Add(time.Hour))
	out := metav1.NewTime(later.Add(time.Second))
	d.change(t, func(cr *userlifecyclev1alpha1.UserLifecycle) {
		cr.Status.AccountDisabledAt, cr.Status.SessionsLoggedOutAt = &later, &out
	})
	wantStale(t, d.commit(t))
	got, _ := d.get(t)
	if got.Status.AccountDisabledAt == nil || !got.Status.AccountDisabledAt.Time.Equal(later.Time) || got.Status.SessionsLoggedOutAt == nil || !got.Status.SessionsLoggedOutAt.Time.Equal(out.Time) {
		t.Fatalf("the later disabling was overwritten: %+v", got.Status)
	}
}

// The stored object is Active again: the fact is still written, it is what lets the return enable the account.
func TestTheDisablingIsWrittenToAnObjectThatIsActiveAgain(t *testing.T) {
	d := newDisablingFx(t)
	d.change(t, func(cr *userlifecyclev1alpha1.UserLifecycle) { cr.Spec.State = userlifecyclev1alpha1.StateActive })
	wantStale(t, d.commit(t))
	got, _ := d.get(t)
	if got.Status.AccountDisabledAt == nil || got.Status.AccountID != "id-1" {
		t.Fatalf("status %+v", got.Status)
	}
}

// With the mark off, grants that come back are Limited and the line for the alert does not say the settings are the reason.
func TestComingBackWithTheMarkOffIsNotLeftOutOfTheAlert(t *testing.T) {
	ul := fullEnd()
	ul.AccessMark.Enabled = false
	x := newEndFx(t, ul)
	x.passes(t, 2)
	x.clk.Advance(time.Minute)
	x.makeBinding(t, "owned")
	x.pass(t)
	x.wantCond(t, "False", "Limited")
	for _, l := range x.log.notRemoved() {
		if _, ok := l.kv["limitedByConfig"]; ok {
			t.Fatalf("line %+v says limitedByConfig although grants came back", l)
		}
	}
}

// The status that Observe wrote in a pass that also deletes is saved by the runtime after that pass: the object in hand took over the
// version of the writes of the pass, so the runtime's write does not conflict. (In the very first pass the runtime adds its finalizer, and
// the object it gets back from that write replaces what Observe wrote: the object here has the finalizer already.)
func TestADeletingPassSavesWhatObserveWrote(t *testing.T) {
	x := newEndFx(t, fullEnd(), func(cr *userlifecyclev1alpha1.UserLifecycle) { cr.Finalizers = []string{reconciler.FinalizerName} })
	x.failList = true
	_, err := x.r.Reconcile(context.Background(), reconcile.Request{NamespacedName: x.key})
	t.Logf("Reconcile: %v", err)
	if err != nil {
		t.Fatalf("the pass ended with an error: %v", err)
	}
	got, _ := x.get(t)
	if got.Status.LeftTotal == nil || *got.Status.LeftTotal != 3 {
		t.Fatalf("saved leftTotal %v, calls %v", got.Status.LeftTotal, x.calls)
	}
}
