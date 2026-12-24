package userlifecycle

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	at "github.com/krateo-platformops/identity-lifecycle/internal/auditing/auditingtest"
)

// sameUID refuses a patch that names the UID of another Namespace, as the API server does. The fake client would write that UID.
func sameUID(ctx context.Context, c client.Reader, obj client.Object, p client.Patch) error {
	b, err := p.Data(obj)
	if err != nil {
		return err
	}
	var named struct {
		Metadata struct {
			UID types.UID `json:"uid"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(b, &named); err != nil {
		return err
	}
	cur := &corev1.Namespace{}
	if err := c.Get(ctx, client.ObjectKeyFromObject(obj), cur); err != nil {
		return err
	}
	if u := named.Metadata.UID; u != "" && u != cur.UID {
		return apierrors.NewInvalid(corev1.SchemeGroupVersion.WithKind("Namespace").GroupKind(), obj.GetName(),
			field.ErrorList{field.Invalid(field.NewPath("metadata", "uid"), u, "field is immutable")})
	}
	return nil
}

// What was found out about one namespace is never written to the next one of its name.
func TestAMarkIsNotWrittenToTheNextNamespaceOfTheName(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		first, second bool // marked
		silent        bool // no error: there is nothing left to do for the one that is gone
		write         func(*endFx, *userlifecyclev1alpha1.UserLifecycle, []corev1.Namespace) error
	}{
		"set": {false, false, false, func(x *endFx, cr *userlifecyclev1alpha1.UserLifecycle, nss []corev1.Namespace) error {
			n, err := x.e.setMarks(ctx, cr, nss)
			if n != 0 {
				t.Errorf("%d marks reported as set", n)
			}
			return err
		}},
		"remove": {true, true, false, func(x *endFx, cr *userlifecyclev1alpha1.UserLifecycle, nss []corev1.Namespace) error {
			return x.e.removeMarks(ctx, cr, nss)
		}},
		"retrigger": {true, true, true, func(x *endFx, _ *userlifecyclev1alpha1.UserLifecycle, nss []corev1.Namespace) error {
			return x.e.retrigger(ctx, nss)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			x := newEndFx(t, fullEnd())
			mark := func(ns *corev1.Namespace, on bool) *corev1.Namespace {
				if on {
					ns.Labels[markLabel] = markValue
				}
				return ns
			}
			first := mark(x.ns(t, "owned"), tc.first)
			if err := x.e.kube.Update(ctx, first); err != nil {
				t.Fatal(err)
			}
			second := &corev1.Namespace{}
			x.beforeNSWrite = func() {
				if err := x.e.kube.Delete(ctx, first.DeepCopy()); err != nil {
					t.Fatal(err)
				}
				next := mark(tenantNS("owned", "somebody-new"), tc.second)
				next.UID = "second"
				if err := x.e.kube.Create(ctx, next); err != nil {
					t.Fatal(err)
				}
				second = x.ns(t, "owned")
			}
			cr, err := x.get(t)
			if err != nil {
				t.Fatal(err)
			}
			err = tc.write(x, cr, []corev1.Namespace{*first})
			if tc.silent && err != nil || !tc.silent && !otherNamespace(err) {
				t.Errorf("want the refusal for another namespace (or no error: %v), got %v", tc.silent, err)
			}
			if got := x.ns(t, "owned"); second.UID != "second" || !equality.Semantic.DeepEqual(got, second) {
				t.Fatalf("the next namespace of the name was written to: %v", got.ObjectMeta)
			}
		})
	}
}

// The namespace of a deactivated person is deleted and made again under its name while it is being marked: the pass ends without an
// error and does not say done, and the next one marks the new namespace, so that the person's access does not come back there.
func TestTheNextPassMarksTheNamespaceThatWasMadeAgain(t *testing.T) {
	ctx := context.Background()
	x := newEndFx(t, fullEnd())
	x.makeBinding(t, "owned")
	x.beforeNSWrite = func() {
		if err := x.e.kube.Delete(ctx, x.ns(t, "owned")); err != nil {
			t.Fatal(err)
		}
		next := tenantNS("owned", at.Affected)
		next.UID = "second"
		if err := x.e.kube.Create(ctx, next); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := x.r.Reconcile(ctx, reconcile.Request{NamespacedName: x.key}); err != nil {
		t.Errorf("the pass fails: %v", err)
	}
	cr, _ := x.get(t)
	if c := cr.GetCondition(commonv1.TypeSynced); c.Status != "True" {
		t.Errorf("the pass is reported as failed: %s %s", c.Reason, c.Message)
	}
	x.wantCond(t, "False", "MarkMissing")
	if m := cr.GetCondition(userlifecyclev1alpha1.TypeGrantsRemoved).Message; !strings.Contains(m, "another one since it was read") || strings.Contains(m, "refuses the mark itself") {
		t.Errorf("the message: %q", m)
	}
	if x.ns(t, "owned").UID != "second" || x.marked(t, "owned") {
		t.Fatal("SETUP: want the new namespace, not marked yet")
	}

	x.policy(t) // the policies see a namespace of the person with no mark, and give the access again
	if x.bindingsOfPerson(t) == 0 {
		t.Fatal("SETUP: no binding in the new namespace")
	}
	x.clk.Advance(time.Minute)
	x.pass(t)
	if !x.marked(t, "owned") {
		t.Fatal("the new namespace is not marked at the next pass")
	}
	x.policy(t)
	if n := x.bindingsOfPerson(t); n != 0 {
		t.Fatalf("%d bindings of the person are there", n)
	}
}

// One of the person's namespaces is another one by now: the others are told to look again all the same.
func TestRetriggerGoesOnAfterAnotherNamespace(t *testing.T) {
	ctx := context.Background()
	x := newEndFx(t, fullEnd())
	gone, there := *x.ns(t, "owned"), *x.ns(t, someoneNS)
	gone.UID = "gone"
	if err := x.e.retrigger(ctx, []corev1.Namespace{gone, there}); err != nil {
		t.Fatal(err)
	}
	if x.ns(t, "owned").Annotations[trigger] != "" || x.ns(t, someoneNS).Annotations[trigger] == "" {
		t.Error("want the second one written to, and only that")
	}
}

// A refusal by the admission policy is not taken for another namespace.
func TestOtherNamespaceIsOnlyTheUID(t *testing.T) {
	inv := func(f string) error {
		return apierrors.NewInvalid(corev1.SchemeGroupVersion.WithKind("Namespace").GroupKind(), "n", field.ErrorList{field.Invalid(field.NewPath("metadata", f), "x", "no")})
	}
	for name, tc := range map[string]struct {
		err  error
		want bool
	}{
		"uid":    {inv("uid"), true},
		"labels": {inv("labels"), false},
		"policy": {apierrors.NewForbidden(corev1.Resource("namespaces"), "n", nil), false},
		"none":   {nil, false},
	} {
		if got := otherNamespace(tc.err); got != tc.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}
