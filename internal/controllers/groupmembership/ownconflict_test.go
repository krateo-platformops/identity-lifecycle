package groupmembership

import (
	"context"
	"errors"
	"testing"

	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"
	"github.com/krateo-platformops/provider-runtime/pkg/reconciler"
	"github.com/krateo-platformops/provider-runtime/pkg/resource"
	prfake "github.com/krateo-platformops/provider-runtime/pkg/resource/fake"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/finalizer"
)

// A conflict about another object is a failure that the status says; one about the GroupMembership itself ends the pass quietly.
func TestStatusAfterAConflictOnCreateAndOnLeave(t *testing.T) {
	foreign := apierrors.NewConflict(schema.GroupResource{Resource: "resourcequotas"}, "quota", errors.New("changed"))
	for _, verb := range []string{"create", "leave"} {
		for name, c := range map[string]struct {
			answer func(cr string) error
			said   bool
		}{
			"about another object": {func(string) error { return foreign }, true},
			"about the object itself": {func(cr string) error {
				return apierrors.NewConflict(groupmembershipv1alpha1.GroupMembershipGroupVersionResource.GroupResource(), cr, errors.New("changed"))
			}, false},
		} {
			t.Run(verb+" "+name, func(t *testing.T) {
				h := newHarness(t, nil)
				answered := 0
				answer := func(obj client.Object) error {
					if _, ok := obj.(*unstructured.Unstructured); !ok {
						return nil
					}
					answered++
					return c.answer(h.key.Name)
				}
				funcs := interceptor.Funcs{}
				if verb == "create" {
					funcs.Create = func(ctx context.Context, cl client.WithWatch, obj client.Object, o ...client.CreateOption) error {
						if err := answer(obj); err != nil {
							return err
						}
						return cl.Create(ctx, obj, o...)
					}
				} else {
					h.reconcile()
					h.kogReports(map[string]any{"member": true, "userId": "u-1"})
					h.reconcile()
					funcs.Delete = func(ctx context.Context, cl client.WithWatch, obj client.Object, o ...client.DeleteOption) error {
						if err := answer(obj); err != nil {
							return err
						}
						return cl.Delete(ctx, obj, o...)
					}
					if err := h.kube.Delete(context.Background(), h.get()); err != nil {
						t.Fatal(err)
					}
				}
				kube := interceptor.NewClient(h.kube.(client.WithWatch), funcs)
				r := reconciler.NewReconciler(&prfake.Manager{Client: kube, Scheme: testScheme(t)},
					resource.ManagedKind(groupmembershipv1alpha1.GroupMembershipGroupVersionKind),
					reconciler.WithExternalConnecter(&connector{kube: kube, nsReader: kube, opts: testOpts(), log: logging.NewNopLogger(), rec: plumbingevent.NewNopRecorder()}),
					finalizer.Option(kube), reconciler.WithLogger(logging.NewNopLogger()))
				_, _ = r.Reconcile(context.Background(), reconcile.Request{NamespacedName: h.key})
				if answered == 0 {
					t.Fatalf("no %s was sent", verb)
				}
				synced := h.get().GetCondition(commonv1.TypeSynced)
				if said := synced.Status == metav1.ConditionFalse; said != c.said {
					t.Errorf("Synced %+v, want a failure said: %v", synced, c.said)
				}
			})
		}
	}
}
