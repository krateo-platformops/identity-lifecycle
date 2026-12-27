package accessrequest

import (
	"context"
	"errors"
	"testing"
	"time"

	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm/hubspot"
)

// A conflict about another object is a failure that the status says; one about the AccessRequest itself ends the pass quietly.
func TestStatusAfterAConflictOnUpdateAndOnDeletion(t *testing.T) {
	requests := accessrequestv1alpha1.AccessRequestGroupVersionResource.GroupResource()
	conflict := func(r schema.GroupResource, name string) error {
		return apierrors.NewConflict(r, name, errors.New("changed"))
	}
	for name, c := range map[string]struct {
		deletion bool
		answer   error
		said     bool
	}{
		"update, a ConfigMap":          {false, conflict(schema.GroupResource{Resource: "configmaps"}, ledgerName), true},
		"update, the request itself":   {false, conflict(requests, testName), false},
		"deletion, another request":    {true, conflict(requests, "another"), true},
		"deletion, the request itself": {true, conflict(requests, "old"), false},
	} {
		t.Run(name, func(t *testing.T) {
			var h *harness
			answered := 0
			if c.deletion {
				copied := time.Now().Add(-time.Hour)
				gw := &eraseGateway{fakeGateway: &fakeGateway{contact: &hubspot.Contact{ID: "42", CreatedAt: copied.Add(time.Second)}}}
				h, _ = delHarness(t, delSeed(accessrequestv1alpha1.DecisionRejected, copied, nil), gw, eraseCfg(hubspot.RemovalErase, hubspot.RemovalArchive), true)
				h.c.kube = interceptor.NewClient(h.kube.(client.WithWatch), interceptor.Funcs{
					SubResourcePatch: func(context.Context, client.Client, string, client.Object, client.Patch, ...client.SubResourcePatchOption) error {
						answered++
						return c.answer
					}})
				h.deleteByHand()
			} else {
				h = approvedWithLedger(t, cm(ledgerName, map[string]string{"ada": expiry}))
				h.choose(accessrequestv1alpha1.PriorTrialNewTrial)
				h.onPatch = func(context.Context, client.WithWatch, client.Object) error {
					answered++
					return c.answer
				}
			}
			_, _ = h.reconcileErr()
			if answered == 0 {
				t.Fatal("no write was sent")
			}
			cr := &accessrequestv1alpha1.AccessRequest{ObjectMeta: metav1.ObjectMeta{}}
			if err := h.kube.Get(context.Background(), h.key, cr); err != nil {
				t.Fatal(err)
			}
			synced := cr.GetCondition(commonv1.TypeSynced)
			if said := synced.Status == metav1.ConditionFalse; said != c.said {
				t.Errorf("Synced %+v, want a failure said: %v", synced, c.said)
			}
		})
	}
}
