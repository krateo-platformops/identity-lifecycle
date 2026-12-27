package userlifecycle

import (
	"context"
	"errors"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
)

type activeGateway struct {
	*scriptGateway
	disabled, found bool
	err             error
	reads, enables  int
}

func (g *activeGateway) AccountState(context.Context, string, bool) (idp.State, error) {
	g.reads++
	return idp.State{Disabled: g.disabled}, g.err
}
func (g *activeGateway) Account(context.Context, string) (idp.Account, error) {
	return idp.Account{Found: g.found, ID: "id-1"}, g.err
}
func (g *activeGateway) Enable(context.Context, string) (idp.Write, error) {
	g.enables++
	return idp.Write{}, nil
}

// A UserLifecycle that is Active from its start enables nothing and says what it finds.
func TestNewActiveSaysTheAccountIsNotEnabled(t *testing.T) {
	for name, c := range map[string]struct {
		gw     activeGateway
		status metav1.ConditionStatus
		reason string
	}{
		"enabled":    {activeGateway{found: true}, "", ""},
		"disabled":   {activeGateway{found: true, disabled: true}, metav1.ConditionFalse, "AccountDisabled"},
		"no account": {activeGateway{disabled: true}, metav1.ConditionFalse, "UserNotFound"},
		"not read":   {activeGateway{err: errors.New("503")}, metav1.ConditionUnknown, "AccountNotRead"},
	} {
		t.Run(name, func(t *testing.T) {
			gw := c.gw
			gw.scriptGateway = sent()
			cr := deactivated()
			cr.Spec.State, cr.Spec.IdentityResources = userlifecyclev1alpha1.StateActive, nil
			f := newReconcileFixture(t, &gw, nil, cr)
			f.passes(t, 4)
			got, err := f.get(t)
			if err != nil {
				t.Fatal(err)
			}
			cond := got.GetCondition(userlifecyclev1alpha1.TypeAccountEnabled)
			if c.reason == "" {
				if cond.Reason != "" || gw.reads > 2 {
					t.Fatalf("condition %+v after %d reads", cond, gw.reads)
				}
			} else if cond.Status != c.status || string(cond.Reason) != c.reason {
				t.Fatalf("condition %s/%s, want %s/%s", cond.Status, cond.Reason, c.status, c.reason)
			}
			if gw.enables != 0 {
				t.Fatalf("%d enables", gw.enables)
			}
			// Enabled by somebody: the condition goes.
			gw.disabled, gw.found, gw.err = false, true, nil
			f.passes(t, 2)
			got, _ = f.get(t)
			if left := got.GetCondition(userlifecyclev1alpha1.TypeAccountEnabled); left.Reason != "" {
				t.Fatalf("still %+v", left)
			}
		})
	}
}
