package accessrequest

import (
	"context"
	"errors"
	"strings"
	"testing"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp/idptest"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/option"
	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	ledgerNS   = "krateo-system"
	ledgerName = "trial-ledger"
	plansName  = "tenant-plans"
	expiry     = "2026-12-01T10:00:00Z"
)

func withPriorTrial(o *option.AccessRequestOptions) {
	o.HubSpot = nil
	o.PriorTrial = &option.PriorTrialOptions{Namespace: ledgerNS, LedgerName: ledgerName, PlansName: plansName}
}

func cm(name string, data map[string]string) *corev1.ConfigMap {
	return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: ledgerNS, Name: name}, Data: data}
}

func (h *harness) cmData(name string) (map[string]string, bool) {
	h.t.Helper()
	c := &corev1.ConfigMap{}
	if err := h.kube.Get(context.Background(), client.ObjectKey{Namespace: ledgerNS, Name: name}, c); err != nil {
		return nil, false
	}
	return c.Data, true
}

// choose sets spec.priorTrialChoice as an administrator would.
func (h *harness) choose(choice string) {
	h.t.Helper()
	cr := h.get()
	cr.Spec.PriorTrialChoice = choice
	if err := h.kube.Update(context.Background(), cr); err != nil {
		h.t.Fatal(err)
	}
}

func approvedWithLedger(t *testing.T, objs ...client.Object) *harness {
	t.Helper()
	h := newHarness(t, nil, objs, withPriorTrial)
	h.reconcile()
	h.decide(accessrequestv1alpha1.DecisionApproved, true)
	return h
}

func TestPriorTrialShownWhilePending(t *testing.T) {
	h := newHarness(t, nil, []client.Object{cm(ledgerName, map[string]string{"ada": "2026-12-01T12:00:00+02:00", "bob": expiry})}, withPriorTrial)
	h.reconcile()
	pt := h.get().Status.PriorTrial
	if pt == nil || pt.ExpiredAt != expiry || pt.Resolution != "" {
		t.Fatalf("want expiredAt %s (normalised to UTC), got %+v", expiry, pt)
	}
	if n := h.keycloakWrites() + h.fk.Calls(idptest.CallLookupUser); n != 0 {
		t.Fatalf("pending touched Keycloak %d times", n)
	}
}

func TestNoPriorTrialIsAbsent(t *testing.T) {
	for name, objs := range map[string][]client.Object{
		"ledger without the user": {cm(ledgerName, map[string]string{"bob": expiry})},
		"ledger missing":          nil,
		"ledger without data":     {cm(ledgerName, nil)},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, nil, objs, withPriorTrial)
			h.reconcile()
			if pt := h.get().Status.PriorTrial; pt != nil {
				t.Fatalf("want no status.priorTrial, got %+v", pt)
			}
		})
	}
}

func TestPriorTrialOffReadsNothing(t *testing.T) {
	h := newHarness(t, nil, []client.Object{cm(ledgerName, map[string]string{"ada": expiry})}, func(o *option.AccessRequestOptions) { o.HubSpot = nil })
	h.reconcile()
	h.decide(accessrequestv1alpha1.DecisionApproved, true)
	h.reconcile()
	cr := h.get()
	if cr.Status.PriorTrial != nil || cr.Status.KeycloakUserID == "" {
		t.Fatalf("with the check off the approval behaves as before: %+v user=%q", cr.Status.PriorTrial, cr.Status.KeycloakUserID)
	}
	if d, _ := h.cmData(ledgerName); d["ada"] != expiry {
		t.Fatal("the ledger must be untouched")
	}
}

func TestApprovalWithoutChoiceWaits(t *testing.T) {
	h := approvedWithLedger(t, cm(ledgerName, map[string]string{"ada": expiry}), cm(plansName, map[string]string{"tenant-bob": "pro"}))
	for i := 0; i < 3; i++ {
		h.reconcile()
	}
	cr := h.get()
	if c := cr.GetCondition(commonv1.TypeReady); c.Status != metav1.ConditionFalse || c.Reason != accessrequestv1alpha1.ReasonPriorTrialChoiceRequired {
		t.Fatalf("want Ready False PriorTrialChoiceRequired, got %s %s", c.Status, c.Reason)
	}
	if cr.Status.Phase != accessrequestv1alpha1.PhaseAwaitingPriorTrialChoice {
		t.Fatalf("want phase AwaitingPriorTrialChoice, got %q", cr.Status.Phase)
	}
	if c := cr.GetCondition(commonv1.TypeReady); !strings.Contains(c.Message, "2026-12-01T10:00:00Z") {
		t.Fatalf("the message must name the expiry: %q", c.Message)
	}
	if cr.Status.KeycloakUserID != "" || h.keycloakWrites() != 0 {
		t.Fatal("nothing may be created while the choice is missing")
	}
	if cr.Status.PriorTrial == nil || cr.Status.PriorTrial.ExpiredAt != expiry {
		t.Fatalf("status.priorTrial.expiredAt: %+v", cr.Status.PriorTrial)
	}
	if d, _ := h.cmData(ledgerName); d["ada"] != expiry {
		t.Fatal("the ledger must be untouched")
	}

	// The choice arrives later: the same request proceeds.
	h.choose(accessrequestv1alpha1.PriorTrialNewTrial)
	h.reconcile()
	if cr = h.get(); cr.Status.KeycloakUserID == "" || cr.Status.PriorTrial.Resolution != accessrequestv1alpha1.PriorTrialNewTrial {
		t.Fatalf("want the user created after the choice, got %q %+v", cr.Status.KeycloakUserID, cr.Status.PriorTrial)
	}
}

func TestNewTrialRemovesOnlyTheLedgerKey(t *testing.T) {
	h := approvedWithLedger(t, cm(ledgerName, map[string]string{"ada": expiry, "bob": "2026-11-01T00:00:00Z"}), cm(plansName, map[string]string{"tenant-bob": "pro"}))
	h.choose(accessrequestv1alpha1.PriorTrialNewTrial)
	h.reconcile()

	cr := h.get()
	pt := cr.Status.PriorTrial
	if pt == nil || pt.Resolution != accessrequestv1alpha1.PriorTrialNewTrial || pt.ResolvedAt == nil || pt.ExpiredAt != expiry {
		t.Fatalf("status.priorTrial: %+v", pt)
	}
	if led, _ := h.cmData(ledgerName); len(led) != 1 || led["bob"] != "2026-11-01T00:00:00Z" {
		t.Fatalf("only ada's key goes: %v", led)
	}
	if plans, _ := h.cmData(plansName); len(plans) != 1 || plans["tenant-bob"] != "pro" {
		t.Fatalf("tenant-plans must be untouched: %v", plans)
	}
	if cr.Status.KeycloakUserID == "" || cr.Status.Phase != accessrequestv1alpha1.PhaseEmailQueued {
		t.Fatalf("the user is created after the resolution: %q %q", cr.Status.KeycloakUserID, cr.Status.Phase)
	}
}

func TestStandardSetsThePlanThenRemovesTheLedgerKey(t *testing.T) {
	for name, plans := range map[string]*corev1.ConfigMap{
		"existing data": cm(plansName, map[string]string{"tenant-bob": "pro"}),
		"no data":       cm(plansName, nil),
		"admin entry":   cm(plansName, map[string]string{"tenant-ada": "pro", "tenant-bob": "pro"}),
	} {
		t.Run(name, func(t *testing.T) {
			h := approvedWithLedger(t, cm(ledgerName, map[string]string{"ada": expiry}), plans)
			h.choose(accessrequestv1alpha1.PriorTrialStandard)
			h.reconcile()

			cr := h.get()
			if pt := cr.Status.PriorTrial; pt == nil || pt.Resolution != accessrequestv1alpha1.PriorTrialStandard {
				t.Fatalf("status.priorTrial: %+v", pt)
			}
			got, _ := h.cmData(plansName)
			if got["tenant-ada"] != "standard" || got["tenant-bob"] != plans.Data["tenant-bob"] {
				t.Fatalf("tenant-plans: %v", got)
			}
			if led, _ := h.cmData(ledgerName); len(led) != 0 {
				t.Fatalf("ledger key still there: %v", led)
			}
			if cr.Status.KeycloakUserID == "" {
				t.Fatal("the user must be created")
			}
		})
	}
}

func TestChoiceIsIgnoredWithoutAPriorTrial(t *testing.T) {
	h := approvedWithLedger(t, cm(ledgerName, map[string]string{"bob": expiry}), cm(plansName, map[string]string{}))
	h.choose(accessrequestv1alpha1.PriorTrialStandard)
	h.reconcile()
	cr := h.get()
	if pt := cr.Status.PriorTrial; pt == nil || pt.IgnoredChoice != accessrequestv1alpha1.PriorTrialStandard || pt.Resolution != "" || pt.ExpiredAt != "" {
		t.Fatalf("want ignoredChoice only, got %+v", pt)
	}
	if plans, _ := h.cmData(plansName); len(plans) != 0 {
		t.Fatalf("an ignored choice writes nothing: %v", plans)
	}
	if led, _ := h.cmData(ledgerName); led["bob"] != expiry {
		t.Fatal("another user's ledger key must stay")
	}
	if cr.Status.KeycloakUserID == "" {
		t.Fatal("the approval proceeds exactly as without the feature")
	}
}

func TestMissingConfigMaps(t *testing.T) {
	t.Run("no ledger: the approval is not blocked", func(t *testing.T) {
		h := approvedWithLedger(t)
		h.reconcile()
		if h.get().Status.KeycloakUserID == "" {
			t.Fatal("a missing ledger means no prior trial")
		}
	})
	t.Run("standard without tenant-plans: waits, nothing written, nothing created", func(t *testing.T) {
		h := approvedWithLedger(t, cm(ledgerName, map[string]string{"ada": expiry}))
		h.choose(accessrequestv1alpha1.PriorTrialStandard)
		h.reconcile()
		cr := h.get()
		if c := cr.GetCondition(commonv1.TypeReady); c.Reason != accessrequestv1alpha1.ReasonTenantPlansNotFound {
			t.Fatalf("want TenantPlansNotFound, got %s", c.Reason)
		}
		if _, ok := h.cmData(plansName); ok {
			t.Fatal("tenant-plans must never be created")
		}
		if led, _ := h.cmData(ledgerName); led["ada"] != expiry {
			t.Fatal("the ledger key must stay: no half resolution")
		}
		if cr.Status.KeycloakUserID != "" {
			t.Fatal("nothing may be created")
		}
		// The ConfigMap appears: the next pass proceeds.
		if err := h.kube.Create(context.Background(), cm(plansName, map[string]string{})); err != nil {
			t.Fatal(err)
		}
		h.reconcile()
		if h.get().Status.PriorTrial.Resolution != accessrequestv1alpha1.PriorTrialStandard {
			t.Fatalf("want resolved once tenant-plans exists")
		}
	})
	t.Run("newTrial does not need tenant-plans", func(t *testing.T) {
		h := approvedWithLedger(t, cm(ledgerName, map[string]string{"ada": expiry}))
		h.choose(accessrequestv1alpha1.PriorTrialNewTrial)
		h.reconcile()
		if h.get().Status.PriorTrial.Resolution != accessrequestv1alpha1.PriorTrialNewTrial {
			t.Fatal("want resolved")
		}
	})
}

func TestConcurrentEditIsNeverClobbered(t *testing.T) {
	t.Run("ledger value changes between read and patch", func(t *testing.T) {
		h := approvedWithLedger(t, cm(ledgerName, map[string]string{"ada": expiry, "bob": "x"}))
		h.choose(accessrequestv1alpha1.PriorTrialNewTrial)
		const newer = "2026-12-05T00:00:00Z"
		once := true
		h.onPatch = func(ctx context.Context, c client.WithWatch, obj client.Object) error {
			if once && obj.GetName() == ledgerName {
				once = false
				cur := &corev1.ConfigMap{}
				_ = c.Get(ctx, client.ObjectKeyFromObject(obj), cur)
				cur.Data["ada"] = newer
				return c.Update(ctx, cur)
			}
			return nil
		}
		if _, err := h.reconcileErr(); err == nil {
			t.Fatal("a lost test op must fail the pass, not clobber")
		}
		if led, _ := h.cmData(ledgerName); led["ada"] != newer || led["bob"] != "x" {
			t.Fatalf("the concurrent edit must survive: %v", led)
		}
		cr := h.get()
		if cr.Status.KeycloakUserID != "" || (cr.Status.PriorTrial != nil && cr.Status.PriorTrial.Resolution != "") {
			t.Fatal("nothing created or resolved after a lost race")
		}
		if c := cr.GetCondition(commonv1.TypeReady); c.Reason != accessrequestv1alpha1.ReasonPriorTrialResolveFailed {
			t.Fatalf("want PriorTrialResolveFailed, got %s", c.Reason)
		}
		// The next pass re-reads and resolves.
		h.reconcile()
		if h.get().Status.PriorTrial.Resolution != accessrequestv1alpha1.PriorTrialNewTrial {
			t.Fatal("the retry resolves")
		}
		if led, _ := h.cmData(ledgerName); len(led) != 1 {
			t.Fatalf("only ada's key goes: %v", led)
		}
	})
	t.Run("tenant-plans entry changes between read and patch", func(t *testing.T) {
		h := approvedWithLedger(t, cm(ledgerName, map[string]string{"ada": expiry}), cm(plansName, map[string]string{"tenant-ada": "pro"}))
		h.choose(accessrequestv1alpha1.PriorTrialStandard)
		once := true
		h.onPatch = func(ctx context.Context, c client.WithWatch, obj client.Object) error {
			if once && obj.GetName() == plansName {
				once = false
				cur := &corev1.ConfigMap{}
				_ = c.Get(ctx, client.ObjectKeyFromObject(obj), cur)
				cur.Data["tenant-ada"] = "enterprise"
				return c.Update(ctx, cur)
			}
			return nil
		}
		if _, err := h.reconcileErr(); err == nil {
			t.Fatal("want the pass to fail")
		}
		if plans, _ := h.cmData(plansName); plans["tenant-ada"] != "enterprise" {
			t.Fatalf("the concurrent edit must survive: %v", plans)
		}
		if led, _ := h.cmData(ledgerName); led["ada"] != expiry {
			t.Fatal("the ledger key stays until the plan is set")
		}
	})
	t.Run("key added to tenant-plans between read and patch (resourceVersion test)", func(t *testing.T) {
		h := approvedWithLedger(t, cm(ledgerName, map[string]string{"ada": expiry}), cm(plansName, map[string]string{"tenant-bob": "pro"}))
		h.choose(accessrequestv1alpha1.PriorTrialStandard)
		once := true
		h.onPatch = func(ctx context.Context, c client.WithWatch, obj client.Object) error {
			if once && obj.GetName() == plansName {
				once = false
				cur := &corev1.ConfigMap{}
				_ = c.Get(ctx, client.ObjectKeyFromObject(obj), cur)
				cur.Data["tenant-carol"] = "pro"
				return c.Update(ctx, cur)
			}
			return nil
		}
		if _, err := h.reconcileErr(); err == nil {
			t.Fatal("want the pass to fail")
		}
		if plans, _ := h.cmData(plansName); plans["tenant-carol"] != "pro" || plans["tenant-ada"] != "" {
			t.Fatalf("no clobber: %v", plans)
		}
		h.reconcile()
		if plans, _ := h.cmData(plansName); plans["tenant-ada"] != "standard" || plans["tenant-carol"] != "pro" {
			t.Fatalf("the retry adds only its key: %v", plans)
		}
	})
}

func TestResolutionIsIdempotent(t *testing.T) {
	h := approvedWithLedger(t, cm(ledgerName, map[string]string{"ada": expiry}), cm(plansName, map[string]string{}))
	h.choose(accessrequestv1alpha1.PriorTrialStandard)
	patches := 0
	h.onPatch = func(context.Context, client.WithWatch, client.Object) error { patches++; return nil }
	h.reconcile()
	first := patches
	if first != 2 {
		t.Fatalf("want 2 patches (plan, ledger), got %d", first)
	}
	cr := h.get()
	at := cr.Status.PriorTrial.ResolvedAt
	for i := 0; i < 3; i++ {
		h.reconcile()
	}
	if patches != first {
		t.Fatalf("a re-reconcile patched again: %d", patches)
	}
	if got := h.get().Status.PriorTrial; got.ResolvedAt == nil || !got.ResolvedAt.Equal(at) || got.Resolution != "standard" {
		t.Fatalf("resolution must stick: %+v", got)
	}
	if h.fk.Calls(idptest.CallCreateUser) > 1 {
		t.Fatal("one user only")
	}
}

func TestResolutionResumesAfterAPartialPass(t *testing.T) {
	// The plan was set, the ledger removal failed: the next pass redoes both safely.
	h := approvedWithLedger(t, cm(ledgerName, map[string]string{"ada": expiry}), cm(plansName, map[string]string{}))
	h.choose(accessrequestv1alpha1.PriorTrialStandard)
	h.onPatch = func(_ context.Context, _ client.WithWatch, obj client.Object) error {
		if obj.GetName() == ledgerName {
			return errors.New("injected: ledger patch failed")
		}
		return nil
	}
	if _, err := h.reconcileErr(); err == nil {
		t.Fatal("want the pass to fail")
	}
	if plans, _ := h.cmData(plansName); plans["tenant-ada"] != "standard" {
		t.Fatalf("plan written first: %v", plans)
	}
	h.onPatch = nil
	h.reconcile()
	if h.get().Status.PriorTrial.Resolution != "standard" {
		t.Fatal("resumed")
	}
	if led, _ := h.cmData(ledgerName); len(led) != 0 {
		t.Fatalf("ledger key removed: %v", led)
	}
}
