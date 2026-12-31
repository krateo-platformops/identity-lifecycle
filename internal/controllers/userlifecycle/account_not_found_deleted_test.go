package userlifecycle

import (
	"context"
	"slices"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/authn"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
)

// Deleting a UserLifecycle that found no account sends nothing to the identity provider and touches neither the grants of the
// account that has the username now nor a mark that the deactivation has set.
func TestDeletingADeactivationWithoutAnAccountChangesNothingElse(t *testing.T) {
	names := &fakeNames{answers: map[string]authn.Verdict{onPlatform: {Available: true}}}
	clk := &testClock{t: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)}
	// A person whose removal is complete: only then is a mark set where there is no account.
	f := namesFixture(t, idp.Account{Issuer: testIssuer}, names, func(cr *userlifecyclev1alpha1.UserLifecycle) {
		over := metav1.NewTime(clk.Now().Add(-2 * time.Hour))
		cr.Spec.Username = onPlatform
		cr.Status.DeactivatedAt, cr.Status.AccountDisabledSeenAt, cr.Status.SessionsLoggedOutAt, cr.Status.DeprovisionedAt = &over, &over, &over, &over
	})
	f.e.ul, f.e.deletions, f.e.back, f.e.now = fullEnd(), &deletionClock{}, &passCounter{}, clk.Now
	addNamespace(t, f, "ns-carries", onPlatform)
	f.passes(t, 3)
	marked := markedNamespaces(t, f)
	if cr, _ := f.get(t); cr.Status.AccountNotFound == nil || !slices.Equal(marked, []string{"ns-carries"}) {
		t.Fatalf("the starting point: note %+v, marked %v", cr.Status.AccountNotFound, marked)
	}
	gw := appear(t, f)
	f.passes(t, 2)
	asked := len(names.asked)

	cr, _ := f.get(t)
	if err := f.e.kube.Delete(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	f.passes(t, 3)
	if _, err := f.get(t); !apierrors.IsNotFound(err) {
		t.Fatalf("it is still there: %v", err)
	}
	if gw.writes != 0 || gw.disabled || !f.has(t, onPlatform) || len(names.asked) != asked {
		t.Fatalf("%d writes, disabled %v, grant there %v, %d more questions to authn", gw.writes, gw.disabled, f.has(t, onPlatform), len(names.asked)-asked)
	}
	if got := markedNamespaces(t, f); !slices.Equal(got, marked) {
		t.Fatalf("marked %v, before %v", got, marked)
	}
}
