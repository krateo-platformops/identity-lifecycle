package actionable

import (
	"errors"
	"fmt"
	"testing"

	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	"github.com/krateo-platformops/provider-runtime/pkg/reconciler"
)

func TestReadySaysWhatToActOnAndKeepsTheError(t *testing.T) {
	base := errors.New("short")
	err := fmt.Errorf("around: %w", With(base, "the thing by name"))
	cr := &groupmembershipv1alpha1.GroupMembership{}
	got := Ready(cr, err)
	c := cr.GetCondition(commonv1.TypeReady)
	if c.Reason != commonv1.ReasonNotObserved || c.Message != "the thing by name" || !reconciler.IsReadyAssessed(got) {
		t.Fatalf("%s %q, assessed %v", c.Reason, c.Message, reconciler.IsReadyAssessed(got))
	}
	if got.Error() != "around: short" || !errors.Is(got, base) {
		t.Fatalf("the error must stay what it was: %v", got)
	}
	plain := &groupmembershipv1alpha1.GroupMembership{}
	if Ready(plain, base) != base || plain.GetCondition(commonv1.TypeReady).Reason != "" {
		t.Fatal("an error without words for a person is left to the runtime")
	}
}
