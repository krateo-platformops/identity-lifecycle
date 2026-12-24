package userlifecycle

import (
	"testing"
	"time"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
)

// While a membership is undecided that is the first thing the verdict says, also when grants came back at the same time; once it is
// decided the verdict is the one the grants that came back give.
func TestUndecidedMembershipIsSaidBeforeGrantsThatCameBack(t *testing.T) {
	st := endState{
		names:    personNames{ok: true, search: []string{"alice"}},
		username: "alice",
		came:     []grantRef{{kind: "RoleBinding", namespace: "owned", name: "generated", created: time.Unix(1, 0)}},
		look:     DefaultSecondLook,
	}
	st.undecided = []string{"t/other-old (observed earlier)"}
	if v := decide(st); v.reason != userlifecyclev1alpha1.ReasonMembershipUndecided {
		t.Fatalf("undecided and came back: %s (%s), want %s", v.reason, v.message, userlifecyclev1alpha1.ReasonMembershipUndecided)
	}
	st.undecided = nil
	if v := decide(st); v.reason != userlifecyclev1alpha1.ReasonLimited {
		t.Fatalf("decided, grants came back: %s (%s), want %s", v.reason, v.message, userlifecyclev1alpha1.ReasonLimited)
	}
}
