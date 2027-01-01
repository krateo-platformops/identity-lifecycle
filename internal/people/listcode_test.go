package people

import (
	"context"
	"net/http"
	"testing"
	"time"

	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/people/record"
)

// deactivatedUntil is an end of access whose status is of this generation: how far the rights are, and until when open sessions can last.
func deactivatedUntil(ends time.Duration, removed metav1.ConditionStatus, reason commonv1.ConditionReason) *userlifecyclev1alpha1.UserLifecycle {
	o := finished("jo.example")
	at := metav1.NewTime(time.Now().Add(ends))
	o.Status.AccessEndsBy = &at
	o.Status.Conditions[0].Status, o.Status.Conditions[0].Reason = removed, reason
	o.Status.Conditions[0].LastTransitionTime = metav1.NewTime(time.Now().Add(-time.Minute))
	return o
}

// Two people whose access is ending until the same time are told apart in the list by the code, and it is the one that the
// reading of one person has.
func TestTheListHasTheCodeOfTheChange(t *testing.T) {
	for name, c := range map[string]struct {
		object      *userlifecyclev1alpha1.UserLifecycle
		state, code string
		timed       bool
	}{
		"rights are being removed": {deactivatedUntil(time.Hour, metav1.ConditionFalse, userlifecyclev1alpha1.ReasonWorking), record.StateEnding, record.CodeWorking, true},
		"sessions run out":         {deactivatedUntil(time.Hour, metav1.ConditionTrue, "NothingLeft"), record.StateEnding, record.CodeSessionsRunningOut, true},
		"a person has to act":      {deactivatedUntil(time.Hour, metav1.ConditionFalse, "SharedBindings"), record.StateNeedsAPerson, "SharedBindings", true},
		"ended":                    {deactivatedUntil(-time.Minute, metav1.ConditionTrue, "NothingLeft"), record.StateEnded, "", false},
		"no record":                {nil, record.StateBlockedElsewhere, "", false},
	} {
		t.Run(name, func(t *testing.T) {
			a := newApp(t)
			a.p.Accounts[2].Enabled = false
			queries := []string{""}
			if c.object != nil {
				if err := a.client.Create(context.Background(), c.object); err != nil {
					t.Fatal(err)
				}
				queries = append(queries, "?state=deactivated")
			}
			_, one := a.call("ada", http.MethodGet, "/j1", "")
			change, _ := one["change"].(map[string]any)
			if got, _ := change["code"].(string); one["state"] != c.state || got != c.code {
				t.Fatalf("one person: %v %v", one["state"], one["change"])
			}
			if c.state == record.StateEnded && one["stateText"] != "Deactivated; the time for open sessions has passed" {
				t.Errorf("stateText %q", one["stateText"])
			}
			for _, query := range queries {
				_, body := a.call("ada", http.MethodGet, query, "")
				r := rows(body)["jo.example"]
				code, has := r["code"]
				if r["state"] != c.state || has != (c.code != "") || (has && code != c.code) || (r["endsAtLatest"] != nil) != c.timed || (r["needsPerson"] != nil) != has {
					t.Errorf("list %q: %v", query, r)
				}
			}
		})
	}
}
