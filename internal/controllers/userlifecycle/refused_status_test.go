package userlifecycle

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	"k8s.io/apimachinery/pkg/types"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	at "github.com/krateo-platformops/identity-lifecycle/internal/auditing/auditingtest"
)

// A deletion that is refused again does not change the status: no write before the try, and the same condition at every pass.

// refusedFx is a person whose binding "generated" in "owned" is refused at every try, after the passes that mark, try and note the refusal.
func refusedFx(t *testing.T) *endFx {
	t.Helper()
	x := newEndFx(t, fullEnd())
	x.refuse = map[string]bool{"generated": true}
	x.makeBinding(t, "owned")
	x.passes(t, 2)
	if !x.e.back.wasRefused(x.uid(t), "binding-uid-1") {
		t.Fatal("SETUP: the refusal is not noted")
	}
	return x
}

func (x *endFx) uid(t *testing.T) types.UID {
	t.Helper()
	cr, err := x.get(t)
	if err != nil {
		t.Fatal(err)
	}
	return cr.UID
}

func (x *endFx) statusJSON(t *testing.T) string {
	t.Helper()
	cr, err := x.get(t)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(cr.Status)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func (x *endFx) index(prefix string) int {
	return slices.IndexFunc(x.calls, func(c string) bool { return strings.HasPrefix(c, prefix) })
}

func TestARefusalThatRepeatsWritesNoStatus(t *testing.T) {
	x := refusedFx(t)
	x.pass(t) // the first pass that knows the refusal
	x.calls = nil
	before := x.statusJSON(t)
	for i := 0; i < 3; i++ {
		x.pass(t)
		if got := x.statusJSON(t); got != before {
			t.Fatalf("pass %d of the same refusal changed the status:\nbefore %s\nafter  %s", i+1, before, got)
		}
	}
	if x.index("status patch") >= 0 {
		t.Fatalf("a status patch was sent before a try that only repeats a refusal: %v", x.calls)
	}
	if n := strings.Count(strings.Join(x.calls, ","), "delete generated"); n != 3 {
		t.Fatalf("the refused deletion was tried %d times in 3 passes, want 3 (it is still tried): %v", n, x.calls)
	}
	if s, _ := x.cond(t); s == "True" {
		t.Fatal("GrantsRemoved is True with a binding that is still there")
	}
	cr, _ := x.get(t)
	if msg := cr.GetCondition(userlifecyclev1alpha1.TypeGrantsRemoved).Message; strings.Contains(msg, at.Identity) || strings.Contains(msg, "refused:") {
		t.Fatalf("the message carries the server's text: %s", msg)
	}
}

func TestANewGrantNextToARefusedOneCommitsTheTimeFirst(t *testing.T) {
	x := refusedFx(t)
	fresh := userBinding("fresh", at.Affected)
	fresh.UID = "fresh-uid"
	x.bind(t, fresh, "owned")
	x.clk.Advance(time.Second)
	x.calls = nil
	x.pass(t)
	p, d := x.index("status patch"), x.index("delete")
	if p < 0 || d < 0 || p > d {
		t.Fatalf("the time is not written before the first deletion: %v", x.calls)
	}
	cr, _ := x.get(t)
	if cr.Status.LastGrantDeletedAt == nil || !cr.Status.LastGrantDeletedAt.Time.Equal(x.clk.Now()) {
		t.Fatalf("lastGrantDeletedAt = %v, want now", cr.Status.LastGrantDeletedAt)
	}
}

func TestARefusedGrantThatNowWorksCommitsTheTimeAfterIt(t *testing.T) {
	x := refusedFx(t)
	x.refuse = nil
	x.clk.Advance(time.Minute)
	x.calls = nil
	x.pass(t)
	d, p := x.index("delete generated"), x.index("status patch")
	if d < 0 || p < 0 || p < d {
		t.Fatalf("want the deletion and then the write of the time: %v", x.calls)
	}
	cr, _ := x.get(t)
	if cr.Status.LastGrantDeletedAt == nil || !cr.Status.LastGrantDeletedAt.Time.Equal(x.clk.Now()) {
		t.Fatalf("lastGrantDeletedAt = %v, want now", cr.Status.LastGrantDeletedAt)
	}
	x.wantCond(t, "False", "Working")
	x.clk.Advance(11 * time.Second)
	x.pass(t)
	x.wantCond(t, "True", "NothingLeft")
}

// The pass dies after the refused grant was deleted and before the time is written: after the restart GrantsRemoved does not become True
// before the look time, whichever reason was stored.
func TestARestartBetweenTheDeletionAndTheWriteWaitsOnceMore(t *testing.T) {
	for name, reason := range map[string]commonv1.ConditionReason{
		"working":      userlifecyclev1alpha1.ReasonWorking,
		"another kind": userlifecyclev1alpha1.ReasonMarkMissing,
	} {
		t.Run(name, func(t *testing.T) {
			x := refusedFx(t)
			x.refuse = nil
			x.failStatusPatch = true // the write of the time after the deletion fails: the process may as well have died
			x.clk.Advance(time.Hour)
			x.pass(t)
			x.failStatusPatch = false
			if x.bindingsOfPerson(t) != 0 {
				t.Fatal("SETUP: the binding was not deleted")
			}
			cr, _ := x.get(t)
			if cr.Status.LastGrantDeletedAt == nil || x.clk.Now().Sub(cr.Status.LastGrantDeletedAt.Time) < time.Hour {
				t.Fatalf("SETUP: the stored time %v is not older than the deletion", cr.Status.LastGrantDeletedAt)
			}
			c := cr.GetCondition(userlifecyclev1alpha1.TypeGrantsRemoved)
			c.Reason = reason
			cr.SetConditions(c)
			if err := x.e.kube.Status().Update(context.Background(), cr); err != nil {
				t.Fatal(err)
			}
			x.e.deletions, x.e.back = &deletionClock{}, &passCounter{} // a restart
			x.clk.Advance(time.Second)
			x.pass(t)
			if s, r := x.cond(t); s == "True" {
				t.Fatalf("GrantsRemoved is True/%s at the first pass after the restart", r)
			}
			x.clk.Advance(11 * time.Second)
			x.pass(t)
			x.wantCond(t, "True", "NothingLeft")
		})
	}
}

// A condition that was True before the restart stays True, and an empty one (the first pass) waits no longer than before.
func TestARestartDoesNotMakeATrueOrAnEmptyConditionWait(t *testing.T) {
	x := newEndFx(t, fullEnd())
	x.pass(t)
	x.guarToTrue(t)
	x.clk.Advance(time.Hour)
	x.e.deletions, x.e.back = &deletionClock{}, &passCounter{}
	x.pass(t)
	x.wantCond(t, "True", "NothingLeft")

	cr, err := x.get(t)
	if err != nil {
		t.Fatal(err)
	}
	cr.Status.Conditions = slices.DeleteFunc(cr.Status.Conditions, func(c commonv1.Condition) bool { return c.Type == userlifecyclev1alpha1.TypeGrantsRemoved })
	if err := x.e.kube.Status().Update(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	x.e.deletions = &deletionClock{}
	x.clk.Advance(time.Hour)
	x.pass(t)
	x.wantCond(t, "True", "NothingLeft")
}

// The process keeps running: the deletion of a refused grant works, but its time is not recorded (the write fails or conflicts), or the
// answer of the deletion is lost although it was carried out. The memory holds the time of the try, so the next pass is not True.
func TestAnUnrecordedDeletionStillMakesTheSecondLookWait(t *testing.T) {
	for name, setup := range map[string]func(x *endFx){
		"the write fails":     func(x *endFx) { x.refuse = nil; x.failStatusPatch = true },
		"the write conflicts": func(x *endFx) { x.refuse = nil; x.statusConflicts = 1 },
		"the answer is lost":  func(x *endFx) { x.refuse = nil; x.lost = map[string]bool{"generated": true} },
	} {
		t.Run(name, func(t *testing.T) {
			x := refusedFx(t)
			x.clk.Advance(time.Hour)
			setup(x)
			x.pass(t)
			x.failStatusPatch, x.statusConflicts, x.lost = false, 0, nil
			if x.bindingsOfPerson(t) != 0 {
				t.Fatal("SETUP: the binding was not deleted")
			}
			x.clk.Advance(time.Second)
			x.pass(t)
			if s, r := x.cond(t); s == "True" {
				t.Fatalf("GrantsRemoved is True/%s at the pass after a deletion whose time was not recorded", r)
			}
			x.clk.Advance(11 * time.Second)
			x.pass(t)
			x.wantCond(t, "True", "NothingLeft")
		})
	}
}
