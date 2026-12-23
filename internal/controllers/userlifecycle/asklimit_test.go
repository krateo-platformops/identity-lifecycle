package userlifecycle

import (
	"context"
	"fmt"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/authn"
)

// timedNames answers "available" and notes when it was asked.
type timedNames struct {
	now   func() time.Time
	asked []time.Time
	// verdict is what is answered at the moment; the default is "available".
	verdict func(name string) authn.Verdict
}

func (n *timedNames) Check(_ context.Context, name string, _ *authn.Claimant) (authn.Verdict, authn.Write, error) {
	n.asked = append(n.asked, n.now())
	if n.verdict != nil {
		return n.verdict(name), authn.Write{}, nil
	}
	return authn.Verdict{Available: true}, authn.Write{}, nil
}

func windowPerson(i int, at time.Time) *userlifecyclev1alpha1.UserLifecycle {
	cr := &userlifecyclev1alpha1.UserLifecycle{}
	cr.UID, cr.Generation = types.UID(fmt.Sprintf("uid-%d", i)), 1
	cr.Spec.Username = fmt.Sprintf("person-%d", i)
	t := metav1.NewTime(at)
	cr.Status.DeactivatedAt = &t
	return cr
}

func limitFx(clk *testClock, names nameChecker) *external {
	return &external{names: names, ul: fullEnd(), now: clk.Now, answers: newNameAnswers()}
}

// Many people deactivated in the same second: authn is asked at most the burst plus one a second, nobody is skipped for good, every
// person has an answer given after the end of the window before anything is reported as done, and none relies on an older one.
func TestManyPeopleLeavingAtOnceDoNotFloodAuthn(t *testing.T) {
	const people = 200
	clk := &testClock{t: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)}
	start := clk.Now()
	names := &timedNames{now: clk.Now}
	e := limitFx(clk, names)
	crs := make([]*userlifecyclev1alpha1.UserLifecycle, people)
	next := make([]time.Time, people)
	for i := range crs {
		crs[i] = windowPerson(i, start)
		next[i] = start
	}
	fresh := func(i int, end time.Time) bool { // an answer given after the end of the window
		q := nameQuestion{generation: 1, name: crs[i].Spec.Username}
		_, ok := e.answers.getWithin(crs[i].UID, q, clk.Now(), answersKept, end)
		return ok
	}
	end := start.Add(signInWindow)
	var done time.Time
	for s := 0; s < 1800 && done.IsZero(); s++ {
		now := clk.Now()
		for i, cr := range crs {
			if now.Before(next[i]) {
				continue
			}
			if _, err := e.askAuthn(context.Background(), cr, cr.Spec.Username, nil); err != nil {
				next[i] = now.Add(limitedRetry)
			} else {
				next[i] = now.Add(windowAnswerKept)
			}
		}
		if !now.Before(end) {
			all := true
			for i := range crs {
				all = all && fresh(i, end)
			}
			if all {
				done = now
			}
		}
		clk.Advance(time.Second)
	}
	// No second of the run has more than the burst plus the one second's worth of questions.
	perSecond := map[int64]int{}
	for _, a := range names.asked {
		perSecond[a.Unix()]++
	}
	for sec, n := range perSecond {
		if n > askBurst+1 {
			t.Fatalf("%d questions in the second %d", n, sec-start.Unix())
		}
	}
	if total, max := len(names.asked), askBurst+int(clk.Now().Sub(start)/time.Second); total > max {
		t.Fatalf("%d questions in %s, at most %d", total, clk.Now().Sub(start), max)
	}
	if done.IsZero() {
		t.Fatal("not every person had a fresh answer after the end of the window")
	}
	t.Logf("%d people: the last fresh answer %s after the end of the window, %d questions in all", people, done.Sub(end), len(names.asked))
	if done.Sub(end) > 10*time.Minute {
		t.Fatalf("the last person waited %s after the end of the window", done.Sub(end))
	}
}

// The limit exhausted inside the window: the answer there is is used, however old; a sign-in that finishes meanwhile is found by the
// question after the window, which is not held back by an old answer, and when the limit has no room then, the pass says so.
func TestExhaustedLimitInsideTheWindowStillFindsALateSignIn(t *testing.T) {
	clk := &testClock{t: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)}
	start := clk.Now()
	claimed := false
	names := &timedNames{now: clk.Now, verdict: func(string) authn.Verdict {
		if claimed {
			return claimedBy(authn.ClaimedByYou)
		}
		return authn.Verdict{Available: true}
	}}
	e := limitFx(clk, names)
	cr := windowPerson(1, start)
	ask := func() (authn.Verdict, error) { return e.askAuthn(context.Background(), cr, cr.Spec.Username, nil) }
	if v, err := ask(); err != nil || !v.Available {
		t.Fatalf("first answer %+v %v", v, err)
	}
	drain := func() {
		for e.answers.room(clk.Now()) {
		}
	}
	claimed = true // the sign-in finishes
	clk.Advance(42 * time.Second)
	drain()
	if v, err := ask(); err != nil || !v.Available || len(names.asked) != 1 {
		t.Fatalf("inside the window with no room: %+v %v after %d questions, want the old answer and no question", v, err, len(names.asked))
	}
	clk.Advance(10 * time.Minute) // after the window
	drain()
	if _, err := ask(); err == nil {
		t.Fatal("the question after the window was answered from an old answer with no room")
	}
	if !e.answers.wasLimited(cr.UID) {
		t.Fatal("the person is not marked to come back soon")
	}
	clk.Advance(2 * time.Second) // a token is back
	v, err := ask()
	if err != nil || holderOf(v) != holderPerson {
		t.Fatalf("after the window the sign-in was not found: %+v %v", v, err)
	}
	if e.answers.wasLimited(cr.UID) {
		t.Fatal("still marked to come back soon")
	}
}

// With the end of access off, nothing is limited and an answer is kept an hour, as before.
func TestNothingIsLimitedWithTheEndOfAccessOff(t *testing.T) {
	clk := &testClock{t: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)}
	names := &timedNames{now: clk.Now}
	e := limitFx(clk, names)
	e.ul = nil
	for i := 0; i < 50; i++ {
		cr := windowPerson(i, clk.Now())
		for j := 0; j < 3; j++ {
			if _, err := e.askAuthn(context.Background(), cr, cr.Spec.Username, nil); err != nil {
				t.Fatal(err)
			}
		}
	}
	if len(names.asked) != 50 {
		t.Fatalf("%d questions for 50 people asked three times each", len(names.asked))
	}
}

// A person whose question could not be asked is looked at again soon only while deactivated; once active, or forgotten, the normal
// poll applies and nothing is kept.
func TestALimitedPersonIsLookedAtSoonOnlyWhileDeactivated(t *testing.T) {
	answers := newNameAnswers()
	cr := windowPerson(1, time.Now())
	cr.Spec.State = userlifecyclev1alpha1.StateDeactivated
	answers.setLimited(cr.UID, true)
	const poll = time.Minute
	if got := limitedPoll(answers, cr, poll); got != limitedRetry {
		t.Fatalf("deactivated and limited: %s", got)
	}
	cr.Spec.State = userlifecyclev1alpha1.StateActive
	if got := limitedPoll(answers, cr, poll); got != poll {
		t.Fatalf("active again: %s", got)
	}
	cr.Spec.State = userlifecyclev1alpha1.StateDeactivated
	answers.forget(cr.UID)
	if answers.wasLimited(cr.UID) || limitedPoll(answers, cr, poll) != poll {
		t.Fatal("the flag is still there after forget")
	}
}
