package accessrequest

import (
	"context"
	"testing"
	"time"

	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/option"
)

func withConflictRetry(base, max time.Duration, attempts int64) harnessOpt {
	return func(o *option.AccessRequestOptions) {
		o.ConflictRetry = option.ConflictRetryOptions{BackoffBase: base, BackoffMax: max, MaxAttempts: attempts}
	}
}

func TestConflictDelayDoublesCapsAndJitters(t *testing.T) {
	base, max := 10*time.Second, 70*time.Second
	top := func() float64 { return 1 }
	low := func() float64 { return 0 }
	for n, want := range map[int64]time.Duration{1: 10 * time.Second, 2: 20 * time.Second, 3: 40 * time.Second, 4: 70 * time.Second, 9: 70 * time.Second} {
		if got := conflictDelay(base, max, n, top); got != want {
			t.Errorf("attempt %d, no jitter reduction: got %s want %s", n, got, want)
		}
		if got := conflictDelay(base, max, n, low); got != want/2 {
			t.Errorf("attempt %d, full jitter: got %s want %s", n, got, want/2)
		}
	}
	for i := 0; i < 1000; i++ { // the real source: always inside [d/2, d], never over max
		if got := conflictDelay(base, max, 6, nil); got < max/2 || got > max {
			t.Fatalf("jittered delay %s outside [%s, %s]", got, max/2, max)
		}
	}
}

// conflictHarness: ada approved while authn holds the name.
func conflictHarness(t *testing.T, attempts int64) (*harness, *recordedEvents) {
	t.Helper()
	h := newHarness(t, nil, nil, withoutHubSpot, withConflictRetry(30*time.Second, 5*time.Minute, attempts))
	ev := &recordedEvents{}
	h.c.rec = ev
	h.c.jitter = func() float64 { return 1 } // the full delay: deterministic
	h.take("ada", "name_claimed")
	h.reconcile()
	h.decide(accessrequestv1alpha1.DecisionApproved, true)
	return h, ev
}

func exhaustedEvents(ev *recordedEvents) int {
	n := 0
	for _, e := range ev.all() {
		if e.Reason == plumbingevent.Reason(accessrequestv1alpha1.ReasonConflictRetriesExhausted) {
			n++
		}
	}
	return n
}

// A Conflict is re-checked on a doubling backoff, bounded by its attempts;
// then it says so, with a reason and one event, and stops the fast retries.
func TestConflictIsRetriedWithBackoffThenExhausted(t *testing.T) {
	h, ev := conflictHarness(t, 4)

	res := h.reconcile()
	cs := h.get().Status.Conflict
	if h.get().Status.Phase != accessrequestv1alpha1.PhaseConflict || cs == nil || cs.Attempts != 1 || cs.MaxAttempts != 4 || cs.NextAttemptAt == nil {
		t.Fatalf("first observation: attempt 1 of 4 with a next attempt, got %+v", cs)
	}
	if res.RequeueAfter != 31*time.Second { // the backoff (30s) + the hook's second
		t.Fatalf("requeued after %s, want 31s: the next attempt, not the %s poll", res.RequeueAfter, pollInterval)
	}

	// An early reconcile (a watch event) neither spends an attempt nor moves the next one.
	next := cs.NextAttemptAt.Time
	h.advance(10 * time.Second)
	h.reconcile()
	if cs = h.get().Status.Conflict; cs.Attempts != 1 || !cs.NextAttemptAt.Time.Equal(next) {
		t.Fatalf("an early reconcile moved the retry: %+v", cs)
	}

	for _, step := range []struct {
		want int64
		wait time.Duration
	}{{2, 60 * time.Second}, {3, 120 * time.Second}} { // in order: each attempt follows the last
		want, wait := step.want, step.wait
		h.mu.Lock()
		h.now = next
		h.mu.Unlock()
		res = h.reconcile()
		cs = h.get().Status.Conflict
		if cs.Attempts != want || cs.ExhaustedAt != nil {
			t.Fatalf("attempt %d: got %+v", want, cs)
		}
		if got := cs.NextAttemptAt.Time.Sub(h.clock()); got != wait {
			t.Fatalf("attempt %d: next in %s, want %s (doubling)", want, got, wait)
		}
		if res.RequeueAfter != wait+time.Second {
			t.Fatalf("attempt %d: requeued after %s, want %s", want, res.RequeueAfter, wait+time.Second)
		}
		next = cs.NextAttemptAt.Time
		if c := h.ready(); c.Reason != accessrequestv1alpha1.ReasonUsernameTaken {
			t.Fatalf("while retrying, Ready keeps the cause, got %s", c.Reason)
		}
	}
	if exhaustedEvents(ev) != 0 {
		t.Fatal("no exhaustion event before the last attempt")
	}

	// The last attempt.
	h.mu.Lock()
	h.now = next
	h.mu.Unlock()
	res = h.reconcile()
	cr := h.get()
	cs = cr.Status.Conflict
	if cs.Attempts != 4 || cs.ExhaustedAt == nil || cs.NextAttemptAt != nil {
		t.Fatalf("exhausted after 4 attempts, got %+v", cs)
	}
	c := cr.GetCondition(commonv1.TypeReady)
	if c.Reason != accessrequestv1alpha1.ReasonConflictRetriesExhausted || c.Status != "False" {
		t.Fatalf("want Ready False / ConflictRetriesExhausted, got %s %s %q", c.Status, c.Reason, c.Message)
	}
	if cr.Status.Phase != accessrequestv1alpha1.PhaseConflict {
		t.Fatalf("the phase stays Conflict, got %q", cr.Status.Phase)
	}
	if n := exhaustedEvents(ev); n != 1 {
		t.Fatalf("want exactly one exhaustion event, got %d", n)
	}
	if res.RequeueAfter != pollInterval {
		t.Fatalf("exhausted: back to the poll (%s), got %s", pollInterval, res.RequeueAfter)
	}

	// Stays exhausted and silent: more polls count and announce nothing.
	for i := 0; i < 3; i++ {
		h.advance(pollInterval)
		h.reconcile()
	}
	cs = h.get().Status.Conflict
	if cs.Attempts != 4 || exhaustedEvents(ev) != 1 || h.get().GetCondition(commonv1.TypeReady).Reason != accessrequestv1alpha1.ReasonConflictRetriesExhausted {
		t.Fatalf("exhausted is stable: %+v, %d event(s)", cs, exhaustedEvents(ev))
	}
	if n := h.keycloakWrites(); n != 0 {
		t.Fatalf("a conflict wrote %d time(s) to Keycloak", n)
	}
}

// The retry never gives up for good: an exhausted request provisions when
// the name is freed, and its Conflict state is cleared.
func TestExhaustedConflictProvisionsWhenTheNameIsFreed(t *testing.T) {
	h, _ := conflictHarness(t, 1) // exhausted at the first observation
	h.reconcile()
	cs := h.get().Status.Conflict
	if cs == nil || cs.ExhaustedAt == nil || h.ready().Reason != accessrequestv1alpha1.ReasonConflictRetriesExhausted {
		t.Fatalf("precondition: exhausted at once, got %+v", cs)
	}
	h.authn.mu.Lock()
	delete(h.authn.taken, "ada")
	h.authn.mu.Unlock()
	h.advance(pollInterval)
	h.reconcile()
	h.reconcile()
	cr := h.get()
	if cr.Status.KeycloakUserID == "" || cr.Status.Conflict != nil || cr.Status.Phase == accessrequestv1alpha1.PhaseConflict {
		t.Fatalf("want the user created and the Conflict state cleared, got phase %q conflict %+v", cr.Status.Phase, cr.Status.Conflict)
	}
}

// Freed during the backoff: the very next reconcile provisions (the check is
// live on every observation, the backoff only paces the requeue).
func TestConflictFreedDuringBackoffProvisions(t *testing.T) {
	h, _ := conflictHarness(t, 5)
	h.reconcile()
	h.authn.mu.Lock()
	delete(h.authn.taken, "ada")
	h.authn.mu.Unlock()
	h.reconcile()
	h.reconcile()
	if cr := h.get(); cr.Status.KeycloakUserID == "" || cr.Status.Conflict != nil {
		t.Fatalf("want provisioned with no Conflict state, got %q %+v", cr.Status.KeycloakUserID, cr.Status.Conflict)
	}
}

// The create answered 409 (taken between the check and the create) enters
// the same bounded retry.
func TestCreate409EntersTheBoundedRetry(t *testing.T) {
	h := newHarness(t, nil, nil, withoutHubSpot, withConflictRetry(30*time.Second, 5*time.Minute, 3))
	h.c.jitter = func() float64 { return 1 }
	h.reconcile()
	h.decide(accessrequestv1alpha1.DecisionApproved, true)
	h.fk.Force("createUser", 409)
	h.reconcile()
	cs := h.get().Status.Conflict
	if cs == nil || cs.Attempts != 1 || cs.NextAttemptAt == nil || h.get().Status.Phase != accessrequestv1alpha1.PhaseConflict {
		t.Fatalf("a 409 on create is attempt 1 of the bounded retry, got %+v", cs)
	}
}

// A username the rules refuse can never become valid: it is a Conflict, but
// not retried.
func TestInvalidUsernameIsNotRetried(t *testing.T) {
	h := newHarness(t, nil, nil, withoutHubSpot)
	cr := h.get()
	cr.Spec.Username = "admin" // reserved
	if err := h.kube.Update(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	h.reconcile()
	h.decide(accessrequestv1alpha1.DecisionApproved, true)
	h.reconcile()
	got := h.get()
	if got.Status.Phase != accessrequestv1alpha1.PhaseConflict || got.Status.Conflict != nil {
		t.Fatalf("want Conflict with no retry state, got %q %+v", got.Status.Phase, got.Status.Conflict)
	}
}
