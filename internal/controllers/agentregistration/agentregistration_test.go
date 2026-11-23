package agentregistration

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/krateo-platformops/provider-runtime/pkg/logging"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	v1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/agentregistration/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
)

type fakeGateway struct {
	found  []idp.Registration
	err    error
	calls  int
	before time.Time
}

func (f *fakeGateway) NeverEnabled(_ context.Context, before time.Time) ([]idp.Registration, error) {
	f.calls++
	f.before = before
	return f.found, f.err
}

var now = time.Date(2026, 11, 23, 20, 0, 0, 0, time.UTC)

func setup(gw *fakeGateway) (*external, *v1alpha1.AgentRegistrationCleanup) {
	cr := &v1alpha1.AgentRegistrationCleanup{}
	cr.Generation = 1
	cr.Spec.After.Duration = 168 * time.Hour
	cr.Spec.Interval.Duration = time.Hour
	return &external{gw: gw, log: logging.NewNopLogger(), now: func() time.Time { return now }}, cr
}

func TestObserveListsCandidates(t *testing.T) {
	gw := &fakeGateway{found: []idp.Registration{{ClientID: "a", RegisteredAt: now.Add(-240 * time.Hour)}}}
	e, cr := setup(gw)
	obs, err := e.Observe(context.Background(), cr)
	if err != nil || !obs.ResourceExists || !obs.ResourceUpToDate {
		t.Fatalf("want existing and up to date, got %+v %v", obs, err)
	}
	if !gw.before.Equal(now.Add(-168 * time.Hour)) {
		t.Fatalf("want the cutoff one spec.after ago, got %s", gw.before)
	}
	if *cr.Status.CandidateCount != 1 || cr.Status.Candidates[0].ClientID != "a" || cr.GetCondition(commonv1.TypeReady).Status != metav1.ConditionTrue {
		t.Fatalf("unexpected status %+v", cr.Status)
	}
}

func TestObserveZeroIsACount(t *testing.T) {
	e, cr := setup(&fakeGateway{})
	if _, err := e.Observe(context.Background(), cr); err != nil || cr.Status.CandidateCount == nil || *cr.Status.CandidateCount != 0 {
		t.Fatalf("a checked realm with none must read 0, got %v %v", cr.Status.CandidateCount, err)
	}
}

func TestObserveListIsBoundedAndCountIsNot(t *testing.T) {
	gw := &fakeGateway{}
	for i := 0; i < 150; i++ {
		gw.found = append(gw.found, idp.Registration{ClientID: fmt.Sprint(i), RegisteredAt: now})
	}
	e, cr := setup(gw)
	_, _ = e.Observe(context.Background(), cr)
	if len(cr.Status.Candidates) != v1alpha1.MaxCandidates || *cr.Status.CandidateCount != 150 {
		t.Fatalf("want 100 listed and 150 counted, got %d %d", len(cr.Status.Candidates), *cr.Status.CandidateCount)
	}
}

func TestObserveChecksOncePerInterval(t *testing.T) {
	gw := &fakeGateway{}
	e, cr := setup(gw)
	check := func(want int, what string) {
		t.Helper()
		if _, err := e.Observe(context.Background(), cr); err != nil || gw.calls != want {
			t.Fatalf("%s: want %d checks, got %d (%v)", what, want, gw.calls, err)
		}
	}
	check(1, "first")
	check(1, "within the interval")
	cr.Generation = 2
	check(2, "the spec changed")
	e.now = func() time.Time { return now.Add(time.Hour) }
	check(3, "the interval passed")
}

func TestObserveEventsNotRecordedListsNothing(t *testing.T) {
	e, cr := setup(&fakeGateway{err: fmt.Errorf("%w: admin events are off", idp.ErrEventsNotRecorded)})
	old := int32(3)
	cr.Status.CandidateCount, cr.Status.Candidates = &old, []v1alpha1.Candidate{{ClientID: "stale"}}
	if _, err := e.Observe(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	c := cr.GetCondition(commonv1.TypeReady)
	if c.Status != metav1.ConditionFalse || c.Reason != v1alpha1.ReasonEventsNotRecorded || cr.Status.CandidateCount != nil || cr.Status.Candidates != nil {
		t.Fatalf("want Ready False EventsNotRecorded and no list, got %+v", cr.Status)
	}
}

func TestObserveFailedCheckIsAnErrorAndRetried(t *testing.T) {
	gw := &fakeGateway{err: errors.New("403")}
	e, cr := setup(gw)
	if _, err := e.Observe(context.Background(), cr); err == nil || cr.Status.LastCheckTime != nil {
		t.Fatalf("a failed check must be an error and not count as a check, got %v %v", err, cr.Status.LastCheckTime)
	}
}

func TestObserveDeletedReadsNothing(t *testing.T) {
	gw := &fakeGateway{}
	e, cr := setup(gw)
	ts := metav1.NewTime(now)
	cr.DeletionTimestamp = &ts
	obs, err := e.Observe(context.Background(), cr)
	if err != nil || obs.ResourceExists || gw.calls != 0 {
		t.Fatalf("want the finalizer released without a read, got %+v %v calls=%d", obs, err, gw.calls)
	}
}
