package accessrequest

import (
	"errors"
	"fmt"
	"math/rand"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/option"
)

// Defaults of the Conflict retry (accessRequest.conflictRetry).
const (
	DefaultConflictBackoffBase = 30 * time.Second
	DefaultConflictBackoffMax  = 10 * time.Minute
	DefaultConflictMaxAttempts = 8
)

const reasonConflictRetriesExhausted plumbingevent.Reason = "ConflictRetriesExhausted"

// A Conflict is an approved request whose username is taken. It is not
// terminal: every Observe re-checks the name against the identity provider
// and authn (live reads, never the cache), so a freed name provisions on its
// own. What the controller adds is the pace and the visibility of that
// re-check: it is re-checked on a bounded exponential backoff with jitter,
// requeued through the reconciler's poll interval (PollIntervalHook), and
// when the attempts are spent the request says so (Ready reason
// ConflictRetriesExhausted, a Warning event, status.conflict.exhaustedAt).
// The regular poll keeps re-checking after that, at its own pace.

// conflictDelay is the wait before attempt n+1, n >= 1: base doubling per
// attempt up to max, then jittered into its upper half so that requests
// that conflicted together do not re-check together. Never above max.
func conflictDelay(base, max time.Duration, n int64, rnd func() float64) time.Duration {
	d := base
	for i := int64(1); i < n && d < max; i++ {
		d *= 2
	}
	if d > max {
		d = max
	}
	if rnd == nil {
		rnd = rand.Float64 //nolint:gosec // jitter needs no secure randomness
	}
	return d/2 + time.Duration(rnd()*float64(d-d/2))
}

// conflicted records one observation of a Conflict and returns the Ready
// condition. An attempt is counted only when the previous backoff is due, so
// an extra reconcile (a watch event) neither spends attempts nor moves the
// next one. cause is the underlying Ready reason (UsernameTaken); why its
// message, which already ends in "nothing was written".
func (e *external) conflicted(cr *accessrequestv1alpha1.AccessRequest, cause commonv1.ConditionReason, why string, now time.Time) commonv1.Condition {
	st := &cr.Status
	st.Phase = accessrequestv1alpha1.PhaseConflict
	why = noAccountLeft(cr, why)
	o := e.opts.ConflictRetry
	if o.BackoffBase <= 0 || o.BackoffMax < o.BackoffBase || o.MaxAttempts < 1 {
		o = defaultConflictRetry()
	}
	cs := st.Conflict
	switch {
	case cs == nil:
		cs = &accessrequestv1alpha1.ConflictStatus{Attempts: 1}
	case cs.ExhaustedAt != nil:
		// Spent: nothing more is counted.
	case cs.NextAttemptAt != nil && !now.Before(cs.NextAttemptAt.Time):
		cs.Attempts++
	default:
		// Not due: an early reconcile.
		return conflictReady(cs, cause, why)
	}
	st.Conflict = cs
	cs.MaxAttempts = o.MaxAttempts
	if cs.ExhaustedAt == nil {
		if cs.Attempts >= o.MaxAttempts {
			cs.ExhaustedAt = &metav1.Time{Time: now}
			cs.NextAttemptAt = nil
			msg := fmt.Sprintf("the username stayed taken through %d re-checks over backoff up to %s; %s", cs.Attempts, o.BackoffMax, why)
			e.rec.Event(cr, plumbingevent.Warning(reasonConflictRetriesExhausted, actionCreateUser, errors.New(msg)))
		} else {
			cs.NextAttemptAt = &metav1.Time{Time: now.Add(conflictDelay(o.BackoffBase, o.BackoffMax, cs.Attempts, e.jitter))}
		}
	}
	return conflictReady(cs, cause, why)
}

func conflictReady(cs *accessrequestv1alpha1.ConflictStatus, cause commonv1.ConditionReason, why string) commonv1.Condition {
	if cs.ExhaustedAt != nil {
		return notReady(accessrequestv1alpha1.ReasonConflictRetriesExhausted, fmt.Sprintf(
			"%s; re-checked %d times with backoff and gave up (last cause %s); the regular poll still re-checks, and the request provisions if the name is freed",
			why, cs.Attempts, cause))
	}
	next := ""
	if cs.NextAttemptAt != nil {
		next = ", next at " + cs.NextAttemptAt.UTC().Format(time.RFC3339)
	}
	return notReady(cause, fmt.Sprintf("%s; re-check %d of %d%s", why, cs.Attempts, cs.MaxAttempts, next))
}

func defaultConflictRetry() option.ConflictRetryOptions {
	return option.ConflictRetryOptions{BackoffBase: DefaultConflictBackoffBase, BackoffMax: DefaultConflictBackoffMax, MaxAttempts: DefaultConflictMaxAttempts}
}

// conflictResume is the wait the next backed-off re-check needs, for the
// poll interval; ok is false when none is pending.
func conflictResume(cr *accessrequestv1alpha1.AccessRequest, now time.Time) (time.Duration, bool) {
	cs := cr.Status.Conflict
	if cs == nil || cs.ExhaustedAt != nil || cs.NextAttemptAt == nil {
		return 0, false
	}
	return cs.NextAttemptAt.Sub(now) + time.Second, true
}
