// Package removal is what the deletions of an object after a period have in common: the loop, the counters, and the record of the deletion,
// which the audit trail accepts BEFORE the object is deleted and which gets its result after it.
package removal

import (
	"context"
	"fmt"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
)

// A Sink emits an audit record and says whether the audit trail ACCEPTED it (auditing.AckedSink).
type Sink interface {
	Confirm(ctx context.Context, ev audit.Event) bool
	// Record writes a record whose acceptance nobody waits for: the result of a change that was made (or failed) is
	// written after it, when there is nothing left to hold back.
	Record(ctx context.Context, ev audit.Event)
}

// IntentOf is ev as the INTENT of a change: written before it, with no outcome, under the request id of the change.
func IntentOf(ev audit.Event, requestID string) audit.Event {
	ev.RequestID, ev.RecordPhase, ev.Outcome = requestID, audit.RecordPhaseIntent, ""
	return ev
}

// ResultOf is ev as the RESULT of the change an intent announced: the same request id, with the outcome.
func ResultOf(ev audit.Event, requestID, outcome string) audit.Event {
	ev.RequestID, ev.RecordPhase, ev.Outcome = requestID, audit.RecordPhaseResult, outcome
	return ev
}

// Delete deletes obj as it was read (its uid and its resource version: an object that changed since is not deleted) and writes the result under
// the request id of the intent, which the caller has had confirmed. Not found is an error here too: somebody else deleted it.
func Delete(ctx context.Context, kube client.Client, sink Sink, obj client.Object, ev audit.Event, requestID string) error {
	uid, version := obj.GetUID(), obj.GetResourceVersion()
	if err := kube.Delete(ctx, obj, client.Preconditions{UID: &uid, ResourceVersion: &version}); err != nil {
		outcome, status := auditing.KubeOutcome(err)
		failed := ResultOf(ev, requestID, outcome)
		failed.StatusCode = status
		sink.Record(ctx, failed)
		return err
	}
	sink.Record(ctx, ResultOf(ev, requestID, audit.OutcomeSuccess))
	return nil
}

// Loop sweeps now and then every interval, until ctx is done. A failed pass is logged and the next is the retry.
func Loop(ctx context.Context, interval time.Duration, log logging.Logger, sweep func(context.Context) error) error {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if err := sweep(ctx); err != nil {
			log.Info("The retention sweep did not complete; retried next interval", "error", err.Error())
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// Metrics count the objects of one kind that were deleted, and the sweeps that found one past its period and kept it, by reason. No identity
// in either.
type Metrics struct {
	deleted, blocked metric.Int64Counter
}

// NewMetrics registers the two counters under scope, on the global provider when mp is nil.
func NewMetrics(mp metric.MeterProvider, scope, deleted, deletedText, blocked, blockedText string) (*Metrics, error) {
	if mp == nil {
		mp = otel.GetMeterProvider()
	}
	m := mp.Meter(scope)
	d, err := m.Int64Counter(deleted, metric.WithDescription(deletedText))
	if err != nil {
		return nil, fmt.Errorf("cannot register %s: %w", deleted, err)
	}
	b, err := m.Int64Counter(blocked, metric.WithDescription(blockedText))
	if err != nil {
		return nil, fmt.Errorf("cannot register %s: %w", blocked, err)
	}
	return &Metrics{deleted: d, blocked: b}, nil
}

// Deleted counts one deletion.
func (m *Metrics) Deleted(ctx context.Context) { m.deleted.Add(ctx, 1) }

// Blocked counts one sweep that kept an object, for a fixed reason.
func (m *Metrics) Blocked(ctx context.Context, reason string) {
	m.blocked.Add(ctx, 1, metric.WithAttributes(attribute.String("reason", reason)))
}
