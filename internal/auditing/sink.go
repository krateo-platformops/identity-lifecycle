package auditing

import (
	"context"
	"time"

	"github.com/krateo-platformops/audit"
)

// AckedSink confirms a record through the OTLP exporter's acknowledgements.
type AckedSink struct {
	Em    *audit.Emitter
	Acks  *Acks
	Flush func(context.Context) error
}

// Confirm writes ev and reports whether the sink answered for it. A caller repeats it until it says true. A record of an earlier try that still
// waits in the export queue is not written a second time, and one that was accepted in the meantime counts.
func (s AckedSink) Confirm(ctx context.Context, ev audit.Event) bool {
	if s.Em == nil || s.Acks == nil {
		return false
	}
	key := AckKey(ev.Action, ev.ObjectUID, ev.ObjectResourceVersion)
	if ev.RecordPhase != "" {
		// A record of a change with an intent and a result (v0.25.0) is acknowledged under its record key.
		key = ev.RecordKey()
	}
	if !s.Acks.Waiting(key) {
		s.Acks.Forget(key)
		if err := s.Em.EmitChecked(ctx, ev); err != nil {
			return false
		}
		s.Acks.HandedOver(key)
	}
	if s.Flush != nil && !s.Acks.Confirmed(key) {
		fctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		_ = s.Acks.Flush(fctx, s.Flush) // what counts is the acknowledgement, not this error
		cancel()
	}
	// The exporter may answer a moment after a flush that did not wait for it.
	for i := 0; i < 20 && !s.Acks.Confirmed(key); i++ {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(100 * time.Millisecond):
		}
	}
	if !s.Acks.Confirmed(key) {
		return false
	}
	// The caller has its answer: a later Confirm of the same record is a new one.
	s.Acks.Forget(key)
	return true
}

// Record emits ev without waiting for the sink: the result of a change already made.
func (s AckedSink) Record(ctx context.Context, ev audit.Event) {
	if s.Em != nil {
		_ = s.Em.EmitChecked(ctx, ev)
	}
}
