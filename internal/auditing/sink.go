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

func (s AckedSink) Confirm(ctx context.Context, ev audit.Event) bool {
	if s.Em == nil || s.Acks == nil {
		return false
	}
	key := AckKey(ev.Action, ev.ObjectUID, ev.ObjectResourceVersion)
	if ev.RecordPhase != "" {
		// A record of a change with an intent and a result (v0.25.0) is acknowledged under its record key.
		key = ev.RecordKey()
	}
	s.Acks.Forget(key)
	if err := s.Em.EmitChecked(ctx, ev); err != nil {
		return false
	}
	if s.Flush != nil {
		fctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		_ = s.Flush(fctx) // what counts is the acknowledgement, not this error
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
	return s.Acks.Confirmed(key)
}

// Record emits ev without waiting for the sink: the result of a change already made.
func (s AckedSink) Record(ctx context.Context, ev audit.Event) {
	if s.Em != nil {
		_ = s.Em.EmitChecked(ctx, ev)
	}
}
