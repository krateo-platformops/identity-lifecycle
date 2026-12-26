package idpevents

import (
	"context"
	"errors"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
	"go.opentelemetry.io/otel/log"
	"go.opentelemetry.io/otel/metric"
)

// AuditSink is the Sink on the audit library: records go through an Emitter of the identity_provider writer class,
// and the collector's acceptance is read from the acknowledgements of the log exporter (auditing.AckExporter), which
// marks a record only when the exporter's call to the collector succeeded.
type AuditSink struct {
	Em       *audit.Emitter
	Acks     *auditing.Acks
	FlushAll func(context.Context) error
}

var _ Sink = (*AuditSink)(nil)

// NewEmitter builds the reader's Emitter on lp's logger for Scope. The records have no actor of their own: each names
// the person the provider recorded.
func NewEmitter(lp log.LoggerProvider, mp metric.MeterProvider) *audit.Emitter {
	opts := []audit.Option{audit.WithWriter(audit.WriterIdentityProvider)}
	if mp != nil {
		opts = append(opts, audit.WithMeterProvider(mp))
	}
	return audit.New(lp.Logger(Scope), opts...)
}

// Emit implements Sink with EmitChecked, never Emit: the reader has to know when a record was refused.
func (s *AuditSink) Emit(ctx context.Context, ev audit.Event) error {
	err := s.Em.EmitChecked(ctx, ev)
	var omitted *audit.EmitError
	if err == nil || errors.As(err, &omitted) { // with an EmitError the record was written, without the refused keys
		s.Acks.HandedOver(auditing.AckKeyIDPEvent(ev.IdentityProvider.Realm, ev.SourceEvent.ID))
	}
	return err
}

// Flush implements Sink. A flush that returns no error is not yet the verdict: a batch the exporter dropped earlier on
// its own timer is not in its answer, so the reader also asks Accepted for every record.
func (s *AuditSink) Flush(ctx context.Context) error { return s.Acks.Flush(ctx, s.FlushAll) }

// Waiting implements Sink.
func (s *AuditSink) Waiting(realm, id string) bool {
	return s.Acks.Waiting(auditing.AckKeyIDPEvent(realm, id))
}

// Forget implements Sink.
func (s *AuditSink) Forget(realm, id string) { s.Acks.Forget(auditing.AckKeyIDPEvent(realm, id)) }

// Accepted implements Sink.
func (s *AuditSink) Accepted(realm, id string) bool {
	return s.Acks.Confirmed(auditing.AckKeyIDPEvent(realm, id))
}
