package auditing

import (
	"context"
	"sync"
	"time"

	"github.com/krateo-platformops/audit"
	"go.opentelemetry.io/otel/attribute"
	sdklog "go.opentelemetry.io/otel/sdk/log"
)

// The audit plane is fire-and-forget: audit.Emitter.Emit returns nothing and the batch
// processor exports later, dropping a failed batch. A caller that must not act until a
// record is accepted by the sink (the retention sweep deletes a request only once the record of its
// decision is accepted) needs to know that the sink ANSWERED for it.
//
// Acks is that knowledge. AckExporter wraps the real exporter: when the wrapped Export
// returns nil, which for the OTLP/HTTP exporter means the endpoint answered 2xx (after its
// own retries), each record of the batch is marked acknowledged under its AckKey. An
// acknowledgement says the OTLP endpoint accepted the record, not that a store behind it
// committed it. It is held in memory: after a restart the caller emits again (at-least-once).

// ackTTL bounds how long an acknowledgement is kept for a caller that never asks.
const ackTTL = time.Hour

// Acks records which records the audit sink accepted. The zero value is not usable: use NewAcks.
type Acks struct {
	mu  sync.Mutex
	m   map[string]time.Time
	now func() time.Time
	// waiting are the records handed over for export and not known to be lost, with the number of their hand-over (see HandedOver).
	waiting map[string]uint64
	handed  uint64
	// swept is when the expired entries were last removed.
	swept time.Time
}

// ackSweepEvery is how often Mark removes the entries older than ackTTL: a sweep walks the whole map, so doing it for
// every record would make a long backlog quadratic.
const ackSweepEvery = time.Minute

// Len is how many acknowledgements are held.
func (a *Acks) Len() int {
	if a == nil {
		return 0
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.m)
}

// NewAcks returns an empty set of acknowledgements.
func NewAcks() *Acks {
	return &Acks{m: map[string]time.Time{}, waiting: map[string]uint64{}, now: time.Now}
}

// AckKeyIDPEvent names the record of an identity provider's event for acknowledgement: the realm and the provider's own
// id of the event. An identity_provider record has no object, so the other keys do not fit it.
func AckKeyIDPEvent(realm, eventID string) string {
	return "idp-event" + "\x00" + realm + "\x00" + eventID
}

// AckKey names a record for acknowledgement: its action, the uid and the resourceVersion of
// the object it is about. A caller sets those on the Event, so the key is known before the
// record is exported. It carries no personal data.
func AckKey(action, objectUID, resourceVersion string) string {
	return action + "\x00" + objectUID + "\x00" + resourceVersion
}

// Mark acknowledges key.
func (a *Acks) Mark(key string) {
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	a.m[key] = now
	if now.Sub(a.swept) >= ackSweepEvery {
		a.swept = now
		for k, t := range a.m {
			if now.Sub(t) > ackTTL {
				delete(a.m, k)
				delete(a.waiting, k)
			}
		}
	}
}

// Confirmed reports whether key was acknowledged. A nil *Acks confirms nothing.
func (a *Acks) Confirmed(key string) bool {
	if a == nil {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	_, ok := a.m[key]
	return ok
}

// Forget drops what is known of key: its acknowledgement and its hand-over.
func (a *Acks) Forget(key string) {
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.m, key)
	delete(a.waiting, key)
}

// HandedOver notes that the record of key was given to the export queue. Call it right after the record was emitted, never before: Flush
// settles every hand-over it finds noted when it starts, so a noted record has to be in the queue already.
//
// The export queue keeps a record and repeats it until the receiver has answered for it. A caller that repeats its own work until a record is
// acknowledged must therefore not emit the record again while it waits: every try would put one more copy in the queue, and all of them would
// arrive.
func (a *Acks) HandedOver(key string) {
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.handed++
	a.waiting[key] = a.handed
}

// Waiting reports whether the record of key was handed over and is not known to be lost: it is in the queue, being sent, or accepted (ask
// Confirmed). It must not be emitted again.
func (a *Acks) Waiting(key string) bool {
	if a == nil {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	_, ok := a.waiting[key]
	return ok
}

// Flush runs flush. When it returns no error the queue has dealt with everything that was in it: a record handed over before and not
// acknowledged by now was given up (refused, or no room for it), so it is no longer Waiting and may be emitted again. After an error nothing
// is known and nothing changes.
func (a *Acks) Flush(ctx context.Context, flush func(context.Context) error) error {
	if a == nil {
		return flush(ctx)
	}
	a.mu.Lock()
	upTo := a.handed
	a.mu.Unlock()
	if err := flush(ctx); err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for k, n := range a.waiting {
		if _, accepted := a.m[k]; !accepted && n <= upTo {
			delete(a.waiting, k)
		}
	}
	return nil
}

// ackExporter is an sdklog.Exporter that marks the records its inner exporter delivered.
type ackExporter struct {
	sdklog.Exporter
	acks *Acks
}

// AckExporter wraps inner so that every record of a successfully exported batch is marked in
// acks.
func AckExporter(inner sdklog.Exporter, acks *Acks) sdklog.Exporter {
	return &ackExporter{Exporter: inner, acks: acks}
}

func (e *ackExporter) Export(ctx context.Context, recs []sdklog.Record) error {
	if err := e.Exporter.Export(ctx, recs); err != nil {
		return err
	}
	for i := range recs {
		var action, uid, rv, idpRealm, idpEvent string
		var attrs []attribute.KeyValue
		recs[i].WalkAttributes(func(kv attribute.KeyValue) bool {
			attrs = append(attrs, kv)
			switch kv.Key {
			case audit.KeyAction:
				action = kv.Value.AsString()
			case audit.KeyObjectUID:
				uid = kv.Value.AsString()
			case audit.KeyObjectResourceVersion:
				rv = kv.Value.AsString()
			case audit.KeyIdentityProviderRealm:
				idpRealm = kv.Value.AsString()
			case audit.KeySourceEventID:
				idpEvent = kv.Value.AsString()
			}
			return true
		})
		if idpRealm != "" && idpEvent != "" {
			e.acks.Mark(AckKeyIDPEvent(idpRealm, idpEvent))
		}
		if action != "" && uid != "" {
			e.acks.Mark(AckKey(action, uid, rv))
		}
		// A record of the action or controller writer with a request id and a phase (v0.25.0) is acknowledged under
		// its record key: the request id, the phase, the action and the person's id.
		if k, ok := audit.RecordKeyOf(attrs); ok {
			e.acks.Mark(k)
		}
	}
	return nil
}
