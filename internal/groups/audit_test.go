package groups

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/audit/audittest"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
	"go.opentelemetry.io/otel/attribute"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	"go.opentelemetry.io/otel/trace"
)

// capture is the collector: it keeps what the exporter was asked to send.
type capture struct {
	mu    sync.Mutex
	recs  []sdklog.Record
	fail  bool
	delay time.Duration // per export call, like a collector that takes its time
	block chan struct{} // when set, Export waits for it to be closed (a collector that does not answer)
}

func (c *capture) Export(ctx context.Context, recs []sdklog.Record) error {
	if c.block != nil {
		select {
		case <-c.block:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	time.Sleep(c.delay)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fail {
		return errors.New("down")
	}
	for _, r := range recs {
		c.recs = append(c.recs, r.Clone())
	}
	return nil
}
func (c *capture) Shutdown(context.Context) error   { return nil }
func (c *capture) ForceFlush(context.Context) error { return nil }
func (c *capture) all() []sdklog.Record {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]sdklog.Record(nil), c.recs...)
}

// newEmitterRecorder records through a synchronous processor: every record is exported at once.
func newEmitterRecorder(t *testing.T, exp sdklog.Exporter) EmitterRecorder {
	t.Helper()
	acks := auditing.NewAcks()
	lp := sdklog.NewLoggerProvider(sdklog.WithProcessor(sdklog.NewSimpleProcessor(auditing.AckExporter(exp, acks))))
	t.Cleanup(func() { _ = lp.Shutdown(context.Background()) })
	return EmitterRecorder{Em: auditing.NewActionEmitter(lp, nil), Acks: acks, Flush: lp.ForceFlush, Server: "https://idp.example.com:8443"}
}

// newQueueRecorder is the service's own pipeline: the library's queue with room for so many records and no wait for room.
func newQueueRecorder(t *testing.T, exp sdklog.Exporter, queue int) EmitterRecorder {
	t.Helper()
	acks := auditing.NewAcks()
	lp := sdklog.NewLoggerProvider(sdklog.WithProcessor(audit.NewQueue(auditing.AckExporter(exp, acks),
		audit.WithQueueWriter(audit.WriterAction), audit.WithQueueLimits(auditQueueBytes, queue), audit.WithQueueWait(0))))
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = lp.Shutdown(ctx)
	})
	return EmitterRecorder{Em: auditing.NewActionEmitter(lp, nil), Acks: acks, Flush: lp.ForceFlush, Server: "https://idp.example.com:8443"}
}

func attrOf(r sdklog.Record, key string) string {
	var v string
	r.WalkAttributes(func(kv attribute.KeyValue) bool {
		if string(kv.Key) == key {
			v = kv.Value.Emit()
			return false
		}
		return true
	})
	return v
}

func TestEmitterRecorder(t *testing.T) {
	exp := &capture{}
	rec := newEmitterRecorder(t, exp)
	actor := Identity{Username: "alice", Groups: []string{"/example-admins"}, Class: ClassHuman}
	two := 2
	id := func() string { return audit.NewRequestID() }
	r1, r2, r3, r4 := id(), id(), id(), id()
	for _, e := range []Entry{
		{Actor: actor, Action: ActionCreate, Group: "/projects", Phase: PhaseAllowed, RequestID: r1},
		{Actor: actor, Action: ActionCreate, Group: "/projects", Phase: PhaseDone, Success: true, Status: 201, RequestID: r1},
		{Actor: actor, Action: ActionJoin, Group: "/projects", Person: "bob", PersonID: "id-bob", Phase: PhaseAllowed, RequestID: r2},
		{Actor: actor, Action: ActionJoin, Group: "/projects", Person: "bob", PersonID: "id-bob", Phase: PhaseDone, Unknown: true, RequestID: r2},
		{Actor: actor, Action: ActionDelete, Group: "/projects", MemberCount: &two, Phase: PhaseAllowed, RequestID: r3},
		{Actor: actor, Action: ActionLeave, Group: "/projects", Person: "bob", PersonID: "id-bob", Phase: PhaseAllowed, RequestID: r3},
		{Actor: actor, Action: ActionLeave, Group: "/projects", Person: "carol", PersonID: "id-carol", Phase: PhaseAllowed, RequestID: r3},
		{Actor: actor, Action: ActionDelete, Group: "/projects", MemberCount: &two, Phase: PhaseDone, Success: false, RequestID: r3},
		{Actor: actor, Action: ActionDelete, Group: "/admins", Phase: PhaseRefused, Code: CodeProtected, Reason: ReasonGroupProtected, RequestID: id()},
		{Actor: actor, Action: ActionJoin, Group: "/admins", Person: "bob", Phase: PhaseRefused, Code: CodeProtected, Reason: ReasonGroupProtected, RequestID: id()},
		{Actor: actor, Action: ActionJoin, Phase: PhaseRefused, Code: CodeFullNames, Reason: ReasonGroupNamesNotFull, RequestID: id()},
		{Actor: actor, Action: ActionRead, Phase: PhaseRefused, Code: CodeNotAdministrator, Reason: ReasonNotAdministrator, Method: "GET", RequestID: r4},
		{Actor: Identity{Username: "agent-x", Class: ClassAgent, OnBehalfOf: "alice",
			Delegation: []Link{{Class: ClassAgent, Subject: "agent-x"}, {Class: ClassHuman, Subject: "alice"}}}, Action: ActionCreate, Phase: PhaseRefused,
			Code: CodeNotSignedIn, Reason: ReasonHumanRequired, RequestID: id()},
	} {
		e.Method, e.Path = "POST", "/identity/v1/groups"
		var err error
		if e.Phase == PhaseAllowed {
			err = rec.RecordIntents(context.Background(), []Entry{e})
		} else {
			err = rec.Record(context.Background(), e)
		}
		if err != nil {
			t.Fatalf("%+v: %v", e, err)
		}
	}
	recs := exp.all()
	if len(recs) != 13 {
		t.Fatalf("%d records", len(recs))
	}
	seen := map[string]bool{}
	for _, r := range recs {
		audittest.AssertConformant(t, audit.WriterAction, r)
		if r.InstrumentationScope().Name != "github.com/krateo-platformops/identity-lifecycle/audit/action" {
			t.Fatalf("scope %q", r.InstrumentationScope().Name)
		}
		if attrOf(r, audit.KeyServerAddress) != "idp.example.com:8443" {
			t.Fatalf("server.address %q", attrOf(r, audit.KeyServerAddress))
		}
		// No Kubernetes object is named: there is none.
		if attrOf(r, audit.KeyObjectResource) != "" || attrOf(r, audit.KeyObjectName) != "" {
			t.Fatalf("an object is named on %s", attrOf(r, audit.KeyAction))
		}
		k, ok := audit.RecordKeyOf(attrsOf(r))
		if !ok || seen[k] {
			t.Fatalf("record key %q: ok=%v, duplicate=%v", k, ok, seen[k])
		}
		seen[k] = true
	}
	// The delegated refusal: the outermost actor is the user, the person is on_behalf_of, and the class comes from the token.
	last := recs[len(recs)-1]
	if attrOf(last, audit.KeyUserName) != "agent-x" || attrOf(last, audit.KeyActorClass) != "agent" || attrOf(last, audit.KeyDenialReason) != "human_required" {
		t.Fatalf("%v", attrsOf(last))
	}
	if n := attrOf(recs[4], audit.KeyGroupMemberCount); n != "2" {
		t.Fatalf("member_count %q", n)
	}
	if attrOf(recs[3], audit.KeyOutcome) != audit.OutcomeUnknown {
		t.Fatalf("an unknown outcome is written as unknown: %q", attrOf(recs[3], audit.KeyOutcome))
	}
}

func attrsOf(r sdklog.Record) []attribute.KeyValue {
	var out []attribute.KeyValue
	r.WalkAttributes(func(kv attribute.KeyValue) bool { out = append(out, kv); return true })
	return out
}

func TestIntentNeedsTheAcknowledgement(t *testing.T) {
	exp := &capture{fail: true}
	rec := newEmitterRecorder(t, exp)
	rec.Wait = 300 * time.Millisecond
	e := Entry{Actor: Identity{Username: "alice", Class: ClassHuman}, Action: ActionDelete, Group: "/g", Phase: PhaseAllowed, Method: "DELETE", RequestID: audit.NewRequestID()}
	if err := rec.Record(context.Background(), e); err == nil {
		t.Fatal("the intent was taken although the exporter failed")
	}
	if err := (EmitterRecorder{}).Record(context.Background(), Entry{Phase: PhaseAllowed}); err == nil {
		t.Fatal("accepted with the audit plane off")
	}
}

// A deletion with people: the group's intent and one membership.leave intent per person, ONE request id, all accepted.
func TestDeletionIntentsShareOneRequestID(t *testing.T) {
	exp := &capture{}
	rec := newEmitterRecorder(t, exp)
	n := 3
	id := audit.NewRequestID()
	es := []Entry{{Actor: Identity{Username: "alice", Class: ClassHuman}, Action: ActionDelete, Group: "/g", MemberCount: &n, RequestID: id, Phase: PhaseAllowed}}
	for i := 0; i < n; i++ {
		es = append(es, Entry{Actor: es[0].Actor, Action: ActionLeave, Group: "/g", Person: fmt.Sprint("p", i), PersonID: fmt.Sprint("id", i), RequestID: id, Phase: PhaseAllowed})
	}
	if err := rec.RecordIntents(context.Background(), es); err != nil {
		t.Fatal(err)
	}
	if err := rec.Record(context.Background(), Entry{Actor: es[0].Actor, Action: ActionDelete, Group: "/g", MemberCount: &n, RequestID: id, Phase: PhaseDone, Success: true}); err != nil {
		t.Fatal(err)
	}
	keys := map[string]bool{}
	for _, r := range exp.all() {
		audittest.AssertConformant(t, audit.WriterAction, r)
		if attrOf(r, audit.KeyRequestID) != id {
			t.Fatal("another request id")
		}
		k, _ := audit.RecordKeyOf(attrsOf(r))
		keys[k] = true
	}
	if len(keys) != 5 {
		t.Fatalf("%d distinct keys, want 5", len(keys))
	}
}

// The request's trace context is handed to the library: the record carries the trace of the click.
func TestRecordCarriesTheTrace(t *testing.T) {
	exp := &capture{}
	rec := newEmitterRecorder(t, exp)
	tid, _ := trace.TraceIDFromHex("0af7651916cd43dd8448eb211c80319c")
	sid, _ := trace.SpanIDFromHex("b7ad6b7169203331")
	ctx := trace.ContextWithRemoteSpanContext(context.Background(), trace.NewSpanContext(trace.SpanContextConfig{TraceID: tid, SpanID: sid, TraceFlags: trace.FlagsSampled}))
	if err := rec.Record(ctx, Entry{Actor: Identity{Username: "alice", Class: ClassHuman}, Action: ActionDescribe, Group: "/g", Phase: PhaseRefused, Reason: ReasonGroupProtected, RequestID: audit.NewRequestID()}); err != nil {
		t.Fatal(err)
	}
	if got := exp.all()[0].TraceID(); got != tid {
		t.Fatalf("trace id %s", got)
	}
}

// 10,000 people in one deletion: 10,001 intents, all in the queue at once, all acknowledged. The time and the memory
// are logged; the queue (AuditQueueSize) and the batch (the library's 512) are what the service runs with.
func TestTenThousandIntentsAreAllAcknowledged(t *testing.T) {
	exp := &capture{delay: 20 * time.Millisecond}
	rec := newQueueRecorder(t, exp, AuditQueueSize)
	rec.Wait = 30 * time.Second
	n := CountCap
	id := audit.NewRequestID()
	actor := Identity{Username: "alice", Class: ClassHuman}
	es := []Entry{{Actor: actor, Action: ActionDelete, Group: "/big", MemberCount: &n, RequestID: id, Phase: PhaseAllowed}}
	for i := 0; i < n; i++ {
		es = append(es, Entry{Actor: actor, Action: ActionLeave, Group: "/big", Person: fmt.Sprint("p", i), PersonID: fmt.Sprintf("id-%05d", i), RequestID: id, Phase: PhaseAllowed})
	}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	start := time.Now()
	if err := rec.RecordIntents(context.Background(), es); err != nil {
		t.Fatalf("not all accepted: %v", err)
	}
	took := time.Since(start)
	runtime.ReadMemStats(&after)
	if got := len(exp.all()); got != n+1 {
		t.Fatalf("%d records exported", got)
	}
	t.Logf("10,001 intents acknowledged in %s; allocated %d MiB in total; queue %d, batch 512, collector %s per batch of 512",
		took.Round(time.Millisecond), (after.TotalAlloc-before.TotalAlloc)>>20, AuditQueueSize, exp.delay)
}

// A queue that is full loses records, and a lost record shows up as not accepted: nothing is deleted.
func TestFullQueueIsNotAccepted(t *testing.T) {
	block := make(chan struct{})
	exp := &capture{block: block}
	rec := newQueueRecorder(t, exp, 64)
	rec.Wait = 500 * time.Millisecond
	defer close(block)
	n := 200
	id := audit.NewRequestID()
	actor := Identity{Username: "alice", Class: ClassHuman}
	es := []Entry{{Actor: actor, Action: ActionDelete, Group: "/big", MemberCount: &n, RequestID: id, Phase: PhaseAllowed}}
	for i := 0; i < n; i++ {
		es = append(es, Entry{Actor: actor, Action: ActionLeave, Group: "/big", Person: fmt.Sprint("p", i), PersonID: fmt.Sprint("id", i), RequestID: id, Phase: PhaseAllowed})
	}
	if err := rec.RecordIntents(context.Background(), es); err == nil {
		t.Fatal("200 intents were accepted by a queue of 64 and a collector that does not answer")
	}
}

// ---- through the service ----

func TestDeletionWritesOneIntentPerPersonAndOneResult(t *testing.T) {
	r := newRig(t)
	g := r.prov.add("/projects/team")
	for _, u := range []string{"bob", "carol", "dave"} {
		r.prov.join(g, r.prov.person(u))
	}
	if w := r.change("DELETE", "/"+g.ID+"?people=3", ""); w.Code != 204 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	es := r.rec.entries
	if len(es) != 5 {
		t.Fatalf("%d records: %+v", len(es), es)
	}
	id := es[0].RequestID
	if id == "" {
		t.Fatal("no request id")
	}
	leaves := 0
	for i, e := range es {
		if e.RequestID != id {
			t.Fatalf("record %d has another request id", i)
		}
		switch {
		case i < 4 && e.Phase != PhaseAllowed, i == 4 && e.Phase != PhaseDone:
			t.Fatalf("record %d phase %s", i, e.Phase)
		case e.Action == ActionLeave:
			leaves++
			if e.PersonID == "" || e.Person == "" || e.MemberCount != nil {
				t.Fatalf("%+v", e)
			}
		case e.Action == ActionDelete:
			if e.MemberCount == nil || *e.MemberCount != 3 {
				t.Fatalf("member count on %+v", e)
			}
		}
	}
	if leaves != 3 || es[4].Action != ActionDelete || !es[4].Success {
		t.Fatalf("%+v", es)
	}
}

// One intent that is not accepted: nothing is deleted, and a result with failure closes the ones that were.
func TestDeletionWithALostIntentDeletesNothing(t *testing.T) {
	r := newRig(t)
	g := r.prov.add("/projects/team")
	for _, u := range []string{"bob", "carol"} {
		r.prov.join(g, r.prov.person(u))
	}
	r.rec.failIntent = 3
	refused(t, r.change("DELETE", "/"+g.ID+"?people=2", ""), 503, CodeUnavailable)
	if r.prov.byName("/projects/team") == nil {
		t.Fatal("the group was deleted although an intent was not accepted")
	}
	last := lastEntry(r)
	if last.Phase != PhaseDone || last.Success || last.Action != ActionDelete || last.RequestID != r.rec.entries[0].RequestID {
		t.Fatalf("no failure result closes the intents: %+v", last)
	}
}

// The collector is away: the change is refused with 503, nothing is changed.
func TestCollectorAwayRefusesTheChange(t *testing.T) {
	r := newRig(t)
	g := r.prov.add("/projects")
	exp := &capture{fail: true}
	rec := newEmitterRecorder(t, exp)
	rec.Wait = 300 * time.Millisecond
	r.svc.Recorder = rec
	w := r.change("PATCH", "/"+g.ID, `{"description":"d"}`)
	refused(t, w, 503, CodeUnavailable)
	if w.Header().Get("Retry-After") == "" {
		t.Fatal("provider_unavailable without Retry-After")
	}
	if r.prov.byName("/projects").Description == "d" {
		t.Fatal("changed although the intent was not accepted")
	}
}

// Two changes to the same group at the same time: the records do not get mixed up.
func TestConcurrentChangesKeepTheirOwnRequestIDs(t *testing.T) {
	r := newRig(t)
	g := r.prov.add("/projects")
	const n = 20
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			r.change("PATCH", "/"+g.ID, fmt.Sprintf(`{"description":"d%d"}`, i))
		}(i)
	}
	wg.Wait()
	byID := map[string][]Entry{}
	r.rec.mu.Lock()
	for _, e := range r.rec.entries {
		byID[e.RequestID] = append(byID[e.RequestID], e)
	}
	r.rec.mu.Unlock()
	if len(byID) != n {
		t.Fatalf("%d request ids for %d changes", len(byID), n)
	}
	for id, es := range byID {
		if len(es) != 2 || es[0].Phase != PhaseAllowed || es[1].Phase != PhaseDone {
			t.Fatalf("%s: %+v", id, es)
		}
	}
}

func TestTooManyPeopleIsRecordedAsGroupTooLarge(t *testing.T) {
	r := newRig(t)
	g := r.prov.add("/big")
	for i := 0; i < CountCap+1; i++ {
		r.prov.join(g, r.prov.person(fmt.Sprint("p", i)))
	}
	refused(t, r.change("DELETE", "/"+g.ID+"?people=10000", ""), 409, CodeTooManyPeople)
	e := lastEntry(r)
	if e.Phase != PhaseRefused || e.Reason != audit.DenialReasonGroupTooLarge || e.Group != "/big" {
		t.Fatalf("%+v", e)
	}
}

// An input error before anything was sent leaves no record.
func TestInputErrorsLeaveNoRecord(t *testing.T) {
	r := newRig(t)
	r.prov.add("/x")
	before := len(r.rec.entries)
	refused(t, r.change("POST", "", `{"name":"Bad Name"}`), 422, CodeInvalidName)
	refused(t, r.change("PATCH", "/nonexistent", `{"description":"d"}`), 404, CodeNotFound)
	refused(t, r.change("POST", "", `not json`), 400, CodeBadRequest)
	if len(r.rec.entries) != before {
		t.Fatalf("records for input errors: %+v", r.rec.entries[before:])
	}
}

// The person's id is carried by the membership actions only: on a group's creation, description or deletion the audit
// library does not take it.
func TestOnlyJoinAndLeaveCarryThePersonsID(t *testing.T) {
	r := EmitterRecorder{}
	for _, action := range []string{ActionCreate, ActionDescribe, ActionDelete, ActionJoin, ActionLeave, ""} {
		ev := r.event(Entry{Action: action, PersonID: "id-1", Person: "alice", Group: "/example"})
		want := action == ActionJoin || action == ActionLeave
		if got := ev.AffectedUserUID != ""; got != want {
			t.Errorf("action %q: AffectedUserUID set = %v, want %v", action, got, want)
		}
	}
}
