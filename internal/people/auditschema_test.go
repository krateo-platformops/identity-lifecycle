package people

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/audit/audittest"
	"go.opentelemetry.io/otel/attribute"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"

	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
	"github.com/krateo-platformops/identity-lifecycle/internal/people/record"
	"github.com/krateo-platformops/identity-lifecycle/internal/serve"
)

// Every record the service can write goes through the audit library's own check (writer class action), in every shape
// the request paths can give it.

// shapes are the people a record can be about. An id with another form than an account's is never taken from a request
// before the lookup.
var (
	noPerson = Subject{}
	idOnly   = Subject{ID: "0b2c6c1e-1111-4222-8333-944455556666"}
	known    = Subject{ID: idOnly.ID, PlatformName: "joexample", Record: "jo-example-1a2b3c4d", RecordUID: objectUID, Generation: 3}
	unnamed  = Subject{ID: idOnly.ID, Record: "jo-example-1a2b3c4d"}
	made     = Subject{ID: idOnly.ID, PlatformName: "joexample", Record: "jo-example-1a2b3c4d", New: true, RecordUID: objectUID, Generation: 1}
	own      = Subject{ID: idOnly.ID, PlatformName: "ada", Record: "jo-example-1a2b3c4d"}
	// An account of an outside directory that is not imported: its id contains the name it has there.
	outside = Subject{ID: "f:" + idOnly.ID + ":" + nameInID, PlatformName: "joexample", Record: "jo-example-1a2b3c4d"}
)

// objectUID is the uid of a UserLifecycle.
const objectUID = "0b2c6c1e-5555-4666-8777-988899990000"

// nameInID is the name in the id of outside.
const nameInID = "name-in-the-id"

func allEntries() (changes, refusals []Entry) {
	human := serve.Identity{Username: "ada", Class: "human"}
	entryOf := func(action, code string, s Subject) Entry {
		return Entry{Actor: human, Action: action, Code: code, Subject: s, RequestID: audit.NewRequestID(), Method: http.MethodPost}
	}
	beforeLookup := []string{CodeNotAdministrator, CodeHumanRequired, CodeGroupNames, CodeStepUp, CodeOrigin}
	stateful := []string{record.RefusalSeveralObjects, record.RefusalRecordElsewhere, record.RefusalRecordOtherAccount,
		record.RefusalRecordNoAccount, record.RefusalChangedMeanwhile, CodeRecordIncomplete, CodeNothingToBring,
		CodeDeletionRequested, CodeDeletionRecorded, CodeAccountLinked, CodeDisabledElsewhere}
	for _, action := range append([]string{record.ActionDeactivate, record.ActionReactivate}, deletionActions...) {
		for _, s := range []Subject{known, unnamed, made, outside} {
			for _, code := range []string{"", CodeOutcomeUnknown, record.RefusalChangedMeanwhile} {
				e := entryOf(action, code, s)
				if code != "" {
					e.Err = errors.New("x")
				}
				changes = append(changes, e)
			}
		}
		for _, code := range beforeLookup {
			refusals = append(refusals, entryOf(action, code, noPerson), entryOf(action, code, idOnly), entryOf(action, code, outside))
		}
		for _, s := range []Subject{noPerson, idOnly, known, unnamed, outside} {
			refusals = append(refusals, entryOf(action, CodeProtectionUnknown, s))
		}
		for _, code := range []string{CodeAccountProtected, CodeNotAPerson, CodeLastAdministrator} {
			refusals = append(refusals, entryOf(action, code, known), entryOf(action, code, unnamed), entryOf(action, code, outside))
		}
		for _, code := range stateful {
			refusals = append(refusals, entryOf(action, code, known), entryOf(action, code, unnamed), entryOf(action, code, outside))
		}
		// The account is gone: the id only where the address had one.
		refusals = append(refusals, entryOf(action, CodeAccountGone, noPerson), entryOf(action, CodeAccountGone, idOnly), entryOf(action, CodeAccountGone, outside))
		refusals = append(refusals, entryOf(action, CodeOwnAccess, own), entryOf(action, CodeOwnAccess, unnamed), entryOf(action, CodeOwnAccess, outside))
	}
	for _, code := range beforeLookup {
		refusals = append(refusals, entryOf(ActionRead, code, noPerson), entryOf(ActionRead, code, idOnly), entryOf(ActionRead, code, outside))
	}
	// On behalf of somebody else, through an agent.
	e := entryOf(record.ActionDeactivate, "", known)
	e.Actor.Class, e.Actor.OnBehalfOf = serve.ClassAgent, "ada"
	e.Actor.Delegation = []serve.Link{{Class: serve.ClassAgent, Subject: "helper-agent"}, {Class: serve.ClassHuman, Subject: "ada"}}
	changes = append(changes, e)
	// The person affected has the actor's own name, outside a refusal of one's own access: a change, and a refusal.
	changes = append(changes, entryOf(record.ActionDeactivate, "", own))
	refusals = append(refusals, entryOf(record.ActionDeactivate, CodeProtectionUnknown, own))
	return changes, refusals
}

// keeping collects the records as they would leave the process.
type keeping struct{ records []sdklog.Record }

func (k *keeping) Export(_ context.Context, r []sdklog.Record) error {
	for _, x := range r {
		k.records = append(k.records, x.Clone())
	}
	return nil
}
func (*keeping) Shutdown(context.Context) error   { return nil }
func (*keeping) ForceFlush(context.Context) error { return nil }

// written is every shape of allEntries as it would leave the process, each record with the entry it was made from.
func written(t *testing.T) ([]sdklog.Record, []Entry) {
	t.Helper()
	got := &keeping{}
	lp := sdklog.NewLoggerProvider(sdklog.WithProcessor(sdklog.NewSimpleProcessor(got)))
	a := EmitterAuditor{Em: auditing.NewActionEmitter(lp, sdkmetric.NewMeterProvider()), Server: "https://idp.example.com:8443/auth", Realm: "people"}
	ctx := context.Background()
	var entries []Entry
	emit := func(what Entry, ev audit.Event) {
		if err := a.Em.EmitChecked(ctx, ev); err != nil {
			t.Errorf("%s %s %+v: %v", what.Action, what.Code, what.Subject, err)
			return
		}
		audittest.AssertNothingLeftOut(t, ev, got.records[len(got.records)-1])
		entries = append(entries, what)
	}
	changes, refusals := allEntries()
	for _, e := range changes {
		emit(e, a.intent(e))
		emit(e, a.result(e))
	}
	for _, e := range refusals {
		ev, ok := a.refusal(e)
		if !ok {
			t.Errorf("%s %s: no record", e.Action, e.Code)
			continue
		}
		emit(e, ev)
	}
	if len(got.records) == 0 || len(got.records) != len(entries) {
		t.Fatalf("%d records of %d written", len(got.records), len(entries))
	}
	return got.records, entries
}

// The library's check does not ask for any of this: a record has one target, the object said in full where there is one
// and the identity provider where there is none; and the verb is the store's: create for a new object, else patch.
func TestEveryRecordNamesItsTarget(t *testing.T) {
	records, entries := written(t)
	keys := []string{audit.KeyObjectAPIGroup, audit.KeyObjectAPIVersion, audit.KeyObjectResource, audit.KeyObjectName,
		audit.KeyObjectScope, audit.KeyPreview, audit.KeyServerAddress, audit.KeyVerb, audit.KeyObjectUID, audit.KeyObjectGeneration}
	seen := map[string]int{}
	for i, r := range records {
		e := entries[i]
		has := map[string]string{}
		for _, kv := range audittest.Attributes(r) {
			has[string(kv.Key)] = kv.Value.Emit()
		}
		verb := "patch"
		switch {
		case e.Action == ActionRead:
			verb = "get"
		case e.Subject.New:
			verb = "create"
		}
		// The library writes the host and the port of the address, not the scheme or the path.
		want := map[string]string{audit.KeyVerb: verb, audit.KeyServerAddress: "idp.example.com:8443"}
		if e.Subject.Record != "" && !short(e) {
			want = map[string]string{audit.KeyVerb: verb, audit.KeyObjectAPIGroup: "identity.krateo.io",
				audit.KeyObjectAPIVersion: "v1alpha1", audit.KeyObjectResource: "userlifecycles",
				audit.KeyObjectName: e.Subject.Record, audit.KeyObjectScope: "cluster", audit.KeyPreview: "false",
				audit.KeyObjectUID: e.Subject.RecordUID}
			// Only of a change that was made.
			if has[audit.KeyOutcome] == audit.OutcomeSuccess && e.Subject.Generation > 0 {
				want[audit.KeyObjectGeneration] = strconv.FormatInt(e.Subject.Generation, 10)
			}
		}
		for _, k := range keys {
			if v, there := has[k]; v != want[k] || there != (want[k] != "") {
				t.Errorf("record %d %s %s %+v: %s is %q, want %q", i, e.Action, e.Code, e.Subject, k, v, want[k])
			}
		}
		seen[verb]++
	}
	// The control: all three verbs are among the shapes.
	if len(seen) != 3 {
		t.Errorf("verbs seen: %v", seen)
	}
}

// actionNames are the names the records must have, written out: the library's check takes any action it knows, so a request recorded as an
// end of access would pass it.
var actionNames = map[string]string{
	ActionRead:                    "user.read",
	record.ActionDeactivate:       "user.deactivate",
	record.ActionReactivate:       "user.reactivate",
	record.ActionRequestDeletion:  "user.deletion_request",
	record.ActionWithdrawDeletion: "user.deletion_withdraw",
}

// Every record has the name of its own action: the intent, and the result whether the change was made, failed, is unknown or was refused.
func TestEveryRecordNamesItsAction(t *testing.T) {
	records, entries := written(t)
	seen := map[string]int{}
	for i, r := range records {
		e, attrs := entries[i], audittest.Attributes(r)
		want := actionNames[e.Action]
		if got := valueOf(attrs, audit.KeyAction); want == "" || got != want {
			t.Errorf("record %d %s %q: action %q, want %q", i, e.Action, e.Code, got, want)
		}
		seen[e.Action+" "+valueOf(attrs, audit.KeyOutcome)]++
	}
	// The control: each change is among the shapes with each of its records ("" is the intent).
	for action := range actionNames {
		for _, outcome := range []string{"", audit.OutcomeSuccess, audit.OutcomeFailure, audit.OutcomeUnknown, audit.OutcomeDenied} {
			if action != ActionRead && seen[action+" "+outcome] == 0 {
				t.Errorf("no record of %s with the outcome %q", action, outcome)
			}
		}
	}
}

// short: the record has the library's short form. It is a refused read, or a refusal that counts as made before the person
// was looked up.
func short(e Entry) bool {
	return e.Action == ActionRead || slices.Contains(audit.ReasonsBeforePersonLookup(), denialReasons[e.Code])
}

func valueOf(attrs []attribute.KeyValue, key string) string {
	for _, kv := range attrs {
		if string(kv.Key) == key {
			return kv.Value.Emit()
		}
	}
	return ""
}

// What the library's check says of each record is known exactly: nothing, or that the id or the platform's name of the
// person is not there. An id that is left out is a marked gap on the two refusals that may have none, else it is missing.
func TestWhatTheCheckSaysOfEveryRecord(t *testing.T) {
	records, entries := written(t)
	found := map[audit.Violation]int{}
	for i, r := range records {
		e, attrs := entries[i], audittest.Attributes(r)
		id := e.Subject.ID
		if id == outside.ID {
			id = ""
		}
		if got := valueOf(attrs, audit.KeyAffectedUserUID); got != id {
			t.Errorf("record %d %s %s: id %q, want %q", i, e.Action, e.Code, got, id)
		}
		if strings.Contains(fmt.Sprint(attrs, r.Body()), nameInID) {
			t.Errorf("record %d %s %s: the name in the id is in the record", i, e.Action, e.Code)
		}
		if strings.Contains(valueOf(attrs, audit.KeyIncomplete), audit.MarkerRefusedValue) {
			t.Errorf("record %d %s %s: a value was refused", i, e.Action, e.Code)
		}
		want := map[audit.Violation]bool{}
		if !short(e) {
			if id == "" {
				reason := audit.ReasonMissing
				switch valueOf(attrs, audit.KeyDenialReason) {
				case audit.DenialReasonStateConflict, audit.DenialReasonProtectionUnknown:
					reason = audit.ReasonIncomplete
				}
				want[audit.Violation{Key: audit.KeyAffectedUserUID, Reason: reason}] = true
			}
			if n := e.Subject.PlatformName; n == "" || (n == e.Actor.Username && e.Code != CodeOwnAccess) {
				want[audit.Violation{Key: audit.KeyAffectedUser, Reason: audit.ReasonIncomplete}] = true
			}
		}
		got := map[audit.Violation]bool{}
		for _, v := range audit.CheckRecordStrict(audit.WriterAction, r.EventName(), attrs) {
			got[v] = true
			found[v]++
		}
		if !maps.Equal(got, want) {
			t.Errorf("record %d %s %s %+v: the check says %v, want %v", i, e.Action, e.Code, e.Subject, got, want)
		}
	}
	// The control: all three findings are among the shapes.
	if len(found) != 3 {
		t.Errorf("found %v", found)
	}
	t.Logf("%d records, %v", len(records), found)
}

// Records that are wrong on purpose are found, by the reason that is meant.
func TestWrongRecordsAreFound(t *testing.T) {
	records, entries := written(t)
	first := func(fits func(Entry, []attribute.KeyValue) bool) []attribute.KeyValue {
		t.Helper()
		for i, r := range records {
			if attrs := audittest.Attributes(r); fits(entries[i], attrs) {
				return attrs
			}
		}
		t.Fatal("no such record")
		return nil
	}
	with := func(attrs []attribute.KeyValue, key, value string) []attribute.KeyValue {
		out := slices.DeleteFunc(slices.Clone(attrs), func(kv attribute.KeyValue) bool { return string(kv.Key) == key })
		return append(out, attribute.String(key, value))
	}
	success := first(func(e Entry, a []attribute.KeyValue) bool {
		return valueOf(a, audit.KeyOutcome) == audit.OutcomeSuccess && e.Subject == known && e.Actor.OnBehalfOf == ""
	})
	read := first(func(e Entry, _ []attribute.KeyValue) bool { return e.Action == ActionRead && e.Subject == idOnly })
	notPerson := first(func(e Entry, _ []attribute.KeyValue) bool { return e.Code == CodeNotAPerson })
	protected := first(func(e Entry, _ []attribute.KeyValue) bool {
		return e.Code == CodeAccountProtected && e.Subject == known
	})
	for _, c := range []struct {
		name  string
		attrs []attribute.KeyValue
		want  audit.Violation
	}{
		{"the person is the actor", with(success, audit.KeyAffectedUser, "ada"), audit.Violation{Key: audit.KeyAffectedUser, Reason: audit.ReasonAffectedUserIsActor}},
		{"a refused read with a name", with(read, audit.KeyAffectedUser, "joexample"), audit.Violation{Key: audit.KeyAffectedUser, Reason: audit.ReasonNotOnEarlyRefusal}},
		{"a read that was answered", with(read, audit.KeyOutcome, audit.OutcomeSuccess), audit.Violation{Key: audit.KeyOutcome, Reason: audit.ReasonUnexpected}},
		{"no person, with a name", with(notPerson, audit.KeyAffectedUser, "joexample"), audit.Violation{Key: audit.KeyAffectedUser, Reason: audit.ReasonNotOnEarlyRefusal}},
		{"a reason of a person on a group", with(protected, audit.KeyAction, audit.ActionGroupDescribe), audit.Violation{Key: audit.KeyDenialReason, Reason: audit.ReasonUnexpected}},
	} {
		if vs := audit.Check(audit.WriterAction, c.attrs); !slices.Contains(vs, c.want) {
			t.Errorf("%s: %v, want %v", c.name, vs, c.want)
		}
	}
}

type refusingExporter struct {
	sdklog.Exporter
	err error
}

func (e refusingExporter) Export(context.Context, []sdklog.Record) error { return e.err }
func (refusingExporter) Shutdown(context.Context) error                  { return nil }
func (refusingExporter) ForceFlush(context.Context) error                { return nil }

// An intent counts only once the sink accepted it.
func TestIntentNeedsAnAcknowledgement(t *testing.T) {
	for _, down := range []error{nil, errors.New("down")} {
		acks := auditing.NewAcks()
		lp := sdklog.NewLoggerProvider(sdklog.WithProcessor(sdklog.NewSimpleProcessor(
			auditing.AckExporter(refusingExporter{err: down}, acks))))
		a := EmitterAuditor{Em: auditing.NewActionEmitter(lp, sdkmetric.NewMeterProvider()), Acks: acks, Flush: lp.ForceFlush,
			Server: "https://idp.example.com", Wait: 200 * 1000 * 1000}
		err := a.Intent(context.Background(), entry())
		if (err == nil) != (down == nil) {
			t.Errorf("sink error %v: intent says %v", down, err)
		}
		_ = lp.Shutdown(context.Background())
	}
}
