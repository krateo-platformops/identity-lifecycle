package userlifecycle

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/audit/audittest"
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp"
	sdklog "go.opentelemetry.io/otel/sdk/log"

	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
	at "github.com/krateo-platformops/identity-lifecycle/internal/auditing/auditingtest"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
)

// keptExporter keeps a copy of what it passes on.
type keptExporter struct {
	sdklog.Exporter
	records []sdklog.Record
}

func (e *keptExporter) Export(ctx context.Context, recs []sdklog.Record) error {
	for i := range recs {
		e.records = append(e.records, recs[i].Clone())
	}
	return e.Exporter.Export(ctx, recs)
}

// refusingGateway is a provider that refuses the delete.
type refusingGateway struct{ *deleteGateway }

func (g refusingGateway) DeleteUser(_ context.Context, id string) (idp.Write, error) {
	g.deleted = append(g.deleted, id)
	return idp.Write{Method: http.MethodDelete, Status: http.StatusForbidden}, errors.New("refused")
}

// Every record a deletion of an account leaves passes the schema's own check, and none is one the audit library counts as not allowed:
// the intent and the result of a deletion that is made, of one the provider refuses, and of an account that was gone already. The records
// are the ones the controller really writes: the intent goes through the acknowledged sink, as in the running controller.
func TestTheRecordsOfAnAccountDeletionPassTheAuditSchema(t *testing.T) {
	col := &at.Collector{}
	srv := httptest.NewServer(col)
	t.Cleanup(srv.Close)
	exp, err := otlploghttp.New(context.Background(), otlploghttp.WithEndpointURL(srv.URL+"/v1/logs"))
	if err != nil {
		t.Fatal(err)
	}
	acks := auditing.NewAcks()
	kept := &keptExporter{Exporter: auditing.AckExporter(exp, acks)}
	lp := sdklog.NewLoggerProvider(sdklog.WithProcessor(sdklog.NewSimpleProcessor(kept)))
	t.Cleanup(func() { _ = lp.Shutdown(context.Background()) })
	h := at.New(t, lp.Logger(auditing.Scope))

	for _, c := range []struct {
		name            string
		set             func(*delFx)
		outcome, status string
	}{
		{"deleted", func(*delFx) {}, audit.OutcomeSuccess, "204"},
		{"refused", func(f *delFx) { f.e.gw = refusingGateway{f.gw} }, audit.OutcomeFailure, "403"},
		{"gone already", func(f *delFx) { f.gw.accountGone = true }, audit.OutcomeSuccess, "404"},
	} {
		f := newDelFx(t, delPeriod)
		f.ended(t)
		// From here on the records are those of the deletion, written and confirmed the way the running controller does it.
		f.e.audit = h.Emitter
		f.e.sink = auditing.AckedSink{Em: h.Emitter, Acks: acks, Flush: lp.ForceFlush}
		c.set(f)
		f.clk.Advance(delPeriod + 2*time.Hour)
		before := len(kept.records)
		for i := 0; i < 6 && len(kept.records) < before+2; i++ {
			f.pass(t)
		}
		got := kept.records[before:]
		if len(got) != 2 {
			t.Fatalf("%s: %d record(s), want the intent and the result", c.name, len(got))
		}
		intent, result := at.Attrs(got[0]), at.Attrs(got[1])
		if intent[audit.KeyAction] != auditActionUserDelete || intent[audit.KeyRecordPhase] != audit.RecordPhaseIntent {
			t.Errorf("%s: the first record is %s %s, want the intent", c.name, intent[audit.KeyAction], intent[audit.KeyRecordPhase])
		}
		if result[audit.KeyAction] != auditActionUserDelete || result[audit.KeyRecordPhase] != audit.RecordPhaseResult ||
			result[audit.KeyOutcome] != c.outcome || result[audit.KeyHTTPStatusCode] != c.status {
			t.Errorf("%s: the second record is %s %s %s %s, want the result %s %s", c.name, result[audit.KeyAction], result[audit.KeyRecordPhase],
				result[audit.KeyOutcome], result[audit.KeyHTTPStatusCode], c.outcome, c.status)
		}
		// The library's check does not ask for these on a record of this writer.
		for i, r := range []map[string]string{intent, result} {
			if r[audit.KeyAffectedUserUID] != accountID || r[audit.KeyIdentityProviderRealm] != realmOfTests || r[audit.KeyRequestID] == "" || r[audit.KeyRequestID] != intent[audit.KeyRequestID] {
				t.Errorf("%s: record %d has the id %q, the realm %q, the request id %q", c.name, i, r[audit.KeyAffectedUserUID], r[audit.KeyIdentityProviderRealm], r[audit.KeyRequestID])
			}
			audittest.AssertConformant(t, audit.WriterController, got[i])
		}
		cr, err := f.get(t)
		if err != nil {
			t.Fatal(err)
		}
		status, _ := strconv.Atoi(c.status)
		audittest.AssertNothingLeftOut(t, f.e.deletionEvent(cr, audit.RecordPhaseIntent, "", 0), got[0])
		audittest.AssertNothingLeftOut(t, f.e.deletionEvent(cr, audit.RecordPhaseResult, c.outcome, status), got[1])
	}

	if found := h.NotAllowed(t); len(found) != 0 {
		t.Errorf("records counted under %s: %v", audit.MetricNotAllowed, found)
	}
	if col.Count() != 6 {
		t.Fatalf("collector got %d records, want 6", col.Count())
	}
	col.CheckAuditschema(t, 6)
}
