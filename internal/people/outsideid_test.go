package people

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/audit/audittest"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
	"github.com/krateo-platformops/identity-lifecycle/internal/people/provider"
	"github.com/krateo-platformops/identity-lifecycle/internal/people/record"
)

// failingWrites is a store whose writes fail without an answer.
type failingWrites struct{ record.Store }

func (failingWrites) Create(context.Context, string, string) (record.Record, error) {
	return record.Record{}, errors.New("no answer")
}

// An account of an outside directory that is not imported has an id that contains a name. A change of it goes through, and
// from the request to the record as it leaves the process, and in the log, that id is nowhere.
func TestAnIdWithANameIsNeverWritten(t *testing.T) {
	const deactivated, active = userlifecyclev1alpha1.StateDeactivated, userlifecyclev1alpha1.StateActive
	const missing, marked = audit.ReasonMissing, audit.ReasonIncomplete
	// put adds a record of the person; accountID is the account it noted.
	put := func(state, accountID string) func(*testing.T, *app) {
		return func(t *testing.T, a *app) {
			o := object("x", "jo.outside", state)
			o.Status.AccountID = accountID
			if err := a.client.Create(context.Background(), o); err != nil {
				t.Fatal(err)
			}
		}
	}
	const shown = `{"username":"jo.outside","uid":"uid-1","generation":1}`
	for _, c := range []struct {
		name, token, method, action, body string
		prepare                           func(*testing.T, *app)
		status                            int
		outcomes                          string       // of the records, in their order; an intent has none
		reason                            string       // the denial reason
		id                                audit.Reason // what the check says of the id that is not there
	}{
		{name: "ended", action: "/deactivate", status: 202, outcomes: "intent success", id: missing},
		{name: "brought back", action: "/reactivate", body: shown, prepare: put(deactivated, outside.ID), status: 202, outcomes: "intent success", id: missing},
		{name: "a write that failed", action: "/deactivate", status: 503, outcomes: "intent unknown", id: missing,
			prepare: func(_ *testing.T, a *app) { a.g.Records = failingWrites{a.g.Records} }},
		{name: "protected", action: "/deactivate", status: 403, outcomes: "denied", reason: audit.DenialReasonAccountProtected, id: missing,
			prepare: func(_ *testing.T, a *app) { a.g.Config.ProtectedUsernames = []string{"jo.outside"} }},
		{name: "one's own", action: "/deactivate", status: 403, outcomes: "denied", reason: audit.DenialReasonOwnAccess, id: missing,
			prepare: func(_ *testing.T, a *app) { a.a.answers[outside.ID] = named("ada") }},
		{name: "no record to bring back", action: "/reactivate", status: 409, outcomes: "denied", reason: audit.DenialReasonStateConflict, id: marked},
		{name: "another account before", action: "/deactivate", body: shown, prepare: put(active, idOnly.ID), status: 409, outcomes: "denied",
			reason: audit.DenialReasonStateConflict, id: marked},
		{name: "the account is gone", action: "/deactivate", status: 409, outcomes: "denied", reason: audit.DenialReasonStateConflict, id: marked,
			prepare: func(t *testing.T, a *app) {
				put(active, outside.ID)(t, a)
				a.p.Accounts = a.p.Accounts[:len(a.p.Accounts)-1]
			}},
		{name: "protection unknown", action: "/deactivate", status: 503, outcomes: "denied", reason: audit.DenialReasonProtectionUnknown, id: marked,
			prepare: func(_ *testing.T, a *app) { a.g.Config.ProtectedUsernames = []string{"nobody.example"} }},
		{name: "a service account", action: "/deactivate", status: 403, outcomes: "denied", reason: audit.DenialReasonSubjectNotAPerson,
			prepare: func(_ *testing.T, a *app) { a.p.ServiceAccounts[outside.ID] = true }},
		{name: "before the lookup", token: "stale", action: "/deactivate", status: 403, outcomes: "denied", reason: audit.DenialReasonStepUpRequired},
		{name: "a refused read", method: http.MethodGet, status: 403, outcomes: "denied", reason: audit.DenialReasonNotAdministrator,
			prepare: func(_ *testing.T, a *app) { a.denied["get/"] = true }},
		{name: "a read", method: http.MethodGet, status: 200},
		{name: "a read without an answer", method: http.MethodGet, status: 503,
			prepare: func(_ *testing.T, a *app) { a.p.Fail["Account"] = errors.New("down") }},
	} {
		t.Run(c.name, func(t *testing.T) {
			a := newApp(t)
			a.p.Accounts = append(a.p.Accounts, provider.Account{ID: outside.ID, Username: "jo.outside", Enabled: true})
			if c.prepare != nil {
				c.prepare(t, a)
			}
			var log bytes.Buffer
			got, acks := &keeping{}, auditing.NewAcks()
			lp := sdklog.NewLoggerProvider(sdklog.WithProcessor(sdklog.NewSimpleProcessor(auditing.AckExporter(got, acks))))
			a.s.Log = slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug}))
			a.s.Audit = EmitterAuditor{Em: auditing.NewActionEmitter(lp, sdkmetric.NewMeterProvider()), Acks: acks, Flush: lp.ForceFlush,
				Server: "https://idp.example.com", Log: a.s.Log, Wait: time.Second}
			token, method, body := "ada", http.MethodPost, `{"username":"jo.outside"}`
			if c.token != "" {
				token = c.token
			}
			if c.method != "" {
				method = c.method
			}
			if c.body != "" {
				body = c.body
			}
			if status, answer := a.call(token, method, "/"+outside.ID+c.action, body); status != c.status {
				t.Fatal(status, answer)
			}
			var outcomes []string
			requests := map[string]bool{}
			for _, r := range got.records {
				attrs := audittest.Attributes(r)
				outcome := valueOf(attrs, audit.KeyOutcome)
				if outcome == "" {
					outcome = valueOf(attrs, audit.KeyRecordPhase)
				}
				outcomes = append(outcomes, outcome)
				requests[valueOf(attrs, audit.KeyRequestID)] = true
				if v := valueOf(attrs, audit.KeyDenialReason); v != c.reason {
					t.Errorf("reason %q, want %q", v, c.reason)
				}
				if s := fmt.Sprint(attrs, r.Body()); strings.Contains(s, nameInID) || valueOf(attrs, audit.KeyAffectedUserUID) != "" {
					t.Errorf("the id is in the record: %s", s)
				}
				var said audit.Reason
				for _, v := range audit.CheckRecordStrict(audit.WriterAction, r.EventName(), attrs) {
					switch {
					case v.Key == audit.KeyAffectedUserUID:
						said = v.Reason
					case v.Key == audit.KeyAffectedUser && c.name == "the account is gone": // nobody to ask authn about
					default:
						t.Errorf("%s: %s", outcome, v)
					}
				}
				if said != c.id {
					t.Errorf("%s: the check says %q of the id, want %q", outcome, said, c.id)
				}
			}
			if o := strings.Join(outcomes, " "); o != c.outcomes || len(requests) > 1 {
				t.Errorf("records %q with %d request ids, want %q with one", o, len(requests), c.outcomes)
			}
			if strings.Contains(log.String(), nameInID) {
				t.Errorf("the id is in the log: %s", log.String())
			}
		})
	}
}
