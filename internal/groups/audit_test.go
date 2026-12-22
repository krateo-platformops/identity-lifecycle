package groups

import (
	"context"
	"errors"
	"testing"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/audit/audittest"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
	"go.opentelemetry.io/otel/log"
	sdklog "go.opentelemetry.io/otel/sdk/log"
)

type capture struct {
	recs []sdklog.Record
	fail bool
}

func (c *capture) Export(_ context.Context, recs []sdklog.Record) error {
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

var _ log.Logger = nil

func newEmitterRecorder(t *testing.T, exp *capture) EmitterRecorder {
	acks := auditing.NewAcks()
	lp := sdklog.NewLoggerProvider(sdklog.WithProcessor(sdklog.NewSimpleProcessor(auditing.AckExporter(exp, acks))))
	t.Cleanup(func() { _ = lp.Shutdown(context.Background()) })
	em := auditing.NewProviderEmitter(lp, "", nil)
	return EmitterRecorder{Em: em, Acks: acks, Flush: lp.ForceFlush}
}

func TestEmitterRecorder(t *testing.T) {
	exp := &capture{}
	rec := newEmitterRecorder(t, exp)
	actor := Identity{Username: "alice", Groups: []string{"/example-admins"}, Class: ClassHuman}
	for _, e := range []Entry{
		{Actor: actor, Action: ActionCreate, Group: "/projects", Phase: PhaseAllowed},
		{Actor: actor, Action: ActionCreate, Group: "/projects", Phase: PhaseDone, Success: true, Status: 201},
		{Actor: actor, Action: ActionDelete, Group: "/projects", Phase: PhaseDone, Success: false, Status: 503},
		{Actor: actor, Action: ActionJoin, Group: "/projects", Person: "bob", Phase: PhaseAllowed},
		{Actor: actor, Action: ActionLeave, Group: "/projects", Person: "bob", Phase: PhaseDone, Success: true, Status: 204},
		{Actor: actor, Action: ActionDescribe, Group: "/projects", Phase: PhaseRefused, Code: CodeProtected, Status: 403},
		{Actor: actor, Phase: PhaseRefused, Code: CodeNotSignedIn, Status: 401},
		{Actor: Identity{Username: "agent-x", Class: ClassAgent, OnBehalfOf: "alice",
			Delegation: []Link{{ClassAgent, "agent-x"}, {ClassHuman, "alice"}}}, Phase: PhaseRefused, Code: CodeNotSignedIn, Status: 401},
	} {
		e.Method, e.Path = "POST", "/identity/v1/groups"
		if err := rec.Record(context.Background(), e); err != nil {
			t.Fatalf("%+v: %v", e, err)
		}
	}
	if len(exp.recs) != 8 {
		t.Fatalf("%d records", len(exp.recs))
	}
	for _, r := range exp.recs {
		audittest.AssertConformant(t, audit.WriterController, r)
	}
}

func TestAllowedRecordNeedsTheAcknowledgement(t *testing.T) {
	exp := &capture{fail: true}
	rec := newEmitterRecorder(t, exp)
	rec.Wait = 300 * 1e6
	err := rec.Record(context.Background(), Entry{Actor: Identity{Username: "alice"}, Action: ActionDelete, Group: "/g", Phase: PhaseAllowed, Method: "DELETE", Path: "/identity/v1/groups/x"})
	if err == nil {
		t.Fatal("the allowed record was taken although the exporter failed")
	}
	if err := (EmitterRecorder{}).Record(context.Background(), Entry{Phase: PhaseAllowed}); err == nil {
		t.Fatal("accepted with the audit plane off")
	}
}
