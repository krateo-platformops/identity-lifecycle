package accessrequest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
)

// The record of a decision is a result with a request id that the status holds before the record is written: a record written again
// is the same record.

func decisionRecords(h *retHarness) (out []audit.Event) {
	h.sink.mu.Lock()
	defer h.sink.mu.Unlock()
	for _, ev := range h.sink.events {
		if ev.Action == auditActionDecision {
			out = append(out, ev)
		}
	}
	return out
}

// keptDecided is a request inside its window: its decision is recorded and it stays.
func keptDecided() *accessrequestv1alpha1.AccessRequest {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	return decidedRequest("young", accessrequestv1alpha1.DecisionApproved, accessrequestv1alpha1.PhaseEmailQueued, time.Hour, now)
}

// sameRecord checks that the two are one record and that the status holds its id.
func sameRecord(t *testing.T, h *retHarness, evs []audit.Event) {
	t.Helper()
	if len(evs) != 2 {
		t.Fatalf("%d records of the decision, want 2 (the second repeats the first)", len(evs))
	}
	for _, ev := range evs {
		if ev.RecordPhase != audit.RecordPhaseResult || ev.Outcome != audit.OutcomeSuccess || ev.RequestID == "" {
			t.Fatalf("phase %q, outcome %q, request id %q", ev.RecordPhase, ev.Outcome, ev.RequestID)
		}
	}
	if evs[0].RequestID != evs[1].RequestID || evs[0].RecordKey() != evs[1].RecordKey() {
		t.Fatalf("the repeat is another record: %q, then %q", evs[0].RequestID, evs[1].RequestID)
	}
	if a := h.mustExist("young").Status.Audit; a == nil || a.DecisionRequestID != evs[0].RequestID || !recorded(h.mustExist("young")) {
		t.Fatalf("status.audit = %+v", a)
	}
}

func TestARepeatAfterAnUnconfirmedDecisionRecordHasTheSameID(t *testing.T) {
	h := newRetHarness(t, retentionWindow, false, keptDecided())
	h.sweep()
	if a := h.mustExist("young").Status.Audit; a == nil || a.DecisionRequestID == "" || a.DecisionRecordedAt != nil {
		t.Fatalf("status.audit = %+v, want the id noted and no confirmation", a)
	}
	h.sink.confirm = true
	h.sweep()
	sameRecord(t, h, decisionRecords(h))
}

func TestARepeatAfterALostStatusWriteHasTheSameID(t *testing.T) {
	h := newRetHarness(t, retentionWindow, true, keptDecided())
	lost := 0
	h.ret.c.kube = interceptor.NewClient(h.kube.(client.WithWatch), interceptor.Funcs{
		SubResourcePatch: func(ctx context.Context, c client.Client, sub string, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
			if cr, ok := obj.(*accessrequestv1alpha1.AccessRequest); ok && lost == 0 && cr.Status.Audit != nil && cr.Status.Audit.DecisionRecordedAt != nil {
				lost++
				return errors.New("the write is lost")
			}
			return c.SubResource(sub).Patch(ctx, obj, patch, opts...)
		},
	})
	_ = h.ret.sweep(context.Background()) // the record is confirmed and saying so fails
	if lost != 1 || recorded(h.mustExist("young")) {
		t.Fatalf("lost %d writes, status.audit %+v", lost, h.mustExist("young").Status.Audit)
	}
	h.sweep()
	sameRecord(t, h, decisionRecords(h))
}

func TestTheDecisionRequestIDIsStoredBeforeTheRecord(t *testing.T) {
	h := newRetHarness(t, retentionWindow, true, keptDecided())
	stored := ""
	h.ret.sink = hookSink{h.sink, func(ev audit.Event) {
		if a := h.mustExist("young").Status.Audit; ev.Action == auditActionDecision && a != nil {
			stored = a.DecisionRequestID
		}
	}}
	h.sweep()
	evs := decisionRecords(h)
	if len(evs) != 1 || stored == "" || stored != evs[0].RequestID {
		t.Fatalf("stored %q when the record was written, records %+v", stored, evs)
	}
}

// Another decision is another record: it does not take the id of the one before.
func TestAnotherDecisionHasAnotherRequestID(t *testing.T) {
	h := newRetHarness(t, retentionWindow, false, keptDecided())
	h.sweep()
	cr := h.mustExist("young")
	cr.Spec.Decision = accessrequestv1alpha1.DecisionRejected
	cr.Annotations[accessrequestv1alpha1.AnnotationDecidedValue] = accessrequestv1alpha1.DecisionRejected
	if err := h.kube.Update(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	cr = h.mustExist("young")
	cr.Status.Phase = accessrequestv1alpha1.PhaseRejected
	at := cr.Status.DecidedAt.DeepCopy()
	at.Time = at.Add(time.Minute)
	cr.Status.DecidedAt = at
	if err := h.kube.Status().Update(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	h.sweep()
	evs := decisionRecords(h)
	if len(evs) != 2 || evs[0].RequestID == evs[1].RequestID {
		t.Fatalf("records %+v", evs)
	}
}
