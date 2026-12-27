package accessrequest

import (
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm/hubspot"
)

// A stored time that says when the audit sink accepted a record is taken after the answer, however long the sink took.

const sinkDelay = 20 * time.Second

// slowSink moves the harness clock on while a record that `slow` picks is confirmed, and notes the time of each answer.
func (h *retHarness) slowSink(slow func(audit.Event) bool, each func(audit.Event)) (answered *[]time.Time) {
	answered = &[]time.Time{}
	h.ret.sink = hookSink{h.sink, func(ev audit.Event) {
		if each != nil {
			each(ev)
		}
		if slow(ev) {
			h.now = h.now.Add(sinkDelay)
			*answered = append(*answered, h.now)
		}
	}}
	return answered
}

func wantAcceptedAt(t *testing.T, what string, got *metav1.Time, want time.Time) {
	t.Helper()
	if got == nil || !got.Time.Equal(want) {
		t.Errorf("%s = %v, want the time of the answer, %s", what, got, want)
	}
}

func TestDecisionRecordedAtIsTheTimeOfTheAnswer(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	h := newRetHarness(t, retentionWindow, true, decidedRequest("young", accessrequestv1alpha1.DecisionApproved, accessrequestv1alpha1.PhaseEmailQueued, retentionWindow-time.Hour, now))
	answered := h.slowSink(func(ev audit.Event) bool { return ev.Action == auditActionDecision }, nil)
	h.sweep()
	a := h.mustExist("young").Status.Audit
	if len(*answered) != 1 || a == nil {
		t.Fatalf("answers %d, status %+v", len(*answered), a)
	}
	wantAcceptedAt(t, "decisionRecordedAt", a.DecisionRecordedAt, (*answered)[0])
}

func TestExpiryRecordedAtIsTheTimeOfTheAnswer(t *testing.T) {
	h := dueExpiry(t)
	var stored *metav1.Time
	answered := h.slowSink(func(ev audit.Event) bool { return ev.Action == auditActionExpire }, func(ev audit.Event) {
		// Read while the deletion is announced: the request is deleted afterwards.
		if ev.Action == auditActionRetentionDelete {
			if e := h.mustExist("old").Status.Expiry; e != nil {
				stored = e.RecordedAt
			}
		}
	})
	h.sweep()
	if len(*answered) != 1 {
		t.Fatalf("%d expiry records", len(*answered))
	}
	wantAcceptedAt(t, "expiry.recordedAt", stored, (*answered)[0])
}

func TestCRMCleanupTimesAreThoseOfTheAnswers(t *testing.T) {
	form := at0(2 * retentionWindow)
	gw := &fakeGateway{contact: &hubspot.Contact{ID: "42", CreatedAt: form.Add(time.Second)}}
	h := hsRetHarness(t, gw, form, true)
	var intentAt, recordedAt *metav1.Time
	answered := h.slowSink(func(ev audit.Event) bool { return ev.Action == auditActionCRMCleanup }, func(ev audit.Event) {
		if ev.Action == auditActionRetentionDelete && ev.RecordPhase == audit.RecordPhaseIntent {
			recordedAt = h.mustExist("old").Status.CRM.RetentionRecordedAt
		}
	})
	gw.onArchive = func() { intentAt = h.mustExist("old").Status.CRM.RetentionIntentAt }
	h.sweep()
	if len(*answered) != 2 {
		t.Fatalf("%d records of the cleanup, want its intent and its result", len(*answered))
	}
	wantAcceptedAt(t, "crm.retentionIntentAt", intentAt, (*answered)[0])
	wantAcceptedAt(t, "crm.retentionRecordedAt", recordedAt, (*answered)[1])
}

func TestASubscribersIntentAtIsTheTimeOfTheAnswer(t *testing.T) {
	h, sg := subscriberHarness(t, accessrequestv1alpha1.DecisionRejected, accessrequestv1alpha1.CRMContactAbsent, func(g *subGateway) { g.status = "UNSUBSCRIBED" })
	h.watch("42", hubspot.RemovalErase)
	h.now = h.now.Add(DefaultSubscriberLookEvery + time.Minute)
	var stored *metav1.Time
	answered := h.slowSink(func(ev audit.Event) bool { return ev.RecordPhase == audit.RecordPhaseIntent }, func(ev audit.Event) {
		// Read while the result is confirmed: the object is deleted afterwards.
		if o, ok := h.subscriber("42"); ok && ev.RecordPhase == audit.RecordPhaseResult && stored == nil {
			stored = o.Status.IntentAt
		}
	})
	h.pass(h.watcher())
	if len(*answered) != 1 || count(sg.fakeGateway, "erase") != 1 {
		t.Fatalf("intents %d, calls %s", len(*answered), sg.kinds())
	}
	wantAcceptedAt(t, "intentAt", stored, (*answered)[0])
}
