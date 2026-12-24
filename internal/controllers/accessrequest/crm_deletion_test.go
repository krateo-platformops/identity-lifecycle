package accessrequest

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"
	"github.com/krateo-platformops/provider-runtime/pkg/reconciler"
	"go.opentelemetry.io/otel/sdk/metric"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm/hubspot"
)

// A request deleted by hand (a decider's delete) runs the same CRM cleanup as retention before its finalizer comes off.

// delSeed is a copied request with the given decision, already carrying the runtime's finalizer.
func delSeed(decision string, copiedAt time.Time, mutate func(*accessrequestv1alpha1.CRMStatus)) *accessrequestv1alpha1.AccessRequest {
	now := time.Now()
	cr := decidedRequest("old", decision, accessrequestv1alpha1.PhaseRejected, time.Hour, now)
	if decision == accessrequestv1alpha1.DecisionPending {
		cr = pendingRequest("old")
	}
	cr.Finalizers = []string{reconciler.FinalizerName}
	cr.Status.CRM = &accessrequestv1alpha1.CRMStatus{
		Provider: "hubspot", CopiedAt: &metav1.Time{Time: copiedAt}, CopyAttemptedAt: &metav1.Time{Time: copiedAt},
		ContactBeforeCopy: accessrequestv1alpha1.CRMContactAbsent, Access: accessrequestv1alpha1.CRMAccessRejected,
	}
	if decision == accessrequestv1alpha1.DecisionApproved {
		cr.Status.CRM.Access = accessrequestv1alpha1.CRMAccessApproved
	}
	if mutate != nil {
		mutate(cr.Status.CRM)
	}
	return cr
}

// delHarness is the main harness with retention's cleanup in place (gw nil: the CRM provider stays the harness's own).
func delHarness(t *testing.T, cr *accessrequestv1alpha1.AccessRequest, gw hubspot.Gateway, cfg hubspot.Config, sinkConfirms bool, opts ...harnessOpt) (*harness, *fakeSink) {
	t.Helper()
	h := newHarness(t, cr, nil, opts...)
	sink := &fakeSink{confirm: sinkConfirms}
	h.c.opts.RetentionAfterDecision = retentionWindow
	mp := metric.NewMeterProvider()
	t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })
	ret, err := newRetention(h.c, time.Second, sink, mp, logging.NewNopLogger())
	if err != nil {
		t.Fatal(err)
	}
	h.c.ret = ret
	if gw != nil {
		h.c.crm = hubspot.NewProviderOn(gw, cfg, h.hsTokenFile)
	}
	return h, sink
}

func (h *harness) deleteByHand() {
	h.t.Helper()
	if err := h.kube.Delete(context.Background(), h.get()); err != nil {
		h.t.Fatal(err)
	}
}

func eraseCfg(afterRejection, afterApproval string) hubspot.Config {
	return hubspot.Config{NewsletterSubscriptionTypeID: 7, AfterRejection: afterRejection, AfterApproval: afterApproval}
}

// rejected + erase: the contact our copy created is erased by id before the request goes; the audit result says erased.
func TestDeletionByHandErasesARejectedRequestsContact(t *testing.T) {
	copied := time.Now().Add(-time.Hour)
	gw := &eraseGateway{fakeGateway: &fakeGateway{contact: &hubspot.Contact{ID: "42", CreatedAt: copied.Add(time.Second)}}}
	h, sink := delHarness(t, delSeed(accessrequestv1alpha1.DecisionRejected, copied, nil), gw, eraseCfg(hubspot.RemovalErase, hubspot.RemovalArchive), true)
	h.deleteByHand()
	if _, err := h.reconcileErr(); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	h.reconcile() // the finalizer comes off once the cleanup is recorded
	h.mustBeGone()
	if got := gw.kinds(); got != "find,subscribed,erase" {
		t.Fatalf("calls = %s", got)
	}
	if body := sink.result(auditActionCRMCleanup).Message; body != bodyDelCRMErased {
		t.Fatalf("audit result %q", body)
	}
	// What HubSpot then holds: nothing for the address, so a new request for it is asked "absent".
	gw.contact = nil
	if present, err := h.c.crm.ContactBeforeCopy(context.Background(), crmRequest(delSeed(accessrequestv1alpha1.DecisionRejected, copied, nil))); err != nil || present {
		t.Fatalf("a new request for the address: present %v, error %v", present, err)
	}
}

// approved + deleted: afterApproval applies.
func TestDeletionByHandFollowsTheDecision(t *testing.T) {
	copied := time.Now().Add(-time.Hour)
	for _, c := range []struct {
		decision, want, body string
		cfg                  hubspot.Config
	}{
		{accessrequestv1alpha1.DecisionApproved, "find,subscribed,archive", bodyDelCRMArchived, eraseCfg(hubspot.RemovalErase, hubspot.RemovalArchive)},
		{accessrequestv1alpha1.DecisionApproved, "find,clear", bodyDelCRMCleared, eraseCfg(hubspot.RemovalErase, hubspot.RemovalKeep)},
		{accessrequestv1alpha1.DecisionRejected, "find,subscribed,erase", bodyDelCRMErased, eraseCfg(hubspot.RemovalErase, hubspot.RemovalKeep)},
		// A decision that is not clearly approved or rejected keeps the contact: only our properties are cleared.
		{accessrequestv1alpha1.DecisionPending, "find,clear", bodyDelCRMCleared, eraseCfg(hubspot.RemovalErase, hubspot.RemovalErase)},
	} {
		t.Run(c.decision+" "+c.want, func(t *testing.T) {
			gw := &eraseGateway{fakeGateway: &fakeGateway{contact: &hubspot.Contact{ID: "42", CreatedAt: copied.Add(time.Second)}}}
			h, sink := delHarness(t, delSeed(c.decision, copied, nil), gw, c.cfg, true)
			h.deleteByHand()
			if _, err := h.reconcileErr(); err != nil {
				t.Fatalf("reconcile: %v", err)
			}
			h.reconcile()
			h.mustBeGone()
			if got := gw.kinds(); got != c.want {
				t.Fatalf("calls = %s, want %s", got, c.want)
			}
			if body := sink.result(auditActionCRMCleanup).Message; body != c.body {
				t.Fatalf("audit result %q, want %q", body, c.body)
			}
		})
	}
}

// HubSpot does not answer: the object stays, the condition says what it waits for, no result is recorded; when it answers, the object goes.
func TestDeletionByHandWaitsForTheCRM(t *testing.T) {
	copied := time.Now().Add(-time.Hour)
	gw := &eraseGateway{fakeGateway: &fakeGateway{contact: &hubspot.Contact{ID: "42", CreatedAt: copied.Add(time.Second)}, findErr: errors.New("hubspot: find contact: unexpected status 503")}}
	h, sink := delHarness(t, delSeed(accessrequestv1alpha1.DecisionRejected, copied, nil), gw, eraseCfg(hubspot.RemovalErase, hubspot.RemovalErase), true)
	h.deleteByHand()
	if _, err := h.reconcileErr(); err == nil {
		t.Fatal("a cleanup that could not be done must not release the request")
	}
	cr := h.get()
	if len(cr.GetFinalizers()) == 0 || cr.DeletionTimestamp.IsZero() {
		t.Fatalf("the request must stay, finalizers %v", cr.GetFinalizers())
	}
	c := cr.GetCondition(accessrequestv1alpha1.TypeCRMSynced)
	if c.Status != metav1.ConditionFalse || c.Reason != accessrequestv1alpha1.ReasonCRMCleanupPending || !strings.Contains(c.Message, "waits for its CRM copy") {
		t.Fatalf("condition %+v", c)
	}
	if st := cr.Status.CRM; st.RetentionDoneAt != nil || st.RetentionNextAttemptAt == nil || st.RetentionFailures != 1 {
		t.Fatalf("status %+v", st)
	}
	if strings.Contains(gw.kinds(), "erase") {
		t.Fatalf("nothing may be erased: %s", gw.kinds())
	}
	// Before the stored delay nothing is called again.
	n := len(gw.calls)
	_, _ = h.reconcileErr()
	if len(gw.calls) != n {
		t.Fatalf("the CRM was called again before its delay: %s", gw.kinds())
	}
	// HubSpot back, the delay over: the cleanup is done and the request goes.
	gw.findErr = nil
	h.advance(time.Hour)
	if _, err := h.reconcileErr(); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	h.reconcile()
	h.mustBeGone()
	if body := sink.resultWith(auditActionCRMCleanup, audit.OutcomeSuccess).Message; body != bodyDelCRMErased {
		t.Fatalf("success result %q", body)
	}
	if body := sink.resultWith(auditActionCRMCleanup, audit.OutcomeFailure).Message; body != bodyDelCRMCleanupFailed {
		t.Fatalf("the failed attempt's result %q", body)
	}
}

// An ActionError (HubSpot refuses to erase a contact in its recycle bin) holds the request with its text.
func TestDeletionByHandHoldsOnAnActionError(t *testing.T) {
	copied := time.Now().Add(-time.Hour)
	gw := &eraseGateway{fakeGateway: &fakeGateway{contact: &hubspot.Contact{ID: "42", CreatedAt: copied.Add(time.Second), Archived: true}}, status: http.StatusNotFound}
	h, _ := delHarness(t, delSeed(accessrequestv1alpha1.DecisionRejected, copied, func(s *accessrequestv1alpha1.CRMStatus) { s.RetentionContactID = "42" }), gw, eraseCfg(hubspot.RemovalErase, hubspot.RemovalErase), true)
	h.deleteByHand()
	if _, err := h.reconcileErr(); err == nil {
		t.Fatal("the request must be held")
	}
	if c := h.get().GetCondition(accessrequestv1alpha1.TypeCRMSynced); !strings.Contains(c.Message, "restore the contact") {
		t.Fatalf("the condition must carry the action: %q", c.Message)
	}
}

// The audit sink does not accept the cleanup's record: the finalizer stays, with the reason.
func TestDeletionByHandWaitsForTheAuditRecord(t *testing.T) {
	copied := time.Now().Add(-time.Hour)
	gw := &eraseGateway{fakeGateway: &fakeGateway{contact: &hubspot.Contact{ID: "42", CreatedAt: copied.Add(time.Second)}}}
	h, _ := delHarness(t, delSeed(accessrequestv1alpha1.DecisionRejected, copied, nil), gw, eraseCfg(hubspot.RemovalErase, hubspot.RemovalErase), false)
	h.deleteByHand()
	if _, err := h.reconcileErr(); err == nil {
		t.Fatal("the request must be held")
	}
	if len(gw.calls) != 0 {
		t.Fatalf("the CRM must not be called before its intent is accepted: %s", gw.kinds())
	}
	if c := h.get().GetCondition(accessrequestv1alpha1.TypeCRMSynced); !strings.Contains(c.Message, "audit record") {
		t.Fatalf("condition %q", c.Message)
	}
}

// Released at once: a request never copied, a CRM that is off, and a cleanup already done and recorded (so that retention's own deletion
// does not clean twice).
func TestDeletionByHandReleasesAtOnce(t *testing.T) {
	copied := time.Now().Add(-time.Hour)
	done := metav1.Time{Time: copied}
	for name, tc := range map[string]struct {
		mutate func(*accessrequestv1alpha1.CRMStatus)
		noCRM  bool
	}{
		"never copied": {mutate: func(s *accessrequestv1alpha1.CRMStatus) {
			*s = accessrequestv1alpha1.CRMStatus{ContactBeforeCopy: accessrequestv1alpha1.CRMContactAbsent}
		}},
		"cleanup done and recorded": {mutate: func(s *accessrequestv1alpha1.CRMStatus) {
			s.RetentionDoneAt, s.RetentionRecordedAt, s.RetentionResult = &done, &done, accessrequestv1alpha1.CRMCleanupErased
		}},
		"the CRM is off": {noCRM: true},
	} {
		t.Run(name, func(t *testing.T) {
			gw := &eraseGateway{fakeGateway: &fakeGateway{contact: &hubspot.Contact{ID: "42", CreatedAt: copied.Add(time.Second)}}}
			var opts []harnessOpt
			if tc.noCRM {
				opts = append(opts, withoutCRM)
			}
			h, _ := delHarness(t, delSeed(accessrequestv1alpha1.DecisionRejected, copied, tc.mutate), gw, eraseCfg(hubspot.RemovalErase, hubspot.RemovalErase), true, opts...)
			if tc.noCRM {
				h.c.crm = nil
			}
			h.deleteByHand()
			if _, err := h.reconcileErr(); err != nil {
				t.Fatalf("reconcile: %v", err)
			}
			h.mustBeGone()
			if len(gw.calls) != 0 {
				t.Fatalf("the CRM must not be called: %s", gw.kinds())
			}
		})
	}
}

// A copy whose answer was lost: copiedAt is missing, the time of the first attempt (stored before the form was sent) stands in. With neither,
// nothing shows that the copy was sent and the contact is kept.
func TestDeletionByHandUsesTheAttemptTimeWhenTheCopyIsNotConfirmed(t *testing.T) {
	copied := time.Now().Add(-time.Hour)
	gw := &eraseGateway{fakeGateway: &fakeGateway{contact: &hubspot.Contact{ID: "42", CreatedAt: copied.Add(time.Second)}}}
	h, _ := delHarness(t, delSeed(accessrequestv1alpha1.DecisionRejected, copied, func(s *accessrequestv1alpha1.CRMStatus) { s.CopiedAt = nil }), gw, eraseCfg(hubspot.RemovalErase, hubspot.RemovalErase), true)
	h.deleteByHand()
	if _, err := h.reconcileErr(); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if got := gw.kinds(); got != "find,subscribed,erase" {
		t.Fatalf("with the attempt time: calls = %s", got)
	}
}

// resultWith is the last result record of the action with the outcome (a failed attempt is merely recorded, a success is confirmed: the last
// result overall is not a stable thing to ask for).
func (s *fakeSink) resultWith(action string, outcome string) audit.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out audit.Event
	for _, e := range append(append([]audit.Event(nil), s.events...), s.recorded...) {
		if e.Action == action && e.RecordPhase == audit.RecordPhaseResult && e.Outcome == outcome {
			out = e
		}
	}
	return out
}

// intentOf is the cleanup's intent record the sink was given.
func (s *fakeSink) intentOf(action string) audit.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out audit.Event
	for _, e := range s.events {
		if e.Action == action && e.RecordPhase == audit.RecordPhaseIntent {
			out = e
		}
	}
	return out
}

// The records of a cleanup started by the deletion say "at the request's deletion", never "after retention"; those of a cleanup retention
// started keep retention's texts even when the deletion finishes it.
func TestAuditTextsFollowHowTheCleanupWasStarted(t *testing.T) {
	copied := time.Now().Add(-time.Hour)
	ours := &hubspot.Contact{ID: "42", CreatedAt: copied.Add(time.Second)}

	gw := &eraseGateway{fakeGateway: &fakeGateway{contact: ours}}
	h, sink := delHarness(t, delSeed(accessrequestv1alpha1.DecisionRejected, copied, nil), gw, eraseCfg(hubspot.RemovalErase, hubspot.RemovalErase), true)
	h.deleteByHand()
	h.reconcile()
	if in, res := sink.intentOf(auditActionCRMCleanup).Message, sink.result(auditActionCRMCleanup).Message; in != bodyDelCRMCleanupStarted || res != bodyDelCRMErased || strings.Contains(in+res, "retention") {
		t.Fatalf("deletion: intent %q, result %q", in, res)
	}

	// An interrupted cleanup that retention started (its intent was accepted) and a deletion finishes: retention's texts.
	gw2 := &eraseGateway{fakeGateway: &fakeGateway{contact: ours}}
	acc := metav1.Time{Time: copied}
	h2, sink2 := delHarness(t, delSeed(accessrequestv1alpha1.DecisionRejected, copied, func(s *accessrequestv1alpha1.CRMStatus) {
		s.RetentionRequestID, s.RetentionIntentAt, s.CleanupStartedBy = "11111111-1111-4111-8111-111111111111", &acc, accessrequestv1alpha1.CRMCleanupStartedByRetention
	}), gw2, eraseCfg(hubspot.RemovalErase, hubspot.RemovalErase), true)
	h2.deleteByHand()
	h2.reconcile()
	if res := sink2.result(auditActionCRMCleanup).Message; res != bodyCRMErased {
		t.Fatalf("a retention cleanup finished by the deletion: result %q, want retention's text", res)
	}
}

func TestDeletionTextsAreFixed(t *testing.T) {
	for _, tx := range []crmTexts{crmTextsFor(&accessrequestv1alpha1.AccessRequest{Status: accessrequestv1alpha1.AccessRequestStatus{CRM: &accessrequestv1alpha1.CRMStatus{CleanupStartedBy: accessrequestv1alpha1.CRMCleanupStartedByDeletion}}})} {
		for _, v := range []string{tx.archived, tx.erased, tx.notFoundRecoverable, tx.cleared, tx.started, tx.failed, tx.notFound} {
			if !strings.Contains(v, "at the request's deletion") || strings.Contains(v, "after retention") || strings.Contains(v, "at retention") {
				t.Fatalf("a text of the deletion says retention: %q", v)
			}
		}
	}
	r := crmTextsFor(&accessrequestv1alpha1.AccessRequest{})
	if r.archived != "crm contact archived after retention" || r.erased != "crm contact erased permanently after retention" || r.cleared != "crm contact properties cleared after retention" ||
		r.started != "crm contact cleanup after retention started" || r.failed != "crm contact cleanup after retention failed" || r.notFound != "crm contact not found at retention: nothing to remove" {
		t.Fatalf("retention's published texts changed: %+v", r)
	}
}

// The sweep and a deletion by hand meet: a decider deletes the request while the sweep is calling the CRM. The cleanup is done and recorded
// once, and the sweep does not delete the request a second time (nor write its deletion records).
func TestSweepMeetsADeletionByHand(t *testing.T) {
	form := at0(2 * retentionWindow)
	gw := &eraseGateway{fakeGateway: &fakeGateway{contact: &hubspot.Contact{ID: "42", CreatedAt: form.Add(time.Second)}}}
	h := hsRetHarness(t, gw.fakeGateway, form, true)
	h.ret.c.crm = hubspot.NewProviderOn(gw, eraseCfg(hubspot.RemovalErase, hubspot.RemovalErase), tokenPath(t))
	cr := h.mustExist("old")
	cr.Finalizers = []string{reconciler.FinalizerName}
	if err := h.kube.Update(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	gw.onFind = func() {
		gw.onFind = nil
		fresh, _ := h.get("old")
		if err := h.kube.Delete(context.Background(), fresh); err != nil {
			t.Error(err)
		}
	}
	h.sweep()
	got := h.mustExist("old")
	if got.DeletionTimestamp.IsZero() {
		t.Fatal("the decider's deletion must stand")
	}
	st := got.Status.CRM
	if st.RetentionDoneAt == nil || st.RetentionRecordedAt == nil || st.RetentionResult != accessrequestv1alpha1.CRMCleanupErased {
		t.Fatalf("status %+v", st)
	}
	if gw.kinds() != "find,subscribed,erase" {
		t.Fatalf("one erase only: %s", gw.kinds())
	}
	for _, a := range h.sink.actions() {
		if a == auditActionRetentionDelete {
			t.Fatal("the sweep must not write the records of a deletion it did not make")
		}
	}
	// A second run of the sweep (and the deletion's own cleanup) find nothing left to do.
	h.sweep()
	if gw.kinds() != "find,subscribed,erase" {
		t.Fatalf("the sweep ran the cleanup again: %s", gw.kinds())
	}
}
