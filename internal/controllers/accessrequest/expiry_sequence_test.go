package accessrequest

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm/hubspot"
)

// An EXPIRED request (undecided after accessRequest.retention.undecidedAfter) takes the way of a REFUSED one at the CRM cleanup, the
// sequence that erases a contact and makes it again included. These run the same harness as the refused request's tests, through the SWEEP.

// newExpiredRecHarness is newRecHarness with the request undecided and past its date: no decision, no stamp, no outcome on the contact.
func newExpiredRecHarness(t *testing.T, mutate func(*accessrequestv1alpha1.AccessRequest), cfgs ...func(*hubspot.Config)) *recHarness {
	t.Helper()
	h := newRecHarness(t, mutate, cfgs...)
	ctx := context.Background()
	cr := h.mustExist("old")
	cr.Spec.Decision = accessrequestv1alpha1.DecisionPending
	delete(cr.Annotations, accessrequestv1alpha1.AnnotationDecidedBy)
	delete(cr.Annotations, accessrequestv1alpha1.AnnotationDecidedValue)
	if err := h.kube.Update(ctx, cr); err != nil {
		t.Fatal(err)
	}
	cr = h.mustExist("old")
	shown, expires := metav1.NewTime(h.now.Add(-25*time.Hour)), metav1.NewTime(h.now.Add(-time.Hour))
	cr.Status.Phase, cr.Status.DecidedBy, cr.Status.DecidedAt = accessrequestv1alpha1.PhasePending, "", nil
	cr.Status.UndecidedShownAt, cr.Status.UndecidedExpiresAt = &shown, &expires
	if err := h.kube.Status().Update(ctx, cr); err != nil {
		t.Fatal(err)
	}
	h.ret.undecided = undecidedPeriod
	delete(h.gw.contacts["42"].props, hubspot.PropertyAccess)
	return h
}

func (h *recHarness) openSequence(phase string) {
	h.t.Helper()
	cr := h.mustExist("old")
	cr.Status.CRM.RecreatePhase, cr.Status.CRM.RecreateOldContactID = phase, "42"
	if err := h.kube.Status().Update(context.Background(), cr); err != nil {
		h.t.Fatal(err)
	}
}

func (h *recHarness) assertExpiredRecords(cleanupBody string) {
	h.t.Helper()
	// Failed tries (the contact made again is not visible at once) and the end of the old contact's watching leave results of their own.
	n := 0
	for _, e := range h.sink.results(auditActionCRMCleanup) {
		if e.Message == cleanupBody && e.Outcome == audit.OutcomeSuccess {
			n++
		}
	}
	if n != 1 {
		h.t.Fatalf("%d result records say %q, want 1: %+v", n, cleanupBody, h.sink.results(auditActionCRMCleanup))
	}
	if expired, deleted := h.expiryActions(); expired == 0 || deleted == 0 {
		h.t.Fatalf("records: expiry %d, deletion %d", expired, deleted)
	}
}

func TestAnExpiredRequestWithTheTickIsErasedAndMadeAgain(t *testing.T) {
	h := newExpiredRecHarness(t, nil)
	h.drive(30)
	h.assertSequenceDone()
	h.assertExpiredRecords(bodyExpCRMRecreated)
}

func TestAnExpiredRequestWithoutTheTickIsErasedAndNothingIsMade(t *testing.T) {
	h := newExpiredRecHarness(t, func(cr *accessrequestv1alpha1.AccessRequest) { cr.Spec.ConsentNewsletter = false })
	delete(h.gw.sub, h.email)
	h.drive(30)
	h.mustBeDeleted("old")
	if h.gw.erased != 1 || h.gw.formsSent != 0 || h.gw.subscribed != 0 || len(h.gw.live()) != 0 {
		t.Fatalf("erased %d, made %d, subscribed %d, live %+v; want erased once and nothing made", h.gw.erased, h.gw.formsSent, h.gw.subscribed, h.gw.live())
	}
	h.assertExpiredRecords(bodyExpCRMErased)
}

// The expiry is final: a decision written after it was locked (past the schema's rule, which refuses it) changes nothing and is reported.
func TestADecisionWrittenAfterTheExpiryLockChangesNothing(t *testing.T) {
	for name, when := range map[string]func(h *recHarness, decide func()){
		"before the expiry record": func(h *recHarness, decide func()) {
			h.sink.confirm = false
			h.pass()
			if cr := h.mustExist("old"); cr.Status.Expiry == nil || cr.Status.Expiry.RecordedAt != nil {
				h.t.Fatalf("want locked and not recorded: %+v", cr.Status.Expiry)
			}
			decide()
			h.sink.confirm = true
		},
		"in the middle of the sequence": func(h *recHarness, decide func()) { h.gw.onCall["form"] = decide },
	} {
		t.Run(name, func(t *testing.T) {
			h := newExpiredRecHarness(t, nil)
			when(h, func() {
				h.redecide(accessrequestv1alpha1.DecisionApproved, testAdmin, accessrequestv1alpha1.PhaseEmailQueued)
			})
			h.drive(30)
			h.assertSequenceDone()
			reported := false
			h.rec.mu.Lock()
			defer h.rec.mu.Unlock()
			for _, e := range h.rec.ev {
				reported = reported || strings.Contains(e.Message, "it is ignored")
			}
			if !reported {
				t.Fatalf("the late decision is not reported: %+v", h.rec.ev)
			}
		})
	}
}

// The same after the lock for the reconciler: no user is made for a late approval.
func TestTheReconcilerDoesNotActOnADecisionAfterTheExpiryLock(t *testing.T) {
	cr := newRequest("ada")
	at := metav1.Now()
	cr.Status.Phase = accessrequestv1alpha1.PhasePending
	cr.Status.Expiry = &accessrequestv1alpha1.ExpiryStatus{StartedAt: &at, RequestID: "request-id-1"}
	h := newHarness(t, cr, nil)
	h.decide(accessrequestv1alpha1.DecisionApproved, true)
	for i := 0; i < 3; i++ {
		h.reconcile()
	}
	got := h.get()
	if got.Status.Phase != accessrequestv1alpha1.PhasePending || got.Status.KeycloakUserID != "" {
		t.Fatalf("a late approval was acted on: phase %q, user %q", got.Status.Phase, got.Status.KeycloakUserID)
	}
}

// No outcome and no newsletter step is written to the CRM once the expiry is locked.
func TestNothingIsWrittenToTheCRMForAnExpiredRequest(t *testing.T) {
	h := newExpiredRecHarness(t, nil)
	cr := h.mustExist("old")
	at := metav1.NewTime(h.now)
	cr.Status.Expiry = &accessrequestv1alpha1.ExpiryStatus{StartedAt: &at, RequestID: "request-id-1"}
	cr.Status.CRM.CopiedAt = nil
	cr.Spec.Source = accessrequestv1alpha1.SourcePortal
	e := &external{crm: h.ret.c.crm, ret: h.ret}
	if step, _ := e.crmNext(cr); step != crmNone {
		t.Fatalf("a CRM write is planned: %v", step)
	}
	if e.newsletterInWindow(cr, h.now) {
		t.Fatal("the newsletter step may still be sent")
	}
}

func TestAnExpiredRequestOfAPersonWithAnotherRequestMeansNoSequence(t *testing.T) {
	for _, decision := range []string{accessrequestv1alpha1.DecisionPending, accessrequestv1alpha1.DecisionApproved} {
		t.Run(decision, func(t *testing.T) {
			h := newExpiredRecHarness(t, nil)
			h.gw.lag = 0
			o := h.mustExist("old").DeepCopy()
			o.Name, o.UID, o.ResourceVersion = "other", types.UID("uid-other"), ""
			o.CreationTimestamp = metav1.NewTime(h.now) // far from its own expiry
			o.Spec.Email, o.Spec.Decision = strings.ToUpper(h.email), decision
			o.Status = accessrequestv1alpha1.AccessRequestStatus{}
			if err := h.kube.Create(context.Background(), o); err != nil {
				t.Fatal(err)
			}
			n := h.passesToGone(6)
			h.assertOrdinaryEnd(n, 1)
			if h.gw.erased != 0 || h.gw.formsSent != 0 {
				t.Fatalf("erased %d, made %d although the person has another request", h.gw.erased, h.gw.formsSent)
			}
		})
	}
}

// Another request that itself expired counts like a refused one.
func TestAnotherExpiredRequestDoesNotStopTheSequence(t *testing.T) {
	h := newExpiredRecHarness(t, nil)
	cr := h.mustExist("old")
	o := cr.DeepCopy()
	o.Name, o.UID, o.ResourceVersion = "other", types.UID("uid-other"), ""
	if err := h.kube.Create(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	s := &recreation{r: h.ret, cr: cr}
	if other, err := s.otherOpenRequest(context.Background()); err != nil || !other {
		t.Fatalf("an undecided request counts as open: %v %v", other, err)
	}
	at := metav1.NewTime(h.now)
	o.Status.Expiry = &accessrequestv1alpha1.ExpiryStatus{StartedAt: &at, RequestID: "request-id-2"}
	if err := h.kube.Status().Update(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if other, err := s.otherOpenRequest(context.Background()); err != nil || other {
		t.Fatalf("an expired request counts as refused: %v %v", other, err)
	}
}

func TestAnExpiredRequestNeverErasesAContactThatWasThereBefore(t *testing.T) {
	h := newExpiredRecHarness(t, nil)
	cr := h.mustExist("old")
	cr.Status.CRM.ContactBeforeCopy = accessrequestv1alpha1.CRMContactPresent
	if err := h.kube.Status().Update(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	h.drive(12)
	h.mustBeDeleted("old")
	live := h.gw.live()
	if h.gw.erased != 0 || h.gw.formsSent != 0 || len(live) != 1 || live[0].id != "42" {
		t.Fatalf("erased %d, made %d, live %+v; want the contact that was there before, untouched by any erase", h.gw.erased, h.gw.formsSent, live)
	}
}

// The twin of TestEveryInterruptionOfTheSequenceEndsTheSame: the writes of the expiry itself are among the lost ones.
func TestEveryInterruptionOfAnExpiredRequestEndsTheSame(t *testing.T) {
	clean := newExpiredRecHarness(t, nil)
	clean.drive(30)
	clean.assertSequenceDone()
	if clean.gw.n == 0 || clean.kubeN == 0 {
		t.Fatal("nothing was counted")
	}
	gwCalls, kinds, kubeWrites := clean.gw.n, append([]string(nil), clean.gw.kindsInOrder...), clean.kubeN
	t.Logf("a clean run makes %d CRM calls and %d Kubernetes writes", gwCalls, kubeWrites)
	for k := 1; k <= gwCalls; k++ {
		modes := []bool{false}
		if clean.gw.writeKinds[kinds[k-1]] {
			modes = append(modes, true)
		}
		for _, after := range modes {
			k, after := k, after
			t.Run(fmt.Sprintf("crm call %d (%s) lost, answer lost after the effect: %v", k, kinds[k-1], after), func(t *testing.T) {
				h := newExpiredRecHarness(t, nil)
				h.gw.failAt, h.gw.failAfter = k, after
				h.drive(60)
				h.assertSequenceDone()
			})
		}
	}
	for j := 1; j <= kubeWrites; j++ {
		j := j
		t.Run(fmt.Sprintf("kubernetes write %d lost", j), func(t *testing.T) {
			h := newExpiredRecHarness(t, nil)
			h.kubeAt = j
			h.drive(60)
			h.assertSequenceDone()
		})
	}
}

// An open sequence holds an expired request: the request is the only link to the contact.
func TestAnExpiredRequestWithAnOpenSequenceIsNotDeletedWithTheCRMOff(t *testing.T) {
	h := newExpiredRecHarness(t, nil)
	h.openSequence(accessrequestv1alpha1.CRMRecreateErased)
	h.ret.c.crm = nil
	h.sweeps(3)
	cr := h.mustExist("old")
	if c := cr.GetCondition(accessrequestv1alpha1.TypeRetentionBlocked); c.Status != metav1.ConditionTrue ||
		c.Reason != accessrequestv1alpha1.ReasonCRMCleanupPending || !strings.Contains(c.Message, "erased and made again") {
		t.Fatalf("RetentionBlocked %+v", c)
	}
}

// Undecided, not yet expired, and a sequence open (a decision went back to pending in its middle): it is seen, not silently released.
func TestAnOpenSequenceOfAnUndecidedRequestIsReportedBeforeItsExpiry(t *testing.T) {
	h := newExpiredRecHarness(t, nil)
	h.openSequence(accessrequestv1alpha1.CRMRecreateIntended)
	cr := h.mustExist("old")
	shown, expires := metav1.NewTime(h.now), metav1.NewTime(h.now.Add(24*time.Hour))
	cr.Status.UndecidedShownAt, cr.Status.UndecidedExpiresAt = &shown, &expires
	if err := h.kube.Status().Update(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	h.sweeps(1)
	cr = h.mustExist("old")
	if c := cr.GetCondition(accessrequestv1alpha1.TypeRetentionBlocked); c.Status != metav1.ConditionTrue || cr.Status.Expiry != nil {
		t.Fatalf("RetentionBlocked %+v, expiry %+v", c, cr.Status.Expiry)
	}
}
