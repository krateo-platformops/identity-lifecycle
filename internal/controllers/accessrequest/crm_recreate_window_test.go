package accessrequest

import (
	"context"
	"fmt"
	"testing"
	"time"

	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm/hubspot"
	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

// A decision that changes in the middle of the sequence dates the decision anew, and with it the retention window. These tests go through the
// retention's SWEEP (never straight to the cleanup): the sweep is the only thing that continues a sequence, and it must do so whatever the
// window says; the request itself stays until the new window has ended.

// redecide does what the reconciler does when a decider changes the decision: the decision, the server-side stamp, the phase the controller
// answers with, and the decision's date (now).
func (h *recHarness) redecide(decision, by, phase string) {
	h.t.Helper()
	cr := h.mustExist("old")
	cr.Spec.Decision = decision
	if cr.Annotations == nil {
		cr.Annotations = map[string]string{}
	}
	cr.Annotations[accessrequestv1alpha1.AnnotationDecidedBy] = by
	cr.Annotations[accessrequestv1alpha1.AnnotationDecidedValue] = decision
	if err := h.kube.Update(context.Background(), cr); err != nil {
		h.t.Fatal(err)
	}
	cr = h.mustExist("old")
	at := metav1.NewTime(h.now)
	cr.Status.Phase, cr.Status.DecidedBy, cr.Status.DecidedAt = phase, by, &at
	if err := h.kube.Status().Update(context.Background(), cr); err != nil {
		h.t.Fatal(err)
	}
}

// sweeps runs n sweeps of the retention, each an hour and a minute after the one before (the whole run stays inside a 24 hour window).
func (h *recHarness) sweeps(n int) {
	h.t.Helper()
	for i := 0; i < n; i++ {
		h.pass()
		h.now = h.now.Add(time.Hour + time.Minute)
	}
}

// windowCase brings a refused request to the phase and returns what must hold when it goes on.
type windowCase struct {
	name  string
	phase string
	// reach puts the request into the phase.
	reach func(t *testing.T, h *recHarness)
	// erased, made, subscribedCalls: what the CRM has seen when the sequence has gone to its end (erased 0: it was never begun).
	erased, forms, subscribed int
}

func windowCases() []windowCase {
	return []windowCase{
		{name: "Intended", phase: accessrequestv1alpha1.CRMRecreateIntended, erased: 0, forms: 0, subscribed: 0,
			reach: func(t *testing.T, h *recHarness) {
				h.gw.failAt = nth(cleanCallOrder(t, h.gw.lag), "erase", false)
				h.pass()
				h.gw.failAt = 0
			}},
		{name: "Erased", phase: accessrequestv1alpha1.CRMRecreateErased, erased: 1, forms: 1, subscribed: 1,
			reach: func(t *testing.T, h *recHarness) {
				h.gw.failAt = nth(cleanCallOrder(t, h.gw.lag), "form", false)
				h.pass()
				h.gw.failAt = 0
			}},
		{name: "Created", phase: accessrequestv1alpha1.CRMRecreateCreated, erased: 1, forms: 1, subscribed: 1,
			reach: func(t *testing.T, h *recHarness) { h.gw.failSet = 1; h.pass() }},
		{name: "Taken", phase: accessrequestv1alpha1.CRMRecreateTaken, erased: 1, forms: 0, subscribed: 1,
			reach: func(t *testing.T, h *recHarness) {
				cat := consentCatalog()
				h.ret.c.opts.Consent = cat
				tickOnTheOldObject(h, cat)
				h.gw.failSet = 1
				taken := false
				h.gw.onStep = func(kind string) { // somebody else makes the address between our erase and our read of it
					h.gw.mu.Lock()
					defer h.gw.mu.Unlock()
					if kind == "find" && h.gw.erased == 1 && !taken {
						taken = true
						h.gw.nextID++
						id := fmt.Sprint(h.gw.nextID)
						h.gw.contacts[id] = &recContact{id: id, email: h.email, created: h.now}
					}
				}
				h.pass()
				h.gw.onStep = nil
			}},
		{name: "Subscribed", phase: accessrequestv1alpha1.CRMRecreateSubscribed, erased: 1, forms: 1, subscribed: 1,
			reach: func(t *testing.T, h *recHarness) {
				// The phase is stored after the subscription and before the result: a stored phase that is read back after a restart.
				h.gw.failSet = 1
				h.pass()
				cr := h.mustExist("old")
				cr.Status.CRM.RecreatePhase = accessrequestv1alpha1.CRMRecreateSubscribed
				if err := h.kube.Status().Update(context.Background(), cr); err != nil {
					t.Fatal(err)
				}
			}},
	}
}

func newWindowHarness(t *testing.T, c windowCase) *recHarness {
	var h *recHarness
	if c.name == "Taken" {
		h = newRecHarness(t, func(cr *accessrequestv1alpha1.AccessRequest) { cr.Spec.ConsentNewsletter = false }, withoutConfiguredText)
	} else {
		h = newRecHarness(t, nil)
	}
	h.gw.lag = 0
	c.reach(t, h)
	if got := hasRequestPhase(h); got != c.phase {
		t.Fatalf("the request is in phase %q, want %q", got, c.phase)
	}
	// Getting there failed a cleanup on purpose, and the window of the request was over: its back-off has to be over and its report cleared, so
	// that what the tests read comes from the passes after the decision changed.
	h.now = h.now.Add(2 * time.Minute)
	cr := h.mustExist("old")
	cr.SetConditions(commonv1.Condition{Type: accessrequestv1alpha1.TypeRetentionBlocked, Status: metav1.ConditionFalse, LastTransitionTime: metav1.Now(), Reason: accessrequestv1alpha1.ReasonRetentionClear})
	if err := h.kube.Status().Update(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	return h
}

// assertWindowEnd: past the new window the request goes, and the CRM is not touched a second time.
func assertWindowEnd(t *testing.T, h *recHarness) {
	t.Helper()
	erased, forms, set := h.gw.erased, h.gw.formsSent, h.gw.subscribed
	h.now = h.now.Add(25 * time.Hour)
	h.sweeps(3)
	h.mustBeDeleted("old")
	if h.gw.erased != erased || h.gw.formsSent != forms || h.gw.subscribed != set {
		t.Fatalf("after the window the CRM saw more: erased %d (was %d), forms %d (was %d), subscriptions %d (was %d)",
			h.gw.erased, erased, h.gw.formsSent, forms, h.gw.subscribed, set)
	}
}

// Approved in the middle of the sequence, in each phase: the sweep goes on to the end, the request stays, the contact is there and subscribed.
func TestASequenceGoesOnThroughTheSweepWhenTheRequestIsApproved(t *testing.T) {
	for _, c := range windowCases() {
		t.Run(c.name, func(t *testing.T) {
			h := newWindowHarness(t, c)
			h.redecide(accessrequestv1alpha1.DecisionApproved, testAdmin+"-2", accessrequestv1alpha1.PhaseEmailQueued)
			h.sweeps(6)
			cr := h.mustExist("old") // the new window has not passed: the request stays
			if got := hasRequestPhase(h); got != "" {
				t.Fatalf("the sequence stands still in phase %q", got)
			}
			if h.gw.erased != c.erased || h.gw.formsSent != c.forms {
				t.Fatalf("erased %d (want %d), contacts made %d (want %d)", h.gw.erased, c.erased, h.gw.formsSent, c.forms)
			}
			if c.erased == 1 {
				if h.gw.sub[h.email] != "SUBSCRIBED" && c.name != "Subscribed" {
					t.Fatalf("subscription %q, want SUBSCRIBED", h.gw.sub[h.email])
				}
				if cr.Status.CRM.RetentionDoneAt == nil {
					t.Fatalf("the CRM part is not recorded as done: %+v", cr.Status.CRM)
				}
				if live := h.gw.live(); len(live) != 1 || live[0].id == "42" {
					t.Fatalf("live contacts %+v, want exactly one new contact", live)
				}
			} else {
				// nothing was erased: the copy is handed back to the reconciler, which writes the outcome of the approval
				if cr.Status.CRM.CleanupStartedBy != "" || cr.Status.CRM.RetentionNextAttemptAt != nil || cr.Status.CRM.RetentionFailures != 0 {
					t.Fatalf("the copy was not handed back: %+v", cr.Status.CRM)
				}
				if live := h.gw.live(); len(live) != 1 || live[0].id != "42" {
					t.Fatalf("live contacts %+v, want the first contact", live)
				}
			}
			if o, ok := h.subscriber("42"); ok && o.Status.Recreate != nil && o.Status.Recreate.Phase != "" {
				t.Fatalf("the old object is still muted: %+v", o.Status.Recreate)
			}
			if c := cr.GetCondition(accessrequestv1alpha1.TypeRetentionBlocked); c.Status == metav1.ConditionTrue {
				t.Fatalf("the request is reported as blocked: %+v", c)
			}
			assertWindowEnd(t, h)
		})
	}
}

// Approved while the person's account is still being provisioned: the sequence goes on, the request is not touched.
func TestASequenceGoesOnWhileTheAccountIsBeingProvisioned(t *testing.T) {
	for _, phase := range []string{accessrequestv1alpha1.PhaseApproved, accessrequestv1alpha1.PhaseUserCreated} {
		t.Run(phase, func(t *testing.T) {
			h := newWindowHarness(t, windowCases()[1])
			h.redecide(accessrequestv1alpha1.DecisionApproved, testAdmin+"-2", phase)
			h.sweeps(4)
			h.mustExist("old")
			if got := hasRequestPhase(h); got != "" {
				t.Fatalf("the sequence stands still in phase %q", got)
			}
			if h.gw.erased != 1 || h.gw.formsSent != 1 || h.gw.sub[h.email] != "SUBSCRIBED" {
				t.Fatalf("erased %d, made %d, subscription %q", h.gw.erased, h.gw.formsSent, h.gw.sub[h.email])
			}
			if got := h.mustExist("old").Status.Phase; got != phase {
				t.Fatalf("the phase of the request was changed to %q", got)
			}
		})
	}
}

// Refused again, by another decider, while the contact is erased: the sequence goes on, the request stays until the new window has passed,
// and the end sees no second erase and no second form.
func TestASequenceGoesOnWhenAnotherDeciderRefusesAgain(t *testing.T) {
	h := newWindowHarness(t, windowCases()[1])
	h.redecide(accessrequestv1alpha1.DecisionRejected, testAdmin+"-2", accessrequestv1alpha1.PhaseRejected)
	h.sweeps(6)
	h.mustExist("old")
	if h.gw.erased != 1 || h.gw.formsSent != 1 || h.gw.sub[h.email] != "SUBSCRIBED" {
		t.Fatalf("erased %d, made %d, subscription %q", h.gw.erased, h.gw.formsSent, h.gw.sub[h.email])
	}
	if live := h.gw.live(); len(live) != 1 || live[0].id == "42" {
		t.Fatalf("live contacts %+v, want exactly one new contact", live)
	}
	assertWindowEnd(t, h)
}

// A sequence that cannot go on is reported inside the window too: an erased contact that is not made again must be seen.
func TestAStuckSequenceIsReportedInsideTheWindow(t *testing.T) {
	h := newWindowHarness(t, windowCases()[1])
	base := h.rec.count(reasonRetentionBlock)
	h.redecide(accessrequestv1alpha1.DecisionApproved, testAdmin+"-2", accessrequestv1alpha1.PhaseEmailQueued)
	h.ret.c.crm = hubspot.NewProviderOn(h.gw, hubspot.Config{AfterRejection: hubspot.RemovalErase, AfterApproval: hubspot.RemovalErase}, tokenPath(t))
	h.sweeps(2)
	cr := h.mustExist("old")
	if c := cr.GetCondition(accessrequestv1alpha1.TypeRetentionBlocked); c.Status != metav1.ConditionTrue {
		t.Fatalf("a stuck sequence inside the window is not reported: %+v", c)
	}
	if h.rec.count(reasonRetentionBlock) == base {
		t.Fatal("no warning for a stuck sequence")
	}
	if hasRequestPhase(h) != accessrequestv1alpha1.CRMRecreateErased {
		t.Fatalf("phase %q, want Erased", hasRequestPhase(h))
	}
	// and with the CRM copy switched off
	h.ret.c.crm = nil
	h.sweeps(1)
	if got := h.mustExist("old"); got.Status.CRM.RetentionDoneAt != nil || got.Status.CRM.RecreatePhase != accessrequestv1alpha1.CRMRecreateErased {
		t.Fatalf("the request was released while its contact is erased: %+v", got.Status.CRM)
	}
}

// handedOver is the answer of the reconciler's own check before it writes to the CRM copy: "" when it may write.
func (h *recHarness) handedOver() string {
	h.t.Helper()
	e := &external{crm: h.ret.c.crm, reader: h.kube, ret: h.ret, now: h.ret.c.now}
	why, _ := e.crmHandedOver(context.Background(), h.mustExist("old"))
	return why
}

// A decision changed before the erase: the failed attempt is handed back by the SWEEP, from what is stored (the first pass stops after it
// stored the failed attempt, as a restart would; the second finds the stored marks and no sequence), and the reconciler may write the outcome.
func TestTheCopyIsHandedBackFromWhatIsStoredWhenTheDecisionChangedBeforeTheErase(t *testing.T) {
	h := newWindowHarness(t, windowCases()[0])
	base := h.rec.count(reasonRetentionBlock)
	h.redecide(accessrequestv1alpha1.DecisionApproved, testAdmin+"-2", accessrequestv1alpha1.PhaseEmailQueued)
	h.sweeps(1)
	cr := h.mustExist("old")
	if cr.Status.CRM.RecreatePhase != "" || cr.Status.CRM.CleanupStartedBy == "" || h.handedOver() == "" {
		t.Fatalf("the first pass did not leave the marks of the failed attempt: %+v (handed over %q)", cr.Status.CRM, h.handedOver())
	}
	if c := cr.GetCondition(accessrequestv1alpha1.TypeRetentionBlocked); c.Status == metav1.ConditionTrue || h.rec.count(reasonRetentionBlock) != base {
		t.Fatalf("a decision changed before the erase was warned about: %+v", c)
	}
	h.sweeps(1)
	cr = h.mustExist("old")
	if st := cr.Status.CRM; st.CleanupStartedBy != "" || st.RetentionFailures != 0 || st.RetentionNextAttemptAt != nil || st.RetentionRequestID != "" || st.RetentionContactID != "" {
		t.Fatalf("the failed attempt was not handed back: %+v", st)
	}
	if why := h.handedOver(); why != "" {
		t.Fatalf("the reconciler may not write the outcome of the approval: %q", why)
	}
	if h.gw.eraseCalls != 0 || h.gw.formCalls != 0 {
		t.Fatalf("erase calls %d, forms %d", h.gw.eraseCalls, h.gw.formCalls)
	}
	assertWindowEnd(t, h)
}

// The mute is taken off before the request is cleared. The patch of the old object fails once (a conflict is enough): the request keeps its
// phase, the next pass mutes and abandons again, and in the end nothing is muted.
func TestAFailedPatchOfTheOldObjectWhenGivingUpTheSequenceLeavesNoMute(t *testing.T) {
	h := newWindowHarness(t, windowCases()[0])
	failed := false
	wc, ok := h.ret.c.kube.(client.WithWatch)
	if !ok {
		t.Fatal("the client cannot be wrapped")
	}
	h.ret.c.kube = interceptor.NewClient(wc, interceptor.Funcs{
		SubResourcePatch: func(ctx context.Context, c client.Client, sub string, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
			if o, isObj := obj.(*accessrequestv1alpha1.CRMSubscriber); isObj && o.Status.Recreate == nil && !failed {
				failed = true
				return kerrors.NewConflict(schema.GroupResource{Resource: "crmsubscribers"}, o.Name, errInjected)
			}
			return c.SubResource(sub).Patch(ctx, obj, patch, opts...)
		},
	})
	h.redecide(accessrequestv1alpha1.DecisionApproved, testAdmin+"-2", accessrequestv1alpha1.PhaseEmailQueued)
	h.sweeps(1)
	if !failed {
		t.Fatal("the patch never failed: the test proves nothing")
	}
	if got := hasRequestPhase(h); got != accessrequestv1alpha1.CRMRecreateIntended {
		t.Fatalf("phase %q, want Intended (the request is cleared after the object)", got)
	}
	h.sweeps(6)
	if o, ok := h.subscriber("42"); ok && o.Status.Recreate != nil {
		t.Fatalf("the old object is still muted: %+v", o.Status.Recreate)
	}
	if got := hasRequestPhase(h); got != "" {
		t.Fatalf("phase %q", got)
	}
	if why := h.handedOver(); why != "" {
		t.Fatalf("the reconciler may not write the outcome of the approval: %q", why)
	}
	if h.gw.eraseCalls != 0 {
		t.Fatal("a contact was erased")
	}
}

// Without any sequence: an ordinary cleanup failed after the window (the CRM away), then somebody approves. The new window has not ended and
// the marks of the failed attempt would stop the outcome of the approval until it does.
func TestAFailedOrdinaryCleanupIsHandedBackWhenTheRequestIsApprovedLater(t *testing.T) {
	h := newRecHarness(t, nil)
	h.gw.lag = 0
	h.gw.failAt = 1
	h.sweeps(1)
	cr := h.mustExist("old")
	if cr.Status.CRM.RetentionFailures == 0 || cr.Status.CRM.RecreatePhase != "" {
		t.Fatalf("the cleanup did not fail before any sequence: %+v", cr.Status.CRM)
	}
	h.gw.failAt = 0
	if h.handedOver() == "" {
		t.Fatal("the marks of a failed attempt do not stop the copy: the test proves nothing")
	}
	h.redecide(accessrequestv1alpha1.DecisionApproved, testAdmin+"-2", accessrequestv1alpha1.PhaseEmailQueued)
	h.sweeps(1)
	if st := h.mustExist("old").Status.CRM; st.CleanupStartedBy != "" || st.RetentionFailures != 0 || st.RetentionNextAttemptAt != nil || st.RetentionContactID != "" {
		t.Fatalf("not handed back: %+v", st)
	}
	if why := h.handedOver(); why != "" {
		t.Fatalf("the reconciler may not write the outcome of the approval: %q", why)
	}
	if h.gw.eraseCalls != 0 || h.gw.formCalls != 0 {
		t.Fatal("the contact was touched")
	}
	assertWindowEnd(t, h)
}

// A cleanup whose intent is stored may have acted: it is not handed back, whatever the decision does.
func TestACleanupWithAStoredIntentIsNotHandedBack(t *testing.T) {
	h := newRecHarness(t, nil)
	h.gw.lag = 0
	cr := h.mustExist("old")
	at := metav1.NewTime(h.now)
	cr.Status.CRM.RetentionRequestID, cr.Status.CRM.RetentionIntentAt, cr.Status.CRM.CleanupStartedBy = "r1", &at, accessrequestv1alpha1.CRMCleanupStartedByRetention
	if err := h.kube.Status().Update(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	h.redecide(accessrequestv1alpha1.DecisionApproved, testAdmin+"-2", accessrequestv1alpha1.PhaseEmailQueued)
	h.sweeps(2)
	st := h.mustExist("old").Status.CRM
	if st.RetentionIntentAt == nil || st.CleanupStartedBy == "" || st.RetentionRequestID == "" {
		t.Fatalf("a cleanup that may have acted was handed back: %+v", st)
	}
	if h.handedOver() == "" {
		t.Fatal("the reconciler may write to a copy whose cleanup may have acted")
	}
}

// A decision that is not settled while the contact is erased (a stale stamp, a pending decision): nothing is acted on, and it is reported.
func TestAnUnsettledDecisionInTheMiddleOfTheSequenceIsReportedAndNothingIsDone(t *testing.T) {
	for _, how := range []string{"stale stamp", "pending"} {
		t.Run(how, func(t *testing.T) {
			h := newWindowHarness(t, windowCases()[1])
			cr := h.mustExist("old")
			if how == "pending" {
				cr.Spec.Decision = accessrequestv1alpha1.DecisionPending
			} else {
				cr.Spec.Decision = accessrequestv1alpha1.DecisionApproved // the stamp still says rejected
			}
			if err := h.kube.Update(context.Background(), cr); err != nil {
				t.Fatal(err)
			}
			calls, base := len(h.gw.calls), h.rec.count(reasonRetentionBlock)
			h.sweeps(2)
			if got := len(h.gw.calls); got != calls {
				t.Fatalf("the CRM was called %d times for a decision that is not settled", got-calls)
			}
			c := h.mustExist("old").GetCondition(accessrequestv1alpha1.TypeRetentionBlocked)
			if c.Status != metav1.ConditionTrue || h.rec.count(reasonRetentionBlock) == base {
				t.Fatalf("an erased contact with an unsettled decision is not reported: %+v", c)
			}
			// the decision is settled: the sequence goes on and the report goes
			h.redecide(accessrequestv1alpha1.DecisionApproved, testAdmin+"-2", accessrequestv1alpha1.PhaseEmailQueued)
			h.sweeps(4)
			if h.gw.erased != 1 || h.gw.formsSent != 1 || h.gw.sub[h.email] != "SUBSCRIBED" {
				t.Fatalf("erased %d, made %d, subscription %q", h.gw.erased, h.gw.formsSent, h.gw.sub[h.email])
			}
			if c := h.mustExist("old").GetCondition(accessrequestv1alpha1.TypeRetentionBlocked); c.Status == metav1.ConditionTrue {
				t.Fatalf("the report stays: %+v", c)
			}
		})
	}
}

// The deletion at the end of the window carries the uid and the resource version of the read the decision was judged by, so that a decision
// that changes after that read is refused by the API server and not lost with the request.
func TestTheDeletionOfARequestIsBoundToTheReadItWasJudgedBy(t *testing.T) {
	h := newRecHarness(t, nil)
	h.gw.lag = 0
	wc, ok := h.ret.c.kube.(client.WithWatch)
	if !ok {
		t.Fatal("the client cannot be wrapped")
	}
	seen := 0
	h.ret.c.kube = interceptor.NewClient(wc, interceptor.Funcs{
		Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			if cr, isReq := obj.(*accessrequestv1alpha1.AccessRequest); isReq {
				seen++
				o := (&client.DeleteOptions{}).ApplyOptions(opts)
				cur := h.mustExist(cr.Name)
				if o.Preconditions == nil || o.Preconditions.UID == nil || o.Preconditions.ResourceVersion == nil ||
					*o.Preconditions.UID != cur.UID || *o.Preconditions.ResourceVersion != cur.ResourceVersion {
					t.Errorf("the deletion is not bound to the read: %+v", o.Preconditions)
				}
			}
			return c.Delete(ctx, obj, opts...)
		},
	})
	h.sweeps(4)
	if seen == 0 {
		t.Fatal("no request was deleted: the test proves nothing")
	}
}
