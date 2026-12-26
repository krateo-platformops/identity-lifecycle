package accessrequest

import (
	"context"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm/hubspot"
)

// What still holds in this release while the sequence that erases a contact and makes it again is under way. (The reconciler's writes stay
// off through crmHandedOver: TestARequestBeingMadeAgainEndsNoWatching, TestNothingIsWrittenToTheCopyOnceTheCleanupHasBegun and
// TestNoNewsletterStepOnceTheCleanupHasBegun hold it; a CRM switched off or a newsletter type removed in phase Erased holds the request in
// TestASettingChangedInTheMiddleOfTheSequence.)

// The counterpart of TestRetentionInPhaseErasedWritesNothingWhileTheErasedContactStillAnswers: the same request in phase Erased, and the old
// contact no longer found: exactly one form, the new contact, its watching object, the old object ended, the person subscribed.
func TestAPhaseErasedWithTheContactGoneIsMadeAgainWithOneFormAndOneObject(t *testing.T) {
	h := newRecHarness(t, nil)
	h.gw.lag = 0
	ctx := context.Background()
	h.gw.mu.Lock()
	delete(h.gw.contacts, "42")
	delete(h.gw.sub, h.email)
	h.gw.mu.Unlock()
	cr := h.mustExist("old")
	cr.Status.CRM.Provider, cr.Status.CRM.RetentionContactID = hubspot.Name, "42"
	cr.Status.CRM.RecreatePhase, cr.Status.CRM.RecreateOldContactID = accessrequestv1alpha1.CRMRecreateErased, "42"
	if err := h.kube.Status().Update(ctx, cr); err != nil {
		t.Fatal(err)
	}
	if err := watchContact(ctx, h.kube, testNamespace, hubspot.Name, "42", accessrequestv1alpha1.CRMSubscriberRemovalErase, h.now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	o, _ := h.subscriber("42")
	base := o.DeepCopy()
	at := metav1.NewTime(h.now)
	o.Status.Recreate = &accessrequestv1alpha1.CRMSubscriberRecreate{Phase: accessrequestv1alpha1.CRMRecreateErased, At: &at}
	if err := h.kube.Status().Patch(ctx, o, client.MergeFrom(base)); err != nil {
		t.Fatal(err)
	}
	h.drive(12)
	h.mustBeDeleted("old")
	if h.gw.formCalls != 1 || h.gw.formsSent != 1 || h.gw.eraseCalls != 0 || h.gw.subscribed != 1 {
		t.Fatalf("forms %d sent %d, erase calls %d, subscriptions %d: want one form, no erase, one subscription", h.gw.formCalls, h.gw.formsSent, h.gw.eraseCalls, h.gw.subscribed)
	}
	live := h.gw.live()
	if len(live) != 1 || live[0].id == "42" {
		t.Fatalf("live %+v", live)
	}
	if _, ok := h.subscriber(live[0].id); !ok {
		t.Fatal("the new contact has no watching object")
	}
	if _, ok := h.subscriber("42"); ok {
		t.Fatal("the old object is still there")
	}
}

// A deletion by hand of a request in phase Erased: the finalizer stays until the sequence is done, the condition says what it waits for, and
// nothing is written to the contact (the stand-in still returns the erased contact by its address, so the step waits).
func TestDeletionByHandWaitsWhileTheContactIsBeingMadeAgain(t *testing.T) {
	copied := time.Now().Add(-time.Hour)
	gw := &eraseGateway{fakeGateway: &fakeGateway{contact: &hubspot.Contact{ID: "42", CreatedAt: copied.Add(time.Second)}}}
	seed := delSeed(accessrequestv1alpha1.DecisionRejected, copied, func(s *accessrequestv1alpha1.CRMStatus) {
		s.RecreatePhase, s.RecreateOldContactID = accessrequestv1alpha1.CRMRecreateErased, "42"
	})
	h, _ := delHarness(t, seed, gw, eraseCfg(hubspot.RemovalErase, hubspot.RemovalErase), true)
	h.deleteByHand()
	if _, err := h.reconcileErr(); err == nil {
		t.Fatal("a request whose contact is being made again must not be released")
	}
	cr := h.get()
	if len(cr.GetFinalizers()) == 0 || cr.DeletionTimestamp.IsZero() {
		t.Fatalf("the request must stay, finalizers %v", cr.GetFinalizers())
	}
	for _, k := range strings.Split(gw.kinds(), ",") {
		switch k {
		case "erase", "clear", "archive", "form", "setsub", "subscribe":
			t.Fatalf("the CRM was written to: %s", gw.kinds())
		}
	}
	if st := cr.Status.CRM; st.RecreatePhase != accessrequestv1alpha1.CRMRecreateErased || st.RetentionDoneAt != nil {
		t.Fatalf("status %+v", st)
	}
}
