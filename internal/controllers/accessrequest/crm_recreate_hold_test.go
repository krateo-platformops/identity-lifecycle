package accessrequest

import (
	"context"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm/hubspot"
)

// A later release erases the contact of a refused person who ticked the newsletter and makes it again with only a name and the address. If
// this release is started in between (a step back), it must neither delete the request nor touch the contact: whatever it did would leave the
// person missing from the CRM without having unsubscribed. The field is only declared here, never written.

// Retention's sweep: a request past its window whose status carries the field is kept, says why, and the CRM is not called.
func TestRetentionKeepsARequestWhoseContactIsBeingMadeAgain(t *testing.T) {
	form := at0(2 * retentionWindow)
	gw := &fakeGateway{contact: &hubspot.Contact{ID: "42", CreatedAt: form.Add(time.Second)}}
	h := hsRetHarness(t, gw, form, true)
	cr := h.mustExist("old")
	cr.Status.CRM.RecreatePhase, cr.Status.CRM.RecreateOldContactID = accessrequestv1alpha1.CRMRecreateErased, "42"
	if err := h.kube.Status().Update(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	h.sweep()
	cr = h.mustExist("old")
	if len(gw.calls) != 0 {
		t.Fatalf("the CRM was called: %s", gw.kinds())
	}
	if c := cr.GetCondition(accessrequestv1alpha1.TypeRetentionBlocked); c.Status != metav1.ConditionTrue || c.Reason != accessrequestv1alpha1.ReasonCRMCleanupPending || !strings.Contains(c.Message, "made again") {
		t.Fatalf("condition %+v", c)
	}
	if st := cr.Status.CRM; st.RetentionDoneAt != nil || st.RecreatePhase != accessrequestv1alpha1.CRMRecreateErased || st.RecreateOldContactID != "42" {
		t.Fatalf("the field was changed or the cleanup was recorded: %+v", st)
	}
	// Once the field is gone (the later release finished), the same sweep cleans up and deletes as before.
	cr.Status.CRM.RecreatePhase, cr.Status.CRM.RecreateOldContactID = "", ""
	if err := h.kube.Status().Update(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	h.now = h.now.Add(time.Minute)
	h.sweep()
	h.mustBeDeleted("old")
}

// A deletion by hand: the finalizer stays, the condition says what it waits for, and nothing is called.
func TestDeletionByHandWaitsWhileTheContactIsBeingMadeAgain(t *testing.T) {
	copied := time.Now().Add(-time.Hour)
	gw := &eraseGateway{fakeGateway: &fakeGateway{contact: &hubspot.Contact{ID: "42", CreatedAt: copied.Add(time.Second)}}}
	seed := delSeed(accessrequestv1alpha1.DecisionRejected, copied, func(s *accessrequestv1alpha1.CRMStatus) {
		s.RecreatePhase, s.RecreateOldContactID = accessrequestv1alpha1.CRMRecreateCreated, "41"
		s.RecreateNewContactID = "42"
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
	if len(gw.calls) != 0 {
		t.Fatalf("the CRM was called: %s", gw.kinds())
	}
	if st := cr.Status.CRM; st.RecreatePhase != accessrequestv1alpha1.CRMRecreateCreated || st.RecreateNewContactID != "42" || st.RetentionDoneAt != nil {
		t.Fatalf("status %+v", st)
	}
}
