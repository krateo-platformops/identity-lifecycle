package accessrequest

import (
	"context"
	"strings"
	"testing"

	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm/hubspot"
)

// The newsletter subscribers add writes of their own: the object that watches a kept contact is written at a refused request's cleanup and
// ended at an approved request's outcome and cleanup. None of them may run for a request whose CRM copy is held (a consent text that cannot
// be resolved: the copy was never made) or whose contact is being erased and made again (status.crm.recreatePhase): the first holds the
// outcome and the cleanup back for want of a copy, the second is checked before any CRM write and before the cleanup.

func watchingObject(contactID string) *accessrequestv1alpha1.CRMSubscriber {
	return &accessrequestv1alpha1.CRMSubscriber{
		ObjectMeta: metav1.ObjectMeta{Name: subscriberName(hubspot.Name, contactID), Namespace: testNamespace},
		Spec: accessrequestv1alpha1.CRMSubscriberSpec{
			Provider: hubspot.Name, ContactID: contactID, Removal: hubspot.RemovalArchive, KeptAt: metav1.Now(),
		},
	}
}

func objectExists(t *testing.T, kube client.Client, contactID string) bool {
	t.Helper()
	err := kube.Get(context.Background(), client.ObjectKey{Namespace: testNamespace, Name: subscriberName(hubspot.Name, contactID)}, &accessrequestv1alpha1.CRMSubscriber{})
	if kerrors.IsNotFound(err) {
		return false
	}
	if err != nil {
		t.Fatal(err)
	}
	return true
}

// A request whose copy is held asks the CRM nothing and leaves an existing watching object alone.
func TestAHeldCopyLeavesTheSubscriberWatchingAlone(t *testing.T) {
	cat := consentCatalog()
	cr := newRequest("ada")
	cr.Spec.Consent = consentRecord(cat, true)
	cat.Processing.Versions[0].Texts[0].Text = "EXAMPLE processing text, edited later"
	h := newHarness(t, cr, []client.Object{watchingObject("42")}, withCatalog(cat))
	h.reconcile()
	if n := h.hs.Total(); n != 0 {
		t.Fatalf("a held copy: %d calls to the CRM", n)
	}
	if st := h.get().Status.CRM; st == nil || st.Failures == 0 || st.CopyAttemptedAt != nil {
		t.Fatalf("not held: %+v", st)
	}
	if !objectExists(t, h.kube, "42") {
		t.Fatal("the watching object was changed for a request whose copy is held")
	}
}

// A request whose contact is being made again writes no outcome and ends no watching; the same request without the field does write its
// outcome (the control), so the absence of the write is the field's doing.
func TestARequestBeingMadeAgainEndsNoWatching(t *testing.T) {
	h := handoverHarness(t)
	if err := h.kube.Create(context.Background(), watchingObject("42")); err != nil {
		t.Fatal(err)
	}
	cr := h.get()
	cr.Status.CRM.RecreatePhase = accessrequestv1alpha1.CRMRecreateErased
	if err := h.kube.Status().Update(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	h.advance(copySettle + 1)
	h.reconcile()
	if n := h.hs.Calls(hsContact); n != 0 {
		t.Fatalf("an outcome write reached the CRM: %d", n)
	}
	if !objectExists(t, h.kube, "42") {
		t.Fatal("the watching object was ended for a request whose contact is being made again")
	}

	cr = h.get()
	cr.Status.CRM.RecreatePhase = ""
	if err := h.kube.Status().Update(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	h.reconcile()
	if n := h.hs.Calls(hsContact); n != 1 {
		t.Fatalf("control: without the field the outcome is written once, got %d", n)
	}
}

// Retention, phase Erased: this release continues the sequence, so it reads the CRM. The stand-in still returns the old contact (42) by its
// address, as the CRM does for a few seconds after an erase, so the step waits (the id by address is the old id: rule R3): the request is kept,
// nothing is written to the contact, no watching object is written, and the cleanup is not recorded. The counterpart, the contact gone, is
// TestAPhaseErasedWithTheContactGoneIsMadeAgainWithOneFormAndOneObject.
func TestRetentionInPhaseErasedWritesNothingWhileTheErasedContactStillAnswers(t *testing.T) {
	h, sg := subscriberHarness(t, accessrequestv1alpha1.DecisionRejected, accessrequestv1alpha1.CRMContactAbsent, nil)
	cr := h.mustExist("old")
	cr.Status.CRM.RecreatePhase, cr.Status.CRM.RecreateOldContactID = accessrequestv1alpha1.CRMRecreateErased, "42"
	if err := h.kube.Status().Update(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	h.sweep()
	h.mustExist("old")
	// This release continues the sequence a request in this phase is in (the contact is read by its address), but it writes nothing to the
	// contact: no erase, no clear, no archive, no form, no subscription, and no watching object for the contact being made again.
	for _, k := range strings.Split(sg.kinds(), ",") {
		switch k {
		case "erase", "clear", "archive", "form", "subscribe", "setsub":
			t.Fatalf("the CRM was written to: %s", sg.kinds())
		}
	}
	if _, ok := h.subscriber("42"); ok {
		t.Fatal("a watching object was written")
	}
	if st := h.mustExist("old").Status.CRM; st.RetentionDoneAt != nil {
		t.Fatalf("the cleanup was recorded: %+v", st)
	}
}
