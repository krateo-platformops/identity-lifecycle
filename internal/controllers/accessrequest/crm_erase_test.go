package accessrequest

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/krateo-platformops/audit"
	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm/hubspot"
)

// eraseGateway is the stand-in gateway with the permanent delete recorded (and refusable).
type eraseGateway struct {
	*fakeGateway
	err    error
	status int // what the permanent delete answers; 204 when zero
}

func (g *eraseGateway) EraseContact(_ context.Context, _, id string) (hubspot.Write, error) {
	g.rec("erase", id)
	st := 204
	if g.status != 0 {
		st = g.status
	}
	return hubspot.Write{Method: http.MethodPost, Status: st}, g.err
}

// tokenPath is a token file the provider can read.
func tokenPath(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(p, []byte("a-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCRMErasedResultIsTheStatusEnum(t *testing.T) {
	if crm.ResultErased != accessrequestv1alpha1.CRMCleanupErased {
		t.Fatalf("%q != %q", crm.ResultErased, accessrequestv1alpha1.CRMCleanupErased)
	}
}

// With erase, a contact our form created and that is not subscribed is erased by object id; the audit
// result and the status say erased, not archived.
func TestHubSpotCleanupErasesAContactOurFormCreated(t *testing.T) {
	form := at0(2 * retentionWindow)
	gw := &eraseGateway{fakeGateway: &fakeGateway{contact: &hubspot.Contact{ID: "42", CreatedAt: form.Add(time.Second)}}}
	h := hsRetHarness(t, gw.fakeGateway, form, true)
	h.ret.c.crm = hubspot.NewProviderOn(gw, hubspot.Config{NewsletterSubscriptionTypeID: 7, AfterRejection: hubspot.RemovalErase, AfterApproval: hubspot.RemovalErase}, tokenPath(t))
	h.sweep()
	h.mustBeDeleted("old")
	if got := gw.kinds(); got != "find,subscribed,erase" {
		t.Fatalf("calls = %s", got)
	}
	if gw.calls[2].arg != "42" {
		t.Fatalf("erase arg %q", gw.calls[2].arg)
	}
	res := h.sink.result(auditActionCRMCleanup)
	if res.Message != bodyCRMErased || res.Verb != "delete" || res.HTTPMethod != "POST" || strings.Contains(res.Message, "archived") {
		t.Fatalf("result record: %q %q %q", res.Message, res.Verb, res.HTTPMethod)
	}
}

// Under erase, a subscriber and a contact that existed before are kept and cleared, never erased.
func TestHubSpotEraseKeepsSubscribersAndExistingContacts(t *testing.T) {
	form := at0(2 * retentionWindow)
	for name, gw := range map[string]*fakeGateway{
		"subscribed":     {contact: &hubspot.Contact{ID: "42", CreatedAt: form.Add(time.Second)}, subscribed: true},
		"existed before": {contact: &hubspot.Contact{ID: "42", CreatedAt: form.Add(-1)}},
		"creation shown": {contact: &hubspot.Contact{ID: "42"}},
	} {
		eg := &eraseGateway{fakeGateway: gw}
		h := hsRetHarness(t, gw, form, true)
		h.ret.c.crm = hubspot.NewProviderOn(eg, hubspot.Config{NewsletterSubscriptionTypeID: 7, AfterRejection: hubspot.RemovalErase, AfterApproval: hubspot.RemovalErase}, tokenPath(t))
		h.sweep()
		h.mustBeDeleted("old")
		if strings.Contains(gw.kinds(), "erase") || !strings.Contains(gw.kinds(), "clear") {
			t.Fatalf("%s: calls %s", name, gw.kinds())
		}
		if body := h.sink.result(auditActionCRMCleanup).Message; body != bodyCRMCleared {
			t.Fatalf("%s: body %q", name, body)
		}
	}
}

// A refused erase keeps the request (held, retried on backoff): it is not recorded as erased.
func TestHubSpotEraseFailureKeepsTheRequest(t *testing.T) {
	form := at0(2 * retentionWindow)
	gw := &eraseGateway{fakeGateway: &fakeGateway{contact: &hubspot.Contact{ID: "42", CreatedAt: form.Add(time.Second)}}, err: errors.New("hubspot: erase contact: unexpected status 400")}
	h := hsRetHarness(t, gw.fakeGateway, form, true)
	h.ret.c.crm = hubspot.NewProviderOn(gw, hubspot.Config{NewsletterSubscriptionTypeID: 7, AfterRejection: hubspot.RemovalErase, AfterApproval: hubspot.RemovalErase}, tokenPath(t))
	h.sweep()
	cr := h.mustExist("old")
	if st := cr.Status.CRM; st == nil || st.RetentionDoneAt != nil || st.RetentionResult != "" || st.RetentionFailures != 1 {
		t.Fatalf("status %+v", st)
	}
}

// An interrupted erase (the intent was accepted) whose contact is gone when resumed says removedearlier,
// and the erase endpoint is not called again.
func TestInterruptedEraseSaysRemovedEarlier(t *testing.T) {
	form := at0(2 * retentionWindow)
	gw := &eraseGateway{fakeGateway: &fakeGateway{}} // the contact is gone
	h := hsRetHarness(t, gw.fakeGateway, form, true)
	h.ret.c.crm = hubspot.NewProviderOn(gw, hubspot.Config{NewsletterSubscriptionTypeID: 7, AfterRejection: hubspot.RemovalErase, AfterApproval: hubspot.RemovalErase}, tokenPath(t))
	cr := h.mustExist("old")
	acc := metav1.NewTime(h.now)
	cr.Status.CRM.RetentionRequestID, cr.Status.CRM.RetentionIntentAt = "11111111-1111-4111-8111-111111111111", &acc
	cr.Status.CRM.RetentionContactID = "42"
	if err := h.kube.Status().Update(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	h.sweep()
	h.mustBeDeleted("old")
	if strings.Contains(gw.kinds(), "erase") {
		t.Fatalf("the erase endpoint was called again: %s", gw.kinds())
	}
	if res := h.sink.result(auditActionCRMCleanup); res.Message != bodyCRMRemovedEarlier || res.Outcome != audit.OutcomeSuccess {
		t.Fatalf("result %q %s", res.Message, res.Outcome)
	}
}

// The contact's id is stored before the CRM is changed, kept on a failed attempt, and cleared once the result is recorded.
func TestEraseStoresTheContactIDBeforeTheCallAndKeepsItOnFailure(t *testing.T) {
	form := at0(2 * retentionWindow)
	gw := &eraseGateway{fakeGateway: &fakeGateway{contact: &hubspot.Contact{ID: "42", CreatedAt: form.Add(time.Second)}}, err: errors.New("hubspot: erase contact: unexpected status 503")}
	h := hsRetHarness(t, gw.fakeGateway, form, true)
	h.ret.c.crm = hubspot.NewProviderOn(gw, hubspot.Config{NewsletterSubscriptionTypeID: 7, AfterRejection: hubspot.RemovalErase, AfterApproval: hubspot.RemovalErase}, tokenPath(t))
	h.sweep()
	cr := h.mustExist("old")
	if cr.Status.CRM.RetentionContactID != "42" || cr.Status.CRM.RetentionDoneAt != nil {
		t.Fatalf("status %+v", cr.Status.CRM)
	}
	// the next attempt goes by the number
	gw.err = nil
	cr.Status.CRM.RetentionNextAttemptAt = nil
	if err := h.kube.Status().Update(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	gw.calls = nil
	h.sweep()
	h.mustBeDeleted("old")
	if got := gw.kinds(); !strings.HasPrefix(got, "find") || gw.calls[0].arg != "42|" {
		t.Fatalf("the second attempt looked the contact up by %q (calls %s), want the id", gw.calls[0].arg, got)
	}
}

// Erase: a contact not found by address and with no stored id may sit in the recycle bin: a result of its own, nothing erased.
func TestEraseNotFoundByAddressIsNotFoundRecoverable(t *testing.T) {
	form := at0(2 * retentionWindow)
	gw := &eraseGateway{fakeGateway: &fakeGateway{}}
	h := hsRetHarness(t, gw.fakeGateway, form, true)
	h.ret.c.crm = hubspot.NewProviderOn(gw, hubspot.Config{NewsletterSubscriptionTypeID: 7, AfterRejection: hubspot.RemovalErase, AfterApproval: hubspot.RemovalErase}, tokenPath(t))
	h.sweep()
	h.mustBeDeleted("old")
	res := h.sink.result(auditActionCRMCleanup)
	if res.Message != bodyCRMNotFoundRecoverable || strings.Contains(gw.kinds(), "erase") {
		t.Fatalf("body %q calls %s", res.Message, gw.kinds())
	}
}

func TestNotFoundRecoverableIsTheStatusEnum(t *testing.T) {
	if crm.ResultNotFoundRecoverable != accessrequestv1alpha1.CRMCleanupNotFoundRecoverable {
		t.Fatal("differs")
	}
}

// An interrupted cleanup that never stored an id (the find failed) and finds nothing is `notfound`, not `removedearlier`.
func TestInterruptedCleanupWithoutAStoredIDIsNotRemovedEarlier(t *testing.T) {
	form := at0(2 * retentionWindow)
	gw := &fakeGateway{}
	h := hsRetHarness(t, gw, form, true)
	cr := h.mustExist("old")
	acc := metav1.NewTime(h.now)
	cr.Status.CRM.RetentionRequestID, cr.Status.CRM.RetentionIntentAt = "11111111-1111-4111-8111-111111111111", &acc
	if err := h.kube.Status().Update(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	h.sweep()
	h.mustBeDeleted("old")
	if res := h.sink.result(auditActionCRMCleanup); res.Message != bodyCRMNotFound {
		t.Fatalf("body %q", res.Message)
	}
}

// An erase answered with 404 for a contact that is still in the recycle bin is not an erasure: the request stays, and the condition
// says what a person has to do.
func TestEraseRefusedWith404ForAnArchivedContactHoldsTheRequest(t *testing.T) {
	form := at0(2 * retentionWindow)
	gw := &eraseGateway{fakeGateway: &fakeGateway{contact: &hubspot.Contact{ID: "42", CreatedAt: form.Add(time.Second), Archived: true}}, status: 404}
	h := hsRetHarness(t, gw.fakeGateway, form, true)
	h.ret.c.crm = hubspot.NewProviderOn(gw, hubspot.Config{NewsletterSubscriptionTypeID: 7, AfterRejection: hubspot.RemovalErase, AfterApproval: hubspot.RemovalErase}, tokenPath(t))
	h.sweep()
	cr := h.mustExist("old")
	c := cr.GetCondition(accessrequestv1alpha1.TypeRetentionBlocked)
	if c.Status != metav1.ConditionTrue || !strings.Contains(c.Message, "restore the contact in HubSpot") {
		t.Fatalf("condition %+v", c)
	}
	if st := cr.Status.CRM; st.RetentionDoneAt != nil || st.RetentionResult != "" || st.RetentionContactID != "42" {
		t.Fatalf("status %+v", st)
	}
}
