package accessrequest

import (
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm/hubspot"
)

// A subscription answer that is not clear leaves the contact untouched and the request kept, with the reason in the condition,
// and the cleanup is retried on backoff: no archive and no clearing write is sent.
func TestHubSpotUnclearSubscriptionAnswerKeepsTheRequestAndTheContact(t *testing.T) {
	for _, removal := range []string{hubspot.RemovalArchive, hubspot.RemovalErase} {
		t.Run(removal, func(t *testing.T) {
			form := at0(2 * retentionWindow)
			gw := &fakeGateway{contact: &hubspot.Contact{ID: "42", CreatedAt: form.Add(time.Second)}, subErr: &crm.UnclearError{Reason: "the subscription type is not in the answer"}}
			h := hsRetHarness(t, gw, form, true)
			h.ret.c.crm = hubspot.NewProviderOn(&eraseGateway{fakeGateway: gw}, hubspot.Config{NewsletterSubscriptionTypeID: 7, AfterRejection: removal, AfterApproval: removal}, tokenPath(t))
			h.sweep()
			cr := h.mustExist("old")
			if got := gw.kinds(); got != "find,subscribed" {
				t.Fatalf("calls = %s: nothing may be removed or cleared", got)
			}
			c := cr.GetCondition(accessrequestv1alpha1.TypeRetentionBlocked)
			if c.Status != metav1.ConditionTrue || c.Reason != accessrequestv1alpha1.ReasonCRMCleanupPending || !strings.Contains(c.Message, "no clear answer") {
				t.Fatalf("condition %+v", c)
			}
			if st := cr.Status.CRM; st.RetentionDoneAt != nil || st.RetentionFailures != 1 || st.RetentionNextAttemptAt == nil {
				t.Fatalf("status %+v", st)
			}
		})
	}
}
