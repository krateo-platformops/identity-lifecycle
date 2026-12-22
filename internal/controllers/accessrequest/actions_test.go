package accessrequest

import (
	"encoding/json"
	"strings"
	"testing"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp/idptest"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/option"
)

// The email asks for the installation's list, in its order.
func TestEmailAsksForTheConfiguredActions(t *testing.T) {
	h := newHarness(t, nil, nil, func(o *option.AccessRequestOptions) {
		o.EmailActions = []string{"VERIFY_EMAIL", "UPDATE_PASSWORD", "CONFIGURE_TOTP"}
	})
	h.reconcile()
	h.decide(accessrequestv1alpha1.DecisionApproved, true)
	h.reconcile()
	h.advance(copySettle + 1)
	h.reconcile()
	var actions []string
	if err := json.Unmarshal(h.fk.LastBody(idptest.CallActions), &actions); err != nil ||
		strings.Join(actions, ",") != "VERIFY_EMAIL,UPDATE_PASSWORD,CONFIGURE_TOTP" {
		t.Fatalf("execute-actions-email body %q", h.fk.LastBody(idptest.CallActions))
	}
}
