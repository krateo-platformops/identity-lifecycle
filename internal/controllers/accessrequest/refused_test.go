package accessrequest

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/client"

	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	provisioningv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/provisioning/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/authn"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp/idptest"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/option"
	"github.com/krateo-platformops/identity-lifecycle/internal/naming"
)

var testLists = naming.Refused{Prefixes: []string{"t-"}, Parts: []string{"-t-"}}

func withRefused(o *option.AccessRequestOptions) { o.RefusedNames = testLists }

func TestApprovalRefusesAListedName(t *testing.T) {
	for _, name := range []string{"t-ray", "max-t-meier", "anna--t"} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, newRequest(name), nil, withoutCRM, withRefused)
			h.reconcile()
			h.decide(accessrequestv1alpha1.DecisionApproved, true)
			h.reconcile()
			cr := h.get()
			c := cr.GetCondition(commonv1.TypeReady)
			if cr.Status.Phase != accessrequestv1alpha1.PhaseConflict || c.Reason != accessrequestv1alpha1.ReasonInvalidUsername {
				t.Fatalf("want Conflict / InvalidUsername, got %q / %s %q", cr.Status.Phase, c.Reason, c.Message)
			}
			if n := h.keycloakWrites(); n != 0 || cr.Status.KeycloakUserID != "" {
				t.Fatalf("a listed name reached Keycloak (%d writes)", n)
			}
		})
	}
	for _, name := range []string{"max-tavern", "cut-met"} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, newRequest(name), nil, withoutCRM, withRefused)
			h.reconcile()
			h.decide(accessrequestv1alpha1.DecisionApproved, true)
			h.reconcile()
			if h.fk.UserID(name) == "" {
				t.Fatalf("no account: %q", h.get().GetCondition(commonv1.TypeReady).Message)
			}
		})
	}
}

// The lists are set after the request has its account: it goes on as before.
func TestAListedNameThatHasItsAccountIsKept(t *testing.T) {
	h := newHarness(t, newRequest("t-ray"), nil, withoutCRM)
	h.reconcile()
	h.decide(accessrequestv1alpha1.DecisionApproved, true)
	h.reconcile()
	before := h.get()
	writes := h.keycloakWrites()
	if before.Status.KeycloakUserID == "" || before.Status.Phase != accessrequestv1alpha1.PhaseEmailQueued {
		t.Fatalf("precondition: %q %q", before.Status.KeycloakUserID, before.Status.Phase)
	}
	h.c.opts.RefusedNames = testLists
	h.reconcile()
	h.reconcile()
	cr := h.get()
	if cr.Status.Phase != before.Status.Phase || cr.Status.KeycloakUserID != before.Status.KeycloakUserID ||
		h.keycloakWrites() != writes || len(h.memberships()) != 1 {
		t.Fatalf("touched: %q %q, %d writes (was %d), %d memberships", cr.Status.Phase, cr.Status.KeycloakUserID, h.keycloakWrites(), writes, len(h.memberships()))
	}
}

// The account was created and its id not stored when the lists were set: it is the request's
// own, so it is adopted and not refused.
func TestAListedNameWithItsUnstoredAccountIsAdopted(t *testing.T) {
	h := newHarness(t, newRequest("t-ray"), nil, withoutCRM)
	h.reconcile()
	h.decide(accessrequestv1alpha1.DecisionApproved, true)
	h.failStatus = true
	_, _ = h.reconcileErr()
	h.failStatus = false
	id := h.fk.UserID("t-ray")
	if id == "" || h.get().Status.KeycloakUserID != "" {
		t.Fatal("precondition: created, and the id not stored")
	}
	h.c.opts.RefusedNames = testLists
	h.reconcile()
	cr := h.get()
	if cr.Status.KeycloakUserID != id || h.fk.Calls(idptest.CallCreateUser) != 1 {
		t.Fatalf("want the account adopted, got %q %q", cr.Status.KeycloakUserID, cr.GetCondition(commonv1.TypeReady).Message)
	}
}

func TestConfirmationAnswersAListedNameUnavailable(t *testing.T) {
	h := newSubHarness(t)
	h.cr.opts.RefusedNames = testLists
	token := h.emailed()
	for _, name := range []string{"t-ray", "max-t-meier", "anna--t"} {
		if got := h.check(token, name); got != accessrequestv1alpha1.ResultUnavailable {
			t.Fatalf("%q: got %s", name, got)
		}
	}
	if h.authn.calls != 0 || h.fk.Calls(idptest.CallLookupUser) != 0 {
		t.Fatal("refused before any lookup")
	}
	if got := h.check(token, "max-tavern"); got != accessrequestv1alpha1.ResultAvailable {
		t.Fatalf("max-tavern: got %s", got)
	}
}

// Asked for again: a new account could not have the name, so the account is not touched.
func TestAListedNameIsNotReplaced(t *testing.T) {
	h, id := emailed(t)
	h.c.opts.RefusedNames = naming.Refused{Prefixes: []string{"ad"}}
	writes, recorded := 0, 0
	h.onStatus = func(o client.Object) {
		if ar, ok := o.(*accessrequestv1alpha1.AccessRequest); ok {
			writes++
			if ar.Status.Replacement != nil {
				recorded++
			}
		}
	}
	h.resend("t1")
	h.reconcile()
	// Refused before it begins: no stored status ever says that a replacement is under way.
	if writes == 0 || recorded != 0 {
		t.Fatalf("%d status writes, %d of them with a replacement under way", writes, recorded)
	}
	cr := h.get()
	if cr.Status.NotReplacedCause != provisioningv1alpha1.CauseNameUnavailable || cr.Status.Replacement != nil ||
		cr.GetCondition(commonv1.TypeReady).Reason != accessrequestv1alpha1.ReasonNotReplaced {
		t.Fatalf("got %+v", cr.Status)
	}
	if h.fk.Calls(idptest.CallSetUser) != 0 || h.fk.Calls(idptest.CallLogout) != 0 || h.fk.Calls(idptest.CallDeleteUser) != 0 ||
		!h.fk.Enabled(id) || cr.Status.KeycloakUserID != id || len(h.memberships()) != 1 {
		t.Fatal("the account was touched")
	}
}

// The lists are set while a replacement is under way: nothing changed yet, it ends; its
// account disabled or deleted, it is finished.
func TestListsSetDuringAReplacement(t *testing.T) {
	lists := naming.Refused{Prefixes: []string{"ad"}}
	t.Run("before the disable", func(t *testing.T) {
		h, id := emailed(t)
		h.resend("t1")
		h.fk.Force(idptest.CallSetUser, http.StatusInternalServerError)
		_, _ = h.reconcileErr()
		if p := h.get().Status.Replacement; p == nil || p.DisabledAt != nil {
			t.Fatalf("precondition: recorded, not disabled: %+v", p)
		}
		h.fk.Force(idptest.CallSetUser, 0)
		h.c.opts.RefusedNames = lists
		h.advance(time.Minute)
		h.reconcile()
		cr := h.get()
		if cr.Status.Replacement != nil || cr.Status.NotReplacedCause != provisioningv1alpha1.CauseNameUnavailable || !h.fk.Enabled(id) || h.fk.Calls(idptest.CallDeleteUser) != 0 {
			t.Fatalf("got %+v", cr.Status)
		}
	})
	for name, reached := range map[string]func(*accessrequestv1alpha1.AccessRequest) bool{
		"after the disable": accountDisabled,
		"after the delete": func(cr *accessrequestv1alpha1.AccessRequest) bool {
			return cr.Status.Replacement != nil && cr.Status.Replacement.Removed && cr.Status.KeycloakUserID == ""
		},
	} {
		t.Run(name, func(t *testing.T) {
			h, id := emailed(t)
			h.resend("t1")
			h.runFor(name, reached)
			h.c.opts.RefusedNames = lists
			cr := h.runFor("replaced", replacedDone)
			if cr.Status.KeycloakUserID == id || !h.fk.Enabled(cr.Status.KeycloakUserID) {
				t.Fatalf("got %+v", cr.Status)
			}
		})
	}
}

// authn alone refuses the name, after the old account was deleted: Conflict, no new account
// and no email, and it goes on when the answer changes within the re-checks.
func TestAuthnRefusesTheNameAfterTheDelete(t *testing.T) {
	h, _ := emailed(t)
	h.resend("t1")
	h.runFor("removed", func(cr *accessrequestv1alpha1.AccessRequest) bool {
		return cr.Status.Replacement != nil && cr.Status.Replacement.Removed
	})
	h.take("ada", authn.ReasonReserved)
	h.advance(time.Minute)
	h.reconcile()
	cr := h.get()
	if c := h.ready(); cr.Status.Phase != accessrequestv1alpha1.PhaseConflict || c.Reason != accessrequestv1alpha1.ReasonUsernameTaken ||
		!strings.Contains(c.Message, authn.ReasonReserved) || !strings.Contains(c.Message, "has no account any more") {
		t.Fatalf("got %q, %+v", cr.Status.Phase, c)
	}
	if h.fk.UserID("ada") != "" || h.fk.Calls(idptest.CallCreateUser) != 1 || h.fk.Calls(idptest.CallActions) != 1 {
		t.Fatalf("%d creates, %d emails", h.fk.Calls(idptest.CallCreateUser), h.fk.Calls(idptest.CallActions))
	}
	h.authn.mu.Lock()
	delete(h.authn.taken, "ada")
	h.authn.mu.Unlock()
	cr = h.runFor("replaced", replacedDone)
	if h.fk.UserID("ada") != cr.Status.KeycloakUserID || h.fk.Calls(idptest.CallCreateUser) != 2 || h.fk.Calls(idptest.CallActions) != 2 {
		t.Fatalf("%d creates, %d emails", h.fk.Calls(idptest.CallCreateUser), h.fk.Calls(idptest.CallActions))
	}
}
