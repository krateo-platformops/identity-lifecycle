package accessrequest

import (
	"context"
	"testing"

	kerrors "k8s.io/apimachinery/pkg/api/errors"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp/idptest"
)

// calls is every call the fake identity provider, authn and HubSpot have
// received so far: a deletion must add none to it.
func (h *harness) calls() map[string]int {
	m := map[string]int{}
	for _, k := range []string{idptest.CallToken, idptest.CallLookupUser, idptest.CallGroups, idptest.CallUserGroups,
		idptest.CallJoin, idptest.CallLeave, idptest.CallCreateUser, idptest.CallActions} {
		m["keycloak/"+k] = h.fk.Calls(k)
	}
	h.authn.mu.Lock()
	m["authn"] = h.authn.calls
	h.authn.mu.Unlock()
	m["hubspot/form"], m["hubspot/contact"] = h.hs.Calls(hsForm), h.hs.Calls(hsContact)
	return m
}

func (h *harness) deleteAndReconcile() {
	h.t.Helper()
	if err := h.kube.Delete(context.Background(), h.get()); err != nil {
		h.t.Fatal(err)
	}
	if got := h.get().GetDeletionTimestamp(); got == nil {
		h.t.Fatal("precondition: the finalizer holds the object until the controller releases it")
	}
	h.reconcile()
}

func (h *harness) mustBeGone() {
	h.t.Helper()
	err := h.kube.Get(context.Background(), h.key, &accessrequestv1alpha1.AccessRequest{})
	if !kerrors.IsNotFound(err) {
		h.t.Fatalf("want the AccessRequest gone (finalizer released), got %v", err)
	}
}

func (h *harness) mustMakeNoCall(before map[string]int) {
	h.t.Helper()
	for k, n := range h.calls() {
		if n != before[k] {
			h.t.Fatalf("deleting the request made %d call(s) to %s, want none", n-before[k], k)
		}
	}
}

// Deleting an Approved request releases the finalizer and makes no call at
// all: the Keycloak user stays, and nothing is looked up, written or copied.
func TestDeletingAnApprovedRequestMakesNoCall(t *testing.T) {
	h := newHarness(t, nil, nil)
	h.reconcile()
	h.decide(accessrequestv1alpha1.DecisionApproved, true)
	h.reconcile()
	h.settle()
	id := h.get().Status.KeycloakUserID
	if id == "" || len(h.get().GetFinalizers()) == 0 {
		t.Fatal("precondition: user created, finalizer set")
	}
	before := h.calls()

	h.deleteAndReconcile()

	h.mustBeGone()
	h.mustMakeNoCall(before)
	if h.fk.UserID("ada") != id {
		t.Fatal("the Keycloak user is kept")
	}
}

// The same for a Rejected request (HubSpot on: its copy is made before the
// deletion, none after it).
func TestDeletingARejectedRequestMakesNoCall(t *testing.T) {
	h := newHarness(t, nil, nil)
	h.reconcile()
	h.decide(accessrequestv1alpha1.DecisionRejected, true)
	h.reconcile()
	h.settle()
	if h.get().Status.Phase != accessrequestv1alpha1.PhaseRejected || len(h.get().GetFinalizers()) == 0 {
		t.Fatal("precondition: rejected, finalizer set")
	}
	before := h.calls()

	h.deleteAndReconcile()

	h.mustBeGone()
	h.mustMakeNoCall(before)
}

// Negative control: the helper would notice a call. A request that is NOT
// being deleted does call out when it is reconciled and has work to do.
func TestDeletionCallCounterSeesCalls(t *testing.T) {
	h := newHarness(t, nil, nil)
	h.reconcile()
	before := h.calls()
	h.decide(accessrequestv1alpha1.DecisionApproved, true)
	h.reconcile()
	same := true
	for k, n := range h.calls() {
		if n != before[k] {
			same = false
		}
	}
	if same {
		t.Fatal("the call counter did not move on an approval: the deletion tests above would pass vacuously")
	}
}

// After a rejected request is deleted, the one-request-per-address guard
// (the submission reconciler reads the request named after the address,
// uncached) frees the address: the same email can file again.
func TestDeletingARejectedRequestFreesTheAddress(t *testing.T) {
	h := newSubHarness(t, existingRequest(accessrequestv1alpha1.PhaseRejected, accessrequestv1alpha1.DecisionRejected))

	// While it exists, the address cannot file: dropped, nothing sent.
	h.mustReconcile()
	h.mustBeDiscarded()
	if n := len(h.mail.all()); n != 0 {
		t.Fatalf("a rejected request still holds its address, but %d email(s) were sent", n)
	}

	ar, ok := h.request()
	if !ok {
		t.Fatal("precondition: the request exists")
	}
	if err := h.kube.Delete(context.Background(), ar); err != nil {
		t.Fatal(err)
	}
	if _, ok := h.request(); ok {
		t.Fatal("precondition: the request is gone")
	}

	h.refile()
	h.mustReconcile()
	got := h.mail.all()
	if len(got) != 1 || got[0].to != subEmail {
		t.Fatalf("want the confirmation email to the freed address, got %+v", got)
	}
	if _, ok := h.sub(); !ok {
		t.Fatal("the new submission is kept, awaiting its confirmation")
	}
}
