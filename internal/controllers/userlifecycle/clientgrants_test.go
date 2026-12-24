package userlifecycle

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"testing"

	"github.com/krateo-platformops/audit"
	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
	at "github.com/krateo-platformops/identity-lifecycle/internal/auditing/auditingtest"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
)

// grantGateway holds client grants that a sign-out does not remove; disabling
// and logging out succeed.
type grantGateway struct {
	*scriptGateway
	grants  []string
	listErr error
	// failOn fails the revocation of this client once; goneOn answers 404.
	failOn, goneOn string
	revoked        []string
	lists          int
}

func withGrants(grants ...string) *grantGateway {
	return &grantGateway{scriptGateway: sent(), grants: grants}
}

func (g *grantGateway) ClientGrants(context.Context, string) ([]string, error) {
	g.lists++
	return slices.Clone(g.grants), g.listErr
}

func (g *grantGateway) RevokeClientGrant(_ context.Context, _, clientID string) (idp.Write, error) {
	if clientID == g.failOn {
		g.failOn = ""
		return idp.Write{Method: http.MethodDelete, Status: http.StatusBadGateway}, errors.New("bad gateway")
	}
	g.revoked = append(g.revoked, clientID)
	g.grants = slices.DeleteFunc(g.grants, func(c string) bool { return c == clientID })
	if clientID == g.goneOn {
		return idp.Write{Method: http.MethodDelete, Status: http.StatusNotFound}, nil
	}
	return idp.Write{Method: http.MethodDelete, Status: http.StatusNoContent}, nil
}

// The grants a sign-out leaves are revoked, each recorded once, and only
// then is the user Deprovisioned.
func TestDeactivationRevokesClientGrants(t *testing.T) {
	gw := withGrants("agent", "krateo-ide")
	gw.disabled = true
	f := newReconcileFixture(t, gw, nil, deactivated())
	for i := 0; i < 4; i++ {
		f.pass(t)
	}
	if !slices.Equal(gw.revoked, []string{"agent", "krateo-ide"}) {
		t.Fatalf("revoked %v, want each client once", gw.revoked)
	}
	cr, _ := f.get(t)
	if cr.Status.Phase != userlifecyclev1alpha1.PhaseDeprovisioned || cr.Status.RemainingClientGrants == nil || *cr.Status.RemainingClientGrants != 0 {
		t.Fatalf("phase %q, remaining %v", cr.Status.Phase, cr.Status.RemainingClientGrants)
	}
	f.AssertRecords(t, at.Pick(f.records(), auditActionRevokeClient, "delete", audit.OutcomeSuccess), 2, allBodies)
}

// A disabled, logged-out user whose agents still hold a grant is not done:
// enabled again, they would sign in without being consented to.
func TestUserWithClientGrantsIsNotDeprovisioned(t *testing.T) {
	gw := withGrants("agent")
	gw.disabled = true
	f := newAuditFixture(t, nil, gw, nil)
	cr := deactivated()
	cr.Spec.IdentityResources = nil
	if _, err := f.e.Observe(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ { // everything else converges
		if err := f.e.Update(context.Background(), stored(t, f.e.kube, cr)); err != nil {
			t.Fatal(err)
		}
	}
	gw.grants = []string{"agent"} // one that came back
	obs, err := f.e.Observe(context.Background(), cr)
	if err != nil {
		t.Fatal(err)
	}
	if obs.ResourceUpToDate || cr.Status.Phase == userlifecyclev1alpha1.PhaseDeprovisioned || *cr.Status.SessionsRevoked ||
		cr.Status.SessionsRevocation == userlifecyclev1alpha1.SessionsRevocationRevoked || *cr.Status.RemainingClientGrants != 1 {
		t.Fatalf("a user with a client grant left reads done: %+v", cr.Status)
	}
}

// A revocation that fails is recorded as the failure it is and retried; the
// ones already done are not sent again.
func TestFailedClientGrantRevocationIsRetried(t *testing.T) {
	gw := withGrants("agent", "krateo-ide")
	gw.disabled, gw.failOn = true, "krateo-ide"
	f := newReconcileFixture(t, gw, nil, deactivated())
	for i := 0; i < 5; i++ {
		f.pass(t)
	}
	if !slices.Equal(gw.revoked, []string{"agent", "krateo-ide"}) {
		t.Fatalf("revoked %v, want each client once", gw.revoked)
	}
	f.AssertRecords(t, at.Pick(f.records(), auditActionRevokeClient, "delete", audit.OutcomeFailure), 1, allBodies)
	f.AssertRecords(t, at.Pick(f.records(), auditActionRevokeClient, "delete", audit.OutcomeSuccess), 2, allBodies)
	if cr, _ := f.get(t); cr.Status.Phase != userlifecyclev1alpha1.PhaseDeprovisioned {
		t.Fatalf("phase %q after the retry", cr.Status.Phase)
	}
}

// One already gone (404) changed nothing: counted, not recorded.
func TestClientGrantAlreadyGoneIsNotRecorded(t *testing.T) {
	gw := withGrants("agent")
	gw.goneOn = "agent"
	f := newAuditFixture(t, nil, gw, nil)
	if err := f.e.Update(context.Background(), stored(t, f.e.kube, deactivated())); err != nil {
		t.Fatal(err)
	}
	for _, outcome := range []string{audit.OutcomeSuccess, audit.OutcomeFailure} {
		if n := len(at.Pick(f.records(), auditActionRevokeClient, "delete", outcome)); n != 0 {
			t.Fatalf("%d %s record(s) for a grant already gone", n, outcome)
		}
	}
	if n := f.ExcludedCount(t, auditActionRevokeClient, auditing.ReasonAlreadyApplied); n != 1 {
		t.Fatalf("excluded{%s,already_applied} = %d, want 1", auditActionRevokeClient, n)
	}
}

// A list that cannot be read is an error, never "no grants".
func TestUnreadableClientGrantsAreAnError(t *testing.T) {
	gw := withGrants()
	gw.disabled, gw.listErr = true, errors.New("403")
	f := newAuditFixture(t, nil, gw, nil)
	if _, err := f.e.Observe(context.Background(), deactivated()); err == nil {
		t.Fatal("Observe must fail when the grants cannot be listed")
	}
	if err := f.e.Update(context.Background(), stored(t, f.e.kube, deactivated())); err == nil {
		t.Fatal("Update must fail when the grants cannot be listed")
	}
}

// An active user's agents are theirs: nothing is listed or revoked.
func TestActiveUserKeepsClientGrants(t *testing.T) {
	gw := withGrants("agent")
	f := newAuditFixture(t, nil, gw, nil)
	cr := deactivated()
	cr.Spec.State = userlifecyclev1alpha1.StateActive
	if _, err := f.e.Observe(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	if err := f.e.Update(context.Background(), stored(t, f.e.kube, cr)); err != nil {
		t.Fatal(err)
	}
	if gw.lists != 0 || len(gw.revoked) != 0 {
		t.Fatalf("an active user's grants were touched: lists %d, revoked %v", gw.lists, gw.revoked)
	}
}
