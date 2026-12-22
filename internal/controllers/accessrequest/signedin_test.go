package accessrequest

import (
	"testing"
	"time"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/authn"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/option"
)

func withUsernameReserve(o *option.AccessRequestOptions) { o.Authn.UsernameReserve = true }

// emailQueued approves the request and brings it to EmailQueued, ready for the onboarding poll.
func emailQueued(t *testing.T, opts ...harnessOpt) (*harness, authn.Claimant) {
	h := newHarness(t, nil, nil, opts...)
	h.reconcile()
	h.decide(accessrequestv1alpha1.DecisionApproved, true)
	h.reconcile()
	h.advance(copySettle + time.Second)
	h.reconcile()
	cr := h.get()
	if cr.Status.Phase != accessrequestv1alpha1.PhaseEmailQueued {
		t.Fatalf("want EmailQueued, got %q", cr.Status.Phase)
	}
	return h, authn.Claimant{Strategy: "oidc", Issuer: testIssuer, Subject: cr.Status.KeycloakUserID}
}

// With names reserved, "claimed by you" can be a reservation nobody used: only signedIn true is a sign-in.
func TestOnboardedNeedsSignedInWhenNamesAreReserved(t *testing.T) {
	for _, tc := range []struct {
		name     string
		signedIn string
		reserve  bool
		want     string
	}{
		{"reserved, never used", "false", true, accessrequestv1alpha1.PhaseEmailQueued},
		{"field missing: unknown is not signed in", "", true, accessrequestv1alpha1.PhaseEmailQueued},
		{"signed in", "true", true, accessrequestv1alpha1.PhaseOnboarded},
		{"switch off: as before, the old answer", "", false, accessrequestv1alpha1.PhaseOnboarded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var opts []harnessOpt
			if tc.reserve {
				opts = append(opts, withUsernameReserve)
			}
			h, me := emailQueued(t, opts...)
			h.authn.mu.Lock()
			h.authn.signedIn = tc.signedIn
			h.authn.mu.Unlock()
			h.claim("ada", me)
			h.reconcile()
			if got := h.get().Status.Phase; got != tc.want {
				t.Fatalf("want %q, got %q", tc.want, got)
			}
		})
	}
}
