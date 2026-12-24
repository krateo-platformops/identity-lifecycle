package accessrequest

import (
	"context"
	"fmt"
	"os"

	"encoding/json"
	"github.com/krateo-platformops/audit"
	at "github.com/krateo-platformops/identity-lifecycle/internal/auditing/auditingtest"
	"net/http"
	"strings"
	"testing"
	"time"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/authn"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp/idptest"
	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	"go.opentelemetry.io/otel/propagation"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func TestPendingWritesNothingToKeycloak(t *testing.T) {
	h := newHarness(t, nil, nil, withoutCRM)
	for i := 0; i < 3; i++ {
		if res := h.reconcile(); res.RequeueAfter != pollInterval {
			t.Fatalf("pending: want a poll requeue, got %+v", res)
		}
	}
	cr := h.get()
	if cr.Status.Phase != accessrequestv1alpha1.PhasePending {
		t.Fatalf("want phase Pending, got %q", cr.Status.Phase)
	}
	if c := cr.GetCondition(commonv1.TypeReady); c.Reason != accessrequestv1alpha1.ReasonAwaitingDecision {
		t.Fatalf("want Ready AwaitingDecision, got %s", c.Reason)
	}
	if n := h.keycloakWrites() + h.fk.Calls(idptest.CallLookupUser); n != 0 {
		t.Fatalf("a pending request calls Keycloak %d time(s), want 0", n)
	}
	if len(cr.GetFinalizers()) == 0 {
		t.Fatal("the runtime's finalizer must be set")
	}
}

func TestApproveHappyPath(t *testing.T) {
	h := newHarness(t, nil, nil)
	h.reconcile()
	if got := h.hs.Calls(hsForm); got != 1 {
		t.Fatalf("a portal request is submitted to the HubSpot form once, got %d", got)
	}

	h.decide(accessrequestv1alpha1.DecisionApproved, true)
	h.reconcile()
	if got := h.hs.Calls(hsContact); got != 0 {
		t.Fatalf("the contact update waits for HubSpot to create the contact from the form, got %d", got)
	}
	if c := h.get().GetCondition(accessrequestv1alpha1.TypeCRMSynced); c.Reason != accessrequestv1alpha1.ReasonCRMPending {
		t.Fatalf("want CRMSynced Pending while the copy settles, got %s", c.Reason)
	}
	h.advance(copySettle + time.Second)
	h.reconcile()

	cr := h.get()
	id := h.fk.UserID("ada")
	if id == "" || cr.Status.KeycloakUserID != id {
		t.Fatalf("want keycloakUserId = the created user's id, got %q (keycloak has %q)", cr.Status.KeycloakUserID, id)
	}
	rep := h.fk.Created(id)
	if rep["email"] != "ada@example.com" || rep["enabled"] != true || rep["emailVerified"] != false ||
		rep["firstName"] != "Ada" || rep["lastName"] != "Lovelace" {
		t.Fatalf("created user representation: %v", rep)
	}
	if _, ok := rep["credentials"]; ok {
		t.Fatal("the user must be created without a credential")
	}
	gms := h.memberships()
	if cr.Status.Group != DefaultGroup || len(gms) != 1 {
		t.Fatalf("want the user in group %q through one GroupMembership, status.group=%q, %d GroupMemberships", DefaultGroup, cr.Status.Group, len(gms))
	}
	gm := gms[0]
	if gm.Name != testName+"-join" || gm.Namespace != testNamespace || gm.Spec.Username != "ada" || gm.Spec.Group != DefaultGroup ||
		gm.Spec.IdentityProvider.Realm != idptest.Realm {
		t.Fatalf("the GroupMembership asks for the wrong membership: %s/%s %+v", gm.Namespace, gm.Name, gm.Spec)
	}
	if gm.Spec.ExpectedUserID != id {
		t.Fatalf("the GroupMembership must expect the user this request created (%q), got %q", id, gm.Spec.ExpectedUserID)
	}
	if len(gm.OwnerReferences) != 0 {
		t.Fatalf("the GroupMembership must not be owned by the request: %+v", gm.OwnerReferences)
	}
	if gm.Labels["identity.krateo.io/user"] != "ada" || gm.Annotations["identity.krateo.io/username"] != "ada" ||
		gm.Annotations[AnnotationAccessRequest] != testName || gm.Annotations[AnnotationAccessRequestUID] != testUID {
		t.Fatalf("the GroupMembership is not labelled for the leaver, or does not name the request: %v %v", gm.Labels, gm.Annotations)
	}
	if h.fk.Calls(idptest.CallJoin) != 0 {
		t.Fatal("the controller must not write the membership to the identity provider itself")
	}
	var actions []string
	if err := json.Unmarshal(h.fk.LastBody(idptest.CallActions), &actions); err != nil ||
		strings.Join(actions, ",") != "VERIFY_EMAIL,UPDATE_PASSWORD" {
		t.Fatalf("execute-actions-email body %q", h.fk.LastBody(idptest.CallActions))
	}
	if got := h.fk.LastQuery(idptest.CallActions).Get("lifespan"); got != "259200" {
		t.Fatalf("lifespan %q, want 259200 (72h)", got)
	}
	if cr.Status.Phase != accessrequestv1alpha1.PhaseEmailQueued || cr.Status.EmailQueuedAt == nil {
		t.Fatalf("want EmailQueued with emailQueuedAt, got %q %v", cr.Status.Phase, cr.Status.EmailQueuedAt)
	}
	if cr.Status.DecidedBy != testAdmin || cr.Status.DecidedAt == nil {
		t.Fatalf("want decidedBy from the stamp, got %q", cr.Status.DecidedBy)
	}
	if hs := cr.Status.CRM; hs == nil || hs.Access != accessrequestv1alpha1.CRMAccessApproved {
		t.Fatalf("want HubSpot access approved, got %+v", cr.Status.CRM)
	}
	if !strings.Contains(h.hs.Path(hsContact), "/crm/v3/objects/contacts/ada@example.com?idProperty=email") {
		t.Fatalf("a portal contact is addressed by email, got %q", h.hs.Path(hsContact))
	}

	// Up to date: no further write.
	writes := h.keycloakWrites()
	h.reconcile()
	if h.keycloakWrites() != writes || h.fk.Calls(idptest.CallCreateUser) != 1 || h.fk.Calls(idptest.CallActions) != 1 {
		t.Fatalf("an up-to-date request wrote again")
	}
	if c := h.ready(); c.Status != metav1.ConditionTrue {
		t.Fatalf("EmailQueued: want Ready True, got %s %s", c.Reason, c.Message)
	}

	// The onboarding poll asks authn whose claim holds the name, as THIS
	// request's Keycloak user: oidc, the realm issuer, status.keycloakUserId.
	me := authn.Claimant{Strategy: "oidc", Issuer: testIssuer, Subject: cr.Status.KeycloakUserID}
	if c := h.authn.lastClaimant; c == nil || *c != me {
		t.Fatalf("the poll's claimant: got %+v, want %+v", c, me)
	}

	// Someone else's claim on the name (another identity signed in as ada),
	// a legacy hold, or the right user under a different issuer: none is
	// this user's sign-in. The request stays EmailQueued (review finding:
	// never Onboarded on a name match), and HubSpot is not told "active".
	notMe := map[string]func(){
		"claimed by another identity": func() { h.claim("ada", authn.Claimant{Strategy: "oidc", Issuer: testIssuer, Subject: "someone-else"}) },
		"claimed without a claimant":  func() { h.take("ada", "name_claimed") },
		"held legacy":                 func() { h.take("ada", "name_held_legacy") },
		"another issuer": func() {
			h.claim("ada", authn.Claimant{Strategy: "oidc", Issuer: testIssuer + "/", Subject: me.Subject})
		},
	}
	for name, set := range notMe {
		set()
		h.reconcile()
		cr = h.get()
		if cr.Status.Phase != accessrequestv1alpha1.PhaseEmailQueued || cr.Status.OnboardedAt != nil {
			t.Fatalf("%s: want EmailQueued, got %q", name, cr.Status.Phase)
		}
		delete(h.authn.claims, "ada")
	}
	if cr.Status.CRM.Access != accessrequestv1alpha1.CRMAccessApproved || h.hs.Calls(hsContact) != 1 {
		t.Fatalf("want HubSpot still approved (1 contact update), got %q after %d", cr.Status.CRM.Access, h.hs.Calls(hsContact))
	}

	// authn unreachable: no answer is no sign-in.
	h.claim("ada", me)
	h.authnFails(503, "UsernameCheckFailed")
	h.reconcile()
	if h.get().Status.OnboardedAt != nil {
		t.Fatal("Onboarded without authn's answer")
	}
	h.authnFails(0, "")

	// THIS user signs in: authn says the claim is "you" -> Onboarded, and
	// it sticks (no further question to authn decides it).
	h.reconcile()
	cr = h.get()
	if cr.Status.Phase != accessrequestv1alpha1.PhaseOnboarded || cr.Status.OnboardedAt == nil {
		t.Fatalf("this user's sign-in: want Onboarded, got %q", cr.Status.Phase)
	}
	h.take("ada", "name_held_legacy")
	h.reconcile()
	if h.get().Status.Phase != accessrequestv1alpha1.PhaseOnboarded {
		t.Fatal("Onboarded must stick once recorded")
	}
}

// memberships is every GroupMembership of the fake API server.
func (h *harness) memberships() []groupmembershipv1alpha1.GroupMembership {
	h.t.Helper()
	list := &groupmembershipv1alpha1.GroupMembershipList{}
	if err := h.kube.List(context.Background(), list); err != nil {
		h.t.Fatal(err)
	}
	return list.Items
}

func TestDecisionWithoutStampIsNotActedOn(t *testing.T) {
	for _, d := range []string{accessrequestv1alpha1.DecisionApproved, accessrequestv1alpha1.DecisionRejected} {
		t.Run(d, func(t *testing.T) {
			h := newHarness(t, nil, nil)
			h.reconcile()
			h.decide(d, false)
			h.reconcile()
			cr := h.get()
			if c := cr.GetCondition(commonv1.TypeReady); c.Reason != accessrequestv1alpha1.ReasonDecisionNotAttributed {
				t.Fatalf("want Ready DecisionNotAttributed, got %s", c.Reason)
			}
			if h.keycloakWrites() != 0 || cr.Status.DecidedBy != "" || h.hs.Calls(hsContact) != 0 {
				t.Fatalf("an unattributed decision wrote (keycloak %d, hubspot %d) or was attributed (%q)",
					h.keycloakWrites(), h.hs.Calls(hsContact), cr.Status.DecidedBy)
			}
		})
	}
}

func TestConflictWritesNothing(t *testing.T) {
	cases := map[string]struct {
		objs    []client.Object
		kcUser  bool
		taken   string
		wantWhy string
	}{
		"keycloak user exists":     {kcUser: true, wantWhy: "identity-provider user"},
		"authn: name_claimed":      {taken: "name_claimed", wantWhy: "not available (name_claimed)"},
		"authn: name_held_legacy":  {taken: "name_held_legacy", wantWhy: "(name_held_legacy)"},
		"authn: name_provisioned":  {taken: "name_provisioned", wantWhy: "(name_provisioned)"},
		"authn: name_bound":        {taken: "name_bound", wantWhy: "(name_bound)"},
		"authn: reserved":          {taken: "reserved", wantWhy: "(reserved)"},
		"authn: an unknown reason": {taken: "something_new", wantWhy: "(unknown)"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, nil, tc.objs)
			if tc.kcUser {
				h.fk.AddUser("ada")
			}
			if tc.taken != "" {
				h.take("ada", tc.taken)
			}
			h.reconcile()
			h.decide(accessrequestv1alpha1.DecisionApproved, true)
			for i := 0; i < 2; i++ {
				h.reconcile()
			}
			cr := h.get()
			if cr.Status.Phase != accessrequestv1alpha1.PhaseConflict {
				t.Fatalf("want phase Conflict, got %q", cr.Status.Phase)
			}
			c := cr.GetCondition(commonv1.TypeReady)
			if c.Reason != accessrequestv1alpha1.ReasonUsernameTaken || !strings.Contains(c.Message, tc.wantWhy) {
				t.Fatalf("want Ready UsernameTaken naming %q, got %s %q", tc.wantWhy, c.Reason, c.Message)
			}
			if n := h.keycloakWrites(); n != 0 {
				t.Fatalf("a conflict wrote %d time(s) to Keycloak", n)
			}
			if cr.Status.KeycloakUserID != "" || h.hs.Calls(hsContact) != 0 {
				t.Fatalf("a conflict must not record a user nor update HubSpot (%q, %d)", cr.Status.KeycloakUserID, h.hs.Calls(hsContact))
			}

		})
	}
}

func TestCreateAnswered409IsAConflict(t *testing.T) {
	h := newHarness(t, nil, nil)
	h.reconcile()
	h.decide(accessrequestv1alpha1.DecisionApproved, true)
	h.fk.Force(idptest.CallCreateUser, http.StatusConflict) // taken between the check and the create
	h.reconcile()
	cr := h.get()
	if cr.Status.Phase != accessrequestv1alpha1.PhaseConflict || cr.Status.KeycloakUserID != "" {
		t.Fatalf("want Conflict without a user id, got %q %q", cr.Status.Phase, cr.Status.KeycloakUserID)
	}
	if len(h.memberships()) != 0 || h.fk.Calls(idptest.CallActions) != 0 {
		t.Fatal("nothing may follow a refused create")
	}
}

func TestEmailFailureRetriesWithoutRecreatingTheUser(t *testing.T) {
	h := newHarness(t, nil, nil, withoutCRM)
	h.reconcile()
	h.decide(accessrequestv1alpha1.DecisionApproved, true)
	h.fk.Force(idptest.CallActions, http.StatusInternalServerError) // e.g. SMTP down

	if _, err := h.reconcileErr(); err == nil {
		t.Fatal("a failed email must fail the reconcile (retried with backoff)")
	}
	cr := h.get()
	if cr.Status.KeycloakUserID == "" || cr.Status.Group != DefaultGroup {
		t.Fatalf("the user and the join must be persisted before the email: %+v", cr.Status)
	}
	if cr.Status.EmailQueuedAt != nil || cr.Status.Phase != accessrequestv1alpha1.PhaseUserCreated {
		t.Fatalf("no 204, no emailQueuedAt: got %q %v", cr.Status.Phase, cr.Status.EmailQueuedAt)
	}
	id := cr.Status.KeycloakUserID

	// Still failing: the retry sends only the email.
	if _, err := h.reconcileErr(); err == nil {
		t.Fatal("want the failure again")
	}
	h.fk.Force(idptest.CallActions, 0)
	h.reconcile()
	cr = h.get()
	if got := h.fk.Calls(idptest.CallCreateUser); got != 1 {
		t.Fatalf("the user must be created once, got %d creates", got)
	}
	if got := len(h.memberships()); got != 1 {
		t.Fatalf("the group must be joined through one GroupMembership, got %d", got)
	}
	if got := h.fk.Calls(idptest.CallActions); got != 3 {
		t.Fatalf("want 3 email attempts, got %d", got)
	}
	if cr.Status.KeycloakUserID != id || cr.Status.Phase != accessrequestv1alpha1.PhaseEmailQueued || cr.Status.EmailQueuedAt == nil {
		t.Fatalf("want EmailQueued for the same user, got %+v", cr.Status)
	}
}

// The email waits for the membership to be in effect: while the GroupMembership
// is short of Member (here, the group does not exist yet), the user is created
// and persisted, the request says why it waits, and no email is sent. Once the
// membership is in effect the same pass sends it, and the user and the
// GroupMembership are not made again.
func TestEmailWaitsForTheMembershipToBeInEffect(t *testing.T) {
	h := newHarness(t, nil, nil, withoutCRM)
	h.gmWaits(groupmembershipv1alpha1.PhaseWaitingForGroup)
	h.reconcile()
	h.decide(accessrequestv1alpha1.DecisionApproved, true)
	h.reconcile()
	cr := h.get()
	if cr.Status.KeycloakUserID == "" || cr.Status.Group != "" || h.fk.Calls(idptest.CallActions) != 0 {
		t.Fatalf("want the id persisted, no group, no email: %+v", cr.Status)
	}
	if c := cr.GetCondition(commonv1.TypeReady); c.Status != metav1.ConditionFalse ||
		c.Reason != accessrequestv1alpha1.ReasonGroupMembershipPending || !strings.Contains(c.Message, "WaitingForGroup") {
		t.Fatalf("Ready must say the request waits for the membership: %+v", c)
	}
	h.reconcile() // still short of Member: nothing is sent, nothing is made again
	if h.fk.Calls(idptest.CallActions) != 0 || len(h.memberships()) != 1 {
		t.Fatalf("still waiting: want no email and one GroupMembership, got %d emails, %d GroupMemberships",
			h.fk.Calls(idptest.CallActions), len(h.memberships()))
	}

	h.gmBecomesMember()
	h.reconcile()
	cr = h.get()
	if h.fk.Calls(idptest.CallCreateUser) != 1 || h.fk.Calls(idptest.CallActions) != 1 || len(h.memberships()) != 1 ||
		cr.Status.Group != DefaultGroup || cr.Status.Phase != accessrequestv1alpha1.PhaseEmailQueued {
		t.Fatalf("want one user, one GroupMembership, one email and EmailQueued, got %d creates, %d GroupMemberships, %d emails, %q",
			h.fk.Calls(idptest.CallCreateUser), len(h.memberships()), h.fk.Calls(idptest.CallActions), cr.Status.Phase)
	}
}

// Control pair: a GroupMembership the API server refuses (NotAdmitted) is named
// in the request's Ready condition with its reason and the denial verbatim, a
// Warning event is raised at once, and no email is sent; a membership that is
// merely waiting for a group keeps the generic Pending reason.
func TestAccessRequestNamesANotAdmittedGroupMembership(t *testing.T) {
	h := newHarness(t, nil, nil, withoutCRM)
	h.gmWaits(groupmembershipv1alpha1.PhaseNotAdmitted)
	h.reconcile()
	h.decide(accessrequestv1alpha1.DecisionApproved, true)
	h.reconcile()
	cr := h.get()
	c := cr.GetCondition(commonv1.TypeReady)
	if c.Status != metav1.ConditionFalse || c.Reason != accessrequestv1alpha1.ReasonGroupMembershipNotAdmitted ||
		!strings.Contains(c.Message, testName+"-join") || !strings.Contains(c.Message, "NotAdmitted") ||
		!strings.Contains(c.Message, "admission denied: namespace not admitted") {
		t.Fatalf("Ready must name the GroupMembership, NotAdmitted and the denial: %+v", c)
	}
	if h.fk.Calls(idptest.CallActions) != 0 {
		t.Fatal("no email while the membership is not admitted")
	}
	// Self-heals once admitted.
	h.gmBecomesMember()
	h.reconcile()
	if h.fk.Calls(idptest.CallActions) != 1 {
		t.Fatalf("want the email once admitted, got %d", h.fk.Calls(idptest.CallActions))
	}
}

func TestWaitingGroupMembershipIsNotReportedNotAdmitted(t *testing.T) {
	h := newHarness(t, nil, nil, withoutCRM)
	h.gmWaits(groupmembershipv1alpha1.PhaseWaitingForGroup)
	h.reconcile()
	h.decide(accessrequestv1alpha1.DecisionApproved, true)
	h.reconcile()
	if c := h.get().GetCondition(commonv1.TypeReady); c.Reason == accessrequestv1alpha1.ReasonGroupMembershipNotAdmitted {
		t.Fatalf("a waiting membership is not NotAdmitted: %+v", c)
	}
}

// A GroupMembership of the request's name that asks for another membership is
// a conflict, not overwritten, and no email follows. One that asks for the same
// is the request's own (a retry), and is used as it is.
func TestAnExistingGroupMembershipOfAnotherSpecIsAConflict(t *testing.T) {
	other := &groupmembershipv1alpha1.GroupMembership{
		ObjectMeta: metav1.ObjectMeta{Name: testName + "-join", Namespace: testNamespace},
		Spec: groupmembershipv1alpha1.GroupMembershipSpec{
			Username: "someone-else", Group: DefaultGroup,
			IdentityProvider: groupmembershipv1alpha1.GroupMembershipIdentityProvider{Realm: idptest.Realm},
		},
	}
	h := newHarness(t, nil, []client.Object{other}, withoutCRM)
	h.reconcile()
	h.decide(accessrequestv1alpha1.DecisionApproved, true)
	h.reconcile()
	cr := h.get()
	if c := cr.GetCondition(commonv1.TypeReady); c.Reason != accessrequestv1alpha1.ReasonGroupMembershipConflict ||
		!strings.Contains(c.Message, `exists with another membership (user "someone-else", `) {
		t.Fatalf("Ready must say the GroupMembership conflicts: %+v", c)
	}
	if h.fk.Calls(idptest.CallActions) != 0 || cr.Status.Group != "" {
		t.Fatalf("no email and no group on a conflict: %d emails, group %q", h.fk.Calls(idptest.CallActions), cr.Status.Group)
	}
	gms := h.memberships()
	if len(gms) != 1 || gms[0].Spec.Username != "someone-else" {
		t.Fatalf("the existing GroupMembership must not be overwritten: %+v", gms)
	}

	// The same membership already there (a pass that lost its answer): it is used, not made again.
	same := other.DeepCopy()
	same.ResourceVersion, same.Spec.Username = "", "ada"
	// An object from the last release has no expected id: it is the request's own, as it was before the field.
	h2 := newHarness(t, nil, []client.Object{same}, withoutCRM)
	h2.gmBecomesMember()
	h2.reconcile()
	h2.decide(accessrequestv1alpha1.DecisionApproved, true)
	h2.reconcile()
	if cr := h2.get(); cr.Status.Group != DefaultGroup || h2.fk.Calls(idptest.CallActions) != 1 || len(h2.memberships()) != 1 {
		t.Fatalf("the request's own GroupMembership must be used: %+v, %d GroupMemberships", cr.Status, len(h2.memberships()))
	}
	// A request's GroupMembership that expects ANOTHER account is not this request's: a conflict, never used.
	other2 := same.DeepCopy()
	other2.Spec.ExpectedUserID = "someone-elses-id"
	h3 := newHarness(t, nil, []client.Object{other2}, withoutCRM)
	h3.reconcile()
	h3.decide(accessrequestv1alpha1.DecisionApproved, true)
	h3.reconcile()
	c := h3.get().GetCondition(commonv1.TypeReady)
	if c.Reason != accessrequestv1alpha1.ReasonGroupMembershipConflict {
		t.Fatalf("a GroupMembership expecting another account must conflict: %+v", c)
	}
	// User, group and realm are the same: the message says what differs, and names no id.
	if !strings.Contains(c.Message, `was made for an earlier account with the username "ada"`) || !strings.Contains(c.Message, "a cluster administrator deletes it") ||
		strings.Contains(c.Message, "someone-elses-id") || strings.Contains(c.Message, "another membership") {
		t.Fatalf("the message must say whose the GroupMembership is: %q", c.Message)
	}
	if h3.fk.Calls(idptest.CallActions) != 0 {
		t.Fatal("no email on a conflict")
	}
	// Once somebody has deleted it, the request goes on with one of its own.
	if err := h3.kube.Delete(context.Background(), &h3.memberships()[0]); err != nil {
		t.Fatal(err)
	}
	h3.reconcile()
	h3.gmBecomesMember()
	h3.reconcile()
	if cr, gms := h3.get(), h3.memberships(); cr.Status.Group != DefaultGroup || len(gms) != 1 || gms[0].Spec.ExpectedUserID != cr.Status.KeycloakUserID {
		t.Fatalf("the request must go on: %+v, %d GroupMemberships", cr.Status, len(gms))
	}
}

// Deleting the request leaves the membership: it owns nothing its deletion removes.
func TestDeletingTheRequestKeepsTheGroupMembership(t *testing.T) {
	h := newHarness(t, nil, nil, withoutCRM)
	h.reconcile()
	h.decide(accessrequestv1alpha1.DecisionApproved, true)
	h.reconcile()
	if len(h.memberships()) != 1 {
		t.Fatalf("want one GroupMembership, got %d", len(h.memberships()))
	}
	if err := h.kube.Delete(context.Background(), h.get()); err != nil {
		t.Fatal(err)
	}
	h.reconcile()
	if len(h.memberships()) != 1 {
		t.Fatalf("the GroupMembership must outlive the request, got %d", len(h.memberships()))
	}
}

func TestOurPersistedUserIsNotAConflict(t *testing.T) {
	// A user id is persisted (the create succeeded on an earlier pass), and
	// the user exists at Keycloak under the name: the request resumes.
	h := newHarness(t, nil, nil, withoutCRM)
	id := h.fk.AddUser("ada")
	h.reconcile()
	cr := h.get()
	cr.Status.KeycloakUserID = id
	cr.Status.Phase = accessrequestv1alpha1.PhaseUserCreated
	if err := h.kube.Status().Update(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	h.decide(accessrequestv1alpha1.DecisionApproved, true)
	h.reconcile()
	cr = h.get()
	if cr.Status.Phase != accessrequestv1alpha1.PhaseEmailQueued || h.fk.Calls(idptest.CallCreateUser) != 0 {
		t.Fatalf("want EmailQueued without a create, got %q, %d creates", cr.Status.Phase, h.fk.Calls(idptest.CallCreateUser))
	}
}

func TestResend(t *testing.T) {
	h := newHarness(t, nil, nil, withoutCRM)
	h.reconcile()
	h.annotate(accessrequestv1alpha1.AnnotationResend, "t0") // asked before the first email: answered by it
	h.decide(accessrequestv1alpha1.DecisionApproved, true)
	h.reconcile()
	h.reconcile()
	if got := h.fk.Calls(idptest.CallActions); got != 1 {
		t.Fatalf("a resend asked before the first email is answered by it: want 1 email, got %d", got)
	}
	first := h.get().Status.EmailQueuedAt

	h.advance(time.Hour)
	h.annotate(accessrequestv1alpha1.AnnotationResend, "t1")
	h.reconcile()
	cr := h.get()
	if got := h.fk.Calls(idptest.CallActions); got != 2 {
		t.Fatalf("want the resend, got %d emails", got)
	}
	if cr.Status.LastResend != "t1" || !cr.Status.EmailQueuedAt.After(first.Time) {
		t.Fatalf("want lastResend t1 and a newer emailQueuedAt, got %q %v", cr.Status.LastResend, cr.Status.EmailQueuedAt)
	}
	for i := 0; i < 2; i++ {
		h.reconcile()
	}
	if got := h.fk.Calls(idptest.CallActions); got != 2 {
		t.Fatalf("a resend value is processed once, got %d emails", got)
	}
	if h.fk.Calls(idptest.CallCreateUser) != 1 {
		t.Fatal("a resend never recreates the user")
	}
}

func TestReject(t *testing.T) {
	h := newHarness(t, nil, nil)
	h.reconcile()
	h.decide(accessrequestv1alpha1.DecisionRejected, true)
	h.reconcile()
	h.settle()
	cr := h.get()
	if cr.Status.Phase != accessrequestv1alpha1.PhaseRejected || cr.Status.DecidedBy != testAdmin {
		t.Fatalf("want Rejected by %s, got %q by %q", testAdmin, cr.Status.Phase, cr.Status.DecidedBy)
	}
	if n := h.keycloakWrites() + h.fk.Calls(idptest.CallLookupUser); n != 0 {
		t.Fatalf("a rejection calls Keycloak %d time(s), want 0", n)
	}
	if cr.Status.CRM == nil || cr.Status.CRM.Access != accessrequestv1alpha1.CRMAccessRejected {
		t.Fatalf("want HubSpot access rejected, got %+v", cr.Status.CRM)
	}
	var body map[string]map[string]string
	_ = json.Unmarshal(h.hs.Body(hsContact), &body)
	if body["properties"]["krateo_demo_access"] != "rejected" || body["properties"]["krateo_demo_decided_at"] == "" ||
		body["properties"]["krateo_demo_username"] != "ada" {
		t.Fatalf("contact update body %s", h.hs.Body(hsContact))
	}
}

func TestDeletionReleasesTheFinalizerAndKeepsTheUser(t *testing.T) {
	h := newHarness(t, nil, nil, withoutCRM)
	h.reconcile()
	h.decide(accessrequestv1alpha1.DecisionApproved, true)
	h.reconcile()
	id := h.get().Status.KeycloakUserID
	if id == "" || len(h.get().GetFinalizers()) == 0 {
		t.Fatal("precondition: user created, finalizer set")
	}
	writes := h.keycloakWrites()

	if err := h.kube.Delete(context.Background(), h.get()); err != nil {
		t.Fatal(err)
	}
	h.reconcile()
	err := h.kube.Get(context.Background(), h.key, &accessrequestv1alpha1.AccessRequest{})
	if !kerrors.IsNotFound(err) {
		t.Fatalf("want the AccessRequest gone, got %v", err)
	}
	if h.keycloakWrites() != writes || h.fk.UserID("ada") != id {
		t.Fatal("deleting a request must not touch the Keycloak user")
	}
}

func TestHubSpotDownDoesNotBlock(t *testing.T) {
	h := newHarness(t, nil, nil)
	h.hs.Force(hsForm, http.StatusServiceUnavailable)
	h.hs.Force(hsContact, http.StatusServiceUnavailable)

	h.reconcile()
	h.decide(accessrequestv1alpha1.DecisionApproved, true)
	res := h.reconcile() // HubSpot fails: never an error
	cr := h.get()
	if cr.Status.Phase != accessrequestv1alpha1.PhaseEmailQueued {
		t.Fatalf("HubSpot down must not block the request: phase %q", cr.Status.Phase)
	}
	hs := cr.Status.CRM
	if hs == nil || hs.Failures == 0 || hs.NextAttemptAt == nil || hs.CopiedAt != nil {
		t.Fatalf("want the failure counted with a retry time, got %+v", hs)
	}
	c := cr.GetCondition(accessrequestv1alpha1.TypeCRMSynced)
	if c.Status != metav1.ConditionFalse || c.Reason != accessrequestv1alpha1.ReasonCRMFailed || strings.Contains(c.Message, hubspotToken) {
		t.Fatalf("want CRMSynced False Failed, got %s %s %q", c.Status, c.Reason, c.Message)
	}
	if res.RequeueAfter <= 0 || res.RequeueAfter >= pollInterval {
		t.Fatalf("the requeue must honour the HubSpot backoff (< poll), got %v", res.RequeueAfter)
	}

	// Before the backoff elapses: no HubSpot call.
	calls := h.hs.Calls(hsForm)
	h.reconcile()
	if h.hs.Calls(hsForm) != calls {
		t.Fatal("HubSpot retried before its backoff")
	}

	// HubSpot back: the copy catches up.
	h.hs.Force(hsForm, 0)
	h.hs.Force(hsContact, 0)
	h.advance(10 * time.Minute)
	h.reconcile() // the form
	h.settle()    // the contact
	cr = h.get()
	hs = cr.Status.CRM
	if hs.CopiedAt == nil || hs.Access != accessrequestv1alpha1.CRMAccessApproved || hs.Failures != 0 || hs.NextAttemptAt != nil {
		t.Fatalf("want the copy current, got %+v", hs)
	}
	if c := cr.GetCondition(accessrequestv1alpha1.TypeCRMSynced); c.Status != metav1.ConditionTrue {
		t.Fatalf("want CRMSynced True, got %s %q", c.Status, c.Message)
	}
	if h.fk.Calls(idptest.CallCreateUser) != 1 || h.fk.Calls(idptest.CallActions) != 1 {
		t.Fatal("the HubSpot retries must not repeat Keycloak writes")
	}
}

func TestHubSpotTokenMissingIsAFailureNotABlock(t *testing.T) {
	h := newHarness(t, nil, nil)
	if err := os.Remove(h.hsTokenFile); err != nil {
		t.Fatal(err)
	}
	h.reconcile()
	h.decide(accessrequestv1alpha1.DecisionRejected, true)
	h.settle()
	cr := h.get()
	if cr.Status.Phase != accessrequestv1alpha1.PhaseRejected || cr.Status.CRM.Failures == 0 || h.hs.Calls(hsContact) != 0 {
		t.Fatalf("want Rejected, a counted failure and no contact call; got %q %+v", cr.Status.Phase, cr.Status.CRM)
	}
}

func TestAgentikoContactIsAddressedByID(t *testing.T) {
	cr := newRequest("ada")
	cr.Spec.Source = accessrequestv1alpha1.SourceAgentiko
	cr.Spec.HubSpotContactID = "98765"
	h := newHarness(t, cr, nil)
	h.reconcile()
	if h.hs.Calls(hsForm) != 0 {
		t.Fatal("an agentiko.eu request came from HubSpot: no form submission")
	}
	h.decide(accessrequestv1alpha1.DecisionRejected, true)
	h.reconcile()
	if p := h.hs.Path(hsContact); p != "/crm/v3/objects/contacts/98765" {
		t.Fatalf("contact path %q", p)
	}
}

// observingIdP reads the request from the apiserver when the email is sent:
// what is persisted then, not what the pass holds in memory.
type observingIdP struct {
	idp.UserGateway
	h      *harness
	atJoin *accessrequestv1alpha1.AccessRequestStatus
	atSend *accessrequestv1alpha1.AccessRequestStatus
}

func (g *observingIdP) persisted(ctx context.Context) *accessrequestv1alpha1.AccessRequestStatus {
	cr := &accessrequestv1alpha1.AccessRequest{}
	if err := g.h.kube.Get(ctx, g.h.key, cr); err != nil {
		g.h.t.Errorf("get: %v", err)
	}
	return cr.Status.DeepCopy()
}

func (g *observingIdP) ExecuteActionsEmail(ctx context.Context, id string, e idp.ActionsEmail) (idp.Write, error) {
	g.atSend = g.persisted(ctx)
	return g.UserGateway.ExecuteActionsEmail(ctx, id, e)
}

func TestEachStepIsPersistedBeforeTheNext(t *testing.T) {
	h := newHarness(t, nil, nil, withoutCRM)
	obs := &observingIdP{h: h}
	inner := h.c.newGateway
	h.c.newGateway = func(o idp.KeycloakOpts) idp.UserGateway { obs.UserGateway = inner(o); return obs }
	h.onGMCreate = func(ctx context.Context) { obs.atJoin = obs.persisted(ctx) }
	h.reconcile()
	h.decide(accessrequestv1alpha1.DecisionApproved, true)
	h.reconcile()
	if obs.atJoin == nil || obs.atSend == nil {
		t.Fatal("no join or no email was sent")
	}
	if obs.atJoin.KeycloakUserID == "" || obs.atJoin.KeycloakUserID != h.fk.UserID("ada") || obs.atJoin.Group != "" {
		t.Fatalf("when the group is joined, the apiserver must hold the user id (and no group yet): %+v", obs.atJoin)
	}
	if obs.atSend.KeycloakUserID == "" || obs.atSend.KeycloakUserID != h.fk.UserID("ada") || obs.atSend.Group != DefaultGroup {
		t.Fatalf("when the email is sent, the apiserver must hold the user id and the group: %+v", obs.atSend)
	}
	if obs.atSend.EmailQueuedAt != nil {
		t.Fatal("emailQueuedAt before Keycloak answered")
	}
}

// TestStaleStampIsNeverActedOn replays decisions over a stamp left by an
// earlier one: a decision acts only when decided-value is the current
// decision.
func TestStaleStampIsNeverActedOn(t *testing.T) {
	h := newHarness(t, nil, nil, withoutCRM)
	h.reconcile()
	h.decide(accessrequestv1alpha1.DecisionApproved, true)
	h.reconcile()
	if h.get().Status.Phase != accessrequestv1alpha1.PhaseEmailQueued {
		t.Fatal("precondition: the stamped approval was acted on")
	}
	writes := h.keycloakWrites()

	// Rejected, but the stamp still attributes the approval: not acted on.
	h.redecide(accessrequestv1alpha1.DecisionRejected)
	h.reconcile()
	cr := h.get()
	if c := cr.GetCondition(commonv1.TypeReady); c.Reason != accessrequestv1alpha1.ReasonDecisionStampStale {
		t.Fatalf("want Ready DecisionStampStale, got %s %q", c.Reason, c.Message)
	}
	if cr.Status.Phase != accessrequestv1alpha1.PhaseEmailQueued {
		t.Fatalf("an unstamped rejection changed the phase to %q", cr.Status.Phase)
	}

	// Stamped rejection: acted on.
	h.decide(accessrequestv1alpha1.DecisionRejected, true)
	h.reconcile()
	if h.get().Status.Phase != accessrequestv1alpha1.PhaseRejected {
		t.Fatal("the stamped rejection must be acted on")
	}

	// Approved again over the rejection's stamp: refused, nothing written.
	h.redecide(accessrequestv1alpha1.DecisionApproved)
	h.annotate(accessrequestv1alpha1.AnnotationResend, "after-replay")
	h.reconcile()
	cr = h.get()
	if c := cr.GetCondition(commonv1.TypeReady); c.Reason != accessrequestv1alpha1.ReasonDecisionStampStale {
		t.Fatalf("want Ready DecisionStampStale, got %s", c.Reason)
	}
	if cr.Status.Phase != accessrequestv1alpha1.PhaseRejected || h.keycloakWrites() != writes {
		t.Fatalf("a replayed approval acted: phase %q, %d writes (want %d)", cr.Status.Phase, h.keycloakWrites(), writes)
	}
}

func TestStampWithoutValueFailsClosed(t *testing.T) {
	h := newHarness(t, nil, nil, withoutCRM)
	h.reconcile()
	h.redecide(accessrequestv1alpha1.DecisionApproved)
	h.annotate(accessrequestv1alpha1.AnnotationDecidedBy, testAdmin) // decided-by alone
	h.reconcile()
	if c := h.ready(); c.Reason != accessrequestv1alpha1.ReasonDecisionNotAttributed || h.keycloakWrites() != 0 {
		t.Fatalf("decided-by without decided-value must not act: %s, %d writes", c.Reason, h.keycloakWrites())
	}
}

func TestKeycloakUserMismatchTakesNoAction(t *testing.T) {
	t.Run("recreated after the email", func(t *testing.T) {
		h := newHarness(t, nil, nil, withoutCRM)
		h.reconcile()
		h.decide(accessrequestv1alpha1.DecisionApproved, true)
		h.reconcile()
		id := h.get().Status.KeycloakUserID
		h.fk.RemoveUser("ada")
		other := h.fk.AddUser("ada") // recreated: the OIDC sub moved
		h.annotate(accessrequestv1alpha1.AnnotationResend, "t1")
		writes := h.keycloakWrites()
		h.reconcile()
		cr := h.get()
		c := cr.GetCondition(commonv1.TypeReady)
		if c.Reason != accessrequestv1alpha1.ReasonKeycloakUserMismatch || !strings.Contains(c.Message, other) || !strings.Contains(c.Message, id) {
			t.Fatalf("want Ready KeycloakUserMismatch naming both ids, got %s %q", c.Reason, c.Message)
		}
		if h.keycloakWrites() != writes || cr.Status.KeycloakUserID != id || cr.Status.LastResend == "t1" {
			t.Fatal("a mismatch must take no automatic action (no resend, no rewrite of the id)")
		}
		// The name claimed (by the new user) is not this request's onboarding.
		h.take("ada", "name_claimed")
		h.reconcile()
		if h.get().Status.OnboardedAt != nil {
			t.Fatal("onboarded on a mismatched user")
		}
	})
	t.Run("deleted before the email", func(t *testing.T) {
		h := newHarness(t, nil, nil, withoutCRM)
		h.reconcile()
		h.decide(accessrequestv1alpha1.DecisionApproved, true)
		h.fk.Force(idptest.CallActions, http.StatusInternalServerError)
		_, _ = h.reconcileErr()
		h.fk.RemoveUser("ada")
		h.fk.Force(idptest.CallActions, 0)
		h.reconcile()
		cr := h.get()
		if c := cr.GetCondition(commonv1.TypeReady); c.Reason != accessrequestv1alpha1.ReasonKeycloakUserMismatch || !strings.Contains(c.Message, "no user has it") {
			t.Fatalf("want KeycloakUserMismatch (no user), got %s %q", c.Reason, c.Message)
		}
		if h.fk.Calls(idptest.CallActions) != 1 || h.fk.Calls(idptest.CallCreateUser) != 1 || cr.Status.EmailQueuedAt != nil {
			t.Fatal("no automatic action: no email, no new user")
		}
	})
}

func secondRequest(name, email, username string) *accessrequestv1alpha1.AccessRequest {
	cr := newRequest(username)
	cr.Name, cr.UID, cr.Spec.Email = name, types.UID("uid-"+name), email
	return cr
}

func (h *harness) getKey(key client.ObjectKey) *accessrequestv1alpha1.AccessRequest {
	h.t.Helper()
	cr := &accessrequestv1alpha1.AccessRequest{}
	if err := h.kube.Get(context.Background(), key, cr); err != nil {
		h.t.Fatal(err)
	}
	return cr
}

func TestDuplicateUsernameIsSurfacedAndNeverCrossActs(t *testing.T) {
	other := secondRequest("ar-other", "eve@example.com", "ada")
	h := newHarness(t, nil, []client.Object{other}, withoutCRM)
	okey := client.ObjectKeyFromObject(other)
	h.reconcile()
	if _, err := h.reconcileKey(okey); err != nil {
		t.Fatal(err)
	}
	for _, cr := range []*accessrequestv1alpha1.AccessRequest{h.get(), h.getKey(okey)} {
		c := cr.GetCondition(accessrequestv1alpha1.TypeDuplicateUsername)
		if c.Status != metav1.ConditionTrue {
			t.Fatalf("%s: want DuplicateUsername True, got %s", cr.Name, c.Status)
		}
	}
	if !strings.Contains(h.get().GetCondition(accessrequestv1alpha1.TypeDuplicateUsername).Message, "ar-other") {
		t.Fatal("the condition names the other request")
	}

	// Approving one acts on that one only.
	h.decide(accessrequestv1alpha1.DecisionApproved, true)
	h.reconcile()
	if _, err := h.reconcileKey(okey); err != nil {
		t.Fatal(err)
	}
	o := h.getKey(okey)
	if o.Status.Phase != accessrequestv1alpha1.PhasePending || o.Status.KeycloakUserID != "" || h.fk.Calls(idptest.CallCreateUser) != 1 {
		t.Fatalf("approving one request acted on the other: %+v", o.Status)
	}

	// Approving the other: the availability check decides.
	o.Spec.Decision = accessrequestv1alpha1.DecisionApproved
	o.Annotations = map[string]string{accessrequestv1alpha1.AnnotationDecidedBy: testAdmin, accessrequestv1alpha1.AnnotationDecidedValue: accessrequestv1alpha1.DecisionApproved}
	if err := h.kube.Update(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if _, err := h.reconcileKey(okey); err != nil {
		t.Fatal(err)
	}
	if o = h.getKey(okey); o.Status.Phase != accessrequestv1alpha1.PhaseConflict || h.fk.Calls(idptest.CallCreateUser) != 1 {
		t.Fatalf("want the other request in Conflict, got %q", o.Status.Phase)
	}

	// Rejecting it clears the condition on the first.
	o.Spec.Decision = accessrequestv1alpha1.DecisionRejected
	o.Annotations[accessrequestv1alpha1.AnnotationDecidedValue] = accessrequestv1alpha1.DecisionRejected
	if err := h.kube.Update(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	h.reconcile()
	if c := h.get().GetCondition(accessrequestv1alpha1.TypeDuplicateUsername); c.Status != metav1.ConditionFalse {
		t.Fatalf("a rejected request is no longer a duplicate: got %s", c.Status)
	}
}

// inexactSearch answers the attribute search with a fixed user, whatever its
// attribute holds: a server whose search is not exact.
type inexactSearch struct {
	idp.UserGateway
	user idp.User
}

func (g inexactSearch) UsersWithAttribute(context.Context, string, string) ([]idp.User, error) {
	return []idp.User{g.user}, nil
}

// blindLookup makes the availability check miss a user (as two concurrent
// approvals both checking before either creates).
type blindLookup struct {
	idp.UserGateway
	blind *bool
}

func (g blindLookup) LookupUserID(ctx context.Context, u string) (string, error) {
	if *g.blind {
		return "", nil
	}
	return g.UserGateway.LookupUserID(ctx, u)
}

func TestConcurrentApprovalsAreSerializedByKeycloak(t *testing.T) {
	other := secondRequest("ar-other", "eve@example.com", "ada")
	h := newHarness(t, nil, []client.Object{other}, withoutCRM)
	blind := false
	inner := h.c.newGateway
	h.c.newGateway = func(o idp.KeycloakOpts) idp.UserGateway { return blindLookup{inner(o), &blind} }
	okey := client.ObjectKeyFromObject(other)

	h.reconcile()
	h.decide(accessrequestv1alpha1.DecisionApproved, true)
	o := h.getKey(okey)
	o.Spec.Decision = accessrequestv1alpha1.DecisionApproved
	o.Annotations = map[string]string{accessrequestv1alpha1.AnnotationDecidedBy: testAdmin, accessrequestv1alpha1.AnnotationDecidedValue: accessrequestv1alpha1.DecisionApproved}
	if err := h.kube.Update(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	h.reconcile() // the first creates the user
	blind = true  // the second checked before the first created
	if _, err := h.reconcileKey(okey); err != nil {
		t.Fatal(err)
	}
	blind = false
	o = h.getKey(okey)
	if o.Status.Phase != accessrequestv1alpha1.PhaseConflict || o.Status.KeycloakUserID != "" {
		t.Fatalf("the losing approval: want Conflict without an id, got %q %q", o.Status.Phase, o.Status.KeycloakUserID)
	}
	if h.fk.Calls(idptest.CallCreateUser) != 2 || len(h.memberships()) != 1 || h.fk.Calls(idptest.CallActions) != 1 {
		t.Fatalf("want 2 creates (one 409), 1 join, 1 email; got %d %d %d",
			h.fk.Calls(idptest.CallCreateUser), len(h.memberships()), h.fk.Calls(idptest.CallActions))
	}
	if cr := h.get(); cr.Status.Phase != accessrequestv1alpha1.PhaseEmailQueued || cr.Status.KeycloakUserID != h.fk.UserID("ada") {
		t.Fatalf("the winning approval: %q", cr.Status.Phase)
	}
}

// TestEmailAnswered500IsTheOnlyFailureSignal: Keycloak records no event for
// an admin-triggered execute-actions email, so the controller's record,
// condition and counter are where a failed send shows.
func TestEmailAnswered500IsTheOnlyFailureSignal(t *testing.T) {
	h := newHarness(t, nil, nil, withoutCRM)
	h.reconcile()
	h.decide(accessrequestv1alpha1.DecisionApproved, true)
	h.fk.Force(idptest.CallActions, http.StatusInternalServerError) // "Failed to send execute actions email"
	for i := 0; i < 2; i++ {
		if _, err := h.reconcileErr(); err == nil {
			t.Fatal("a 500 must fail the reconcile (retried with backoff)")
		}
	}
	cr := h.get()
	c := cr.GetCondition(commonv1.TypeReady)
	if c.Reason != accessrequestv1alpha1.ReasonEmailFailed || !strings.Contains(c.Message, "HTTP 500") {
		t.Fatalf("want Ready EmailFailed naming HTTP 500, got %s %q", c.Reason, c.Message)
	}
	if cr.Status.Phase != accessrequestv1alpha1.PhaseUserCreated || cr.Status.EmailQueuedAt != nil {
		t.Fatalf("a refused email is not queued: phase %q, emailQueuedAt %v", cr.Status.Phase, cr.Status.EmailQueuedAt)
	}
	if n := h.emailFailures("http_500"); n != 2 {
		t.Fatalf("%s{reason=http_500} = %d, want 2", MetricEmailFailures, n)
	}
	recs := at.Pick(h.records(), auditActionActionsEmail, "put", audit.OutcomeFailure)
	if len(recs) != 2 || at.Attrs(recs[0])[audit.KeyHTTPStatusCode] != "500" {
		t.Fatalf("want 2 failure records with status 500, got %d", len(recs))
	}

	h.fk.Force(idptest.CallActions, 0)
	h.reconcile()
	cr = h.get()
	if cr.Status.Phase != accessrequestv1alpha1.PhaseEmailQueued || h.fk.Calls(idptest.CallCreateUser) != 1 {
		t.Fatalf("the retry queues the email without recreating the user: %q, %d creates", cr.Status.Phase, h.fk.Calls(idptest.CallCreateUser))
	}
	if c := cr.GetCondition(commonv1.TypeReady); c.Status != metav1.ConditionTrue {
		t.Fatalf("queued: want Ready True, got %s", c.Reason)
	}

	// A failed resend keeps the earlier queueing and the resend pending.
	h.fk.Force(idptest.CallActions, http.StatusBadGateway)
	h.annotate(accessrequestv1alpha1.AnnotationResend, "t1")
	if _, err := h.reconcileErr(); err == nil {
		t.Fatal("want the resend failure")
	}
	cr = h.get()
	if cr.Status.LastResend == "t1" || cr.GetCondition(commonv1.TypeReady).Reason != accessrequestv1alpha1.ReasonEmailFailed || h.emailFailures("http_502") != 1 {
		t.Fatalf("a failed resend is not consumed: lastResend %q, Ready %s", cr.Status.LastResend, cr.GetCondition(commonv1.TypeReady).Reason)
	}
}

func TestEmailFailureReason(t *testing.T) {
	for want, w := range map[string]idp.Write{
		"not_sent":  {},
		"no_answer": {Method: http.MethodPut},
		"http_500":  {Method: http.MethodPut, Status: 500},
		"http_400":  {Method: http.MethodPut, Status: 400},
	} {
		if got := emailFailureReason(w); got != want {
			t.Errorf("%+v: got %s, want %s", w, got, want)
		}
	}
}

// TestApprovalRefusesAnInvalidUsername: the controller checks the username
// rules again before it creates a user (a request created around the intake
// and the CRD, or a username the rules refuse since).
func TestApprovalRefusesAnInvalidUsername(t *testing.T) {
	for _, name := range []string{"admin", "kube-x", "system-ops", "Ada", "ab", strings.Repeat("a", 57), "a_b"} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, newRequest(name), nil, withoutCRM)
			h.reconcile()
			h.decide(accessrequestv1alpha1.DecisionApproved, true)
			h.reconcile()
			cr := h.get()
			c := cr.GetCondition(commonv1.TypeReady)
			if cr.Status.Phase != accessrequestv1alpha1.PhaseConflict || c.Reason != accessrequestv1alpha1.ReasonInvalidUsername {
				t.Fatalf("want Conflict / InvalidUsername, got %q / %s %q", cr.Status.Phase, c.Reason, c.Message)
			}
			if n := h.keycloakWrites() + h.fk.Calls(idptest.CallLookupUser); n != 0 || cr.Status.KeycloakUserID != "" {
				t.Fatalf("an invalid username reached Keycloak (%d calls)", n)
			}
		})
	}
}

// TestLostCreateAnswerIsAdopted: Keycloak created the user, but every status
// write of that pass failed (a crash before the id was persisted). The next
// pass finds a user carrying this request's UID and adopts it: no second
// create, then the join and the email.
func TestLostCreateAnswerIsAdopted(t *testing.T) {
	h := newHarness(t, nil, nil, withoutCRM)
	h.reconcile()
	h.decide(accessrequestv1alpha1.DecisionApproved, true)
	h.failStatus = true
	_, _ = h.reconcileErr()
	h.failStatus = false
	if got := h.get().Status.KeycloakUserID; got != "" {
		t.Fatalf("precondition: the id was not persisted, got %q", got)
	}
	id := h.fk.UserID("ada")
	if id == "" || h.fk.Calls(idptest.CallCreateUser) != 1 {
		t.Fatal("precondition: Keycloak created the user once")
	}
	if a := h.fk.Created(id)["attributes"].(map[string]any)[AttributeAccessRequestUID]; fmt.Sprint(a) != "["+testUID+"]" {
		t.Fatalf("the user carries the request's UID: %v", a)
	}

	h.reconcile()
	cr := h.get()
	if cr.Status.KeycloakUserID != id || cr.Status.Phase != accessrequestv1alpha1.PhaseEmailQueued {
		t.Fatalf("want the user adopted and the email queued, got %q %q", cr.Status.KeycloakUserID, cr.Status.Phase)
	}
	if h.fk.Calls(idptest.CallCreateUser) != 1 || len(h.memberships()) != 1 || h.fk.Calls(idptest.CallActions) != 1 {
		t.Fatalf("want 1 create, 1 join, 1 email; got %d %d %d",
			h.fk.Calls(idptest.CallCreateUser), len(h.memberships()), h.fk.Calls(idptest.CallActions))
	}
}

func TestAdoptionIsBoundToThisRequest(t *testing.T) {
	cases := map[string]struct {
		attrs map[string][]string
		drop  bool
		loose bool
		twin  bool
		taken string
		objs  []client.Object
	}{
		"another request's UID":                      {attrs: map[string][]string{AttributeAccessRequestUID: {"uid-other-request"}}},
		"no attribute":                               {attrs: map[string][]string{}},
		"two values":                                 {attrs: map[string][]string{AttributeAccessRequestUID: {testUID, "uid-other-request"}}},
		"this UID, but the realm drops it":           {attrs: map[string][]string{AttributeAccessRequestUID: {testUID}}, drop: true},
		"this UID, but authn holds the name":         {attrs: map[string][]string{AttributeAccessRequestUID: {testUID}}, taken: "name_claimed"},
		"this UID, but authn says the name is bound": {attrs: map[string][]string{AttributeAccessRequestUID: {testUID}}, taken: "name_bound"},
		"a longer UID, from a non-exact search":      {attrs: map[string][]string{AttributeAccessRequestUID: {testUID + "0"}}, loose: true},
		"this UID on another user too":               {attrs: map[string][]string{AttributeAccessRequestUID: {testUID}}, twin: true},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, nil, c.objs, withoutCRM)
			h.fk.AddUserWithAttributes("ada", c.attrs)
			if c.twin {
				h.fk.AddUserWithAttributes("ada-twin", map[string][]string{AttributeAccessRequestUID: {testUID}})
			}
			h.fk.DropAttributes = c.drop
			h.fk.LooseAttributeSearch = c.loose
			if c.taken != "" {
				h.take("ada", c.taken)
			}
			h.reconcile()
			h.decide(accessrequestv1alpha1.DecisionApproved, true)
			h.reconcile()
			cr := h.get()
			if cr.Status.Phase != accessrequestv1alpha1.PhaseConflict || cr.Status.KeycloakUserID != "" {
				t.Fatalf("want Conflict without an id, got %q %q", cr.Status.Phase, cr.Status.KeycloakUserID)
			}
			if n := h.keycloakWrites(); n != 0 {
				t.Fatalf("a conflict wrote %d time(s)", n)
			}
		})
	}
	t.Run("the search answers another UID: the controller checks again", func(t *testing.T) {
		h := newHarness(t, nil, nil, withoutCRM)
		id := h.fk.AddUserWithAttributes("ada", map[string][]string{AttributeAccessRequestUID: {testUID + "0"}})
		inner := h.c.newGateway
		h.c.newGateway = func(o idp.KeycloakOpts) idp.UserGateway {
			return inexactSearch{inner(o), idp.User{ID: id, Username: "ada", Attributes: map[string][]string{AttributeAccessRequestUID: {testUID + "0"}}}}
		}
		h.reconcile()
		h.decide(accessrequestv1alpha1.DecisionApproved, true)
		h.reconcile()
		if cr := h.get(); cr.Status.Phase != accessrequestv1alpha1.PhaseConflict || cr.Status.KeycloakUserID != "" {
			t.Fatalf("want Conflict without an id, got %q %q", cr.Status.Phase, cr.Status.KeycloakUserID)
		}
	})
	t.Run("the user with this UID is not the one holding the name", func(t *testing.T) {
		h := newHarness(t, nil, nil, withoutCRM)
		h.fk.AddUser("ada")
		inner := h.c.newGateway
		h.c.newGateway = func(o idp.KeycloakOpts) idp.UserGateway {
			return inexactSearch{inner(o), idp.User{ID: "another-id", Username: "ada", Attributes: map[string][]string{AttributeAccessRequestUID: {testUID}}}}
		}
		h.reconcile()
		h.decide(accessrequestv1alpha1.DecisionApproved, true)
		h.reconcile()
		if cr := h.get(); cr.Status.Phase != accessrequestv1alpha1.PhaseConflict || cr.Status.KeycloakUserID != "" {
			t.Fatalf("want Conflict without an id, got %q %q", cr.Status.Phase, cr.Status.KeycloakUserID)
		}
	})
	t.Run("this UID, nothing else holds the name: adopted", func(t *testing.T) {
		h := newHarness(t, nil, nil, withoutCRM)
		id := h.fk.AddUserWithAttributes("ada", map[string][]string{AttributeAccessRequestUID: {testUID}})
		h.reconcile()
		h.decide(accessrequestv1alpha1.DecisionApproved, true)
		h.reconcile()
		if cr := h.get(); cr.Status.KeycloakUserID != id || h.fk.Calls(idptest.CallCreateUser) != 0 {
			t.Fatalf("want the user adopted without a create, got %q, %d creates", cr.Status.KeycloakUserID, h.fk.Calls(idptest.CallCreateUser))
		}
		if q := h.fk.LastQuery(idptest.CallLookupUser); q.Get("q") != AttributeAccessRequestUID+":"+testUID {
			t.Fatalf("the adoption lookup is the attribute search, got %v", q)
		}
	})
}

// TestServiceAccountStampIsIgnored: a decided-by naming a ServiceAccount is
// never a decision (the policy refuses it; the controller does too).
func TestServiceAccountStampIsIgnored(t *testing.T) {
	h := newHarness(t, nil, nil, withoutCRM)
	h.reconcile()
	h.redecide(accessrequestv1alpha1.DecisionApproved)
	h.annotate(accessrequestv1alpha1.AnnotationDecidedBy, "system:serviceaccount:krateo-system:identity-lifecycle-controller")
	h.annotate(accessrequestv1alpha1.AnnotationDecidedValue, accessrequestv1alpha1.DecisionApproved)
	h.reconcile()
	cr := h.get()
	if c := cr.GetCondition(commonv1.TypeReady); c.Reason != accessrequestv1alpha1.ReasonDecisionByServiceAccount {
		t.Fatalf("want Ready DecisionByServiceAccount, got %s %q", c.Reason, c.Message)
	}
	if h.keycloakWrites()+h.fk.Calls(idptest.CallLookupUser) != 0 || cr.Status.DecidedBy != "" {
		t.Fatal("a ServiceAccount stamp must not act")
	}
}

// flipOnCreate rejects the request (as a stamped administrator) right after
// Keycloak created the user: the decision is withdrawn mid-pass.
type flipOnCreate struct {
	idp.UserGateway
	h *harness
}

func (g flipOnCreate) CreateUser(ctx context.Context, u idp.NewUser) (string, idp.Write, error) {
	id, w, err := g.UserGateway.CreateUser(ctx, u)
	cr := &accessrequestv1alpha1.AccessRequest{}
	if gerr := g.h.kube.Get(ctx, g.h.key, cr); gerr != nil {
		g.h.t.Errorf("get: %v", gerr)
	}
	cr.Spec.Decision = accessrequestv1alpha1.DecisionRejected
	cr.Annotations[accessrequestv1alpha1.AnnotationDecidedValue] = accessrequestv1alpha1.DecisionRejected
	if uerr := g.h.kube.Update(ctx, cr); uerr != nil {
		g.h.t.Errorf("flip: %v", uerr)
	}
	return id, w, err
}

func TestDecisionWithdrawnDuringTheCreateStopsTheRest(t *testing.T) {
	h := newHarness(t, nil, nil, withoutCRM)
	inner := h.c.newGateway
	h.c.newGateway = func(o idp.KeycloakOpts) idp.UserGateway { return flipOnCreate{inner(o), h} }
	h.reconcile()
	h.decide(accessrequestv1alpha1.DecisionApproved, true)
	h.reconcile()
	cr := h.get()
	if len(h.memberships()) != 0 || h.fk.Calls(idptest.CallActions) != 0 {
		t.Fatalf("a withdrawn decision must stop the join and the email: %d GroupMemberships, %d emails",
			len(h.memberships()), h.fk.Calls(idptest.CallActions))
	}
	id := h.fk.UserID("ada")
	if id == "" || cr.Status.KeycloakUserID != id {
		t.Fatalf("the user created is left as is and recorded: keycloak %q, status %q", id, cr.Status.KeycloakUserID)
	}
	c := cr.GetCondition(accessrequestv1alpha1.TypeProvisioningInterrupted)
	if c.Status != metav1.ConditionTrue || c.Reason != accessrequestv1alpha1.ReasonDecisionWithdrawn ||
		!strings.Contains(c.Message, id) || !strings.Contains(c.Message, AttributeAccessRequestUID+"="+testUID) {
		t.Fatalf("want ProvisioningInterrupted naming the user and its UID attribute, got %s %s %q", c.Status, c.Reason, c.Message)
	}
	h.reconcile()
	if cr = h.get(); cr.Status.Phase != accessrequestv1alpha1.PhaseRejected || h.fk.Calls(idptest.CallActions) != 0 {
		t.Fatalf("the next pass is the rejection, still no email: %q", cr.Status.Phase)
	}
}

// TestNameCheckFailsClosed: anything but a 200 verdict from authn creates
// nothing, and the condition tells a misconfigured opt-in from authn down.
func TestNameCheckFailsClosed(t *testing.T) {
	cases := []struct {
		code       int
		cause      string
		wantReady  commonv1.ConditionReason
		wantNameCk string
	}{
		{403, "UsernameCheckNotAllowed", accessrequestv1alpha1.ReasonNameCheckMisconfigured, "UsernameCheckNotAllowed"},
		{403, "NoMapping", accessrequestv1alpha1.ReasonNameCheckMisconfigured, "NoMapping"},
		{403, "AmbiguousMapping", accessrequestv1alpha1.ReasonNameCheckMisconfigured, "AmbiguousMapping"},
		{403, "AudienceMismatch", accessrequestv1alpha1.ReasonNameCheckMisconfigured, "AudienceMismatch"},
		{401, "MissingBearer", accessrequestv1alpha1.ReasonNameCheckMisconfigured, "MissingBearer"},
		{400, "InvalidRequestBody", accessrequestv1alpha1.ReasonNameCheckRejected, "InvalidRequestBody"},
		{503, "UsernameCheckFailed", accessrequestv1alpha1.ReasonNameCheckUnavailable, "UsernameCheckFailed"},
	}
	for _, c := range cases {
		t.Run(fmt.Sprintf("%d %s", c.code, c.cause), func(t *testing.T) {
			h := newHarness(t, nil, nil, withoutCRM)
			h.reconcile()
			h.decide(accessrequestv1alpha1.DecisionApproved, true)
			h.authnFails(c.code, c.cause)
			if _, err := h.reconcileErr(); err == nil {
				t.Fatal("a failed check fails the reconcile (retried with backoff)")
			}
			cr := h.get()
			ready, nc := cr.GetCondition(commonv1.TypeReady), cr.GetCondition(accessrequestv1alpha1.TypeNameCheck)
			if ready.Reason != c.wantReady || !strings.Contains(ready.Message, c.cause) {
				t.Fatalf("Ready %s %q, want %s naming %s", ready.Reason, ready.Message, c.wantReady, c.cause)
			}
			if nc.Status != metav1.ConditionFalse || string(nc.Reason) != c.wantNameCk {
				t.Fatalf("NameCheck %s %s, want False %s", nc.Status, nc.Reason, c.wantNameCk)
			}
			if h.keycloakWrites() != 0 || cr.Status.KeycloakUserID != "" {
				t.Fatal("fail closed: nothing created")
			}
			// authn back: the approval proceeds.
			h.authnFails(0, "")
			h.reconcile()
			if cr = h.get(); cr.Status.Phase != accessrequestv1alpha1.PhaseEmailQueued ||
				cr.GetCondition(accessrequestv1alpha1.TypeNameCheck).Status != metav1.ConditionTrue {
				t.Fatalf("after recovery: %q", cr.Status.Phase)
			}
		})
	}
	t.Run("authn unreachable", func(t *testing.T) {
		h := newHarness(t, nil, nil, withoutCRM)
		h.authn.srv.Close()
		h.reconcile()
		h.decide(accessrequestv1alpha1.DecisionApproved, true)
		_, _ = h.reconcileErr()
		cr := h.get()
		if r := cr.GetCondition(commonv1.TypeReady).Reason; r != accessrequestv1alpha1.ReasonNameCheckUnavailable || h.keycloakWrites() != 0 {
			t.Fatalf("Ready %s, writes %d", r, h.keycloakWrites())
		}
	})
}

// TestNameCheckJoinsTheReconcileTrace: the call carries the reconcile's trace
// and the baggage, so authn's audit row joins the controller's. A negative
// control with propagation off fails the same assertion.
func TestNameCheckJoinsTheReconcileTrace(t *testing.T) {
	check := func(prop propagation.TextMapPropagator) (string, string) {
		h := newHarness(t, nil, nil, withoutCRM)
		h.c.names = authn.New(authn.Config{URL: h.authn.srv.URL, TokenFile: h.c.opts.Authn.TokenFile, Propagator: prop})
		h.reconcile()
		h.decide(accessrequestv1alpha1.DecisionApproved, true)
		h.reconcile()
		var traceID string
		for _, s := range h.audit.Spans.Ended() {
			if s.Name() == "accessrequest.username_check" {
				traceID = s.SpanContext().TraceID().String()
			}
		}
		if traceID == "" {
			t.Fatal("no username-check span")
		}
		hdr := h.authn.hdr
		parts := strings.Split(hdr.Get("Traceparent"), "-")
		why := ""
		if len(parts) != 4 || parts[1] != traceID {
			why = "traceparent " + hdr.Get("Traceparent") + " is not the reconcile's trace " + traceID
		} else if !strings.Contains(hdr.Get("Baggage"), "session.id="+testUID) {
			why = "baggage " + hdr.Get("Baggage") + " has no session.id = the AccessRequest's UID"
		}
		// authn's row carries session.id; the controller's own rows do not
		// (not applicable to the controller writer): they join on trace_id and
		// cause_ref.
		for _, r := range h.records() {
			if _, ok := at.Attrs(r)[audit.KeySessionID]; ok {
				t.Fatalf("a controller audit row carries %s", audit.KeySessionID)
			}
		}
		if len(at.Pick(h.records(), auditActionNameCheck, "post", audit.OutcomeSuccess)) != 1 {
			t.Fatal("the username check is one controller row")
		}
		return why, traceID
	}
	if why, _ := check(propagation.NewCompositeTextMapPropagator(propagation.TraceContext{}, propagation.Baggage{})); why != "" {
		t.Fatal(why)
	}
	if why, _ := check(propagation.NewCompositeTextMapPropagator()); why == "" {
		t.Fatal("control: with propagation off the assertion must fail")
	}
}
