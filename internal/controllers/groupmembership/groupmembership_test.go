package groupmembership

import (
	"context"
	"net/http"
	"testing"

	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp/idptest"
	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"
	"github.com/krateo-platformops/provider-runtime/pkg/reconciler"
	"github.com/krateo-platformops/provider-runtime/pkg/reconciler/reconcilertest"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const (
	testUser  = "alice"
	testGroup = "child:acme:member"
	testNS    = "tenant-acme"
)

func newExternal(t *testing.T) (*idptest.Keycloak, *external) {
	t.Helper()
	fk := idptest.New(t)
	return fk, &external{
		gw: idp.NewKeycloak(idp.KeycloakOpts{
			BaseURL:      fk.URL(),
			Realm:        idptest.Realm,
			ClientID:     idptest.ClientID,
			ClientSecret: idptest.ClientSecret,
		}),
		log: logging.NewNopLogger(),
		rec: plumbingevent.NewNopRecorder(),
	}
}

func newGroupMembership(baseURL string) *groupmembershipv1alpha1.GroupMembership {
	return &groupmembershipv1alpha1.GroupMembership{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "alice-acme-member",
			Namespace: testNS,
			Labels:    map[string]string{userlifecyclev1alpha1.UserLabel: testUser},
		},
		Spec: groupmembershipv1alpha1.GroupMembershipSpec{
			Username: testUser,
			Group:    testGroup,
			IdentityProvider: userlifecyclev1alpha1.IdentityProviderHook{
				Type:     "keycloak",
				BaseURL:  baseURL,
				Realm:    idptest.Realm,
				ClientID: idptest.ClientID,
				ClientSecretRef: &commonv1.SecretKeySelector{
					Reference: commonv1.Reference{Name: "keycloak-client", Namespace: "krateo-system"},
					Key:       "clientSecret",
				},
			},
		},
	}
}

// observe runs Observe through provider-runtime's Ready-contract assertion:
// every successful Observe must set Ready.
func observe(t *testing.T, e *external, cr *groupmembershipv1alpha1.GroupMembership) reconciler.ExternalObservation {
	t.Helper()
	obs, err := reconcilertest.AssertObserveSetsReady(t, context.Background(), e, cr)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	return obs
}

func wantReady(t *testing.T, cr *groupmembershipv1alpha1.GroupMembership, status metav1.ConditionStatus, reason commonv1.ConditionReason) {
	t.Helper()
	c := cr.GetCondition(commonv1.TypeReady)
	if c.Status != status || c.Reason != reason {
		t.Fatalf("want Ready %s/%s, got %s/%s %q", status, reason, c.Status, c.Reason, c.Message)
	}
}

// 1. user and group exist, not a member: Create PUTs, then the membership is reported.
func TestJoinWhenNotAMember(t *testing.T) {
	fk, e := newExternal(t)
	uid := fk.AddUser(testUser)
	gid := fk.AddGroup(testGroup, "")
	cr := newGroupMembership(fk.URL())

	obs := observe(t, e, cr)
	if obs.ResourceExists {
		t.Fatalf("not a member yet: the membership must not exist, got %+v", obs)
	}
	if cr.Status.Phase != groupmembershipv1alpha1.PhasePending {
		t.Fatalf("want phase %s, got %s", groupmembershipv1alpha1.PhasePending, cr.Status.Phase)
	}
	wantReady(t, cr, metav1.ConditionFalse, groupmembershipv1alpha1.ReasonNotMember)

	if err := e.Create(context.Background(), cr); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got := fk.Calls(idptest.CallJoin); got != 1 {
		t.Fatalf("want 1 PUT, got %d", got)
	}
	if want := "/admin/realms/" + idptest.Realm + "/users/" + uid + "/groups/" + gid; fk.LastPath(idptest.CallJoin) != want {
		t.Fatalf("want PUT %s, got %s", want, fk.LastPath(idptest.CallJoin))
	}

	obs = observe(t, e, cr)
	if !obs.ResourceExists || !obs.ResourceUpToDate {
		t.Fatalf("member now: want existing and up to date, got %+v", obs)
	}
	if cr.Status.Phase != groupmembershipv1alpha1.PhaseMember || cr.Status.Member == nil || !*cr.Status.Member {
		t.Fatalf("want phase Member and member=true, got %s %v", cr.Status.Phase, cr.Status.Member)
	}
	if cr.Status.UserID != uid || cr.Status.GroupID != gid {
		t.Fatalf("want resolved ids %s/%s in status, got %s/%s", uid, gid, cr.Status.UserID, cr.Status.GroupID)
	}
	wantReady(t, cr, metav1.ConditionTrue, commonv1.ReasonAvailable)
}

// 2. already a member: up to date, no PUT.
func TestAlreadyAMemberDoesNotPut(t *testing.T) {
	fk, e := newExternal(t)
	fk.SetMember(fk.AddUser(testUser), fk.AddGroup(testGroup, ""))
	cr := newGroupMembership(fk.URL())

	obs := observe(t, e, cr)
	if !obs.ResourceExists || !obs.ResourceUpToDate {
		t.Fatalf("want existing and up to date, got %+v", obs)
	}
	wantReady(t, cr, metav1.ConditionTrue, commonv1.ReasonAvailable)

	// Even an Update (never asked for by Observe) does not re-PUT.
	if err := e.Update(context.Background(), cr); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got := fk.Calls(idptest.CallJoin); got != 0 {
		t.Fatalf("already a member: want no PUT, got %d", got)
	}
}

// 3. user missing: waiting reason, nothing to create, no error.
func TestUserMissingWaits(t *testing.T) {
	fk, e := newExternal(t)
	gid := fk.AddGroup(testGroup, "")
	cr := newGroupMembership(fk.URL())

	obs := observe(t, e, cr)
	if !obs.ResourceExists || !obs.ResourceUpToDate {
		t.Fatalf("waiting for the user: the reconciler must neither create nor update, got %+v", obs)
	}
	if cr.Status.Phase != groupmembershipv1alpha1.PhaseWaitingForUser {
		t.Fatalf("want phase %s, got %s", groupmembershipv1alpha1.PhaseWaitingForUser, cr.Status.Phase)
	}
	wantReady(t, cr, metav1.ConditionFalse, groupmembershipv1alpha1.ReasonUserNotFound)
	if cr.Status.UserID != "" || cr.Status.GroupID != gid || cr.Status.Member == nil || *cr.Status.Member {
		t.Fatalf("want no user id, group id %s, member=false; got %+v", gid, cr.Status)
	}
	if got := fk.Calls(idptest.CallJoin); got != 0 {
		t.Fatalf("no PUT without a user, got %d", got)
	}

	// The user appears (first login): the next poll moves on to joining.
	fk.AddUser(testUser)
	if obs := observe(t, e, cr); obs.ResourceExists {
		t.Fatalf("user now exists, not a member: want create, got %+v", obs)
	}
}

// 4. group missing: its own waiting reason.
func TestGroupMissingWaits(t *testing.T) {
	fk, e := newExternal(t)
	uid := fk.AddUser(testUser)
	cr := newGroupMembership(fk.URL())

	obs := observe(t, e, cr)
	if !obs.ResourceExists || !obs.ResourceUpToDate {
		t.Fatalf("waiting for the group: the reconciler must neither create nor update, got %+v", obs)
	}
	if cr.Status.Phase != groupmembershipv1alpha1.PhaseWaitingForGroup {
		t.Fatalf("want phase %s, got %s", groupmembershipv1alpha1.PhaseWaitingForGroup, cr.Status.Phase)
	}
	wantReady(t, cr, metav1.ConditionFalse, groupmembershipv1alpha1.ReasonGroupNotFound)
	if cr.Status.UserID != uid || cr.Status.GroupID != "" {
		t.Fatalf("want user id %s and no group id, got %+v", uid, cr.Status)
	}
	if got := fk.Calls(idptest.CallJoin); got != 0 {
		t.Fatalf("no PUT without a group, got %d", got)
	}
}

// An identity-provider failure is an error (Ready NotObserved), not a waiting state.
func TestObserveSurfacesProviderErrors(t *testing.T) {
	fk, e := newExternal(t)
	fk.AddUser(testUser)
	fk.Force(idptest.CallLookupUser, http.StatusForbidden)
	cr := newGroupMembership(fk.URL())

	if _, err := e.Observe(context.Background(), cr); err == nil {
		t.Fatal("a 403 from the identity provider must not read as a missing user")
	}
}

// 5a. delete: DELETE is called and the membership is gone.
func TestDeleteRemovesMembership(t *testing.T) {
	fk, e := newExternal(t)
	uid := fk.AddUser(testUser)
	gid := fk.AddGroup(testGroup, "")
	fk.SetMember(uid, gid)
	cr := newGroupMembership(fk.URL())
	now := metav1.Now()
	cr.SetDeletionTimestamp(&now)

	if obs := observe(t, e, cr); !obs.ResourceExists {
		t.Fatalf("being deleted while a member: Delete must be called, got %+v", obs)
	}
	if err := e.Delete(context.Background(), cr); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got := fk.Calls(idptest.CallLeave); got != 1 {
		t.Fatalf("want 1 DELETE, got %d", got)
	}
	if fk.IsMember(uid, gid) {
		t.Fatal("membership must be removed")
	}
	if obs := observe(t, e, cr); obs.ResourceExists {
		t.Fatalf("membership gone: the finalizer must be released, got %+v", obs)
	}
}

// 5b. delete when the user is already gone: completes, no DELETE.
func TestDeleteWhenUserIsGone(t *testing.T) {
	fk, e := newExternal(t)
	fk.AddGroup(testGroup, "")
	cr := newGroupMembership(fk.URL())
	now := metav1.Now()
	cr.SetDeletionTimestamp(&now)

	if obs := observe(t, e, cr); obs.ResourceExists {
		t.Fatalf("no user: nothing to delete, the finalizer must be released, got %+v", obs)
	}
	if err := e.Delete(context.Background(), cr); err != nil {
		t.Fatalf("a missing user means no membership: %v", err)
	}
	if got := fk.Calls(idptest.CallLeave); got != 0 {
		t.Fatalf("no DELETE without a user, got %d", got)
	}
}

// A Create racing with the user's removal is an error, not a silent success.
func TestCreateWhenUserVanishedIsAnError(t *testing.T) {
	fk, e := newExternal(t)
	fk.AddGroup(testGroup, "")
	cr := newGroupMembership(fk.URL())

	if err := e.Create(context.Background(), cr); err == nil {
		t.Fatal("Create without a user must fail, so the runtime does not record a membership that was never made")
	}
	if got := fk.Calls(idptest.CallJoin); got != 0 {
		t.Fatalf("no PUT without a user, got %d", got)
	}
}
