package accessrequest

import (
	"context"
	"fmt"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/authn"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	"go.opentelemetry.io/otel/baggage"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// unavailable is the strict availability check run on an approval before
// anything is written. It returns why the username is taken, "" when it is
// free:
//   - a Keycloak user has the name (authn does not know Keycloak's users);
//   - authn's username check answers it unavailable: reserved, invalid,
//     claimed or held (a clientconfig), provisioned, or bound (authn lists
//     every RoleBinding and ClusterRoleBinding naming the User, uncached,
//     and fails closed on a list error). The controller reads no Secret and
//     no binding of its own, and writes no authn claim.
//
// One user is not a conflict: a user carrying this request's UID in
// AttributeAccessRequestUID is the one this request created on an earlier
// pass whose answer was lost (a 201, or a POST that timed out after it
// committed, then no persisted id), found by the attribute search (ownUser).
// Such a user is adopted (its id returned) when it is the one holding the
// name and authn has nothing against it: the binding to the request's UID,
// never to the name, is what makes it the request's own. A realm that does not keep
// the attribute (its user profile must declare it, edit and view admin-only)
// never adopts: the user is then a conflict, as before.
func (e *external) unavailable(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest) (adopt, why string, err error) {
	username := cr.Spec.Username
	holder, err := e.gw.LookupUserID(ctx, username)
	if err != nil {
		return "", "", err
	}
	if holder != "" {
		own, err := e.ownUser(ctx, cr)
		if err != nil {
			return "", "", err
		}
		if own == nil || own.ID != holder {
			return "", fmt.Sprintf("an identity-provider user named %q exists (not created by this request)", username), nil
		}
		adopt = holder
	}

	// authn's verdict: reserved, claimed, held, provisioned or bound (its
	// guard, the one sign-in applies). Fail closed: anything but a 200
	// verdict is an error, and nothing is created.
	v, err := e.nameCheck(ctx, cr, nil, true)
	if err != nil {
		return "", "", err
	}
	if !v.Available {
		return "", fmt.Sprintf("authn: the name %q is not available (%s)", username, v.Reason), nil
	}

	return adopt, "", nil
}

// AttributeAccessRequestUID is the user attribute the controller sets at
// creation to the AccessRequest's UID: the binding that lets a later pass
// recognise a user it created when the creation's answer was lost. The
// realm's user profile must declare it, with edit and view for admins only,
// so that no user can set or change it; without it the realm drops the
// attribute and nothing is ever adopted.
const AttributeAccessRequestUID = "krateo-access-request-uid"

// ownUser is the user this request created, found by the UID it carries
// (GET users?q=krateo-access-request-uid:<uid>), nil when there is none. The
// answer is checked again here: exactly one user, holding exactly this UID
// and this request's username. Two users carrying one UID is not a user of
// this request's: nothing is adopted.
func (e *external) ownUser(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest) (*idp.User, error) {
	if cr.UID == "" {
		return nil, nil
	}
	users, err := e.gw.UsersWithAttribute(ctx, AttributeAccessRequestUID, string(cr.UID))
	if err != nil {
		return nil, err
	}
	var own []idp.User
	for i := range users {
		if createdBy(&users[i], cr) {
			own = append(own, users[i])
		}
	}
	if len(own) != 1 || own[0].Username != cr.Spec.Username {
		return nil, nil
	}
	return &own[0], nil
}

// createdBy reports whether the user carries exactly this request's UID.
func createdBy(u *idp.User, cr *accessrequestv1alpha1.AccessRequest) bool {
	v := u.Attributes[AttributeAccessRequestUID]
	return cr.UID != "" && len(v) == 1 && v[0] == string(cr.UID)
}

// nameCheck asks authn and records the call: one controller audit row
// (cause_ref = the AccessRequest at its generation), the NameCheck condition.
// The call carries the reconcile's trace context and baggage, so authn's own
// row joins this one.
//
// Only the check that gates an approval is recorded (record true): the
// onboarding poll asks on every poll of an EmailQueued request, and a row per
// poll would bury the trail.
func (e *external) nameCheck(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest, claimant *authn.Claimant, record bool) (authn.Verdict, error) {
	ctx, end := e.span(ctx, "accessrequest.username_check")
	defer end()
	v, w, err := e.names.Check(withSession(ctx, string(cr.UID)), cr.Spec.Username, claimant)
	if record {
		e.emitExternal(ctx, cr, auditActionNameCheck, "post", e.names.Address(), idp.Write{Method: w.Method, Status: w.Status}, err)
	}
	if err != nil {
		ae, _ := authn.AsError(err)
		cause := "Unknown"
		if ae != nil {
			cause = ae.Cause
		}
		cr.SetConditions(commonv1.Condition{Type: accessrequestv1alpha1.TypeNameCheck, Status: metav1.ConditionFalse,
			LastTransitionTime: metav1.Now(), Reason: commonv1.ConditionReason(cause), Message: err.Error()})
		return v, err
	}
	cr.SetConditions(commonv1.Condition{Type: accessrequestv1alpha1.TypeNameCheck, Status: metav1.ConditionTrue,
		LastTransitionTime: metav1.Now(), Reason: "Answered", Message: "authn answered the username check"})
	return v, nil
}

// BaggageSessionID is the baggage member authn's audit row requires on the
// username check: a business correlation key, never an identity. It is the
// AccessRequest's UID at approval, and the submission's UID for the checks
// and the final submit made before the request exists. Only the outbound call
// carries it: the controller's own rows carry no session.id (not applicable
// to the controller writer); they join authn's on trace_id and cause_ref.
const BaggageSessionID = "session.id"

func withSession(ctx context.Context, uid string) context.Context {
	bg := baggage.FromContext(ctx)
	if bg.Member(BaggageSessionID).Key() != "" {
		return ctx
	}
	m, err := baggage.NewMember(BaggageSessionID, uid)
	if err != nil {
		return ctx
	}
	if bg, err = bg.SetMember(m); err != nil {
		return ctx
	}
	return baggage.ContextWithBaggage(ctx, bg)
}

// nameCheckReady is the Ready condition of a failed username check, distinct
// by class: a misconfigured opt-in or caller (401, 403), a request authn
// refused (400), or authn not answering (503, transport). Fail closed.
func nameCheckReady(err error) commonv1.Condition {
	ae, ok := authn.AsError(err)
	if !ok {
		return notReady(accessrequestv1alpha1.ReasonNameCheckUnavailable, "the username check failed: "+err.Error()+"; nothing created, retried")
	}
	reason := accessrequestv1alpha1.ReasonNameCheckUnavailable
	switch ae.Class {
	case authn.ClassMisconfigured:
		reason = accessrequestv1alpha1.ReasonNameCheckMisconfigured
	case authn.ClassRejected:
		reason = accessrequestv1alpha1.ReasonNameCheckRejected
	}
	return notReady(reason, ae.Error()+"; nothing created, retried")
}

// signedIn reports whether THIS request's user signed in: authn holds the
// name as claimed by the request's Keycloak user (strategy oidc, the realm
// issuer, status.keycloakUserId). A name claimed by anyone else, held
// without a claim, or a failed check is not this user's sign-in.
//
// With names reserved (authn.usernameReserve) "claimed by you" no longer means signed in: a reservation gives the
// same answer. Then authn's signedIn field decides: only "yes" counts, "no" is a reservation never used, and a
// missing field (an authn before 0.82.0) is never "signed in" (said once in the log). Off, as before.
func (e *external) signedIn(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest) bool {
	id := cr.Status.KeycloakUserID
	if id == "" || e.opts.KeycloakIssuer == "" {
		return false
	}
	v, err := e.nameCheck(ctx, cr, &authn.Claimant{Strategy: "oidc", Issuer: e.opts.KeycloakIssuer, Subject: id}, false)
	if err != nil || v.Available || v.Reason != authn.ReasonNameClaimed || v.ClaimedBy != authn.ClaimedByYou {
		return false
	}
	if !e.opts.Authn.UsernameReserve {
		return true
	}
	if v.SignedIn == authn.SignedInUnknown && e.unknownSignedIn != nil {
		e.unknownSignedIn.Do(func() {
			e.log.Info("authn.usernameReserve is on, but authn's username check does not say signedIn: no one counts as signed in. " +
				"It needs an authn whose check has that field (>= 0.82.0)")
		})
	}
	return v.SignedIn == authn.SignedInYes
}
