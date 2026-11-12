package accessrequest

import (
	"context"
	"fmt"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/authn"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	"go.opentelemetry.io/otel/baggage"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// listPageSize pages the binding lists of the availability check.
const listPageSize = 500

// unavailable is the strict availability check run on an approval before
// anything is written. It returns why the username is taken, "" when it is
// free:
//   - a Keycloak user has the name;
//   - authn's credential Secret <username>-clientconfig exists, claimed or
//     not (an identity already signed in with the name);
//   - a RoleBinding or ClusterRoleBinding grants the User <username>.
//
// It reads only: it never modifies or deletes a clientconfig Secret (its
// deletion would delete the tenant namespace generated from it), and never
// writes an authn claim. The Secret is read as metadata only, so its data is
// never fetched.
//
// One user is not a conflict: a user carrying this request's UID in
// AttributeAccessRequestUID is the one this request created on an earlier
// pass whose answer was lost (a 201, or a POST that timed out after it
// committed, then no persisted id). Such a user is adopted (its id returned)
// when nothing else holds the name: the binding to the request's UID, never
// to the name, is what makes it the request's own. A realm that does not keep
// the attribute (its user profile must declare it, edit and view admin-only)
// never adopts: the user is then a conflict, as before.
func (e *external) unavailable(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest) (adopt, why string, err error) {
	username := cr.Spec.Username
	usr, err := e.gw.LookupUser(ctx, username)
	if err != nil {
		return "", "", err
	}
	if usr != nil {
		if !createdBy(usr, cr) {
			return "", fmt.Sprintf("an identity-provider user named %q exists (not created by this request)", username), nil
		}
		adopt = usr.ID
	}

	// authn's verdict: reserved, claimed, held, provisioned or bound (its
	// guard, the one sign-in applies). Fail closed: anything but a 200
	// verdict is an error, and nothing is created.
	v, err := e.nameCheck(ctx, cr, true)
	if err != nil {
		return "", "", err
	}
	if !v.Available {
		return "", fmt.Sprintf("authn: the name %q is not available (%s)", username, v.Reason), nil
	}

	crbs := &rbacv1.ClusterRoleBindingList{}
	for cont := ""; ; {
		if err := e.reader.List(ctx, crbs, client.Limit(listPageSize), client.Continue(cont)); err != nil {
			return "", "", fmt.Errorf("cannot list ClusterRoleBindings: %w", err)
		}
		for i := range crbs.Items {
			if bindsUser(crbs.Items[i].Subjects, username) {
				return "", fmt.Sprintf("ClusterRoleBinding %s binds the User %q", crbs.Items[i].Name, username), nil
			}
		}
		if cont = crbs.Continue; cont == "" {
			break
		}
	}

	rbs := &rbacv1.RoleBindingList{}
	for cont := ""; ; {
		if err := e.reader.List(ctx, rbs, client.Limit(listPageSize), client.Continue(cont)); err != nil {
			return "", "", fmt.Errorf("cannot list RoleBindings: %w", err)
		}
		for i := range rbs.Items {
			if bindsUser(rbs.Items[i].Subjects, username) {
				return "", fmt.Sprintf("RoleBinding %s/%s binds the User %q", rbs.Items[i].Namespace, rbs.Items[i].Name, username), nil
			}
		}
		if cont = rbs.Continue; cont == "" {
			break
		}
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

// createdBy reports whether the user carries exactly this request's UID.
func createdBy(u *idp.User, cr *accessrequestv1alpha1.AccessRequest) bool {
	v := u.Attributes[AttributeAccessRequestUID]
	return cr.UID != "" && len(v) == 1 && v[0] == string(cr.UID)
}

func bindsUser(subjects []rbacv1.Subject, username string) bool {
	for _, s := range subjects {
		if s.Kind == rbacv1.UserKind && s.Name == username {
			return true
		}
	}
	return false
}

// nameCheck asks authn and records the call: one controller audit row
// (cause_ref = the AccessRequest at its generation), the NameCheck condition.
// The call carries the reconcile's trace context and baggage, so authn's own
// row joins this one.
//
// Only the check that gates an approval is recorded (record true): the
// onboarding poll asks on every poll of an EmailQueued request, and a row per
// poll would bury the trail.
func (e *external) nameCheck(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest, record bool) (authn.Verdict, error) {
	ctx, end := e.span(ctx, "accessrequest.username_check")
	defer end()
	v, w, err := e.names.Check(withSession(ctx, cr), cr.Spec.Username)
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

// BaggageSessionID is the baggage member that joins authn's audit row to
// this controller's. A reconcile has no user session: unless the context
// carries one already, it is the AccessRequest's UID (provisional, pending
// the audit schema's choice for controllers).
const BaggageSessionID = "session.id"

func withSession(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest) context.Context {
	bg := baggage.FromContext(ctx)
	if bg.Member(BaggageSessionID).Key() != "" {
		return ctx
	}
	m, err := baggage.NewMember(BaggageSessionID, string(cr.UID))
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

// signedIn reports whether the user signed in: authn holds the name as
// claimed (its clientconfig carries a claim) or held. A failed check is not
// a sign-in.
func (e *external) signedIn(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest) (claimed, other bool, err error) {
	v, err := e.nameCheck(ctx, cr, false)
	if err != nil {
		return false, false, nil
	}
	return !v.Available && (v.Reason == authn.ReasonNameClaimed || v.Reason == authn.ReasonNameHeldLegacy), false, nil
}
