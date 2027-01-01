package userlifecycle

import (
	"context"
	"fmt"

	"github.com/krateo-platformops/audit"
	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
)

// The audit record of each write site, schema v1 (krateo-platformops/audit
// v0.4.0, writer class controller), AUDIT-4 (identity-lifecycle#24).
//
// The actor (user.name) is the controller's own ServiceAccount, set on the
// Emitter. The user being de-provisioned is the AFFECTED user
// (krateo.audit.affected_user.name), never the actor and never in the body.
// Each body is a closed-set literal below: no name, no count, no IdP or
// apiserver error text.
//
// Every write is recorded, a failed one included: a failed de-provisioning
// step is what an auditor looks for. A refusal that is tried again and does not
// change (same object, same status and reason) is recorded once, not on every
// try; a success, the object being gone, or another kind of refusal records the
// next one (in memory: after a restart one record is written again). A write that finds its effect already
// there sends nothing (the IdP gateway is idempotent) or answers NotFound
// (an object already deleted): it changed nothing, so it is counted under
// auditing.MetricExcluded and not recorded (the AUDIT-7 predicate,
// krateo-platformops/installer#413). RBAC and credential writes are in scope
// under its named exception to condition 1.

// Closed-set record bodies, per action and outcome.
var bodies = map[string][2]string{ // action -> {success, failure}
	auditActionDeactivateUser: {"account disabled", "account disable failed"},
	auditActionReactivateUser: {"account enabled", "account enable failed"},
	auditActionLogout:         {"sessions revoked", "session revocation failed"},
	auditActionRevokeBinding:  {"grant revoked", "grant revocation failed"},
	auditActionRevokeIdentity: {"identity deleted", "identity deletion failed"},
	auditActionRevokeClient:   {"client access revoked", "client access revocation failed"},
	auditActionMarkSet:        {"access mark set", "access mark setting failed"},
	auditActionMarkRemove:     {"access mark removed", "access mark removal failed"},
	auditActionLeaveGroup:     {"removed from group", "removal from group failed"},

	auditActionBlockUsername:    {"username blocked", "username blocking failed"},
	auditActionUnblockUsername:  {"username unblocked", "username unblocking failed"},
	auditActionRemoveRequest:    {"access request deleted with the account", "access request deletion failed"},
	auditActionRemoveInvitation: {"invitation deleted with the account", "invitation deletion failed"},
	auditActionRemoveLifecycle:  {"user lifecycle deleted with the account", "user lifecycle deletion failed"},
}

func body(action, outcome string) string {
	if outcome == audit.OutcomeSuccess {
		return bodies[action][0]
	}
	return bodies[action][1]
}

// causeOf is the cause_ref of every row (audit v0.5.0): the UserLifecycle
// this reconcile acted on, at the generation it reconciled. Cluster-scoped:
// no namespace.
func causeOf(cr *userlifecyclev1alpha1.UserLifecycle) audit.CauseRef {
	gvk := userlifecyclev1alpha1.UserLifecycleGroupVersionKind
	return audit.CauseRef{
		Group:      gvk.Group,
		Version:    gvk.Version,
		Resource:   "userlifecycles",
		Namespace:  cr.Namespace,
		Name:       cr.Name,
		UID:        string(cr.UID),
		Generation: cr.Generation,
	}
}

// objectKey is what a refused delete is remembered by: the object's uid, else its place.
func objectKey(ref objectRef) string {
	if ref.uid != "" {
		return ref.uid
	}
	return ref.resource + "/" + ref.namespace + "/" + ref.name
}

// objectRef names the Kubernetes object a delete record is about.
type objectRef struct {
	group, version, resource, kind string
	namespace, name                string
	uid, resourceVersion           string
	// What a binding grants, from the object as it was read before the delete (audit library v0.33.0: the role a binding grants and who
	// it grants it to are on every write of a binding). Empty/nil for any other object.
	roleKind, roleName string
	recipients         []string
}

// bindingGrant sets the role and the recipients of a binding on ref, from the binding as the controller read it.
func bindingGrant(ref objectRef, role rbacv1.RoleRef, subjects []rbacv1.Subject) objectRef {
	ref.roleKind, ref.roleName = role.Kind, role.Name
	ref.recipients = []string{} // none is none: the binding has no subject
	for _, s := range subjects {
		switch s.Kind {
		case rbacv1.UserKind:
			ref.recipients = append(ref.recipients, "User/"+s.Name)
		case rbacv1.GroupKind:
			ref.recipients = append(ref.recipients, "Group/"+s.Name)
		case rbacv1.ServiceAccountKind:
			ref.recipients = append(ref.recipients, "ServiceAccount/"+s.Namespace+"/"+s.Name)
		default:
			// A subject of a kind this controller does not know: the library leaves it out and names the gap.
			ref.recipients = append(ref.recipients, "/"+s.Kind)
		}
	}
	return ref
}

// preview reads the namespace's preview label, only when there is a trail to
// write it to, once per namespace per reconcile.
func (e *external) preview(ctx context.Context, namespace string) audit.Preview {
	if e.audit == nil {
		return audit.PreviewUnknown
	}
	if e.previews == nil {
		e.previews = &auditing.Previews{}
	}
	return e.previews.Get(ctx, e.apiReader, namespace)
}

// failureKey names what a refusal is remembered for: the UserLifecycle, the action and the object.
func failureKey(action, object string) string {
	return action + "/" + object
}

// forgetFailure: the object is gone (or the write worked): its next refusal is recorded again.
func (e *external) forgetFailure(cr *userlifecyclev1alpha1.UserLifecycle, action, object string) {
	e.back.clearFailure(cr.UID, failureKey(action, object))
}

// repeatedKube says whether a failed write to the apiserver is a refusal of the kind that was recorded last for this object: the status
// and the reason are compared, never the text (it can hold values that change at every try). A write that worked clears it.
func (e *external) repeatedKube(cr *userlifecyclev1alpha1.UserLifecycle, action, object string, err error) bool {
	key := failureKey(action, object)
	if err == nil {
		e.back.clearFailure(cr.UID, key)
		return false
	}
	return e.back.sameFailure(cr.UID, key, fmt.Sprintf("%d/%s", auditing.StatusCode(err), apierrors.ReasonForError(err)))
}

// emitIdPOnce is emitIdP for a write about one object (a client) that is tried again at every pass: a refusal of the kind that was recorded
// last (the status the provider answered) is not recorded again.
func (e *external) emitIdPOnce(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle, action, verb, object string, w idp.Write, err error) {
	key := failureKey(action, object)
	if err == nil {
		e.back.clearFailure(cr.UID, key)
	} else if e.back.sameFailure(cr.UID, key, fmt.Sprintf("%d", w.Status)) {
		return
	}
	e.emitIdP(ctx, cr, action, verb, w, err)
}

// realmOf is the realm the account's id belongs to, as the UserLifecycle has it. The audit library takes it on the records of ending and
// restoring access and of the account's deletion, and not on the deletion of a Kubernetes object.
func realmOf(cr *userlifecyclev1alpha1.UserLifecycle) audit.IdentityProvider {
	if cr.Spec.IdentityProvider == nil {
		return audit.IdentityProvider{}
	}
	return audit.IdentityProvider{Realm: cr.Spec.IdentityProvider.Realm}
}

// emitIdP records a write sent to the identity provider (or attempted: a
// failure before the wire is still recorded, with the verb the site performs
// and neither a method nor a status code). The record names the provider's
// host (server.address) and the UserLifecycle reconciled (cause_ref).
func (e *external) emitIdP(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle, action, verb string, w idp.Write, err error) {
	outcome, status := auditing.IdPOutcome(w, err)
	e.audit.Emit(ctx, audit.Event{
		Message:      body(action, outcome),
		AffectedUser: cr.Spec.Username,
		// The account's id, once it is noted; the username can later be another account's.
		AffectedUserUID:  cr.Status.AccountID,
		IdentityProvider: realmOf(cr),
		// An external write (audit v0.5.0): the endpoint in server.address,
		// the UserLifecycle reconciled in cause_ref, no object_ref (no
		// Kubernetes object was written, so no preview either).
		ServerAddress: e.idpAddress,
		Cause:         causeOf(cr),
		Action:        action,
		Verb:          verb,
		HTTPMethod:    w.Method, // only when the request was sent
		StatusCode:    status,
		Outcome:       outcome,
	})
}

// emitDelete records a delete sent to the apiserver: the object deleted, the
// user it belonged to as the affected user.
func (e *external) emitDelete(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle, action string, ref objectRef, err error) {
	if e.repeatedKube(cr, action, objectKey(ref), err) {
		return
	}
	outcome, status := auditing.KubeOutcome(err)
	e.audit.Emit(ctx, audit.Event{
		Message:               body(action, outcome),
		AffectedUser:          cr.Spec.Username,
		Namespace:             ref.namespace,
		Group:                 ref.group,
		Version:               ref.version,
		Resource:              ref.resource,
		Kind:                  ref.kind,
		ObjectName:            ref.name,
		ObjectUID:             ref.uid,
		ObjectResourceVersion: ref.resourceVersion,
		Preview:               e.preview(ctx, ref.namespace),
		Cause:                 causeOf(cr),
		Action:                action,
		Verb:                  "delete",
		HTTPMethod:            "DELETE",
		StatusCode:            status,
		Outcome:               outcome,
		AccessRoleKind:        ref.roleKind,
		AccessRoleName:        ref.roleName,
		AccessRecipients:      ref.recipients,
		AccessBasis:           accessBasis(ref),
	})
}

// accessBasis says where the role and the recipients come from: the binding as it was read before the call.
func accessBasis(ref objectRef) string {
	if ref.roleKind == "" && ref.recipients == nil {
		return ""
	}
	return "cached"
}

// emitMark records a change of the access mark of a namespace: the namespace is the object, the person the affected user, the
// UserLifecycle the cause. One record per change that was really made (or tried): a namespace that already has the mark is not
// written, so it is not recorded.
func (e *external) emitMark(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle, action string, ns *corev1.Namespace, err error) {
	if e.repeatedKube(cr, action, "namespace/"+ns.Name, err) {
		return
	}
	outcome, status := auditing.KubeOutcome(err)
	e.audit.Emit(ctx, audit.Event{
		Message:               body(action, outcome),
		AffectedUser:          cr.Spec.Username,
		Group:                 "",
		Version:               "v1",
		Resource:              "namespaces",
		Kind:                  "Namespace",
		ObjectName:            ns.Name,
		ObjectUID:             string(ns.UID),
		ObjectResourceVersion: ns.ResourceVersion,
		Preview:               e.preview(ctx, ns.Name),
		Cause:                 causeOf(cr),
		Action:                action,
		Verb:                  "patch",
		HTTPMethod:            "PATCH",
		StatusCode:            status,
		Outcome:               outcome,
	})
}
