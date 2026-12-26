package groupmembership

import (
	"context"

	"strings"

	"github.com/krateo-platformops/audit"
	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// The audit record of each write site, schema v1 (krateo-platformops/audit
// v0.4.0, writer class controller), AUDIT-4 (identity-lifecycle#24).
//
// The write this controller performs is on the apiserver: it creates the
// KeycloakUserGroupMembership that makes the keycloak KOG add the membership
// (membership.join) and deletes it to make the KOG remove it
// (membership.leave). The record is that write, as the other controllers
// record the Kubernetes objects they delete: the object in object_ref, the
// GroupMembership reconciled in cause_ref, the apiserver's answer in the
// status code. The KOG performs, and verifies, the call to the identity
// provider; it is the writer of the membership there and is audited by the
// plane it runs in.
//
// The actor (user.name) is the controller's own ServiceAccount, set on the
// Emitter; the member is the AFFECTED user (krateo.audit.affected_user.name),
// never the actor and never in the body. Each body is a closed-set literal: no
// name, no apiserver error text. Every write sent is recorded, a failed one
// included. A call that finds its effect already there sends nothing, or is
// the hand-over of a membership that was in effect, and is counted under
// auditing.MetricExcluded (the AUDIT-7 predicate,
// krateo-platformops/installer#413).

// Canonical krateo.action logical verbs stamped on the OTLP AuditEvent (D19a).
const (
	auditActionJoinGroup  = audit.ActionMembershipJoin
	auditActionLeaveGroup = audit.ActionMembershipLeave
)

// Closed-set record bodies.
const (
	bodyJoined      = "membership requested"
	bodyJoinFailed  = "membership request failed"
	bodyLeft        = "membership withdrawn"
	bodyLeaveFailed = "membership withdrawal failed"
)

// body is the closed-set text of a record.
func body(action, outcome string) string {
	switch {
	case action == auditActionJoinGroup && outcome == audit.OutcomeSuccess:
		return bodyJoined
	case action == auditActionJoinGroup:
		return bodyJoinFailed
	case outcome == audit.OutcomeSuccess:
		return bodyLeft
	}
	return bodyLeaveFailed
}

// membershipGroup is the group's full path for krateo.audit.membership.group:
// spec.group when it is a path, else status.groupPath, else the path on the KOG
// object the write is about (spec.group of the object: the path the controller
// resolved and wrote on a join, the one recorded on it on a leave, when the
// group itself may be gone). The status is not always the one the reconciler
// hands to Create, so the object is the source the join can rely on. None being a
// path, spec.group is handed over as it is: the library omits a name and marks the record.
func membershipGroup(cr *groupmembershipv1alpha1.GroupMembership, kog *unstructured.Unstructured) string {
	objectPath, _, _ := unstructured.NestedString(kog.Object, "spec", "group")
	for _, p := range []string{cr.Spec.Group, cr.Status.GroupPath, objectPath} {
		if strings.HasPrefix(p, "/") {
			return p
		}
	}
	// None is a path: the name as it is stored. The library leaves it out and names the gap (marker membership_group); a path is never built
	// from a name here.
	return cr.Spec.Group
}

// emitKOG records a write sent to the apiserver on the membership object kog.
func (e *external) emitKOG(ctx context.Context, cr *groupmembershipv1alpha1.GroupMembership, kog *unstructured.Unstructured, action, verb, method string, err error) {
	if e.audit == nil {
		return
	}
	if e.previews == nil {
		e.previews = &auditing.Previews{}
	}
	outcome, status := auditing.KubeOutcome(err)
	// The person's id at the identity provider: a leave carries it (the KOG object's status.userId, the id the username
	// resolved to; the GroupMembership's own copy when the KOG object has none); a join may not have it yet (the person
	// is looked up later), so the key is left out and the library does not mark it.
	// A membership by account id knows the id from the start, on a join as well.
	uid := cr.Spec.AccountID
	if uid == "" && action == auditActionLeaveGroup {
		uid, _, _ = unstructured.NestedString(kog.Object, "status", "userId")
		if uid == "" {
			uid = cr.Status.UserID
		}
	}
	// What stands behind the membership: known (an invitation or a request that was read and fits, or direct) or not. Not known: the key is
	// left out and the library names the gap (marker membership_origin); the claimed origin is never written.
	og, known := e.originOf(ctx, cr)
	var originKind, refGroup, refResource, refUID, refName, refNamespace string
	if known {
		originKind = og.Kind
		if og.Kind != originDirect {
			refGroup, refResource, refUID = og.APIGroup, og.Resource, og.UID
		}
		if og.Kind == originInvitation {
			refName, refNamespace = og.Name, cr.Namespace
		}
	}
	gvk := groupmembershipv1alpha1.GroupMembershipGroupVersionKind
	kg := kog.GroupVersionKind()
	e.audit.Emit(ctx, audit.Event{
		MembershipOrigin:      originKind,
		OriginRefAPIGroup:     refGroup,
		OriginRefResource:     refResource,
		OriginRefUID:          refUID,
		OriginRefName:         refName,
		OriginRefNamespace:    refNamespace,
		ErrorType:             auditing.KubeErrorType(err),
		Message:               body(action, outcome),
		AffectedUser:          cr.DeclaredUsername(), // empty (the key is omitted, never a placeholder) while an account id's name is not known
		AffectedUserUID:       uid,
		MembershipGroup:       membershipGroup(cr, kog),
		Namespace:             kog.GetNamespace(),
		Group:                 kg.Group,
		Version:               kg.Version,
		Resource:              kogResource(e.opts),
		Kind:                  kg.Kind,
		ObjectName:            kog.GetName(),
		ObjectUID:             string(kog.GetUID()),
		ObjectResourceVersion: kog.GetResourceVersion(),
		Preview:               e.previews.Get(ctx, e.nsReader, kog.GetNamespace()),
		Cause: audit.CauseRef{
			Group:      gvk.Group,
			Version:    gvk.Version,
			Resource:   groupmembershipv1alpha1.GroupMembershipResource,
			Namespace:  cr.Namespace,
			Name:       cr.Name,
			UID:        string(cr.UID),
			Generation: cr.Generation,
		},
		Action:     action,
		Verb:       verb,
		HTTPMethod: method,
		StatusCode: status,
		Outcome:    outcome,
	})
}
