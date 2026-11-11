package groupmembership

import (
	"context"
	"net/http"
	"strings"

	"github.com/krateo-platformops/audit"
	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
)

// The audit record of each write site, schema v1 (krateo-platformops/audit
// v0.4.0, writer class controller), AUDIT-4 (identity-lifecycle#24).
//
// The actor (user.name) is the controller's own ServiceAccount, set on the
// Emitter; the member is the AFFECTED user (krateo.audit.affected_user.name),
// never the actor and never in the body. Each body is a closed-set literal: no
// name, no IdP error text. Every write sent to the identity provider is
// recorded, a failed one included, with the provider's answer at the
// protocol level. A call that finds its effect already there sends nothing and
// is counted under auditing.MetricExcluded (the AUDIT-7 predicate,
// krateo-platformops/installer#413).

// Canonical krateo.action logical verbs stamped on the OTLP AuditEvent (D19a).
const (
	auditActionJoinGroup  = "membership.join"
	auditActionLeaveGroup = "membership.leave"
)

// Closed-set record bodies.
const (
	bodyJoined        = "membership added"
	bodyJoinFailed    = "membership add failed"
	bodyLeft          = "membership removed"
	bodyLeaveFailed   = "membership removal failed"
	bodyLeaveNotFound = "membership not found"
)

func body(action, outcome string, status int) string {
	switch {
	case action == auditActionJoinGroup && outcome == audit.OutcomeSuccess:
		return bodyJoined
	case action == auditActionJoinGroup:
		return bodyJoinFailed
	case outcome == audit.OutcomeSuccess:
		return bodyLeft
	case status == http.StatusNotFound:
		// The provider answered 404: the user or the group went away in
		// between. The controller treats it as done; the record keeps the
		// provider's answer.
		return bodyLeaveNotFound
	}
	return bodyLeaveFailed
}

// emitIdP records a write sent to the identity provider (or attempted: a
// failure before the wire is still recorded, with no status code). The
// record names the GroupMembership reconciled (object_ref) and the provider's
// host (server.address).
func (e *external) emitIdP(ctx context.Context, cr *groupmembershipv1alpha1.GroupMembership, action, verb string, w idp.Write, err error) {
	outcome, status := auditing.IdPOutcome(w, err)
	preview := audit.PreviewUnknown
	if e.audit != nil {
		preview = auditing.Preview(ctx, e.nsReader, cr.Namespace)
	}
	gvk := groupmembershipv1alpha1.GroupMembershipGroupVersionKind
	e.audit.Emit(ctx, audit.Event{
		Message:          body(action, outcome, status),
		AffectedUser:     cr.Spec.Username,
		Namespace:        cr.Namespace,
		Group:            gvk.Group,
		Version:          gvk.Version,
		Resource:         groupmembershipv1alpha1.GroupMembershipResource,
		Kind:             gvk.Kind,
		ObjectName:       cr.Name,
		ObjectUID:        string(cr.UID),
		ObjectGeneration: cr.Generation,
		Preview:          preview,
		ServerAddress:    e.idpAddress,
		Action:           action,
		Verb:             verb,
		HTTPMethod:       strings.ToUpper(verb),
		StatusCode:       status,
		Outcome:          outcome,
	})
}
