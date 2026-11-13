package accessrequest

import (
	"context"

	"github.com/krateo-platformops/audit"
	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
)

// The audit record of each write site, schema v1 (writer class controller),
// as the other controllers of this module write them (AUDIT-4).
//
// Every write the controller sends (the Keycloak user creation, the group
// join, the execute-actions email, the HubSpot form submission and contact
// update) is ONE record, a failed one included, with the endpoint's answer at
// the protocol level. The actor is the controller's ServiceAccount (set on
// the Emitter); the affected user is the requested username; cause_ref is the
// AccessRequest at the generation reconciled. These are external writes:
// server.address names the endpoint, and no object_ref is written. Each body
// is a closed-set literal: no name, no email, no token, no endpoint error text.

// Canonical krateo.action logical verbs.
const (
	auditActionCreateUser    = "user.create"
	auditActionJoinGroup     = "membership.join"
	auditActionActionsEmail  = "user.actions_email"
	auditActionHubSpotForm   = "hubspot.form_submit"
	auditActionHubSpotUpdate = "hubspot.contact_update"
	auditActionNameCheck     = "username.check"
)

// Closed-set record bodies.
const (
	bodyUserCreated       = "user created"
	bodyUserCreateFailed  = "user creation failed"
	bodyJoined            = "membership added"
	bodyJoinFailed        = "membership add failed"
	bodyEmailQueued       = "set-password email queued"
	bodyEmailFailed       = "set-password email failed"
	bodyFormSubmitted     = "hubspot form submitted"
	bodyFormFailed        = "hubspot form submission failed"
	bodyContactUpdated    = "hubspot contact updated"
	bodyContactFailed     = "hubspot contact update failed"
	bodyUnknownWriteState = "write recorded"
)

var bodies = map[string][2]string{ // action -> {success, failure}
	auditActionCreateUser:    {bodyUserCreated, bodyUserCreateFailed},
	auditActionJoinGroup:     {bodyJoined, bodyJoinFailed},
	auditActionActionsEmail:  {bodyEmailQueued, bodyEmailFailed},
	auditActionHubSpotForm:   {bodyFormSubmitted, bodyFormFailed},
	auditActionHubSpotUpdate: {bodyContactUpdated, bodyContactFailed},
	auditActionNameCheck:     {"username check answered", "username check failed"},
}

func body(action, outcome string) string {
	b, ok := bodies[action]
	if !ok {
		return bodyUnknownWriteState
	}
	if outcome == audit.OutcomeSuccess {
		return b[0]
	}
	return b[1]
}

// emitIdP records a write sent to the identity provider.
func (e *external) emitIdP(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest, action, verb string, w idp.Write, err error) {
	e.emitExternal(ctx, cr, action, verb, e.idpAddress, w, err)
}

// emitExternal records a write sent to an external endpoint (or attempted: a
// failure before the wire is still recorded, with the verb the site performs
// and neither a method nor a status code).
func (e *external) emitExternal(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest, action, verb, address string, w idp.Write, err error) {
	outcome, status := auditing.IdPOutcome(w, err)
	gvk := accessrequestv1alpha1.AccessRequestGroupVersionKind
	e.audit.Emit(ctx, audit.Event{
		Message:       body(action, outcome),
		AffectedUser:  cr.Spec.Username,
		ServerAddress: address,
		Cause: audit.CauseRef{
			Group:      gvk.Group,
			Version:    gvk.Version,
			Resource:   accessrequestv1alpha1.AccessRequestResource,
			Namespace:  cr.Namespace,
			Name:       cr.Name,
			UID:        string(cr.UID),
			Generation: cr.Generation,
		},
		Action:     action,
		Verb:       verb,
		HTTPMethod: w.Method, // only when the request was sent
		StatusCode: status,
		Outcome:    outcome,
	})
}
