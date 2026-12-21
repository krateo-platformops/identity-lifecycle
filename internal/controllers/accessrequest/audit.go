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
// Every write the controller sends (the Keycloak user creation, the
// execute-actions email, the CRM copy and outcome update) is ONE record, a failed one included, with the endpoint's answer at
// the protocol level. The actor is the controller's ServiceAccount (set on
// the Emitter); the affected user is the requested username; cause_ref is the
// AccessRequest at the generation reconciled. These are external writes:
// server.address names the endpoint, and no object_ref is written. Each body
// is a closed-set literal: no name, no email, no token, no endpoint error text.

// Canonical krateo.action logical verbs.
const (
	auditActionCreateUser   = "user.create"
	auditActionActionsEmail = "user.actions_email"
	auditActionCRMCopy      = "crm.request_copy"
	auditActionCRMOutcome   = "crm.outcome_update"
	auditActionNameCheck    = "username.check"
)

// Closed-set record bodies.
const (
	bodyUserCreated       = "user created"
	bodyUserCreateFailed  = "user creation failed"
	bodyEmailQueued       = "set-password email queued"
	bodyEmailFailed       = "set-password email failed"
	bodyCopied            = "crm request copied"
	bodyCopyFailed        = "crm request copy failed"
	bodyOutcomeUpdated    = "crm outcome updated"
	bodyOutcomeFailed     = "crm outcome update failed"
	bodyUnknownWriteState = "write recorded"
)

var bodies = map[string][2]string{ // action -> {success, failure}
	auditActionCreateUser:   {bodyUserCreated, bodyUserCreateFailed},
	auditActionActionsEmail: {bodyEmailQueued, bodyEmailFailed},
	auditActionCRMCopy:      {bodyCopied, bodyCopyFailed},
	auditActionCRMOutcome:   {bodyOutcomeUpdated, bodyOutcomeFailed},
	auditActionNameCheck:    {"username check answered", "username check failed"},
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
	e.emitExternalAs(ctx, cr, action, verb, address, w, err, "")
}

// emitExternalAs is emitExternal for a write whose body names the provider it went to ("" for none).
func (e *external) emitExternalAs(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest, action, verb, address string, w idp.Write, err error, provider string) {
	outcome, status := auditing.IdPOutcome(w, err)
	msg := body(action, outcome)
	if provider != "" {
		msg += " (" + provider + ")"
	}
	gvk := accessrequestv1alpha1.AccessRequestGroupVersionKind
	e.audit.Emit(ctx, audit.Event{
		Message:       msg,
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

// emitCRM records a write sent to the CRM. The provider is named in the closed-set body ("crm request
// copied (hubspot)"): audit v0.21.0 has no attribute to carry it (crm.provider), so the body, whose
// provider part is a closed set, says it.
func (e *external) emitCRM(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest, action, verb, address string, w idp.Write, err error) {
	e.emitExternalAs(ctx, cr, action, verb, address, w, err, e.crm.Name())
}
