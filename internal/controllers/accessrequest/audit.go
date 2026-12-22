package accessrequest

import (
	"context"

	"github.com/krateo-platformops/audit"
	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/krateo-platformops/identity-lifecycle/internal/provisioning"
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
	auditActionCreateUser   = provisioning.ActionCreateUser
	auditActionActionsEmail = provisioning.ActionActionsEmail
	auditActionCRMCopy      = audit.ActionCRMRequestCopy
	auditActionCRMOutcome   = audit.ActionCRMOutcomeUpdate
	auditActionNameCheck    = provisioning.ActionNameCheck
)

// Closed-set record bodies.
const (
	bodyUserCreated       = provisioning.BodyUserCreated
	bodyUserCreateFailed  = provisioning.BodyUserCreateFailed
	bodyEmailQueued       = provisioning.BodyEmailQueued
	bodyEmailFailed       = provisioning.BodyEmailFailed
	bodyCopied            = "crm request copied"
	bodyCopyFailed        = "crm request copy failed"
	bodyOutcomeUpdated    = "crm outcome updated"
	bodyOutcomeFailed     = "crm outcome update failed"
	bodyUnknownWriteState = "write recorded"
)

// emitCRM records a write sent to the CRM, with the provider in krateo.audit.crm.provider.
func (e *external) emitCRM(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest, action, verb, address string, w idp.Write, err error) {
	rec := provisioning.Record{Action: action, Verb: verb, Address: address, CRMProvider: e.crm.Name(), Write: w, Err: err,
		Success: bodyUnknownWriteState, Failure: bodyUnknownWriteState}
	switch action {
	case auditActionCRMCopy:
		rec.Success, rec.Failure = bodyCopied, bodyCopyFailed
	case auditActionCRMOutcome:
		rec.Success, rec.Failure = bodyOutcomeUpdated, bodyOutcomeFailed
	}
	provisioning.Emit(ctx, e.audit, provisioningRequest(cr), rec)
}
