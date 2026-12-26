package accessrequest

import (
	"context"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
)

// The newsletter consent in the audit trail: consent.record, once, when the request with its consent record comes into being, and
// consent.withdraw, when the unsubscribe was acted on (subscribers.go). Each carries the three keys of the consent (kind, text version, time
// of the tick) and nothing of the text, the person or the address.
const (
	auditActionConsentRecord = audit.ActionConsentRecord
	bodyConsentRecorded      = "newsletter consent recorded"
)

// consentKeysOf is the text version and the time of a consent record, and whether both are there and fit the audit's keys. A record without
// them (a request filed before the versions were recorded) has no keys: nothing is made up.
func consentKeysOf(rec *accessrequestv1alpha1.ConsentRecord) (string, time.Time, bool) {
	if rec == nil || rec.At.IsZero() || !audit.ValidFormat(audit.FormatConsentTextVersion, rec.Version) {
		return "", time.Time{}, false
	}
	return rec.Version, rec.At.UTC(), true
}

// emitConsentRecord writes consent.record for the newsletter tick of a request that was just created. The first tick (a notice or a consent to
// the processing) is never written. It runs only after the request was created, as accessrequest.create does: a crash between the two loses
// the record, and a repeat of the filing (the request is there already) writes none.
func (r *ConfirmationReconciler) emitConsentRecord(ctx context.Context, sub *accessrequestv1alpha1.AccessRequestSubmission, ar *accessrequestv1alpha1.AccessRequest) {
	if !ar.Spec.ConsentNewsletter {
		return
	}
	var rec *accessrequestv1alpha1.ConsentRecord
	if ar.Spec.Consent != nil {
		rec = ar.Spec.Consent.Newsletter
	}
	version, at, ok := consentKeysOf(rec)
	if !ok {
		r.log.Info("A request ticked the newsletter but records no consent text version or time; no consent record is written", "request", ar.Name)
		return
	}
	_, status := auditing.KubeOutcome(nil)
	r.audit.Emit(ctx, audit.Event{
		Message:               submissionBody(auditActionConsentRecord, audit.OutcomeSuccess),
		AffectedUser:          ar.Spec.Username,
		Namespace:             ar.Namespace,
		Group:                 accessrequestv1alpha1.Group,
		Version:               accessrequestv1alpha1.Version,
		Resource:              accessrequestv1alpha1.AccessRequestResource,
		Kind:                  accessrequestv1alpha1.AccessRequestKind,
		ObjectName:            ar.Name,
		ObjectUID:             string(ar.UID),
		ObjectResourceVersion: ar.ResourceVersion,
		Preview:               auditing.Preview(ctx, r.reader, ar.Namespace),
		Cause:                 submissionCause(sub),
		Action:                auditActionConsentRecord,
		Verb:                  "create",
		HTTPMethod:            "POST",
		StatusCode:            status,
		Outcome:               audit.OutcomeSuccess,
		ConsentKind:           audit.ConsentKindNewsletter,
		ConsentTextVersion:    version,
		ConsentGivenAt:        at,
	})
}
