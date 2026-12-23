package accessrequest

import (
	"context"
	"errors"
	"fmt"
	"time"

	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/krateo-platformops/identity-lifecycle/internal/consent"
)

// The CRM copy. Krateo is the source of truth; the CRM (a crm.Provider, selected by
// accessRequest.crm.provider) gets
//   - for a portal request, one copy of the request (CopyRequest: HubSpot's Forms API submission,
//     from which the contact is created or updated);
//   - on an attributed rejection, on the approval once the user exists, and on the first sign-in,
//     the outcome (RecordOutcome: access rejected, approved, active, and the decision's time).
//
// A CRM failure never blocks the request: it is recorded, counted in status.crm.failures, retried on
// a doubling backoff (NextAttemptAt, which the poll interval hook honours), and surfaced as
// CRMSynced=False. With the copy off (accessRequest.crm.enabled false) the controller has no
// provider, writes nothing to the CRM and never touches status.crm.

type crmStep int

// copySettle is how long an outcome write waits after the copy of a request: a CRM may create the
// contact from the copy asynchronously (HubSpot does).
const copySettle = time.Minute

const (
	crmNone crmStep = iota
	crmCopy
	crmOutcome
)

// crmNext is the next CRM write the request needs, and for an outcome write the access value.
func (e *external) crmNext(cr *accessrequestv1alpha1.AccessRequest) (crmStep, string) {
	if e.crm == nil {
		return crmNone, ""
	}
	st := cr.Status.CRM
	if st == nil {
		st = &accessrequestv1alpha1.CRMStatus{}
	}
	if st.RetentionDoneAt != nil {
		// The copy was cleaned up by retention: nothing is written to the CRM for this request again.
		return crmNone, ""
	}
	if cr.Spec.Source == accessrequestv1alpha1.SourcePortal && st.CopiedAt == nil {
		return crmCopy, ""
	}
	var want string
	switch {
	case !attributed(cr):
	case cr.Spec.Decision == accessrequestv1alpha1.DecisionRejected:
		want = accessrequestv1alpha1.CRMAccessRejected
	case cr.Spec.Decision != accessrequestv1alpha1.DecisionApproved:
	case cr.Status.Phase == accessrequestv1alpha1.PhaseOnboarded:
		want = accessrequestv1alpha1.CRMAccessActive
	case cr.Status.KeycloakUserID != "":
		want = accessrequestv1alpha1.CRMAccessApproved
	}
	if want == "" || want == st.Access {
		return crmNone, ""
	}
	return crmOutcome, want
}

// crmDue reports whether a CRM write is needed and its backoff has elapsed.
func (e *external) crmDue(cr *accessrequestv1alpha1.AccessRequest, now time.Time) bool {
	step, _ := e.crmNext(cr)
	if step == crmNone {
		return false
	}
	st := cr.Status.CRM
	return st == nil || st.NextAttemptAt == nil || !now.Before(st.NextAttemptAt.Time)
}

// syncCRM sends the CRM writes due (the copy, then an outcome), at most two per pass. It never
// returns an error, and with no provider it does nothing at all.
func (e *external) syncCRM(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest) {
	if e.crm == nil {
		return
	}
	for i := 0; i < 2; i++ {
		now := e.now()
		if !e.crmDue(cr, now) {
			break
		}
		step, access := e.crmNext(cr)
		if !e.crmWrite(ctx, cr, step, access, now) {
			break
		}
	}
	if cr.Status.CRM == nil {
		return
	}
	switch step, _ := e.crmNext(cr); {
	case step == crmNone:
		cr.SetConditions(commonv1.Condition{
			Type: accessrequestv1alpha1.TypeCRMSynced, Status: metav1.ConditionTrue,
			LastTransitionTime: metav1.Now(), Reason: accessrequestv1alpha1.ReasonCRMSynced,
			Message: "the CRM holds the request's current state",
		})
	case cr.Status.CRM.Failures == 0:
		cr.SetConditions(commonv1.Condition{
			Type: accessrequestv1alpha1.TypeCRMSynced, Status: metav1.ConditionFalse,
			LastTransitionTime: metav1.Now(), Reason: accessrequestv1alpha1.ReasonCRMPending,
			Message: "the CRM copy is being updated",
		})
	}
}

// crmWrite sends one CRM write, records it, and persists its result. It reports whether the write
// succeeded.
func (e *external) crmWrite(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest, step crmStep, access string, now time.Time) bool {
	ctx, end := e.span(ctx, "accessrequest.crm")
	defer end()

	var (
		w       crm.Write
		err     error
		action  string
		verb    string
		address string
		what    string
	)
	switch step {
	case crmCopy:
		action, verb, address, what = auditActionCRMCopy, "post", e.crm.CopyAddress(), "request copy"
		var req crm.Request
		if req, err = e.crmRequestWithTexts(cr); err == nil {
			w, err = e.crm.CopyRequest(ctx, req)
		}
	case crmOutcome:
		action, verb, address, what = auditActionCRMOutcome, "patch", e.crm.OutcomeAddress(), "outcome update"
		o := crm.Outcome{Access: access}
		if cr.Status.DecidedAt != nil {
			t := cr.Status.DecidedAt.Time
			o.DecidedAt = &t
		}
		w, err = e.crm.RecordOutcome(ctx, crmRequest(cr), o)
	default:
		return false
	}
	e.emitCRM(ctx, cr, action, verb, address, idp.Write(w), err)

	provider := e.crm.Name()
	mutate := func(st *accessrequestv1alpha1.AccessRequestStatus) {
		if st.CRM == nil {
			st.CRM = &accessrequestv1alpha1.CRMStatus{}
		}
		c := st.CRM
		c.Provider = provider
		if err != nil {
			c.Failures++
			c.NextAttemptAt = &metav1.Time{Time: now.Add(backoff(c.Failures))}
			return
		}
		at := metav1.Time{Time: now}
		c.Failures, c.NextAttemptAt, c.SyncedAt = 0, nil, &at
		if step == crmCopy {
			c.CopiedAt = &at
			c.NextAttemptAt = &metav1.Time{Time: now.Add(copySettle)}
		} else {
			c.Access = access
		}
	}
	if err != nil {
		mutate(&cr.Status)
		msg := fmt.Sprintf("the CRM %s failed", what)
		var cte *consentTextError
		if errors.As(err, &cte) {
			msg = cte.Error()
		}
		if w.Status != 0 {
			msg += fmt.Sprintf(" (status %d)", w.Status)
		}
		cr.SetConditions(commonv1.Condition{
			Type: accessrequestv1alpha1.TypeCRMSynced, Status: metav1.ConditionFalse,
			LastTransitionTime: metav1.Now(), Reason: accessrequestv1alpha1.ReasonCRMFailed,
			Message: fmt.Sprintf("%s; retried at %s; the request is not blocked", msg,
				cr.Status.CRM.NextAttemptAt.UTC().Format(time.RFC3339)),
		})
		e.log.Info("CRM write failed; retried on backoff", "provider", provider, "write", what, "status", w.Status, "failures", cr.Status.CRM.Failures)
		return false
	}
	// A CRM write done is persisted at once, so it is not sent twice.
	if perr := e.persist(ctx, cr, mutate); perr != nil {
		e.log.Info("CRM write done but not persisted; it may be sent again", "provider", provider, "write", what, "error", perr.Error())
		return false
	}
	return true
}

func backoff(failures int32) time.Duration {
	d := crmBackoffBase
	for i := int32(1); i < failures && d < crmBackoffMax; i++ {
		d *= 2
	}
	if d > crmBackoffMax {
		d = crmBackoffMax
	}
	return d
}

// A consentTextError is a request whose recorded consent text cannot be shown to the CRM: its
// version is gone from the catalog, or its text no longer has the recorded fingerprint. The copy is
// not sent (never another text under the recorded version) and is retried; the message names the
// versions only.
type consentTextError struct{ msg string }

func (e *consentTextError) Error() string { return e.msg }

// crmRequestWithTexts is crmRequest with the consent texts the copy sends: those of the records
// the request carries, verified against their fingerprints. A request without a record gets none
// (the provider's own configured text applies).
func (e *external) crmRequestWithTexts(cr *accessrequestv1alpha1.AccessRequest) (crm.Request, error) {
	r := crmRequest(cr)
	c := cr.Spec.Consent
	if c == nil {
		return r, nil
	}
	cat := e.opts.Consent
	if cat == nil {
		return r, &consentTextError{"the request records its consent texts, but the consent texts are not configured (accessRequest.consent): the CRM copy is held"}
	}
	var err error
	if r.ProcessingConsentText, err = cat.Verify(consent.Processing, c.Processing.ConsentRecord); err != nil {
		return r, &consentTextError{err.Error() + ": the CRM copy is held"}
	}
	if c.Newsletter != nil {
		if r.NewsletterConsentText, err = cat.Verify(consent.Newsletter, *c.Newsletter); err != nil {
			return r, &consentTextError{err.Error() + ": the CRM copy is held"}
		}
	}
	return r, nil
}

// crmRequest is the request as the CRM provider is given it.
func crmRequest(cr *accessrequestv1alpha1.AccessRequest) crm.Request {
	s := cr.Spec
	return crm.Request{
		NewsletterConsentVersion: newsletterVersion(s.Consent),
		ProcessingKind:           processingKind(s.Consent),
		Email:                    s.Email, FirstName: s.FirstName, LastName: s.LastName, Company: s.Company,
		Country: s.Country, Phone: s.Phone, Username: s.Username, UseCase: s.UseCase,
		ConsentProcessing: s.ConsentProcessing, ConsentNewsletter: s.ConsentNewsletter,
		InboundContactID: s.HubSpotContactID,
	}
}

func processingKind(c *accessrequestv1alpha1.Consent) string {
	if c == nil {
		return ""
	}
	return c.Processing.Kind
}

func newsletterVersion(c *accessrequestv1alpha1.Consent) string {
	if c == nil || c.Newsletter == nil {
		return ""
	}
	return c.Newsletter.Version
}
