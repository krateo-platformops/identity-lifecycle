package accessrequest

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/krateo-platformops/identity-lifecycle/internal/provisioning"
)

// The newsletter step. The form of a request whose first tick was a NOTICE cannot carry the newsletter tick (the CRM refuses it), so when
// the person ticked the newsletter the tick is a step of its own, after the copy was accepted and its settle time has passed: the
// provider reads the subscription's status and, only when nothing is subscribed or unsubscribed, writes the subscription (see
// crm.NewsletterProvider). It is NOT one of the crmNext steps: it has its own failure count and its own time of the next attempt, so that
// a refusal of it (a token without the right) never holds up the outcome update or the cleanup, and the other way round.
//
// Crash safety: every attempt READS first, so an attempt that was interrupted after the write, or whose answer was lost, finds the
// subscription and sends nothing again; the result and its time are stored at once after the answer.
//
// Never sent: for a request being deleted, within the margin before the end of the retention window (the condition then says the step is no
// longer sent and the cleanup takes over), or once the cleanup has begun (the
// same hand-over as every CRM write, crmHandedOver), and never again once a result is stored.

// newsletterGivenUpText is the part of the condition's message that tells the step is no longer sent.
const newsletterGivenUpText = "the newsletter subscription is no longer sent"

const (
	bodyNewsletterSet    = "crm newsletter subscription set"
	bodyNewsletterFailed = "crm newsletter subscription failed"
)

// newsletterProvider is the provider as a crm.NewsletterProvider, when the request has the step.
func (e *external) newsletterProvider(cr *accessrequestv1alpha1.AccessRequest) (crm.NewsletterProvider, bool) {
	if e.crm == nil {
		return nil, false
	}
	np, ok := e.crm.(crm.NewsletterProvider)
	if !ok || !np.NewsletterStepNeeded(crmRequest(cr)) {
		return nil, false
	}
	return np, true
}

// newsletterAt is when the newsletter step is next due, and whether it is wanted at all: the copy was accepted, no result is stored, and
// the retention cleanup of the copy has not begun.
func newsletterAt(st *accessrequestv1alpha1.CRMStatus) (time.Time, bool) {
	if st == nil || st.CopiedAt == nil || st.NewsletterResult != "" || st.RetentionDoneAt != nil || st.CleanupStartedBy != "" ||
		st.RetentionRequestID != "" || st.RetentionIntentAt != nil {
		return time.Time{}, false
	}
	due := st.CopiedAt.Add(copySettle)
	if st.NewsletterNextAttemptAt != nil && st.NewsletterNextAttemptAt.After(due) {
		due = st.NewsletterNextAttemptAt.Time
	}
	return due, true
}

// newsletterPending: the request has the step, the copy was accepted and no result is stored, whatever the time (see newsletterAt).
func (e *external) newsletterPending(cr *accessrequestv1alpha1.AccessRequest) bool {
	if _, ok := e.newsletterProvider(cr); !ok {
		return false
	}
	_, ok := newsletterAt(cr.Status.CRM)
	return ok
}

// newsletterInWindow: a write to the CRM copy may still be sent for the request: it is not being deleted and it is not within the margin
// before the end of its retention window (the same rule as every CRM write, crmHandedOver, minus the read of the apiserver).
func (e *external) newsletterInWindow(cr *accessrequestv1alpha1.AccessRequest, now time.Time) bool {
	if !cr.DeletionTimestamp.IsZero() || cr.Status.Expiry != nil {
		return false
	}
	return e.ret == nil || cr.Status.DecidedAt == nil || now.Add(crmMargin(e.crm)).Before(cr.Status.DecidedAt.Add(e.ret.after))
}

// newsletterOpen: the step is wanted, not yet done, and can still be sent (its time may not have come). It is the ONE rule behind "due",
// the condition's "being updated" and the failure text: once the window's margin is reached the step is never due again, and none of them
// says it is still to come.
func (e *external) newsletterOpen(cr *accessrequestv1alpha1.AccessRequest, now time.Time) bool {
	return e.newsletterPending(cr) && e.newsletterInWindow(cr, now)
}

// newsletterGivenUp: the step was wanted and not done, and can no longer be sent: the cleanup of the copy has the contact now.
func (e *external) newsletterGivenUp(cr *accessrequestv1alpha1.AccessRequest, now time.Time) bool {
	return e.newsletterPending(cr) && !e.newsletterInWindow(cr, now)
}

// newsletterHandOverDue: the step is given up, nothing else of the CRM is due, and the condition does not say so yet. It makes the pass that
// sets the condition (given up means never due, so without it no pass would reach the switch of syncCRM); once the condition says it, it is
// false and the passes are quiet again.
func (e *external) newsletterHandOverDue(cr *accessrequestv1alpha1.AccessRequest, now time.Time) bool {
	if e.crm == nil || cr.Status.CRM == nil || !e.newsletterGivenUp(cr, now) {
		return false
	}
	if step, _ := e.crmNext(cr); step != crmNone {
		return false
	}
	return !newsletterGivenUpShown(cr)
}

// newsletterGivenUpShown: the condition is the "no longer sent" one.
func newsletterGivenUpShown(cr *accessrequestv1alpha1.AccessRequest) bool {
	c := cr.GetCondition(accessrequestv1alpha1.TypeCRMSynced)
	return c.Reason == accessrequestv1alpha1.ReasonCRMHandedOver && strings.Contains(c.Message, newsletterGivenUpText)
}

// newsletterDue: the step is open and its time has come.
func (e *external) newsletterDue(cr *accessrequestv1alpha1.AccessRequest, now time.Time) bool {
	if !e.newsletterOpen(cr, now) {
		return false
	}
	due, _ := newsletterAt(cr.Status.CRM)
	return !now.Before(due)
}

// newsletterFailing: an attempt failed, none has succeeded since, and the step can still be sent: the condition then says why and is left
// alone until the next attempt.
func (e *external) newsletterFailing(cr *accessrequestv1alpha1.AccessRequest, now time.Time) bool {
	st := cr.Status.CRM
	return st != nil && st.NewsletterFailures > 0 && st.NewsletterNextAttemptAt != nil && e.newsletterOpen(cr, now)
}

// newsletterShown: the condition is the newsletter step's own failure text (it names the time of the step's next attempt).
func newsletterShown(cr *accessrequestv1alpha1.AccessRequest) bool {
	st := cr.Status.CRM
	if st == nil || st.NewsletterNextAttemptAt == nil {
		return false
	}
	c := cr.GetCondition(accessrequestv1alpha1.TypeCRMSynced)
	return c.Reason == accessrequestv1alpha1.ReasonCRMFailed && strings.Contains(c.Message, "retried at "+st.NewsletterNextAttemptAt.UTC().Format(time.RFC3339))
}

// newsletterStep makes the step when it is due: one read, and at most one write.
func (e *external) newsletterStep(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest) {
	now := e.now()
	if !e.newsletterDue(cr, now) {
		return
	}
	np, _ := e.newsletterProvider(cr)
	ctx, end := e.span(ctx, "accessrequest.crm")
	defer end()
	why, fresh := e.crmHandedOver(ctx, cr)
	if why != "" {
		e.log.Info("The newsletter step is not sent", "reason", why)
		e.crmHeld = why
		return
	}
	if st := fresh.Status.CRM; st != nil && (st.NewsletterResult != "" || (st.NewsletterNextAttemptAt != nil && now.Before(st.NewsletterNextAttemptAt.Time))) {
		return // this pass read an older object: the step is done, or not yet due
	}

	var (
		result string
		w      crm.Write
	)
	req, err := e.crmRequestWithTexts(cr)
	if err == nil {
		err = np.CanSetNewsletter(req)
	}
	if err == nil {
		cctx, cancel := context.WithTimeout(ctx, e.crm.WriteTimeout())
		defer cancel()
		result, w, err = np.SetNewsletter(cctx, req)
	}
	if w.Sent() {
		e.emitNewsletter(ctx, cr, np.NewsletterAddress(), idp.Write(w), err)
	}

	provider := e.crm.Name()
	if err != nil {
		cr.Status.CRM = nonNilCRM(cr.Status.CRM)
		c := cr.Status.CRM
		c.Provider = provider
		c.NewsletterFailures++
		c.NewsletterNextAttemptAt = &metav1.Time{Time: now.Add(backoff(c.NewsletterFailures))}
		var cte *consentTextError
		var cpe *crm.CopyError
		var mre *crm.MissingRightError
		msg := "the CRM newsletter subscription failed"
		switch {
		case errors.As(err, &cte):
			msg = cte.Error()
		case errors.As(err, &cpe):
			msg = cpe.Reason
		case errors.As(err, &mre):
			msg = "the CRM refused the newsletter subscription: its token lacks the right " + mre.Right
		}
		if w.Status != 0 && !errors.As(err, &mre) {
			msg += fmt.Sprintf(" (status %d)", w.Status)
		}
		if c.Failures == 0 {
			// An open failure of the copy or the outcome update keeps the condition: it blocks more than this step does.
			cr.SetConditions(commonv1.Condition{
				Type: accessrequestv1alpha1.TypeCRMSynced, Status: metav1.ConditionFalse,
				LastTransitionTime: metav1.Now(), Reason: accessrequestv1alpha1.ReasonCRMFailed,
				Message: fmt.Sprintf("%s; retried at %s; the request is not blocked", msg, c.NewsletterNextAttemptAt.UTC().Format(time.RFC3339)),
			})
		}
		e.log.Info("The newsletter step failed; retried on backoff", "provider", provider, "status", w.Status, "failures", c.NewsletterFailures)
		return
	}
	at := metav1.Time{Time: now}
	if perr := e.persist(ctx, cr, func(st *accessrequestv1alpha1.AccessRequestStatus) {
		st.CRM = nonNilCRM(st.CRM)
		st.CRM.Provider = provider
		st.CRM.NewsletterResult, st.CRM.NewsletterAt = result, &at
		st.CRM.NewsletterFailures, st.CRM.NewsletterNextAttemptAt = 0, nil
	}); perr != nil {
		e.log.Info("The newsletter step is done but not persisted; the next attempt reads the subscription first", "provider", provider, "error", perr.Error())
	}
}

func nonNilCRM(c *accessrequestv1alpha1.CRMStatus) *accessrequestv1alpha1.CRMStatus {
	if c == nil {
		return &accessrequestv1alpha1.CRMStatus{}
	}
	return c
}

// emitNewsletter records the write of the subscription (the CRM's status endpoint), failed ones included. It is a write to the CRM that
// brings the contact's state to what the person ticked, so it goes under the outcome action with a body of its own.
func (e *external) emitNewsletter(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest, address string, w idp.Write, err error) {
	rec := provisioning.Record{Action: auditActionCRMOutcome, Verb: "post", Address: address, CRMProvider: e.crm.Name(), Write: w, Err: err,
		Success: bodyNewsletterSet, Failure: bodyNewsletterFailed}
	provisioning.Emit(ctx, e.audit, provisioningRequest(cr), rec)
}
