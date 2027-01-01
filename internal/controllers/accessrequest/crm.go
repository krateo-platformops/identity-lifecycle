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
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/option"
	"github.com/krateo-platformops/plumbing/kubeutil/errortext"
	"sigs.k8s.io/controller-runtime/pkg/client"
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
	// crmLook is the question asked before the copy: does the CRM already hold a contact for the address? Its answer is stored
	// before the copy is sent.
	crmLook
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
	if cr.Status.Expiry != nil {
		// Expired undecided: the copy belongs to the cleanup, and no outcome is ever written for it.
		return crmNone, ""
	}
	if cr.Spec.Source == accessrequestv1alpha1.SourcePortal && st.CopiedAt == nil {
		if st.ContactBeforeCopy == "" {
			return crmLook, ""
		}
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

// The looks for the contact after an accepted copy: the first one this long after copiedAt, then after a gap that is half the time since the
// copy (never under the first gap, never over the longest), and none at all from the end of the period on.
const (
	contactFirstLook = 5 * time.Minute
	contactLookGap   = time.Hour
	contactLookEnd   = 24 * time.Hour
)

// contactLookAt is when the next look by the person's address is due, and whether one is wanted at all. One is wanted while the copy was
// accepted, no look has seen the contact, no outcome was written (an accepted update proves the contact), the retention cleanup has not
// begun, and the period after the copy has not ended.
func contactLookAt(st *accessrequestv1alpha1.CRMStatus) (time.Time, bool) {
	if st == nil || st.CopiedAt == nil || st.ContactSeenAt != nil || st.Access != "" || st.RetentionDoneAt != nil || st.CleanupStartedBy != "" ||
		st.RetentionRequestID != "" || st.RetentionIntentAt != nil {
		return time.Time{}, false
	}
	copied := st.CopiedAt.Time
	due := copied.Add(contactFirstLook)
	if st.ContactCheckedAt != nil {
		gap := st.ContactCheckedAt.Sub(copied) / 2
		if gap < contactFirstLook {
			gap = contactFirstLook
		}
		if gap > contactLookGap {
			gap = contactLookGap
		}
		due = st.ContactCheckedAt.Add(gap)
	}
	if !due.Before(copied.Add(contactLookEnd)) {
		return time.Time{}, false
	}
	return due, true
}

// contactLookDue: a look is wanted and its time has come. Never with the CRM copy off, for a request being deleted, or for one without a copy.
func (e *external) contactLookDue(cr *accessrequestv1alpha1.AccessRequest, now time.Time) bool {
	if e.crm == nil || !cr.DeletionTimestamp.IsZero() {
		return false
	}
	if e.ret != nil && cr.Status.DecidedAt != nil && !now.Add(crmMargin(e.crm)).Before(cr.Status.DecidedAt.Add(e.ret.after)) {
		return false // the copy belongs to the retention cleanup by now
	}
	due, ok := contactLookAt(cr.Status.CRM)
	return ok && !now.Before(due)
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
	e.contactLook(ctx, cr)
	e.newsletterStep(ctx, cr)
	if e.crmHeld != "" {
		// A write is due and was not sent because the copy now belongs to the retention cleanup: say so, and never wait for it.
		cr.SetConditions(commonv1.Condition{
			Type: accessrequestv1alpha1.TypeCRMSynced, Status: metav1.ConditionFalse,
			LastTransitionTime: metav1.Now(), Reason: accessrequestv1alpha1.ReasonCRMHandedOver,
			Message: "no further write to the CRM copy: " + e.crmHeld + "; the retention cleanup removes what the CRM holds of it",
		})
		return
	}
	if cr.Status.CRM == nil {
		return
	}
	switch step, _ := e.crmNext(cr); {
	case e.newsletterFailing(cr, e.now()) && cr.Status.CRM.Failures == 0:
		// The newsletter step failed and says why in the condition: left alone until its next attempt (setting another text here, and the
		// attempt setting this one again, would change the status at every pass). Only when the condition has since been put to something
		// else (an outcome update that went through) it is set again, with the words every failure of the step has, and no server words.
		if !newsletterShown(cr) {
			cr.SetConditions(commonv1.Condition{
				Type: accessrequestv1alpha1.TypeCRMSynced, Status: metav1.ConditionFalse,
				LastTransitionTime: metav1.Now(), Reason: accessrequestv1alpha1.ReasonCRMFailed,
				Message: fmt.Sprintf("the CRM newsletter subscription failed; retried at %s; the request is not blocked", cr.Status.CRM.NewsletterNextAttemptAt.UTC().Format(time.RFC3339)),
			})
		}
	case step == crmNone && e.newsletterGivenUp(cr, e.now()):
		if !newsletterGivenUpShown(cr) {
			cr.SetConditions(commonv1.Condition{
				Type: accessrequestv1alpha1.TypeCRMSynced, Status: metav1.ConditionFalse,
				LastTransitionTime: metav1.Now(), Reason: accessrequestv1alpha1.ReasonCRMHandedOver,
				Message: newsletterGivenUpText + ": the request is at the end of its retention window or being deleted; the retention cleanup of the CRM copy takes over",
			})
		}
	case step == crmNone && contactNotSeenStands(cr):
		// The look found no contact: its condition stays as it is until the contact is seen, an outcome is written or the cleanup is done.
		// Setting "synced" here and the look setting it back would change the status at every pass.
	case step == crmNone && e.newsletterOpen(cr, e.now()):
		cr.SetConditions(commonv1.Condition{
			Type: accessrequestv1alpha1.TypeCRMSynced, Status: metav1.ConditionFalse,
			LastTransitionTime: metav1.Now(), Reason: accessrequestv1alpha1.ReasonCRMPending,
			Message: "the CRM copy is being updated",
		})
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

// contactNotSeenStands: the last look found no contact, and nothing since has changed that.
func contactNotSeenStands(cr *accessrequestv1alpha1.AccessRequest) bool {
	st := cr.Status.CRM
	if st == nil || st.ContactSeenAt != nil || st.ContactCheckedAt == nil || st.Access != "" {
		return false
	}
	c := cr.GetCondition(accessrequestv1alpha1.TypeCRMSynced)
	return c.Status == metav1.ConditionFalse && c.Reason == accessrequestv1alpha1.ReasonContactNotSeen
}

// contactLook is one read, by the person's address, for the contact the accepted copy was meant to make. It is not a write: no audit
// record, no failure counted, nothing sent again. Found, the time is stored and the looks stop. Not found, the look is stored and the
// condition CRMSynced says so (the message changes with each look, so the status changes once per look and not between). A look that could
// not be answered is stored as a look (no condition change), so that it is not repeated at every pass.
func (e *external) contactLook(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest) {
	now := e.now()
	if !e.contactLookDue(cr, now) {
		return
	}
	why, fresh := e.crmHandedOver(ctx, cr)
	if why != "" {
		return
	}
	if due, ok := contactLookAt(fresh.Status.CRM); !ok || now.Before(due) {
		return // the request as the apiserver holds it needs no look now (this pass read an older object)
	}
	ctx, end := e.span(ctx, "accessrequest.crm")
	defer end()
	cctx, cancel := context.WithTimeout(ctx, e.crm.WriteTimeout())
	defer cancel()
	present, err := e.crm.ContactBeforeCopy(cctx, crmRequest(cr))
	at := metav1.Time{Time: now}
	copied := cr.Status.CRM.CopiedAt.Time
	perr := e.persist(ctx, cr, func(st *accessrequestv1alpha1.AccessRequestStatus) {
		st.CRM.ContactCheckedAt = &at
		if err == nil && present {
			st.CRM.ContactSeenAt = &at
		}
	})
	if perr != nil {
		e.log.Info("The look for the contact is done but not persisted; it may be made again", "error", perr.Error())
		return
	}
	switch {
	case err != nil:
		e.log.Info("The look for the contact was not answered", "provider", e.crm.Name())
	case present:
		// Seen: the closing part of syncCRM sets the condition again by the usual rule (the "not seen" one no longer stands).
	default:
		cr.SetConditions(commonv1.Condition{
			Type: accessrequestv1alpha1.TypeCRMSynced, Status: metav1.ConditionFalse,
			LastTransitionTime: metav1.Now(), Reason: accessrequestv1alpha1.ReasonContactNotSeen,
			Message: fmt.Sprintf("the CRM accepted the copy at %s; no contact was found by the person's address %d minutes later",
				copied.UTC().Format(time.RFC3339), int(now.Sub(copied)/time.Minute)),
		})
	}
}

// copyToSend is the copy of the request as it would be sent, or the reason it is held: the texts the person consented to are resolved
// first (a request whose text is not in the catalog, or does not match its fingerprint, is held), then the provider says whether the copy
// can be formed. Both CRM steps that precede or make the copy ask it, so the CRM is asked nothing for a request whose copy is held; a held
// copy never counts as "copy attempted", which a cleanup reads as "a contact may have been created".
func (e *external) copyToSend(cr *accessrequestv1alpha1.AccessRequest) (crm.Request, error) {
	req, err := e.crmRequestWithTexts(cr)
	if err != nil {
		return req, err
	}
	return req, e.crm.CanCopy(req)
}

// crmWrite sends one CRM write, records it, and persists its result. It reports whether the write
// succeeded.
func (e *external) crmWrite(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest, step crmStep, access string, now time.Time) bool {
	ctx, end := e.span(ctx, "accessrequest.crm")
	defer end()
	why, fresh := e.crmHandedOver(ctx, cr)
	if why == "" && crmStepDone(step, access, fresh) {
		// Not a failure, not counted, and not a hand-over: the next pass goes on from the newer object.
		e.log.Info("The CRM write is not sent: the request already records it as done (this pass read an older object)", "write", step)
		return false
	}
	if why != "" {
		// Not a failure and not counted: the copy is no longer this pass's to write.
		e.log.Info("The CRM write is not sent", "write", step, "reason", why)
		e.crmHeld = why
		return false
	}

	var (
		w       crm.Write
		err     error
		action  string
		verb    string
		address string
		what    string
	)
	var present bool
	// A call that runs longer than the provider's longest is cancelled: the margin before the cleanup is built on it.
	cctx, cancel := context.WithTimeout(ctx, e.crm.WriteTimeout())
	defer cancel()
	switch step {
	case crmLook:
		what = "contact look-up before the copy"
		// A request whose copy is held (a text that cannot be resolved, a copy that cannot be formed) asks the CRM nothing: the look-up
		// runs only when the copy that follows can be formed.
		if _, err = e.copyToSend(cr); err != nil {
			break
		}
		present, err = e.crm.ContactBeforeCopy(cctx, crmRequest(cr))
	case crmCopy:
		action, verb, address, what = auditActionCRMCopy, "post", e.crm.CopyAddress(), "request copy"
		// The copy is formed FIRST, and a copy that cannot be formed is held HERE, before the time of the first attempt is stored: it is no
		// attempt, and a cleanup that read the time as "a contact may have been created" could take a contact that somebody else
		// creates later for ours.
		var req crm.Request
		if req, err = e.copyToSend(cr); err != nil {
			break
		}
		// The time of the first attempt is stored BEFORE the form is sent and never replaced: a copy whose answer is lost may have created
		// the contact without copiedAt being set, and a cleanup then judges "created by this request" against this time.
		if cr.Status.CRM == nil || cr.Status.CRM.CopyAttemptedAt == nil {
			if perr := e.persist(ctx, cr, func(st *accessrequestv1alpha1.AccessRequestStatus) {
				if st.CRM == nil {
					st.CRM = &accessrequestv1alpha1.CRMStatus{}
				}
				if st.CRM.CopyAttemptedAt == nil {
					st.CRM.Provider = e.crm.Name()
					st.CRM.CopyAttemptedAt = &metav1.Time{Time: now}
				}
			}); perr != nil {
				e.log.Info("The time of the CRM copy attempt cannot be stored; the copy is not sent yet", "error", perr.Error())
				return false
			}
		}
		w, err = e.crm.CopyRequest(cctx, req)
	case crmOutcome:
		action, verb, address, what = auditActionCRMOutcome, "patch", e.crm.OutcomeAddress(), "outcome update"
		o := crm.Outcome{Access: access}
		if cr.Status.DecidedAt != nil {
			t := cr.Status.DecidedAt.Time
			o.DecidedAt = &t
		}
		if cr.Status.CRM != nil {
			o.ContactBeforeCopy = cr.Status.CRM.ContactBeforeCopy
		}
		w, err = e.crm.RecordOutcome(cctx, crmRequest(cr), o)
		if err == nil && (access == crm.AccessApproved || access == crm.AccessActive) {
			e.endWatchingOnApproval(cctx, cr)
		}
	default:
		return false
	}
	// A copy held because its consent text cannot be resolved never left: no write happened, so there is no write to record (the
	// condition and the Warning say why, at every retry).
	var cte *consentTextError
	var cpe *crm.CopyError
	asCopy := errors.As(err, &cpe)
	held := errors.As(err, &cte) || asCopy
	if step != crmLook && !held { // the look-up is a read: nothing was written, so there is no write to record
		e.emitCRM(ctx, cr, action, verb, address, idp.Write(w), err)
	}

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
		if step == crmLook {
			// Written once: a copy that is repeated after an interruption keeps the first answer.
			if c.ContactBeforeCopy == "" {
				c.ContactBeforeCopy = accessrequestv1alpha1.CRMContactAbsent
				if present {
					c.ContactBeforeCopy = accessrequestv1alpha1.CRMContactPresent
				}
			}
			c.Failures, c.NextAttemptAt = 0, nil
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
		switch {
		case errors.As(err, &cte):
			msg = cte.Error()
		case asCopy:
			msg = cpe.Reason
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

// crmHandedOver says why this pass may no longer write to the CRM copy of the request ("" when it may). The copy belongs to the retention
// cleanup from the moment it can begin, and the reconciler stops EARLIER than that by a margin: twice the provider's longest write
// (WriteTimeout, which the call is also cancelled at), so a write that was sent just before the margin has ended, and been recorded,
// before the cleanup can begin. The cleanup is never started later for it: it begins at decidedAt + the window, the only time trigger
// (a deletion by hand is the other, and runs in this controller's own Delete, which the runtime serialises with this pass for the
// request). Past the margin, and once the cleanup has begun (read again from the apiserver just before the call), a write would touch a
// contact that the cleanup archived or erased, or create one anew (the copy) that nothing removes.
//
// It also returns the request as the apiserver holds it just now (nil when the answer is a reason that was found before the read).
func (e *external) crmHandedOver(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest) (string, *accessrequestv1alpha1.AccessRequest) {
	if e.ret != nil && cr.Status.DecidedAt != nil && !e.now().Add(crmMargin(e.crm)).Before(cr.Status.DecidedAt.Add(e.ret.after)) {
		return "the request is within " + crmMargin(e.crm).String() + " of the end of its retention window: its CRM copy belongs to the retention cleanup", nil
	}
	fresh := &accessrequestv1alpha1.AccessRequest{}
	if err := e.reader.Get(ctx, client.ObjectKeyFromObject(cr), fresh); err != nil {
		return "the request cannot be read again just before the CRM write: " + err.Error(), nil
	}
	if fresh.UID != cr.UID || !fresh.DeletionTimestamp.IsZero() {
		return "the request is being deleted: its CRM copy belongs to the cleanup that runs with the deletion", nil
	}
	if fresh.Status.Expiry != nil {
		return "the request expired undecided: its CRM copy belongs to the cleanup", nil
	}
	if st := fresh.Status.CRM; st != nil && (st.RetentionRequestID != "" || st.RetentionIntentAt != nil || st.RetentionDoneAt != nil ||
		st.RetentionNextAttemptAt != nil || st.RetentionFailures > 0 || st.CleanupStartedBy != "") {
		return "the retention cleanup of the CRM copy has begun", nil
	}
	if st := fresh.Status.CRM; st != nil && st.RecreatePhase != "" {
		// Declared by this release, written by a later one: the contact is being erased and made again. Whatever this release wrote to it
		// (a late copy, an outcome update, the newsletter step) would land on a contact that is gone, or create one nobody removes.
		return "the contact of this request is being erased and made again by a later release of the controller", nil
	}
	if e.accountEnds != nil {
		if _, ends, err := e.accountEnds(ctx, fresh); err != nil {
			return "it cannot be read whether the account of the request is being deleted: " + err.Error(), nil
		} else if ends {
			return "the account of the request is being deleted, and the request before it: its CRM copy belongs to that cleanup", nil
		}
	}
	return "", fresh
}

// crmStepDone reports whether the request as the apiserver holds it now already records the step as done: this pass was planned from an
// older object (the cache had not yet seen the write of an earlier pass), and sending it again would send the form twice. A copy that was
// attempted and not recorded (a lost answer) is not "done": it is repeated, as before.
func crmStepDone(step crmStep, access string, fresh *accessrequestv1alpha1.AccessRequest) bool {
	st := fresh.Status.CRM
	if st == nil {
		return false
	}
	switch step {
	case crmLook:
		return st.ContactBeforeCopy != "" || st.CopiedAt != nil
	case crmCopy:
		return st.CopiedAt != nil
	case crmOutcome:
		return st.Access == access
	}
	return false
}

// crmMargin is how long before the end of the retention window the reconciler stops writing to the copy: twice the provider's longest
// write.
func crmMargin(p crm.Provider) time.Duration { return 2 * p.WriteTimeout() }

// endWatchingOnApproval ends the watching of the contact of an approved request: an earlier request of the same person was refused and left
// the contact under watch for the newsletter, and an approved person's contact is kept. Best effort here (a failure is logged): the
// look reads the access the outcome just wrote and ends the watching too, and the request's cleanup is the last net.
func (e *external) endWatchingOnApproval(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest) {
	keeper, ok := e.crm.(crm.SubscriberKeeper)
	if !ok {
		return
	}
	ended, err := endWatchingOfRequest(ctx, e.kube, e.reader, keeper, e.crm.Name(), cr.Namespace, crmRequest(cr))
	switch {
	case err != nil:
		e.log.Info("Ending the watching of an approved person's contact failed; the next look and the cleanup end it", "error", err.Error())
	case ended:
		e.log.Info("The watching of an approved person's contact ended: an approved request is kept")
	}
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

// Unwrap is the public text: the message names versions and fixed words only, so it is shown as it is.
func (e *consentTextError) Unwrap() error { return errortext.NewError(e.msg, nil) }

// crmRequestWithTexts is crmRequest with the consent texts the copy sends: those of the records
// the request carries, verified against their fingerprints. A request without a record gets none
// (the provider's own configured text applies).
func (e *external) crmRequestWithTexts(cr *accessrequestv1alpha1.AccessRequest) (crm.Request, error) {
	return requestWithTexts(e.opts, cr)
}

// requestWithTexts is crmRequestWithTexts for the options the connector holds (the retention's sequence needs it too).
func requestWithTexts(opts option.AccessRequestOptions, cr *accessrequestv1alpha1.AccessRequest) (crm.Request, error) {
	r := crmRequest(cr)
	c := cr.Spec.Consent
	if c == nil {
		return r, nil
	}
	cat := opts.Consent
	verify := func(purpose string, rec accessrequestv1alpha1.ConsentRecord) (string, error) {
		text, err := consent.Verify(cat, purpose, rec)
		if errors.Is(err, consent.ErrNoCatalog) {
			return "", &consentTextError{"the request records its texts, but the texts are not configured (accessRequest.consent): the CRM copy is held"}
		}
		if err != nil {
			return "", &consentTextError{err.Error() + ": the CRM copy is held"}
		}
		return text, nil
	}
	var err error
	if r.ProcessingConsentText, err = verify(consent.Processing, c.Processing.ConsentRecord); err != nil {
		return r, err
	}
	if c.Newsletter != nil {
		if r.NewsletterConsentText, err = verify(consent.Newsletter, *c.Newsletter); err != nil {
			return r, err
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
