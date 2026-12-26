package accessrequest

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm"
	"github.com/krateo-platformops/identity-lifecycle/internal/consent"
)

// The sequence that erases the contact of a refused person who ticked the newsletter and makes it again with only a name and the address.
//
// The request's status (recreatePhase, recreateOldContactId, recreateNewContactId) is the master of the sequence: it decides which branch a
// resumed cleanup takes, and the request cannot go while it is set. The CRMSubscriber of the old contact carries the same phase as a mute for
// the watcher (it neither looks nor removes while it is set), and ends with the result "recreated" once the new contact has been dealt with.
//
//	Intended   the claim is made (request, then the old object muted with the optimistic lock): nothing is erased yet
//	Erased     the contact is erased
//	Created    the new contact is ours (made by our form) and has its object
//	Taken      a contact exists at the address that is somebody else's: nothing was written to it, no object watches it
//	Subscribed the person is subscribed again
//
// Invariants: (A) a contact that we MADE and subscribed has a live object before it is subscribed; (B) the old object is never ended before
// the new one exists; (C) no erase runs on an id other than recreateOldContactId, and once the contact is erased it is never evaluated as
// "is this ours" again: the phase is cleared in the SAME patch that records the cleanup as done.
const (
	reasonRecreateStuck      plumbingevent.Reason = "CRMContactBeingMadeAgain"
	reasonRecreateFormDenied plumbingevent.Reason = "CRMContactFormRefused"
	reasonRecreateMarketing  plumbingevent.Reason = "CRMContactNotMarketing"
	reasonRecreateNoText     plumbingevent.Reason = "CRMContactNoNewsletterText"
	reasonRecreateNotOurs    plumbingevent.Reason = "CRMContactNotShownToBeMadeByTheForm"
	actionRecreate           plumbingevent.Action = "RecreateCRMContact"

	// recreateAlertAfter: a sequence that stands still this long raises a warning, and again at most this often.
	recreateAlertAfter = time.Hour
	// recreateClockTolerance: how much older than the form's time a contact may be and still count as made by that form. The address was
	// read as empty just before the form was sent, so no contact of that address can be older than that read: this only covers the two
	// clocks (the controller's and the CRM's) not agreeing.
	recreateClockTolerance = 30 * time.Second
)

// A recreateWait is a step that cannot go on yet and is tried again on the back-off: the CRM has not shown what the step needs.
type recreateWait struct{ why string }

func (e *recreateWait) Error() string { return e.why }

// A recreateAbandoned is a sequence that is not needed any more (the decision, the setting or the person's subscription changed before the
// erase): the phase is cleared and the mute taken off, and the next pass cleans up the ordinary way.
type recreateAbandoned struct {
	why string
	// decisionChanged: the request's decision is not the one this pass read, so the ordinary clean-up must not run on it in the same pass.
	decisionChanged bool
}

func (e *recreateAbandoned) Error() string {
	return "the contact is no longer made again (" + e.why + "): the next pass cleans it up the ordinary way"
}

// A recreateNoText is the absence of a verified newsletter text to record the subscription with.
type recreateNoText struct{ why string }

func (e *recreateNoText) Error() string { return e.why }

// newsletterConsentOf is the proof of the newsletter tick of the request (nil when it did not tick or records none).
func newsletterConsentOf(cr *accessrequestv1alpha1.AccessRequest) *accessrequestv1alpha1.ConsentRecord {
	if cr.Spec.Consent == nil || cr.Spec.Consent.Newsletter == nil || !cr.Spec.ConsentNewsletter {
		return nil
	}
	return cr.Spec.Consent.Newsletter.DeepCopy()
}

// A recreation is one run of the sequence for one request.
type recreation struct {
	r      *retention
	cr     *accessrequestv1alpha1.AccessRequest
	rc     crm.Recreater
	keeper crm.SubscriberKeeper
}

func (r *retention) recreate(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest, rc crm.Recreater, keeper crm.SubscriberKeeper) (string, error) {
	s := &recreation{r: r, cr: cr, rc: rc, keeper: keeper}
	res, err := s.run(ctx)
	if err != nil {
		return "", err
	}
	// Accepted people are KEPT: a request approved while the sequence ran (a refused request can still be approved) goes on to the end, so that
	// the person has a contact again, and then the contact is not left under watch (the retention cleanup began, so the reconciler no longer
	// writes the outcome that would make the watcher end it).
	fresh := &accessrequestv1alpha1.AccessRequest{}
	if err := r.c.reader.Get(ctx, client.ObjectKeyFromObject(cr), fresh); err != nil {
		return "", err
	}
	if fresh.UID == cr.UID && settingDecision(fresh) == accessrequestv1alpha1.DecisionApproved {
		if _, err := endWatching(ctx, r.c.kube, r.c.reader, cr.Namespace, rcName(r), cr.Status.CRM.RecreateNewContactID); err != nil {
			return "", err
		}
	}
	return res, nil
}

func rcName(r *retention) string { return r.c.crm.Name() }

func (s *recreation) provider() string { return s.r.c.crm.Name() }
func (s *recreation) ns() string       { return s.cr.Namespace }
func (s *recreation) phase() string {
	if s.cr.Status.CRM == nil {
		return ""
	}
	return s.cr.Status.CRM.RecreatePhase
}
func (s *recreation) oldID() string { return s.cr.Status.CRM.RecreateOldContactID }
func (s *recreation) newID() string {
	if s.cr.Status.CRM == nil {
		return ""
	}
	return s.cr.Status.CRM.RecreateNewContactID
}

func (s *recreation) run(ctx context.Context) (string, error) {
	if s.phase() == "" {
		if err := s.claim(ctx); err != nil {
			return "", err
		}
	}
	if s.phase() == accessrequestv1alpha1.CRMRecreateIntended {
		// Also on a resume: a restart between the request's claim and the object's mute leaves the claim without its mute.
		if err := s.muteOldObject(ctx); err != nil {
			return "", err
		}
		if err := s.erase(ctx); err != nil {
			return "", err
		}
	}
	if s.phase() == accessrequestv1alpha1.CRMRecreateErased {
		if err := s.makeAgain(ctx); err != nil {
			return "", err
		}
	}
	if p := s.phase(); p == accessrequestv1alpha1.CRMRecreateCreated || p == accessrequestv1alpha1.CRMRecreateTaken {
		if err := s.finish(ctx); err != nil {
			return "", err
		}
	}
	switch s.phase() {
	case accessrequestv1alpha1.CRMRecreateSubscribed:
		return crm.ResultRecreated, nil
	case accessrequestv1alpha1.CRMRecreateTaken:
		// The contact at the address is somebody else's: the old one was erased and the person subscribed, but nothing was made again, and
		// the cleanup says so (erased), never "made again".
		return crm.ResultErased, nil
	}
	return "", fmt.Errorf("the sequence is in an unknown phase %q", s.phase())
}

// newsletterText is the text the subscription records, from the first source that has one that verifies: the request's own tick, the old
// contact's object (the tick of an earlier request), the new contact's object. "" when none does (the provider's configured text is the
// last source, and it is the provider's to read).
func (s *recreation) newsletterText(ctx context.Context) (string, error) {
	records := []*accessrequestv1alpha1.ConsentRecord{newsletterConsentOf(s.cr)}
	// The old contact is known by the stored id of the clean-up before the claim has written the sequence's own.
	retained := ""
	if s.cr.Status.CRM != nil {
		retained = s.cr.Status.CRM.RetentionContactID
	}
	for _, id := range []string{s.oldID(), retained, s.newID()} {
		if id == "" {
			continue
		}
		// A read that fails is an error to retry, never "no text from this source": only an object that is not there is that.
		o, err := s.object(ctx, id)
		if err != nil {
			return "", err
		}
		if o != nil {
			records = append(records, o.Spec.Consent)
		}
	}
	for _, rec := range records {
		if rec == nil {
			continue
		}
		if text, err := consent.Verify(s.r.c.opts.Consent, consent.Newsletter, *rec); err == nil && text != "" {
			return text, nil
		}
	}
	return "", nil
}

// request is the request as the CRM is given it, with the newsletter text the subscription records. A *recreateNoText when no source
// has a text.
func (s *recreation) request(ctx context.Context) (crm.Request, error) {
	req := crmRequest(s.cr)
	text, err := s.newsletterText(ctx)
	if err != nil {
		return req, err
	}
	req.NewsletterConsentText = text
	if np, ok := s.r.c.crm.(crm.NewsletterProvider); ok {
		if err := np.CanSetNewsletter(req); err != nil {
			return req, &recreateNoText{err.Error()}
		}
	}
	return req, nil
}

// requestOrWait is request for the steps after the claim: the contact may be erased already, so a missing text is said at once and waited
// for, never given up.
func (s *recreation) requestOrWait(ctx context.Context) (crm.Request, error) {
	req, err := s.request(ctx)
	var noText *recreateNoText
	if errors.As(err, &noText) {
		msg := "the contact is erased and cannot be made again now: " + noText.Error()
		s.warn(s.cr, reasonRecreateNoText, msg)
		return req, &recreateWait{msg}
	}
	return req, err
}

// otherOpenRequest reports whether another request of the same address (case ignored) is not refused: the person has a request under way,
// and nothing is erased for a refusal of an earlier one.
func (s *recreation) otherOpenRequest(ctx context.Context) (bool, error) {
	list := &accessrequestv1alpha1.AccessRequestList{}
	if err := s.r.c.reader.List(ctx, list, client.InNamespace(s.ns())); err != nil {
		return false, err
	}
	for i := range list.Items {
		o := &list.Items[i]
		if o.UID != s.cr.UID && strings.EqualFold(strings.TrimSpace(o.Spec.Email), strings.TrimSpace(s.cr.Spec.Email)) &&
			settingDecision(o) != accessrequestv1alpha1.DecisionRejected {
			return true, nil
		}
	}
	return false, nil
}

// ---- stores -------------------------------------------------------------------------------------------------------------------------

// storePhase stores the phase (and the ids) in the request, then in the old object. The new id never equals the old one: the guard is here,
// not only in the callers.
func (s *recreation) storePhase(ctx context.Context, phase, oldID, newID string) error {
	if newID != "" && newID == oldID {
		return errors.New("the contact made again cannot be the contact that was erased")
	}
	err := s.r.patchStatusAfterCRM(ctx, s.cr, "recreate phase", func(st *accessrequestv1alpha1.AccessRequestStatus) {
		if st.CRM == nil {
			st.CRM = &accessrequestv1alpha1.CRMStatus{}
		}
		st.CRM.Provider = s.provider()
		st.CRM.RecreatePhase = phase
		if oldID != "" {
			st.CRM.RecreateOldContactID = oldID
		}
		if newID != "" {
			st.CRM.RecreateNewContactID = newID
		}
	})
	if err != nil {
		return err
	}
	return s.setObjectPhase(ctx, phase, nil)
}

// setObjectPhase sets the phase on the old object (nil mutate: only the phase and its time), with the optimistic lock.
func (s *recreation) setObjectPhase(ctx context.Context, phase string, mutate func(*accessrequestv1alpha1.CRMSubscriberRecreate)) error {
	o, err := s.object(ctx, s.oldID())
	if err != nil {
		return err
	}
	if o == nil {
		if phase == accessrequestv1alpha1.CRMRecreateCreated || phase == accessrequestv1alpha1.CRMRecreateTaken {
			return nil // the old object is not needed once the new contact is known: finish() ends it when it is there
		}
		// Taken off by hand in the middle: made again, so that the mute and the time of the form have a place.
		if err := watchContactWith(ctx, s.r.c.kube, s.ns(), s.provider(), s.oldID(), accessrequestv1alpha1.CRMSubscriberRemovalErase, s.r.c.now(), newsletterConsentOf(s.cr)); err != nil {
			return err
		}
		if o, err = s.object(ctx, s.oldID()); err != nil || o == nil {
			return &recreateWait{"the object that watches the old contact is not readable yet"}
		}
	}
	base := o.DeepCopy()
	now := metav1.Time{Time: s.r.c.now()}
	if o.Status.Recreate == nil {
		o.Status.Recreate = &accessrequestv1alpha1.CRMSubscriberRecreate{}
	}
	if o.Status.Recreate.Phase != phase {
		o.Status.Recreate.At = &now
	}
	o.Status.Recreate.Phase = phase
	if mutate != nil {
		mutate(o.Status.Recreate)
	}
	return s.r.c.kube.Status().Patch(ctx, o, client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{}))
}

func (s *recreation) object(ctx context.Context, id string) (*accessrequestv1alpha1.CRMSubscriber, error) {
	o := &accessrequestv1alpha1.CRMSubscriber{}
	err := s.r.c.reader.Get(ctx, client.ObjectKey{Namespace: s.ns(), Name: subscriberName(s.provider(), id)}, o)
	if kerrors.IsNotFound(err) {
		return nil, nil
	}
	return o, err
}

// clearRequest clears the sequence in the request.
func (s *recreation) clearRequest(ctx context.Context) error {
	return s.r.patchStatusAfterCRM(ctx, s.cr, "recreate abandoned", func(st *accessrequestv1alpha1.AccessRequestStatus) {
		if st.CRM != nil {
			st.CRM.RecreatePhase, st.CRM.RecreateOldContactID, st.CRM.RecreateNewContactID = "", "", ""
		}
	})
}

// abandon clears the sequence (the mute first, while the request still holds the phase, then the request) and says so: the next pass cleans
// up the ordinary way. In this order a failure between the two leaves the phase Intended with the mute off, which the next pass sets again
// and abandons again; the other way round it would leave a mute that nothing takes off.
func (s *recreation) abandon(ctx context.Context, why string) error {
	old := s.oldID()
	o := &accessrequestv1alpha1.CRMSubscriber{}
	err := s.r.c.reader.Get(ctx, client.ObjectKey{Namespace: s.ns(), Name: subscriberName(s.provider(), old)}, o)
	if err == nil && o.Status.Recreate != nil && o.Status.Result == "" {
		base := o.DeepCopy()
		o.Status.Recreate = nil
		if err := s.r.c.kube.Status().Patch(ctx, o, client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{})); err != nil {
			return err
		}
	} else if err != nil && !kerrors.IsNotFound(err) {
		return err
	}
	if err := s.clearRequest(ctx); err != nil {
		return err
	}
	return &recreateAbandoned{why: why}
}

// ---- step 1: the claim ---------------------------------------------------------------------------------------------------------------

func (s *recreation) claim(ctx context.Context) error {
	id := ""
	if s.cr.Status.CRM != nil {
		id = s.cr.Status.CRM.RetentionContactID
	}
	if id == "" {
		return errors.New("the contact is to be made again but its id was not stored")
	}
	// Before anything is claimed nothing is written: a contact that is more than ours, a person with another request under way and a missing
	// newsletter text all mean no sequence, and the cleanup goes the ordinary way.
	if err := s.rc.RecreateReady(); err != nil {
		return err
	}
	look, err := s.rc.RecreateLook(ctx, id)
	if err != nil {
		return err
	}
	if look != crm.SubscriberSubscribed {
		return &recreateAbandoned{why: "the contact is not ours and subscribed (" + look + ")"}
	}
	if other, err := s.otherOpenRequest(ctx); err != nil {
		return err
	} else if other {
		return &recreateAbandoned{why: "another request of the same person is not refused"}
	}
	// The person can be subscribed again (a verified text is there), so that a contact is never erased that could not be made again.
	if _, err := s.request(ctx); err != nil {
		var noText *recreateNoText
		if errors.As(err, &noText) {
			s.warn(s.cr, reasonRecreateNoText, noText.Error()+": the contact is cleaned up the ordinary way, and kept for the newsletter")
			return &recreateAbandoned{why: "no newsletter text to subscribe the person again with"}
		}
		return err
	}
	// The request first (this is what holds it), then the object: both idempotent, and nothing is erased before both are written.
	return s.r.patchStatusAfterCRM(ctx, s.cr, "recreate claim", func(st *accessrequestv1alpha1.AccessRequestStatus) {
		if st.CRM == nil {
			st.CRM = &accessrequestv1alpha1.CRMStatus{}
		}
		st.CRM.Provider = s.provider()
		st.CRM.RecreatePhase, st.CRM.RecreateOldContactID = accessrequestv1alpha1.CRMRecreateIntended, id
	})
}

// muteOldObject makes the object of the old contact exist and mutes it (idempotent). It is written with the optimistic lock, and the
// watcher's announcement (intentAt) is too: exactly one of the two wins and never both. When the watcher's announcement came first, the
// person unsubscribed: nothing is erased and the cleanup goes on the ordinary way.
func (s *recreation) muteOldObject(ctx context.Context) error {
	id := s.oldID()
	if err := watchContactWith(ctx, s.r.c.kube, s.ns(), s.provider(), id, accessrequestv1alpha1.CRMSubscriberRemovalErase, s.r.c.now(), newsletterConsentOf(s.cr)); err != nil {
		return err
	}
	o, err := s.object(ctx, id)
	if err != nil {
		return err
	}
	if o == nil {
		return &recreateWait{"the object that watches the contact is not readable yet"}
	}
	if o.Status.IntentAt != nil || o.Status.Result != "" {
		if err := s.clearRequest(ctx); err != nil {
			return err
		}
		return &recreateAbandoned{why: "the watcher has begun to remove the contact"}
	}
	return s.setObjectPhase(ctx, accessrequestv1alpha1.CRMRecreateIntended, nil)
}

// ---- steps 2 and 3: before the erase, the erase ---------------------------------------------------------------------------------------

func (s *recreation) erase(ctx context.Context) error {
	// A setting that changed: the sequence is not needed.
	if s.keeper.RemovalFor(crm.DecisionRejected) != accessrequestv1alpha1.CRMSubscriberRemovalErase || s.rc.RecreateReady() != nil {
		return s.abandon(ctx, "the setting no longer erases the contacts, or no newsletter type is configured")
	}
	old := s.oldID()
	// The contact FIRST, then the subscription: after an erase whose answer was lost the address reads "no entry", which must never be read
	// as "unsubscribed".
	ct, err := s.rc.ContactByID(ctx, old)
	if err != nil {
		return err
	}
	if ct == nil {
		return s.storePhase(ctx, accessrequestv1alpha1.CRMRecreateErased, old, "") // gone: our own erase, the watcher is muted
	}
	if ct.Archived {
		return s.abandon(ctx, "the contact is in the recycle bin")
	}
	look, err := s.rc.RecreateLook(ctx, old)
	if err != nil {
		return err // unclear: also "no entry" while the contact is still there (our erase on its way, visible after some seconds): wait
	}
	switch look {
	case crm.SubscriberSubscribed:
	case crm.SubscriberGone:
		return s.storePhase(ctx, accessrequestv1alpha1.CRMRecreateErased, old, "")
	case crm.SubscriberUnsubscribed:
		return s.abandon(ctx, "the person unsubscribed")
	default: // more than ours
		return s.abandon(ctx, "the contact is more than ours")
	}
	// The two questions about Kubernetes are asked last, right before the erase, so that nothing but one read lies between them and it.
	if err := s.stillWanted(ctx); err != nil {
		return err
	}
	if err := s.rc.EraseContact(ctx, old); err != nil {
		return err
	}
	return s.storePhase(ctx, accessrequestv1alpha1.CRMRecreateErased, old, "")
}

// stillWanted: the request is still refused (a refused request can still be approved) and the person has no other request that is not refused.
func (s *recreation) stillWanted(ctx context.Context) error {
	fresh := &accessrequestv1alpha1.AccessRequest{}
	if err := s.r.c.reader.Get(ctx, client.ObjectKeyFromObject(s.cr), fresh); err != nil {
		return err
	}
	if fresh.UID != s.cr.UID || settingDecision(fresh) != accessrequestv1alpha1.DecisionRejected {
		err := s.abandon(ctx, "the request is no longer refused")
		var ab *recreateAbandoned
		if errors.As(err, &ab) {
			ab.decisionChanged = true
		}
		return err
	}
	if other, err := s.otherOpenRequest(ctx); err != nil {
		return err
	} else if other {
		return s.abandon(ctx, "another request of the same person is not refused")
	}
	return nil
}

// ---- steps 4 and 5: make it again ---------------------------------------------------------------------------------------------------

func (s *recreation) formSentAt(ctx context.Context) (*time.Time, error) {
	o, err := s.object(ctx, s.oldID())
	if err != nil || o == nil || o.Status.Recreate == nil || o.Status.Recreate.FormSentAt == nil {
		return nil, err
	}
	t := o.Status.Recreate.FormSentAt.Time
	return &t, nil
}

func (s *recreation) makeAgain(ctx context.Context) error {
	if err := s.rc.RecreateReady(); err != nil {
		msg := "the contact is erased and cannot be made again now: " + err.Error()
		s.warn(s.cr, reasonRecreateStuck, msg)
		return &recreateWait{msg}
	}
	req, err := s.requestOrWait(ctx)
	if err != nil {
		return err
	}
	old := s.oldID()
	sentAt, err := s.formSentAt(ctx)
	if err != nil {
		return err
	}
	cand, err := s.rc.ContactByAddress(ctx, req)
	if err != nil {
		return err
	}
	if cand == nil {
		if sentAt == nil {
			now := s.r.c.now()
			// Stored BEFORE the form is sent: it tells a contact our form made (whose answer was lost) from somebody else's.
			if err := s.setObjectPhase(ctx, accessrequestv1alpha1.CRMRecreateErased, func(rc *accessrequestv1alpha1.CRMSubscriberRecreate) {
				t := metav1.Time{Time: now}
				rc.FormSentAt = &t
			}); err != nil {
				return err
			}
		}
		if err := s.rc.MakeAgain(ctx, req); err != nil {
			var denied *crm.FormRefusedError
			if errors.As(err, &denied) {
				// A clear refusal made no contact: the time is taken back, so that a contact somebody adds by hand later is nobody's form's.
				// (A lost answer keeps it: the form may have been taken.)
				if cerr := s.setObjectPhase(ctx, accessrequestv1alpha1.CRMRecreateErased, func(rc *accessrequestv1alpha1.CRMSubscriberRecreate) { rc.FormSentAt = nil }); cerr != nil {
					return cerr
				}
				s.warn(s.cr, reasonRecreateFormDenied, denied.Error()+": the person is missing from the CRM until somebody acts")
			}
			return err
		}
		if cand, err = s.rc.ContactByAddress(ctx, req); err != nil {
			return err
		}
		if cand == nil {
			return &recreateWait{"the contact made again is not visible yet"}
		}
		if sentAt, err = s.formSentAt(ctx); err != nil {
			return err
		}
	}
	if cand.ID == old {
		return &recreateWait{"the erased contact still answers at the address"} // visible for some seconds after the erase
	}
	phase := accessrequestv1alpha1.CRMRecreateTaken
	var why string
	switch {
	case sentAt == nil:
		why = "no time of the form is stored"
	case cand.CreatedAt.IsZero():
		why = "the creation time of the contact cannot be read"
	case cand.CreatedAt.Before(sentAt.Add(-recreateClockTolerance)):
		why = fmt.Sprintf("the contact is %d seconds older than the form", int(sentAt.Sub(cand.CreatedAt).Seconds()))
	default:
		phase = accessrequestv1alpha1.CRMRecreateCreated // made at or after the time our form was about to be sent: ours
	}
	if phase == accessrequestv1alpha1.CRMRecreateTaken {
		s.warn(s.cr, reasonRecreateNotOurs, "the contact at the address is not shown to have been made by the form ("+why+"): it is not watched and nothing was written to it")
	}
	return s.storePhase(ctx, phase, old, cand.ID)
}

// ---- the objects, step 6 and the marketing status -----------------------------------------------------------------------------------------

func (s *recreation) finish(ctx context.Context) error {
	newID := s.cr.Status.CRM.RecreateNewContactID
	old := s.oldID()
	if newID == "" || newID == old {
		return errors.New("the contact made again has no usable id")
	}
	oldObj, err := s.object(ctx, old)
	if err != nil {
		return err
	}
	if s.phase() == accessrequestv1alpha1.CRMRecreateCreated {
		// Invariant A: the object of a contact we made exists before the person is subscribed. The consent is the later tick's when this
		// request ticked, else the old object's.
		consent := newsletterConsentOf(s.cr)
		if consent == nil && oldObj != nil {
			consent = oldObj.Spec.Consent.DeepCopy()
		}
		if err := watchContactWith(ctx, s.r.c.kube, s.ns(), s.provider(), newID, accessrequestv1alpha1.CRMSubscriberRemovalErase, s.r.c.now(), consent); err != nil {
			return err
		}
	}
	req, err := s.requestOrWait(ctx)
	if err != nil {
		return err
	}
	// Only a clear NO_ENTRY subscribes: never an unsubscribed address, never a subscribed one.
	if _, err := s.rc.Subscribe(ctx, req); err != nil {
		return err
	}
	// Invariant B: the old object ends after the new one exists AND after the person is subscribed (its tick may be the only text; a contact
	// that is somebody else's gets no object).
	if oldObj != nil && oldObj.Status.Result == "" {
		base := oldObj.DeepCopy()
		at := metav1.Time{Time: s.r.c.now()}
		oldObj.Status.Result, oldObj.Status.DoneAt = accessrequestv1alpha1.CRMSubscriberRecreated, &at
		if err := s.r.c.kube.Status().Patch(ctx, oldObj, client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{})); err != nil {
			return err
		}
	}
	if s.phase() == accessrequestv1alpha1.CRMRecreateCreated {
		// A contact that is somebody else's keeps the phase Taken to the end (every step here is repeatable), which is how the result says
		// "erased" and not "made again".
		if err := s.r.patchStatusAfterCRM(ctx, s.cr, "recreate phase", func(st *accessrequestv1alpha1.AccessRequestStatus) {
			if st.CRM != nil {
				st.CRM.RecreatePhase = accessrequestv1alpha1.CRMRecreateSubscribed
			}
		}); err != nil {
			return err
		}
	}
	s.marketing(ctx, newID)
	return nil
}

// marketing reads whether the new contact is a marketing contact and says so when it is not (or not known): it never stops anything.
func (s *recreation) marketing(ctx context.Context, newID string) {
	m := s.rc.Marketing(ctx, newID)
	if o, err := s.object(ctx, newID); err == nil && o != nil {
		base := o.DeepCopy()
		if o.Status.Recreate == nil {
			o.Status.Recreate = &accessrequestv1alpha1.CRMSubscriberRecreate{}
		}
		o.Status.Recreate.Marketing = m
		_ = s.r.c.kube.Status().Patch(ctx, o, client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{}))
	}
	if m != "true" {
		s.warn(s.cr, reasonRecreateMarketing, "the contact made again is not known as a marketing contact in the CRM (marketing="+m+"): the person is subscribed but may not get marketing mail")
	}
}

func (s *recreation) warn(obj client.Object, reason plumbingevent.Reason, msg string) {
	s.r.c.rec.Event(obj, plumbingevent.Warning(reason, actionRecreate, errors.New(msg)))
}
