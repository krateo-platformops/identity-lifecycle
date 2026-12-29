package accessrequest

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/krateo-platformops/audit"
	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm"
)

// Newsletter subscribers kept after a refusal.
//
// A person who ticked the newsletter and whose request was refused stays a subscriber: the CRM keeps the contact, and the retention
// cleanup of the request empties its own standard fields where nobody changed them since (crm.ResultKeptSubscriber). The request is then
// deleted, and with it the only link to the contact. So the cleanup writes one small CRMSubscriber object first: the provider's contact id and
// the removal to apply, no name and no address. Once a day this watcher reads the contact by that id and, when the person has unsubscribed,
// removes it as the setting for the request's decision says. Never on an unclear answer, and never a contact that became more than ours (an
// approved request, a lifecycle stage beyond lead, a deal): the watching then ends for good.
//
// It runs as part of retention, on the elected leader only, and does nothing when retention is off or the provider keeps no subscribers.

const (
	// DefaultSubscriberLookEvery and MinSubscriberLookEvery bound how often one contact is read (accessRequest.crm.subscribers.lookEvery).
	DefaultSubscriberLookEvery = 24 * time.Hour
	MinSubscriberLookEvery     = time.Hour

	// subscriberTick is how often the watcher wakes up; subscriberLooksPerTick is the most contacts it reads on one wake-up. Two calls a
	// look and one wake-up a minute make at most 60 calls a minute whatever the number of subscribers: far below the CRM's per-second
	// limits, and enough for 43,000 subscribers at the default of one look a day. More subscribers than that are read later, not
	// faster; the unclear-answer and removal paths never go around this limit.
	subscriberTick         = time.Minute
	subscriberLooksPerTick = 30

	// subscriberUnclearWarn: after this long without a clear answer the watcher says so at every look (a person decides); it never removes.
	subscriberUnclearWarn = 30 * 24 * time.Hour

	bodySubscriberStarted   = "crm subscriber removal after the unsubscribe started"
	bodySubscriberFailed    = "crm subscriber removal after the unsubscribe failed"
	bodySubscriberArchive   = "crm subscriber contact archived after the unsubscribe"
	bodySubscriberErased    = "crm subscriber contact erased permanently after the unsubscribe"
	bodySubscriberGone      = "crm subscriber watching ended: the contact is not there any more, nothing to remove"
	bodySubscriberAdopted   = "crm subscriber watching ended: the contact is no longer only ours, nothing was removed"
	bodyConsentWithdrawn    = "newsletter consent withdrawn"
	bodySubscriberRecreated = "crm subscriber watching ended: the contact was erased by the request's cleanup and the address has a contact again, nothing was removed here"
)

// subscriberName is the name of the object that watches a contact: derived from the provider and the contact id, so that the same
// contact is one object whichever request kept it. The address is not part of it.
func subscriberName(provider, id string) string {
	sum := sha256.Sum256([]byte(provider + "/" + id))
	return "sub-" + hex.EncodeToString(sum[:20])
}

// watchContact writes the object that watches the contact (done when it exists already).
func watchContact(ctx context.Context, kube client.Client, ns, provider, id, removal string, now time.Time) error {
	return watchContactWith(ctx, kube, ns, provider, id, removal, now, nil)
}

// watchContactWith is watchContact with the proof of the newsletter tick that made the person a subscriber (nil: none to keep).
func watchContactWith(ctx context.Context, kube client.Client, ns, provider, id, removal string, now time.Time, consent *accessrequestv1alpha1.ConsentRecord) error {
	obj := &accessrequestv1alpha1.CRMSubscriber{
		ObjectMeta: metav1.ObjectMeta{Name: subscriberName(provider, id), Namespace: ns},
		Spec: accessrequestv1alpha1.CRMSubscriberSpec{
			Provider: provider, ContactID: id, Removal: removal, KeptAt: metav1.Time{Time: now}, Consent: consent,
		},
	}
	if err := kube.Create(ctx, obj); err != nil && !kerrors.IsAlreadyExists(err) {
		return err
	}
	return nil
}

// isWatchedContact reports whether an object watches the contact and has not ended.
func isWatchedContact(ctx context.Context, reader client.Reader, ns, provider, id string) bool {
	obj := &accessrequestv1alpha1.CRMSubscriber{}
	if err := reader.Get(ctx, client.ObjectKey{Namespace: ns, Name: subscriberName(provider, id)}, obj); err != nil {
		return false
	}
	return obj.Status.Result == ""
}

// endWatching deletes the object that watches the contact, when there is one, and says whether there was.
func endWatching(ctx context.Context, kube client.Client, reader client.Reader, ns, provider, id string) (bool, error) {
	obj := &accessrequestv1alpha1.CRMSubscriber{}
	if err := reader.Get(ctx, client.ObjectKey{Namespace: ns, Name: subscriberName(provider, id)}, obj); err != nil {
		if kerrors.IsNotFound(err) {
			return false, nil
		}
		return false, err
	}
	if err := kube.Delete(ctx, obj); err != nil && !kerrors.IsNotFound(err) {
		return true, err
	}
	return true, nil
}

// endWatchingOfRequest ends the watching of the contact of an APPROVED request: an approved person is kept, so a contact that an earlier,
// refused request left under watch is no longer ours to remove. The contact's id is read by the request's address, and only when some
// object exists at all (no read of the CRM otherwise). A failure is returned: the look (the access property the outcome wrote) is the
// second net, the request's cleanup the third.
func endWatchingOfRequest(ctx context.Context, kube client.Client, reader client.Reader, keeper crm.SubscriberKeeper, provider, ns string, r crm.Request) (bool, error) {
	list := &accessrequestv1alpha1.CRMSubscriberList{}
	if err := reader.List(ctx, list, client.InNamespace(ns)); err != nil {
		return false, err
	}
	if len(list.Items) == 0 {
		return false, nil
	}
	id, err := keeper.ContactID(ctx, r)
	if err != nil || id == "" {
		return false, err
	}
	return endWatching(ctx, kube, reader, ns, provider, id)
}

// subscriberWatch is the watcher: a runnable of the retention.
type subscriberWatch struct {
	r      *retention
	keeper crm.SubscriberKeeper
	every  time.Duration
}

// newSubscriberWatch returns the watcher, or nil when retention is off or the provider keeps no subscribers.
func newSubscriberWatch(r *retention, every time.Duration) *subscriberWatch {
	if r == nil || r.c == nil || r.c.crm == nil {
		return nil
	}
	k, ok := r.c.crm.(crm.SubscriberKeeper)
	if !ok {
		return nil
	}
	if every < MinSubscriberLookEvery {
		every = DefaultSubscriberLookEvery
	}
	return &subscriberWatch{r: r, keeper: k, every: every}
}

// Start passes now and then every subscriberTick, until ctx is done.
func (w *subscriberWatch) Start(ctx context.Context) error {
	t := time.NewTicker(subscriberTick)
	defer t.Stop()
	for {
		if err := w.pass(ctx); err != nil {
			w.r.log.Info("The newsletter subscribers' pass did not complete; retried next tick", "error", err.Error())
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// dueAt is when the object is looked at next.
func (w *subscriberWatch) dueAt(o *accessrequestv1alpha1.CRMSubscriber) time.Time {
	if o.Status.NextLookAt != nil {
		return o.Status.NextLookAt.Time
	}
	return o.Spec.KeptAt.Add(w.every)
}

// pass finishes the objects whose watching ended (their record is accepted, then they are deleted) and looks at the due ones, at most
// subscriberLooksPerTick of them, the longest overdue first.
func (w *subscriberWatch) pass(ctx context.Context) error {
	list := &accessrequestv1alpha1.CRMSubscriberList{}
	if err := w.r.c.reader.List(ctx, list, client.InNamespace(w.r.c.opts.Namespace)); err != nil {
		return err
	}
	now := w.r.c.now()
	var due []*accessrequestv1alpha1.CRMSubscriber
	for i := range list.Items {
		o := &list.Items[i]
		switch {
		case !o.DeletionTimestamp.IsZero() || o.Spec.Provider != w.r.c.crm.Name():
		case o.Status.Result != "":
			w.finish(ctx, o, now)
		case o.Status.Recreate != nil && o.Status.Recreate.Phase != "":
			// A request's cleanup is erasing this contact and making it again: it owns the contact, the watcher neither looks nor removes.
			w.muted(ctx, o, now)
		case !now.Before(w.dueAt(o)):
			due = append(due, o)
		}
	}
	sort.Slice(due, func(i, j int) bool { return w.dueAt(due[i]).Before(w.dueAt(due[j])) })
	if len(due) > subscriberLooksPerTick {
		due = due[:subscriberLooksPerTick]
	}
	for _, o := range due {
		if ctx.Err() != nil {
			return nil
		}
		w.look(ctx, o, now)
	}
	return nil
}

func (w *subscriberWatch) patch(ctx context.Context, o *accessrequestv1alpha1.CRMSubscriber, mutate func(*accessrequestv1alpha1.CRMSubscriberStatus)) error {
	base := o.DeepCopy()
	mutate(&o.Status)
	// With the optimistic lock: the mute that the sequence of erase-and-make-again writes and the removal's announcement (intentAt) written
	// here must not cross (each reads the object, each writes): a conflict does nothing, the next tick reads again.
	return w.r.c.kube.Status().Patch(ctx, o, client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{}))
}

// errNotAnnounced: the object is not the one the removal was confirmed for any more, or a request's sequence owns the contact now.
var errNotAnnounced = errors.New("the subscriber was made again, ended, or is claimed by a request's cleanup")

// announced notes that the trail confirmed the intent of the removal. Another writer in between only means "read again", or the next tick
// would ask for the same record once more; but a mute that came first wins (see patch): then nothing is noted and nothing is removed.
func (w *subscriberWatch) announced(ctx context.Context, o *accessrequestv1alpha1.CRMSubscriber, reqID string, at metav1.Time) error {
	uid := o.UID
	return retry.OnError(storeBackoff, kerrors.IsConflict, func() error {
		fresh := &accessrequestv1alpha1.CRMSubscriber{}
		if err := w.r.c.reader.Get(ctx, client.ObjectKeyFromObject(o), fresh); err != nil {
			return err
		}
		muted := fresh.Status.Recreate != nil && fresh.Status.Recreate.Phase != ""
		if fresh.UID != uid || !fresh.DeletionTimestamp.IsZero() || fresh.Status.RequestID != reqID || fresh.Status.Result != "" || muted {
			return errNotAnnounced
		}
		if err := w.patch(ctx, fresh, func(s *accessrequestv1alpha1.CRMSubscriberStatus) { s.IntentAt = &at }); err != nil {
			return err
		}
		fresh.DeepCopyInto(o)
		return nil
	})
}

// look is one look at one contact.
func (w *subscriberWatch) look(ctx context.Context, o *accessrequestv1alpha1.CRMSubscriber, now time.Time) {
	if o.Status.IntentAt != nil {
		w.remove(ctx, o, now) // a removal was announced: carry it on
		return
	}
	cctx, cancel := context.WithTimeout(ctx, w.r.c.crm.WriteTimeout())
	defer cancel()
	res, err := w.keeper.Look(cctx, o.Spec.ContactID, o.Spec.Removal)
	if err != nil {
		w.unclear(ctx, o, now, err)
		return
	}
	switch res {
	case crm.SubscriberSubscribed, crm.SubscriberBusy:
		w.later(ctx, o, now)
	case crm.SubscriberGone, crm.SubscriberAdopted:
		w.end(ctx, o, now, res)
	case crm.SubscriberUnsubscribed:
		w.remove(ctx, o, now)
	default:
		w.unclear(ctx, o, now, fmt.Errorf("unknown answer %q", res))
	}
}

// later records a clear look and schedules the next one a day on.
func (w *subscriberWatch) later(ctx context.Context, o *accessrequestv1alpha1.CRMSubscriber, now time.Time) {
	at, next := metav1.Time{Time: now}, metav1.Time{Time: now.Add(w.every)}
	if err := w.patch(ctx, o, func(s *accessrequestv1alpha1.CRMSubscriberStatus) {
		s.LastLookAt, s.NextLookAt, s.Failures, s.UnclearSince = &at, &next, 0, nil
	}); err != nil {
		w.r.log.Info("Storing a look at a newsletter subscriber failed; looked at again next tick", "error", err.Error())
	}
}

// unclear records a look that gave no clear answer: nothing is removed, the next look is on the back-off.
func (w *subscriberWatch) unclear(ctx context.Context, o *accessrequestv1alpha1.CRMSubscriber, now time.Time, cause error) {
	at := metav1.Time{Time: now}
	var next metav1.Time
	if err := w.patch(ctx, o, func(s *accessrequestv1alpha1.CRMSubscriberStatus) {
		s.Failures++
		if s.UnclearSince == nil {
			s.UnclearSince = &at
		}
		d := backoff(s.Failures)
		if d > w.every {
			d = w.every
		}
		next = metav1.Time{Time: now.Add(d)}
		s.LastLookAt, s.NextLookAt = &at, &next
	}); err != nil {
		w.r.log.Info("Storing a look at a newsletter subscriber failed; looked at again next tick", "error", err.Error())
		return
	}
	kind := "no clear answer"
	var mre *crm.MissingRightError
	if errors.As(cause, &mre) {
		kind = "the token lacks the right " + mre.Right
	}
	if o.Status.UnclearSince != nil && now.Sub(o.Status.UnclearSince.Time) > subscriberUnclearWarn {
		w.r.log.Info("A newsletter subscriber has had no clear answer for more than 30 days; it is left untouched and a person decides", "subscriber", o.Name, "why", kind)
		return
	}
	w.r.log.Info("A look at a newsletter subscriber gave no clear answer; nothing is removed, looked at again on the back-off", "subscriber", o.Name, "why", kind)
}

// event is the audit record of the object: the controller acts, the object is named by its uid only (never its name, a hash of the
// contact id), and no name, address or value is in it.
func (w *subscriberWatch) event(ctx context.Context, o *accessrequestv1alpha1.CRMSubscriber, message, verb, method string) audit.Event {
	gvk := accessrequestv1alpha1.CRMSubscriberGroupVersionKind
	ev := audit.Event{
		Namespace: o.Namespace,
		Group:     gvk.Group, Version: gvk.Version, Resource: accessrequestv1alpha1.CRMSubscriberResource, Kind: gvk.Kind,
		ObjectUID: string(o.UID), ObjectGeneration: o.Generation, ObjectResourceVersion: o.ResourceVersion,
		Cause: audit.CauseRef{
			Group: gvk.Group, Version: gvk.Version, Resource: accessrequestv1alpha1.CRMSubscriberResource,
			Namespace: o.Namespace, Name: string(o.UID), UID: string(o.UID), Generation: o.Generation,
		},
		Outcome: audit.OutcomeSuccess,
		Action:  auditActionCRMCleanup,
		Message: message, Verb: verb, HTTPMethod: method,
		CRMProvider: o.Spec.Provider, ServerAddress: w.keeper.SubscriberAddress(),
	}
	return w.r.withPreview(ctx, ev)
}

// resultEvent is the record of a result.
func (w *subscriberWatch) resultEvent(ctx context.Context, o *accessrequestv1alpha1.CRMSubscriber) audit.Event {
	switch o.Status.Result {
	case accessrequestv1alpha1.CRMSubscriberArchived:
		return w.event(ctx, o, bodySubscriberArchive, "delete", "DELETE")
	case accessrequestv1alpha1.CRMSubscriberErased:
		return w.event(ctx, o, bodySubscriberErased, "delete", "POST") // the permanent delete is a POST
	case accessrequestv1alpha1.CRMSubscriberAdopted:
		return w.event(ctx, o, bodySubscriberAdopted, "get", "GET")
	case accessrequestv1alpha1.CRMSubscriberRecreated:
		return w.event(ctx, o, bodySubscriberRecreated, "get", "GET")
	}
	return w.event(ctx, o, bodySubscriberGone, "get", "GET")
}

// end ends the watching with a result that needed no change in the CRM.
func (w *subscriberWatch) end(ctx context.Context, o *accessrequestv1alpha1.CRMSubscriber, now time.Time, result string) {
	at := metav1.Time{Time: now}
	if err := w.patch(ctx, o, func(s *accessrequestv1alpha1.CRMSubscriberStatus) {
		s.Result, s.DoneAt = result, &at
	}); err != nil {
		w.r.log.Info("Storing the end of a newsletter subscriber's watching failed; tried again next tick", "error", err.Error())
		return
	}
	w.finish(ctx, o, now)
}

// remove announces the removal (the audit sink must accept the intent before the CRM is called), removes the contact, stores the result.
func (w *subscriberWatch) remove(ctx context.Context, o *accessrequestv1alpha1.CRMSubscriber, now time.Time) {
	if o.Status.RequestID == "" {
		id := audit.NewRequestID()
		if err := w.patch(ctx, o, func(s *accessrequestv1alpha1.CRMSubscriberStatus) { s.RequestID = id }); err != nil {
			w.r.log.Info("Storing the request id of a newsletter subscriber's removal failed; tried again next tick", "error", err.Error())
			return
		}
	}
	reqID := o.Status.RequestID
	if o.Status.IntentAt == nil {
		if !w.r.sink.Confirm(ctx, intentOf(w.event(ctx, o, bodySubscriberStarted, "delete", "DELETE"), reqID)) {
			w.r.log.Info("The audit record of a newsletter subscriber's removal is not confirmed: nothing is removed, tried again on the back-off")
			w.notDone(ctx, o, now, false)
			return
		}
		at := metav1.Time{Time: w.r.c.now()} // when it was accepted
		if err := w.announced(ctx, o, reqID, at); err != nil {
			w.r.log.Info("The audit intent of a newsletter subscriber's removal was confirmed but cannot be persisted; tried again next tick", "error", err.Error())
			return
		}
	}
	cctx, cancel := context.WithTimeout(ctx, w.r.c.crm.WriteTimeout())
	defer cancel()
	res, err := w.keeper.Remove(cctx, o.Spec.ContactID, o.Spec.Removal)
	if err != nil {
		w.r.sink.Record(ctx, resultOf(w.event(ctx, o, bodySubscriberFailed, "delete", "DELETE"), reqID, audit.OutcomeFailure))
		w.notDone(ctx, o, now, true)
		w.r.log.Info("The removal of a newsletter subscriber's contact failed; retried on the back-off", "subscriber", o.Name, "error", err.Error())
		return
	}
	switch res {
	case crm.ResultArchived:
		res = accessrequestv1alpha1.CRMSubscriberArchived
	case crm.ResultErased:
		res = accessrequestv1alpha1.CRMSubscriberErased
	case crm.SubscriberGone, crm.SubscriberAdopted:
	case crm.SubscriberBusy:
		w.later(ctx, o, now) // a request of the person is being handled: the announced removal waits, the intent stays
		return
	default:
		w.notDone(ctx, o, now, true)
		return
	}
	w.end(ctx, o, now, res)
}

// notDone schedules the next try on the back-off; with resetIntent the next try announces the removal again (a new intent, its own id).
func (w *subscriberWatch) notDone(ctx context.Context, o *accessrequestv1alpha1.CRMSubscriber, now time.Time, resetIntent bool) {
	at := metav1.Time{Time: now}
	if err := w.patch(ctx, o, func(s *accessrequestv1alpha1.CRMSubscriberStatus) {
		s.Failures++
		d := backoff(s.Failures)
		if d > w.every {
			d = w.every
		}
		next := metav1.Time{Time: now.Add(d)}
		s.LastLookAt, s.NextLookAt = &at, &next
		if resetIntent {
			s.RequestID, s.IntentAt = "", nil
		}
	}); err != nil {
		w.r.log.Info("Storing a failed attempt at a newsletter subscriber failed; tried again next tick", "error", err.Error())
	}
}

// finish records the result in the audit trail and, once the sink accepted it, deletes the object: its work is done and nothing about the
// person is kept.
func (w *subscriberWatch) finish(ctx context.Context, o *accessrequestv1alpha1.CRMSubscriber, _ time.Time) {
	reqID := o.Status.RequestID
	if reqID == "" {
		reqID = audit.NewRequestID() // an ending that needed no change in the CRM: the result stands without an intent
	}
	if !w.r.sink.Confirm(ctx, resultOf(w.resultEvent(ctx, o), reqID, audit.OutcomeSuccess)) {
		w.r.log.Info("The audit record of a newsletter subscriber's result is not confirmed; the object stays and it is tried again", "subscriber", o.Name)
		return
	}
	if !w.withdraw(ctx, o, reqID) {
		return
	}
	if err := w.r.c.kube.Delete(ctx, o); err != nil && !kerrors.IsNotFound(err) {
		w.r.log.Info("Deleting a finished newsletter subscriber failed; tried again next tick", "error", err.Error())
		return
	}
	w.r.log.Info("A newsletter subscriber's watching ended", "subscriber", o.Name, "result", o.Status.Result)
}

// muted looks after an object whose contact a request's cleanup is erasing and making again. Within the first hour nothing is done. After
// it the watcher checks that a request still holds the sequence (the request's status names this contact as the one erased): when none does
// (its finalizer was removed by hand), a mute that nothing will lift would last for ever and a subscribed person would never be watched again.
// No name and no address is read or written: the object is matched to the request by the contact id only.
func (w *subscriberWatch) muted(ctx context.Context, o *accessrequestv1alpha1.CRMSubscriber, now time.Time) {
	rec := o.Status.Recreate
	if rec.At == nil || now.Sub(rec.At.Time) < recreateAlertAfter {
		return
	}
	held, err := w.heldByRequest(ctx, o)
	if err != nil {
		w.r.log.Info("Looking for the request that holds a muted newsletter subscriber failed; tried again next tick", "error", err.Error())
		return
	}
	if held {
		if rec.Phase == accessrequestv1alpha1.CRMRecreateErased {
			w.alert(ctx, o, now, "the contact of a refused person who ticked the newsletter was erased and is not yet made again: the person is missing from the CRM and the sequence is retried")
		}
		return
	}
	switch rec.Phase {
	case accessrequestv1alpha1.CRMRecreateIntended:
		// Nothing was erased and no request holds the claim: the mute comes off and the normal watching goes on.
		if err := w.patch(ctx, o, func(s *accessrequestv1alpha1.CRMSubscriberStatus) { s.Recreate = nil }); err != nil {
			w.r.log.Info("Taking the mute off a newsletter subscriber failed; tried again next tick", "error", err.Error())
		}
	case accessrequestv1alpha1.CRMRecreateErased:
		w.alert(ctx, o, now, "the contact was erased and no request holds the sequence any more: the person is missing from the CRM and nothing here can make the contact again")
	default:
		w.end(ctx, o, now, accessrequestv1alpha1.CRMSubscriberRecreated)
	}
}

// heldByRequest reports whether a request's status names this contact as the one being erased and made again.
func (w *subscriberWatch) heldByRequest(ctx context.Context, o *accessrequestv1alpha1.CRMSubscriber) (bool, error) {
	list := &accessrequestv1alpha1.AccessRequestList{}
	if err := w.r.c.reader.List(ctx, list, client.InNamespace(o.Namespace)); err != nil {
		return false, err
	}
	for i := range list.Items {
		st := list.Items[i].Status.CRM
		if st != nil && st.RecreatePhase != "" && st.RecreateOldContactID == o.Spec.ContactID && (st.Provider == "" || st.Provider == o.Spec.Provider) {
			return true, nil
		}
	}
	return false, nil
}

// alert says it as a Warning event on the object, at most once an hour.
func (w *subscriberWatch) alert(ctx context.Context, o *accessrequestv1alpha1.CRMSubscriber, now time.Time, msg string) {
	if o.Status.Recreate.AlertedAt != nil && now.Sub(o.Status.Recreate.AlertedAt.Time) < recreateAlertAfter {
		return
	}
	at := metav1.Time{Time: now}
	if err := w.patch(ctx, o, func(s *accessrequestv1alpha1.CRMSubscriberStatus) { s.Recreate.AlertedAt = &at }); err != nil {
		w.r.log.Info("Storing the time of a warning about a newsletter subscriber failed; tried again next tick", "error", err.Error())
		return
	}
	w.r.c.rec.Event(o, plumbingevent.Warning(reasonRecreateStuck, actionRecreate, errors.New(msg)))
}

// withdraw records that the newsletter consent was withdrawn, when the unsubscribe was acted on (the contact was archived or erased). It is
// written in the same step as the result, with the same request id (the object's own, stored before the contact was removed): a repeat after
// a crash between this record and the deletion of the object carries the same action and request id. A false return keeps the object, so the
// step is tried again. The three keys are the consent's own, from the object's spec; an object without them writes no record (the log line
// holds no person's data).
func (w *subscriberWatch) withdraw(ctx context.Context, o *accessrequestv1alpha1.CRMSubscriber, reqID string) bool {
	if o.Status.Result != accessrequestv1alpha1.CRMSubscriberArchived && o.Status.Result != accessrequestv1alpha1.CRMSubscriberErased {
		return true
	}
	version, at, ok := consentKeysOf(o.Spec.Consent)
	if !ok {
		w.r.log.Info("A newsletter subscriber has no recorded consent text version or time; no consent withdrawal is written", "subscriber", o.Name)
		return true
	}
	ev := resultOf(w.event(ctx, o, bodyConsentWithdrawn, "delete", "DELETE"), reqID, audit.OutcomeSuccess)
	ev.Action = audit.ActionConsentWithdraw
	ev.CRMProvider, ev.ServerAddress = "", "" // nothing is written to the CRM by this record
	ev.ConsentKind, ev.ConsentTextVersion, ev.ConsentGivenAt = audit.ConsentKindNewsletter, version, at
	if !w.r.sink.Confirm(ctx, ev) {
		w.r.log.Info("The audit record of a newsletter consent's withdrawal is not confirmed; the object stays and it is tried again", "subscriber", o.Name)
		return false
	}
	return true
}
