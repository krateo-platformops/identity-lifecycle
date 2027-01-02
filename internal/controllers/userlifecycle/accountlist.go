package userlifecycle

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/krateo-platformops/provider-runtime/pkg/logging"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/manager"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/accountlist"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/option"
)

// The list of blocked and deleted accounts in object storage (userLifecycle.accountList). Off by default.
//
// A pass notes an entry in status.accountList, in the same write as the fact it is about, and never calls the storage: a block or a sign-out
// does not wait for it. The writer (package accountlist) sends the entries that are stored there until each is confirmed. Only the
// deletion of an account waits: for the confirmed entry that says it begins.
//
// What is noted follows from the status, so that a pass that dies in between leaves nothing out, and so that the blocks and deletions from
// before the list was switched on are noted at the next pass. Only the return to Active is noted where it happens.
//
// A UserLifecycle that is deleted stays until its entries are written, unless its policy annotations rule the deletion out: the runtime then
// takes the finalizer away without asking.

const (
	// maxPendingEntries is the limit of status.accountList.pending (the CRD says the same).
	maxPendingEntries = 32

	// begunValid is how long a confirmed entry "the deletion begins" stands for a deletion that has not been made: the storage may let
	// entries go after a time of its own.
	begunValid = 7 * 24 * time.Hour

	metricListPending = "krateo.identity.account_list.pending"
	metricListOldest  = "krateo.identity.account_list.pending.oldest_age_seconds"
)

// An accountLister is told the stored entries of an object and says which are confirmed (accountlist.Writer).
type accountLister interface {
	Follow(uid types.UID, object string, pending []accountlist.Entry) (written []time.Time, cause string)
}

// accountListOf makes the writer and adds it to the manager; looks brings the objects whose entries were confirmed. Both are nil without a list.
func accountListOf(mgr ctrl.Manager, o option.SetupOptions, log logging.Logger) (accountLister, chan event.GenericEvent, error) {
	if o.UserLifecycle == nil || !o.UserLifecycle.AccountList.On() {
		return nil, nil, nil
	}
	store, err := accountlist.New(o.UserLifecycle.AccountList)
	if err != nil {
		return nil, nil, fmt.Errorf("cannot configure the account list: %w", err)
	}
	mp := o.MeterProvider
	if mp == nil {
		mp = otel.GetMeterProvider()
	}
	looks := make(chan event.GenericEvent, 64)
	w, err := accountlist.NewWriter(store, log, mp, tracerName, func(ctx context.Context, object string) {
		select {
		case looks <- event.GenericEvent{Object: &userlifecyclev1alpha1.UserLifecycle{ObjectMeta: metav1.ObjectMeta{Name: object}}}:
		case <-ctx.Done():
		}
	})
	if err != nil {
		return nil, nil, fmt.Errorf("cannot make the writer of the account list: %w", err)
	}
	if err := mgr.Add(w); err != nil {
		return nil, nil, fmt.Errorf("cannot add the writer of the account list: %w", err)
	}
	if err := reportPending(mgr, mp); err != nil {
		return nil, nil, fmt.Errorf("cannot register the gauges of the account list: %w", err)
	}
	log.Info("A list of blocked and deleted accounts is kept in object storage")
	return w, looks, nil
}

func entryOf(s userlifecyclev1alpha1.AccountListEntry) accountlist.Entry {
	return accountlist.Entry{AccountID: s.AccountID, Realm: s.Realm, Kind: s.Kind, At: s.At.Time}
}

// followAccountList is the start of a pass: cr is as it is stored. The writer gets the stored entries, and what it has confirmed is taken out.
func (e *external) followAccountList(cr *userlifecyclev1alpha1.UserLifecycle) {
	defer e.noteEnded(cr)
	l := cr.Status.AccountList
	if e.list == nil {
		if l != nil && len(l.Pending) > 0 {
			l.Reason, l.Message = "", "no list is kept any more: these entries wait until it is switched on again"
		}
		return
	}
	var pending []accountlist.Entry
	if l != nil {
		for _, p := range l.Pending {
			pending = append(pending, entryOf(p))
		}
	}
	written, cause := e.list.Follow(cr.UID, cr.Name, pending)
	if l == nil {
		return
	}
	var left []userlifecyclev1alpha1.AccountListEntry
	for i, p := range l.Pending {
		if written[i].IsZero() {
			left = append(left, p)
			continue
		}
		if l.Last != nil && entryOf(*l.Last).Same(pending[i]) {
			at := metav1.NewTime(written[i])
			l.Last.WrittenAt = &at
		}
	}
	l.Pending, l.Reason, l.Message = left, "", ""
	if len(left) > 0 && cause != "" {
		l.Reason, l.Message = cause, "the object storage has not confirmed the pending entries; they are sent again until it does"
	}
}

// forgetAccountList: the object goes, so the writer keeps nothing of it.
func (e *external) forgetAccountList(cr *userlifecyclev1alpha1.UserLifecycle) {
	if e.list != nil {
		e.list.Follow(cr.UID, cr.Name, nil)
	}
}

// entriesWait: an entry of the object is not written yet, and somebody writes it.
func (e *external) entriesWait(cr *userlifecyclev1alpha1.UserLifecycle) bool {
	return e.list != nil && cr.Status.AccountList != nil && len(cr.Status.AccountList.Pending) > 0
}

// notes: entries are noted while a list is kept, and for a person it has entries of also after it was switched off, so that a return to
// Active in that time is not missing when it is switched on again.
func (e *external) notes(cr *userlifecyclev1alpha1.UserLifecycle) bool {
	return e.list != nil || cr.Status.AccountList != nil
}

// lastKind is the kind of the newest entry, "" when that is about another account or there is none.
func lastKind(cr *userlifecyclev1alpha1.UserLifecycle) string {
	if l := cr.Status.AccountList; l != nil && l.Last != nil && l.Last.AccountID == cr.Status.AccountID {
		return l.Last.Kind
	}
	return ""
}

// noteEnded notes what the status says and the list does not: the account is deleted, or it is disabled and the person Deactivated.
func (e *external) noteEnded(cr *userlifecyclev1alpha1.UserLifecycle) {
	if !e.notes(cr) || cr.Status.AccountID == "" {
		return
	}
	last := lastKind(cr)
	if d := cr.Status.AccountDeletion; deletionFinished(cr) {
		if last != accountlist.KindDeleted {
			at := e.clock()
			if d.DeletedAt != nil {
				at = d.DeletedAt.Time
			}
			e.note(cr, accountlist.KindDeleted, at)
		}
		return
	}
	if cr.Spec.State != userlifecyclev1alpha1.StateDeactivated || last == accountlist.KindDeleted {
		return
	}
	at := cr.Status.AccountDisabledAt
	if at == nil {
		at = cr.Status.AccountDisabledSeenAt // somebody else disabled it
	}
	// Also when it was disabled anew after the newest entry: the account was enabled in between, whoever enabled it. An entry that says a
	// deletion begins is then not the newest any more, and a later deletion needs one of its own.
	// The time is compared as an entry keeps it: in the pass that sets it, it is still finer than that, and would be later than its own entry.
	if at != nil && (last == "" || last == accountlist.KindUnblocked || at.Time.Truncate(time.Microsecond).After(cr.Status.AccountList.Last.At.Time)) {
		e.note(cr, accountlist.KindBlocked, at.Time)
	}
}

// noteUnblocked notes that the account is enabled again. It is stored in the write that takes status.accountDisabledAt away.
func (e *external) noteUnblocked(cr *userlifecyclev1alpha1.UserLifecycle) {
	if e.notes(cr) && cr.Status.AccountID != "" {
		e.note(cr, accountlist.KindUnblocked, e.clock())
	}
}

// deletionListed reports whether the list has confirmed the entry that says the deletion of the account begins. Without it the deletion is
// held back, and the entry is noted: the writer sends it once this pass is stored, and a pass follows when it is confirmed.
func (e *external) deletionListed(cr *userlifecyclev1alpha1.UserLifecycle, d *userlifecyclev1alpha1.AccountDeletionStatus) bool {
	if e.list == nil {
		return true
	}
	written := func() *metav1.Time {
		if lastKind(cr) != accountlist.KindDeletionBegun {
			return nil
		}
		return cr.Status.AccountList.Last.WrittenAt
	}
	if at := written(); at != nil && e.clock().Sub(at.Time) < begunValid {
		return true
	} else if lastKind(cr) != accountlist.KindDeletionBegun || at != nil {
		e.note(cr, accountlist.KindDeletionBegun, e.clock())
	}
	d.State, d.Reason = userlifecyclev1alpha1.AccountDeletionBlocked, userlifecyclev1alpha1.ReasonDeletionNotListed
	d.Message = "the account list has not confirmed the entry that says the deletion begins: the account is not deleted; it goes on once it has"
	return false
}

// note adds an entry. Its time is later than that of the entry before it, so that the newest is never in doubt. This holds within one
// object. A new object about the same account knows no earlier entry: that its first one is newer than what the storage has relies on the
// clock. The reader reports two entries of one account with the same time as a contradiction.
func (e *external) note(cr *userlifecyclev1alpha1.UserLifecycle, kind string, at time.Time) {
	l := cr.Status.AccountList
	if l == nil {
		l = &userlifecyclev1alpha1.AccountListStatus{}
		cr.Status.AccountList = l
	}
	realm := ""
	if p := cr.Spec.IdentityProvider; p != nil {
		realm = p.Realm
	}
	at = at.UTC().Truncate(time.Microsecond)
	if last := l.Last; last != nil {
		if last.AccountID == cr.Status.AccountID {
			realm = last.Realm // the realm the account was found in
		}
		if !at.After(last.At.Time) {
			at = last.At.Time.UTC().Add(time.Microsecond)
		}
	}
	if realm == "" {
		return // no provider, no account
	}
	n := userlifecyclev1alpha1.AccountListEntry{AccountID: cr.Status.AccountID, Realm: realm, Kind: kind, At: metav1.NewMicroTime(at), NotedAt: metav1.NewTime(e.clock())}
	if len(l.Pending) >= maxPendingEntries {
		l.Pending = dropSuperseded(l.Pending, n)
	}
	l.Last, l.Pending = n.DeepCopy(), append(l.Pending, n)
}

// dropSuperseded makes room for next: the oldest entry that a newer one of the same account follows goes, and the oldest of all when there
// is none.
func dropSuperseded(pending []userlifecyclev1alpha1.AccountListEntry, next userlifecyclev1alpha1.AccountListEntry) []userlifecyclev1alpha1.AccountListEntry {
	newer := append(slices.Clone(pending), next)
	for i := range pending {
		if slices.ContainsFunc(newer[i+1:], func(o userlifecyclev1alpha1.AccountListEntry) bool { return o.AccountID == pending[i].AccountID }) {
			return slices.Delete(slices.Clone(pending), i, i+1)
		}
	}
	return slices.Clone(pending[1:])
}

// pendingEntries counts the entries that are not confirmed, by kind, and says how long ago the oldest of them was noted.
func pendingEntries(items []userlifecyclev1alpha1.UserLifecycle, now time.Time) (byKind map[string]int64, oldest int64) {
	byKind = map[string]int64{}
	for i := range items {
		if l := items[i].Status.AccountList; l != nil {
			for _, p := range l.Pending {
				byKind[p.Kind]++
				oldest = max(oldest, int64(now.Sub(p.NotedAt.Time)/time.Second))
			}
		}
	}
	return byKind, oldest
}

// reportPending registers the gauges of the entries that are not written, and the leader-only loop that fills them from the objects. They
// report at every collection, 0 included; a process that has not looked for a while (not the leader) reports nothing.
func reportPending(mgr ctrl.Manager, mp metric.MeterProvider) error {
	const every = 30 * time.Second
	var mu sync.Mutex
	var byKind map[string]int64
	var oldest int64
	var looked time.Time
	m := mp.Meter(tracerName)
	count, err := m.Int64ObservableGauge(metricListPending, metric.WithDescription("Entries of the account list that the object storage has not confirmed yet, by kind."))
	if err != nil {
		return err
	}
	age, err := m.Int64ObservableGauge(metricListOldest, metric.WithUnit("s"), metric.WithDescription("Seconds since the oldest entry that is not confirmed was noted. 0 when there is none."))
	if err != nil {
		return err
	}
	if _, err := m.RegisterCallback(func(_ context.Context, o metric.Observer) error {
		mu.Lock()
		defer mu.Unlock()
		if looked.IsZero() || time.Since(looked) > 3*every {
			return nil
		}
		for _, k := range []string{accountlist.KindBlocked, accountlist.KindUnblocked, accountlist.KindDeletionBegun, accountlist.KindDeleted} {
			o.ObserveInt64(count, byKind[k], metric.WithAttributes(attribute.String("kind", k)))
		}
		o.ObserveInt64(age, oldest)
		return nil
	}, count, age); err != nil {
		return err
	}
	return mgr.Add(manager.RunnableFunc(func(ctx context.Context) error {
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			l := &userlifecyclev1alpha1.UserLifecycleList{}
			if err := mgr.GetClient().List(ctx, l); err == nil {
				k, o := pendingEntries(l.Items, time.Now())
				mu.Lock()
				byKind, oldest, looked = k, o, time.Now()
				mu.Unlock()
			}
			select {
			case <-ctx.Done():
				return nil
			case <-t.C:
			}
		}
	}))
}
