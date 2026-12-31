package userlifecycle

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/krateo-platformops/plumbing/kubeutil/errortext"
	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"

	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
)

// status.removedGroups: the groups a person was a direct member of when they were deactivated, stored BEFORE anything that takes
// them out of one, so that an administrator can give them back with the groups service. Only the controller writes it.

const (
	reasonGroupsNotKept plumbingevent.Reason = "IdentityProviderGroupsNotKept"

	// DefaultRemovedKept is how long an entry is kept (userLifecycle.providerGroups.removedKept).
	DefaultRemovedKept = 720 * time.Hour

	// groupsHoldLimit: for at most this long after the account was disabled, nobody is taken out of a group while the list of the
	// person's groups cannot be read or stored. It limits the waiting only: the list is made whenever it can be, as long as no
	// membership was removed.
	groupsHoldLimit = 2 * time.Minute
	// groupsHoldRetry: while waiting, the object comes back after this long, and when the limit is reached.
	groupsHoldRetry = 10 * time.Second

	maxRemovedGroups  = 100
	maxGroupID        = 255
	maxGroupPath      = 1024
	maxDeclaredByText = 300

	noListText = "the groups were removed without keeping a list of them"
	heldText   = "nobody is taken out of a group yet: the list of the person's groups is not stored; this is given up 2 minutes after the account was disabled"
)

func (e *external) removedKept() time.Duration {
	if e.ul != nil && e.ul.ProviderGroups.RemovedKept > 0 {
		return e.ul.ProviderGroups.RemovedKept
	}
	return DefaultRemovedKept
}

// disabledSince is the STORED time the account was disabled: the one this lifecycle committed, or the one a pass found it disabled.
func (e *external) disabledSince(cr *userlifecyclev1alpha1.UserLifecycle) (time.Time, bool) {
	if at := cr.Status.AccountDisabledAt; at != nil {
		return at.Time, true
	}
	if e.seenStored != nil {
		return e.seenStored.Time, true
	}
	return time.Time{}, false
}

// removedDecided: the list of this deactivation is decided, so removals may have begun and no list is made any more.
func (e *external) removedDecided(cr *userlifecyclev1alpha1.UserLifecycle) bool {
	b := cr.Status.GroupRemovalBegun
	return (b != nil && *b) || e.warned.has(e.noListKey(cr))
}

// classifyRemoval marks a deactivation at its first pass, from what was stored before it. A deactivation that an earlier pass saw
// without marking it may have removed memberships already: it gets no list.
func (e *external) classifyRemoval(cr *userlifecyclev1alpha1.UserLifecycle, storedDeactivatedAt *metav1.Time, storedPhase string) {
	if b := cr.Status.GroupRemovalBegun; (b != nil && *b) || cr.Status.DeactivatedAt == nil {
		return
	}
	// This process already removed groups without a list. A stored object that does not say so (CRDs that did not keep it then, or a
	// status of that pass that was not written) does not mean that nothing was removed.
	if noList := e.noListKey(cr); e.warned.has(noList) {
		reason := userlifecyclev1alpha1.RemovedGroupsStoreFailed
		if e.warned.has(noList + "/" + userlifecyclev1alpha1.RemovedGroupsReadFailed) {
			reason = userlifecyclev1alpha1.RemovedGroupsReadFailed
		}
		cr.Status.GroupRemovalBegun, cr.Status.RemovedGroups = ptr.To(true), e.withoutList(cr, reason)
		return
	}
	if cr.Status.GroupRemovalBegun != nil {
		return
	}
	// Memory too: an API server with older CRDs does not keep the mark.
	key := pendingKey(cr)
	seen := storedDeactivatedAt != nil || storedPhase == userlifecyclev1alpha1.PhaseDeprovisioning || storedPhase == userlifecyclev1alpha1.PhaseDeprovisioned
	if !seen || e.warned.has(key) {
		cr.Status.GroupRemovalBegun = ptr.To(false)
		e.warned.first(key)
		return
	}
	cr.Status.GroupRemovalBegun = ptr.To(true)
	if cr.Spec.IdentityProvider == nil {
		return
	}
	if _, ok := e.gw.(idp.GroupLeaver); !ok {
		return
	}
	r := e.withoutList(cr, userlifecyclev1alpha1.RemovedGroupsAlreadyDeactivated)
	// What this very deactivation noted is complete and stays, and an expired list stays expired.
	if b := cr.Status.RemovedGroups; b != nil && (b.State == userlifecyclev1alpha1.RemovedGroupsExpired ||
		(b.DeactivatedAt != nil && r.DeactivatedAt != nil && b.DeactivatedAt.Unix() == r.DeactivatedAt.Unix())) {
		return
	}
	cr.Status.RemovedGroups = r
}

func pendingKey(cr *userlifecyclev1alpha1.UserLifecycle) string {
	return "group-removal-pending/" + string(cr.UID)
}

// removalMark is what the observation of this pass decided about the list.
type removalMark struct {
	begun *bool
	list  *userlifecyclev1alpha1.RemovedGroupsStatus
}

// restoreMark puts that decision, and the note that there is no account, back before Update acts on them. At the first pass of an object
// the runtime writes its finalizer between Observe and Update, and the answer of that write replaces the object, the status not yet
// written included.
func (e *external) restoreMark(cr *userlifecyclev1alpha1.UserLifecycle) {
	if m := e.removal; m != nil && cr.Status.GroupRemovalBegun == nil {
		cr.Status.GroupRemovalBegun, cr.Status.RemovedGroups = m.begun, m.list
	}
	if cr.Status.AccountNotFound == nil && cr.Status.AccountID == "" {
		cr.Status.AccountNotFound = e.notFound
	}
}

// withoutList is the field of a deactivation without a list; what an earlier one noted for the same account stays.
func (e *external) withoutList(cr *userlifecyclev1alpha1.UserLifecycle, reason string) *userlifecyclev1alpha1.RemovedGroupsStatus {
	r := &userlifecyclev1alpha1.RemovedGroupsStatus{State: userlifecyclev1alpha1.RemovedGroupsNotKept, Reason: reason,
		AccountID: cr.Status.AccountID, DeactivatedAt: cr.Status.DeactivatedAt.DeepCopy()}
	if since, ok := e.disabledSince(cr); ok {
		r.DeactivatedAt = &metav1.Time{Time: since}
	}
	if before := cr.Status.RemovedGroups; before != nil && before.AccountID == r.AccountID {
		r.Items, r.Omitted = before.Items, before.Omitted
	}
	return r
}

func (e *external) noListKey(cr *userlifecyclev1alpha1.UserLifecycle) string {
	since, ok := e.disabledSince(cr)
	n := int64(0)
	if ok {
		n = since.Unix()
	}
	return "no-group-list/" + string(cr.UID) + "/" + strconv.FormatInt(n, 10)
}

// noList: the groups of this deactivation are removed without a list, because it could not be made.
func (e *external) noList(cr *userlifecyclev1alpha1.UserLifecycle) bool {
	if e.warned.has(e.noListKey(cr)) {
		return true
	}
	r, b := cr.Status.RemovedGroups, cr.Status.GroupRemovalBegun
	return b != nil && *b && r != nil && r.State == userlifecyclev1alpha1.RemovedGroupsNotKept &&
		(r.Reason == userlifecyclev1alpha1.RemovedGroupsReadFailed || r.Reason == userlifecyclev1alpha1.RemovedGroupsStoreFailed)
}

// leaverOfGroups is the gateway that lists the groups of the person's noted account, or nil when no list is to be made.
func (e *external) leaverOfGroups(cr *userlifecyclev1alpha1.UserLifecycle, names personNames) idp.GroupLeaver {
	if !e.providerGroupsOn() || cr.Spec.IdentityProvider == nil || names.changed || cr.Status.AccountID == "" {
		return nil
	}
	l, _ := idp.Pinned(e.gw, cr.Status.AccountID).(idp.GroupLeaver)
	return l
}

// removedDue: Update is to run so that the list is made, although nothing else is left to do.
func (e *external) removedDue(cr *userlifecyclev1alpha1.UserLifecycle, names personNames) bool {
	return e.leaverOfGroups(cr, names) != nil && !e.removedDecided(cr)
}

// noteRemovedGroups makes and stores the list, before anything that takes the person out of a group. hold says that the list is
// not stored and it is too early to go on without it: no membership object is deleted and no group is left in this pass.
//
// A conflict is no failure to store: the object changed since it was read. Nothing is given up for it, however long ago the account was
// disabled; hold is true, and the error ends the pass as a conflict, so that the next one starts from the newer object.
func (e *external) noteRemovedGroups(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle, names personNames) (hold bool, err error) {
	if !e.providerGroupsOn() || e.removedDecided(cr) {
		return false, nil
	}
	leaver := e.leaverOfGroups(cr, names)
	if leaver == nil {
		// No group can be listed, and removals go on: no list of this deactivation is made after them.
		cr.Status.GroupRemovalBegun = ptr.To(true)
		if cr.Status.RemovedGroups != nil {
			cr.Status.RemovedGroups = e.withoutList(cr, userlifecyclev1alpha1.RemovedGroupsReadFailed)
		}
		return false, nil
	}
	since, stored := e.disabledSince(cr)
	if !stored {
		// Until a time is stored the limit counts from the first try of this process: one write that fails gives nothing up, and
		// where nothing can ever be stored the waiting still ends.
		first := e.warned.firstTry(holdKey(cr), e.clock())
		e.storeSeen(ctx, cr, first)
		if since, stored = e.disabledSince(cr); !stored {
			since = first
		}
	}
	hold = e.clock().Sub(since) < groupsHoldLimit

	list, err := leaver.AccountGroups(ctx, cr.Status.AccountID)
	if errors.Is(err, idp.ErrUserNotFound) {
		// The list is never kept longer than the account.
		cr.Status.RemovedGroups, cr.Status.GroupRemovalBegun = nil, ptr.To(true)
		return false, nil
	}
	var decls []declaration
	if err == nil {
		decls, err = e.declarations(ctx, cr, cr.Spec.Username, cr.Status.AccountID)
	}
	if err != nil {
		e.log.Info("Cannot read the groups of the account, or what declares them, to note them", "error", err.Error())
		if hold {
			return true, nil
		}
		return e.giveUpList(ctx, cr, userlifecyclev1alpha1.RemovedGroupsReadFailed)
	}

	r := e.newList(cr, cr.Status.RemovedGroups, list, decls)
	if err := e.storeRemoved(ctx, cr, r); apierrors.IsConflict(err) {
		return true, newerStored(cr)
	} else if err != nil {
		e.log.Info("Cannot store the list of the person's groups", "error", err.Error())
		if hold {
			return true, nil
		}
		return e.giveUpList(ctx, cr, userlifecyclev1alpha1.RemovedGroupsStoreFailed)
	}
	cr.Status.RemovedGroups, cr.Status.GroupRemovalBegun = r, ptr.To(true)
	return false, nil
}

// newList: the direct groups that are not kept by the settings, merged with what an earlier deactivation of the same account noted.
func (e *external) newList(cr *userlifecyclev1alpha1.UserLifecycle, before *userlifecyclev1alpha1.RemovedGroupsStatus, list []idp.AccountGroup,
	decls []declaration) *userlifecyclev1alpha1.RemovedGroupsStatus {
	now := metav1.NewTime(e.clock())
	r := &userlifecyclev1alpha1.RemovedGroupsStatus{State: userlifecyclev1alpha1.RemovedGroupsKept, AccountID: cr.Status.AccountID}
	if since, ok := e.disabledSince(cr); ok {
		r.DeactivatedAt = &metav1.Time{Time: since}
	}
	list = slices.Clone(list)
	sort.Slice(list, func(i, j int) bool { return list[i].Path < list[j].Path })
	seen := map[string]bool{}
	for _, g := range list {
		if keptPath(e.ul.ProviderGroups.Keep, g.Path) {
			continue
		}
		if len(g.ID) > maxGroupID || len([]rune(g.Path)) > maxGroupPath {
			r.Omitted++
			continue
		}
		seen[g.ID] = true
		item := userlifecyclev1alpha1.RemovedGroup{ID: g.ID, Path: g.Path, NotedAt: now}
		for _, d := range decls {
			if d.isFor(g.Path) {
				item.DeclaredBy = d.object
				if rs := []rune(d.object); len(rs) > maxDeclaredByText {
					item.DeclaredBy = string(rs[:maxDeclaredByText])
				}
				break
			}
		}
		r.Items = append(r.Items, item)
	}
	if before != nil && before.AccountID == r.AccountID {
		for _, item := range before.Items {
			if !seen[item.ID] {
				r.Items = append(r.Items, item)
			}
		}
	}
	if n := len(r.Items) - maxRemovedGroups; n > 0 {
		r.Items, r.Omitted = r.Items[:maxRemovedGroups], r.Omitted+n
	}
	return r
}

// giveUpList: the groups are removed without a list. Said in the status, in the condition and in one Warning event. On an object that
// changed since it was read nothing is decided (see noteRemovedGroups).
func (e *external) giveUpList(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle, reason string) (hold bool, err error) {
	r := e.withoutList(cr, reason)
	// Kept in the object whether or not this write works: the runtime writes the status after the pass.
	if err := e.storeRemoved(ctx, cr, r); apierrors.IsConflict(err) {
		return true, newerStored(cr)
	} else if err != nil {
		e.log.Info("Cannot store that no list of the person's groups is kept", "error", err.Error())
	}
	cr.Status.RemovedGroups, cr.Status.GroupRemovalBegun = r, ptr.To(true)
	if reason == userlifecyclev1alpha1.RemovedGroupsReadFailed {
		e.warned.first(e.noListKey(cr) + "/" + reason) // for classifyRemoval, where the status does not keep it
	}
	if e.warned.first(e.noListKey(cr)) {
		e.rec.Event(cr, plumbingevent.Warning(reasonGroupsNotKept, actionLeaveGroup,
			fmt.Errorf("user %q: %s (%s); the audit records name the removals", cr.Spec.Username, noListText, reason)))
	}
	return false, nil
}

func holdKey(cr *userlifecyclev1alpha1.UserLifecycle) string { return "group-hold/" + string(cr.UID) }

// forgetHold drops what was remembered of a deactivation that is over.
func (e *external) forgetHold(cr *userlifecyclev1alpha1.UserLifecycle) {
	e.warned.drop(holdKey(cr))
	e.warned.drop(pendingKey(cr))
	e.warned.drop("no-group-list/" + string(cr.UID) + "/0")
}

// storeSeen stores since when the account is known to be disabled, when nothing stored says it.
func (e *external) storeSeen(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle, first time.Time) {
	at := &metav1.Time{Time: first}
	if _, err := e.patchStatus(ctx, cr, map[string]any{"accountDisabledSeenAt": at}); err != nil {
		e.log.Info("Cannot store since when the account is disabled", "error", err.Error())
		return
	}
	cr.Status.AccountDisabledSeenAt, e.seenStored = at, at
}

// storeRemoved writes the list and the mark that removals may begin, at once, and checks that the API server kept it.
func (e *external) storeRemoved(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle, r *userlifecyclev1alpha1.RemovedGroupsStatus) error {
	// A merge patch keeps what it does not name, so every field is named.
	body := map[string]any{"state": r.State, "reason": nil, "accountID": nil, "deactivatedAt": nil, "omitted": nil, "items": nil}
	if r.Reason != "" {
		body["reason"] = r.Reason
	}
	if r.AccountID != "" {
		body["accountID"] = r.AccountID
	}
	if r.DeactivatedAt != nil {
		body["deactivatedAt"] = r.DeactivatedAt
	}
	if r.Omitted > 0 {
		body["omitted"] = r.Omitted
	}
	if len(r.Items) > 0 {
		body["items"] = r.Items
	}
	written, err := e.patchStatus(ctx, cr, map[string]any{"removedGroups": body, "groupRemovalBegun": true})
	if err != nil {
		return err
	}
	if w := written.Status.RemovedGroups; w == nil || w.State != r.State || len(w.Items) != len(r.Items) || written.Status.GroupRemovalBegun == nil {
		return errortext.New("the API server does not keep status.removedGroups: the CRDs are older than the controller")
	}
	return nil
}

func (e *external) patchStatus(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle, status map[string]any) (*userlifecyclev1alpha1.UserLifecycle, error) {
	rv := cr.GetResourceVersion()
	if rv == "" {
		return nil, errortext.New("cannot write the status: the object has no resourceVersion")
	}
	body, err := json.Marshal(map[string]any{"status": status, "metadata": map[string]any{"resourceVersion": rv}})
	if err != nil {
		return nil, err
	}
	written := &userlifecyclev1alpha1.UserLifecycle{ObjectMeta: metav1.ObjectMeta{Name: cr.Name, Namespace: cr.Namespace}}
	if err := e.kube.Status().Patch(ctx, written, client.RawPatch(types.MergePatchType, body)); err != nil {
		return nil, errortext.With(err, "cannot write the status")
	}
	cr.SetResourceVersion(written.GetResourceVersion())
	return written, nil
}

// membershipObject: an identity resource whose deletion takes the person out of a group.
func (e *external) membershipObject(item identityItem) bool {
	o := e.ul.ProviderGroups
	return (item.gvr.Group == groupmembershipv1alpha1.Group && item.kind == groupmembershipv1alpha1.GroupMembershipKind) ||
		(item.gvr.Group == o.KOGGroup && item.kind == o.KOGKind)
}

// markRemoved: an entry whose group the account is not in any more was removed by now.
func (e *external) markRemoved(cr *userlifecyclev1alpha1.UserLifecycle, present map[string]bool) {
	r := cr.Status.RemovedGroups
	if r == nil || r.AccountID != cr.Status.AccountID {
		return
	}
	for i := range r.Items {
		if r.Items[i].RemovedAt == nil && !present[r.Items[i].ID] {
			at := metav1.NewTime(e.clock())
			r.Items[i].RemovedAt = &at
		}
	}
}

// pruneRemovedGroups, while the person is Active: an entry whose group they are in is dropped, however they got back; one whose
// group they are not in did leave it.
func (e *external) pruneRemovedGroups(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle) {
	r := cr.Status.RemovedGroups
	if r == nil || len(r.Items) == 0 || cr.Spec.IdentityProvider == nil || r.AccountID == "" {
		return
	}
	leaver, ok := idp.Pinned(e.gw, r.AccountID).(idp.GroupLeaver)
	if !ok {
		return
	}
	list, err := leaver.AccountGroups(ctx, r.AccountID)
	if errors.Is(err, idp.ErrUserNotFound) {
		cr.Status.RemovedGroups = nil
		return
	}
	if err != nil {
		e.log.Info("Cannot read the groups of the account", "error", err.Error())
		return
	}
	in := map[string]bool{}
	for _, g := range list {
		in[g.ID] = true
	}
	r.Items = slices.DeleteFunc(r.Items, func(i userlifecyclev1alpha1.RemovedGroup) bool { return in[i.ID] })
	for i := range r.Items {
		if r.Items[i].RemovedAt == nil {
			at := metav1.NewTime(e.clock())
			r.Items[i].RemovedAt = &at
		}
	}
}

// expireRemovedGroups: each entry goes its time after it was noted; with the last one the state is Expired.
func (e *external) expireRemovedGroups(cr *userlifecyclev1alpha1.UserLifecycle) {
	r := cr.Status.RemovedGroups
	if r == nil {
		return
	}
	kept, now := e.removedKept(), e.clock()
	had := len(r.Items)
	r.Items = slices.DeleteFunc(r.Items, func(i userlifecyclev1alpha1.RemovedGroup) bool { return now.Sub(i.NotedAt.Time) >= kept })
	switch {
	case had > 0 && len(r.Items) == 0:
		*r = userlifecyclev1alpha1.RemovedGroupsStatus{State: userlifecyclev1alpha1.RemovedGroupsExpired}
	case len(r.Items) == 0 && r.DeactivatedAt != nil && now.Sub(r.DeactivatedAt.Time) >= kept:
		r.AccountID, r.DeactivatedAt, r.Omitted = "", nil, 0
	}
}

// heldPoll brings the object back while its groups are waiting for their list: in between to try again, and when the limit is
// reached, without waiting for the poll.
func heldPoll(cr *userlifecyclev1alpha1.UserLifecycle, poll time.Duration, now time.Time, warned *onceSet) time.Duration {
	if b := cr.Status.GroupRemovalBegun; b == nil || *b || cr.Spec.State != userlifecyclev1alpha1.StateDeactivated {
		return poll
	}
	since := cr.Status.AccountDisabledAt
	if since == nil {
		since = cr.Status.AccountDisabledSeenAt
	}
	if since == nil {
		first, ok := warned.triedSince(holdKey(cr))
		if !ok {
			return poll // nothing is waiting: no try was made
		}
		since = &metav1.Time{Time: first}
	}
	if left := since.Add(groupsHoldLimit).Sub(now); left > -time.Second {
		return min(poll, max(left, 0)+time.Second, groupsHoldRetry)
	}
	return poll
}
