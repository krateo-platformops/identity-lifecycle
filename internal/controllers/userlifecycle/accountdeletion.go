package userlifecycle

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/plumbing/kubeutil/errortext"
	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	"go.opentelemetry.io/otel"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/manager"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	accountinvitationv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accountinvitation/v1alpha1"
	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/accessrequest"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/hold"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/option"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/overdue"
	"github.com/krateo-platformops/identity-lifecycle/internal/declared"
)

// Deletion of the account, a set time after access ended (userLifecycle.accountDeletion.afterAccessEnded), or
// a set time after it was asked for (spec.accountDeletionRequested, with userLifecycle.accountDeletion.afterRequested). Both off by default.
// The earlier of the two dates counts, and everything else is the same for both.
//
// The account is deleted by its id (status.accountID, stored only when THIS lifecycle disabled it), never by name, and only
//   - after GrantsRemoved has been True and the date shown in status.accountDeletion.dueAt is due (never earlier than 24 hours after
//     it was first shown);
//   - after the account list confirmed the entry that says it begins, where a list is kept (userLifecycle.accountList);
//   - after the audit trail ACCEPTED the record that says it is about to happen (the intent);
//   - when nothing would make the account again: no declared account object, no AccountInvitation and no AccessRequest that still
//     exists would create it. What cannot be read is a reason not to delete, not a permission to.
//
// An invitation that made this very account and was never used does not keep the account: its object is deleted right before it, with a
// record of its own. The invitation controller then withdraws nothing (see its withdraw).
//
// Everything unclear is Blocked, with the reason in the status, and looked at again at the next pass. spec.accountDeletionPaused stops it.

const (
	auditActionUserDelete = auditing.ActionUserDelete
	bodyAccountDeleted    = "account deleted"
	bodyAccountDeleteFail = "account deletion failed"
	bodyAccountIntent     = "account is about to be deleted"
)

// A confirmer says whether the audit trail accepted a record.
type confirmer interface {
	Confirm(ctx context.Context, ev audit.Event) bool
}

// An accountDeleter deletes an account by id. The Keycloak gateway has it; it is on no interface of the gateway, because only this
// controller and the invitations delete.
type accountDeleter interface {
	DeleteUser(ctx context.Context, id string) (idp.Write, error)
}

// An accountReader reads an account by its id: whether it is there and enabled, and the outside identity providers it is linked to.
type accountReader interface {
	AccountEnabled(ctx context.Context, id string) (found, enabled bool, err error)
	FederatedProviders(ctx context.Context, id string) ([]string, error)
}

func (e *external) deletionOn() bool {
	return e.ul != nil && e.ul.AccountDeletion.On()
}

// endStart is when the period of the deletion counts from before GrantsRemoved is True: the later of the disabling and the end of the open sessions.
func endStart(cr *userlifecyclev1alpha1.UserLifecycle) (time.Time, bool) {
	from, ok := disabledFrom(cr)
	if !ok {
		return time.Time{}, false
	}
	if end := cr.Status.AccessEndsBy; end != nil && end.After(from) {
		from = end.Time
	}
	return from, true
}

func (e *external) deletionHold() time.Duration {
	if e.ul != nil && e.ul.AccountDeletion.Hold > 0 {
		return e.ul.AccountDeletion.Hold
	}
	return hold.MinHold
}

// deletionFinished: the account is gone. Nothing is read or written for this person again (no AccountNotFound, no membership read).
func deletionFinished(cr *userlifecyclev1alpha1.UserLifecycle) bool {
	d := cr.Status.AccountDeletion
	return d != nil && d.State == userlifecyclev1alpha1.AccountDeletionDeleted
}

// deletionDate is the date the periods give for a person whose access ended at from: the earlier of the general one and the one of a
// request, which counts from when the request was first seen here. It is never before a day has passed: see hold.Due. ok is false when neither
// applies. A request can be taken back until the deletion is recorded; from then on its date stands. countsFrom says which of the two it is,
// with the setting of the request on.
func (e *external) deletionDate(cr *userlifecyclev1alpha1.UserLifecycle, from, now time.Time) (due time.Time, requestedAt *metav1.Time, countsFrom string, ok bool) {
	p, old := e.ul.AccountDeletion, cr.Status.AccountDeletion
	if p.AfterAccessEnded > 0 {
		due, ok = from.Add(p.AfterAccessEnded), true
	}
	if p.AfterRequested <= 0 {
		return due, nil, "", ok
	}
	countsFrom = userlifecyclev1alpha1.DeletionCountsFromAccessEnded
	if old != nil && old.IntentRecordedAt != nil && old.RequestedAt != nil && old.DueAt != nil {
		return old.DueAt.Time, old.RequestedAt, old.CountsFrom, true
	}
	if !cr.Spec.AccountDeletionRequested {
		return due, nil, countsFrom, ok
	}
	seen := metav1.NewTime(now)
	if old != nil && old.RequestedAt != nil {
		seen = *old.RequestedAt
	}
	start := seen.Time
	if from.After(start) {
		start = from
	}
	if d := start.Add(p.AfterRequested); !ok || d.Before(due) {
		due, countsFrom = d, userlifecyclev1alpha1.DeletionCountsFromRequested
	}
	return due, &seen, countsFrom, true
}

// observeDeletion sets status.accountDeletion for a pass in which GrantsRemoved has been worked out. It reports whether the deletion is
// to be made by Update.
func (e *external) observeDeletion(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle, names personNames, disabled bool) bool {
	gr := cr.GetCondition(userlifecyclev1alpha1.TypeGrantsRemoved)
	now := e.clock()
	if gr.Status != metav1.ConditionTrue {
		// Access has not ended (again): a date shown earlier is not valid any more. But when the date the period gives has passed and access has
		// still not ended, that is said: it is held back for AccessNotEnded, and counted as overdue.
		cr.Status.AccountDeletion = nil
		if start, ok := endStart(cr); ok && e.ul.AccountDeletion.AfterAccessEnded > 0 {
			if due := start.Add(e.ul.AccountDeletion.AfterAccessEnded); !now.Before(due) {
				dueT := metav1.NewTime(due)
				cr.Status.AccountDeletion = &userlifecyclev1alpha1.AccountDeletionStatus{State: userlifecyclev1alpha1.AccountDeletionBlocked, DueAt: &dueT,
					Reason:  userlifecyclev1alpha1.ReasonDeletionAccessNotEnded,
					Message: "the period has passed, but access has not ended (GrantsRemoved is not True): the account is not deleted until it has"}
			}
		}
		return false
	}
	from := gr.LastTransitionTime.Time
	if end := cr.Status.AccessEndsBy; end != nil && end.After(from) {
		from = end.Time
	}
	old := cr.Status.AccountDeletion
	var prevDue, prevShown *time.Time
	if old != nil && old.DueAt != nil && old.ShownAt != nil {
		prevDue, prevShown = &old.DueAt.Time, &old.ShownAt.Time
	}
	date, requestedAt, countsFrom, ok := e.deletionDate(cr, from, now)
	if !ok {
		cr.Status.AccountDeletion = nil // no period, and nobody asks for it (any more)
		return false
	}
	due, shown, _ := hold.Due(date, prevDue, prevShown, e.deletionHold(), now)
	d := &userlifecyclev1alpha1.AccountDeletionStatus{State: userlifecyclev1alpha1.AccountDeletionWaiting, RequestedAt: requestedAt, CountsFrom: countsFrom}
	dueT, shownT := metav1.NewTime(due), metav1.NewTime(shown)
	d.DueAt, d.ShownAt = &dueT, &shownT
	if old != nil {
		d.IntentRecordedAt, d.RequestID = old.IntentRecordedAt, old.RequestID
	}
	cr.Status.AccountDeletion = d

	if reason, msg := e.deletionBlock(ctx, cr, names, disabled); reason != "" {
		d.State, d.Reason, d.Message = userlifecyclev1alpha1.AccountDeletionBlocked, reason, msg
		if reason == userlifecyclev1alpha1.AccountDeletionPaused {
			d.State, d.Reason = userlifecyclev1alpha1.AccountDeletionPaused, ""
		}
		return false
	}
	d.Message = fmt.Sprintf("the account is deleted at %s", due.UTC().Format(time.RFC3339))
	switch countsFrom {
	case userlifecyclev1alpha1.DeletionCountsFromAccessEnded:
		d.Message += ", counted from the end of access"
	case userlifecyclev1alpha1.DeletionCountsFromRequested:
		d.Message += ", counted from the request"
	}
	return !now.Before(due) // the state says Deleting only once the call is about to be made (deleteAccount)
}

// deletionBlock is the first reason why the account is not deleted now, "" when there is none. For a paused deletion the reason is
// AccountDeletionPaused.
func (e *external) deletionBlock(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle, names personNames, disabled bool) (reason, msg string) {
	switch {
	case cr.Spec.AccountDeletionPaused:
		return userlifecyclev1alpha1.AccountDeletionPaused, "spec.accountDeletionPaused is true: nothing is deleted"
	case cr.Spec.IdentityProvider == nil:
		return userlifecyclev1alpha1.ReasonDeletionNoGateway, "the UserLifecycle has no identityProvider: there is no account to delete"
	case e.audit == nil || e.sink == nil:
		return userlifecyclev1alpha1.ReasonDeletionNoAuditPlane, "the audit plane is off: an account is not deleted without a confirmed record"
	case cr.Status.AccountID == "" || cr.Status.AccountDisabledAt == nil:
		return userlifecyclev1alpha1.ReasonDeletionNotOurs, "this lifecycle holds no record that it disabled the account (status.accountID, status.accountDisabledAt): it is not deleted"
	case !disabled:
		return userlifecyclev1alpha1.ReasonDeletionAccountEnabled, "the account is enabled: it is not deleted"
	case !names.ok || names.changed:
		return userlifecyclev1alpha1.ReasonDeletionNamesUnsettled, "it is not settled whose the username is" + notDone
	}
	if _, ok := e.gw.(accountDeleter); !ok {
		return userlifecyclev1alpha1.ReasonDeletionNoGateway, "the identity provider hook cannot delete accounts"
	}
	return e.accountBlock(ctx, cr)
}

// accountBlock is what the account itself and the objects around it say against the deletion: a link to an outside identity provider (the
// next sign-in there would make an enabled account again, which would undo the leaving), and what would make the account again.
func (e *external) accountBlock(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle) (reason, msg string) {
	rd, ok := e.gw.(accountReader)
	if !ok {
		return userlifecyclev1alpha1.ReasonDeletionNoGateway, "the identity provider hook cannot read accounts by id"
	}
	links, err := rd.FederatedProviders(ctx, cr.Status.AccountID)
	switch {
	case err != nil:
		return userlifecyclev1alpha1.ReasonDeletionLinksUnreadable, fmt.Sprintf("the links of the account to outside identity providers cannot be read (%s): the account is not deleted", publicText(err))
	case len(links) > 0:
		return userlifecyclev1alpha1.ReasonDeletionLinked, fmt.Sprintf("the account is linked to the outside identity provider(s) %s: deleted, the next sign-in there would make a new, enabled account. It is kept disabled; take the link away at the provider and in the identity provider first, or leave the account disabled", strings.Join(links, ", "))
	}
	return e.recreation(ctx, cr)
}

// recreation looks for what would make the account again after it is deleted, from the API server and not from a cache: a declared
// account object (the same id, or the same realm and username: an object that has no status yet is found as well), an AccountInvitation
// or an AccessRequest that still exists and has not made it, or has made this one and has not finished. An invitation that ends with the
// account (endsWithAccount) does not count, nor does a request that does (accessrequest.EndsWithAccount). Whatever cannot be read blocks.
func (e *external) recreation(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle) (reason, msg string) {
	id, username := cr.Status.AccountID, cr.Spec.Username
	declared, err := e.declaredObjects(ctx, cr)
	if err != nil {
		return userlifecyclev1alpha1.ReasonDeletionDeclaredUnreadable, fmt.Sprintf("the declared accounts cannot be read (%s): the account is not deleted", publicText(err))
	}
	if len(declared) > 0 {
		return userlifecyclev1alpha1.ReasonDeletionDeclaredUser, fmt.Sprintf("%s declares this account: it would be made again. Delete the declaration, or pause the deletion", listed(declared))
	}
	invs := &accountinvitationv1alpha1.AccountInvitationList{}
	if err := e.apiReader.List(ctx, invs); err != nil {
		return userlifecyclev1alpha1.ReasonDeletionUnreadable, fmt.Sprintf("the invitations cannot be read (%s): the account is not deleted", publicText(err))
	}
	var found []string
	for i := range invs.Items {
		inv := &invs.Items[i]
		if !strings.EqualFold(inv.Spec.Username, username) || !inv.DeletionTimestamp.IsZero() {
			continue
		}
		switch inv.Status.Phase {
		case accountinvitationv1alpha1.PhaseSignedIn:
			continue
		case accountinvitationv1alpha1.PhaseFailed:
			// A failed one makes no account by itself; but a creation that never answered may still come to one (it is looked for until the
			// invitation is deleted), so a failed invitation that holds its finalizer and has no id blocks as well.
			if inv.Status.KeycloakUserID != "" || !controllerutil.ContainsFinalizer(inv, accountinvitationv1alpha1.Finalizer) {
				continue
			}
		}
		if e.invitations && endsWithAccount(inv, cr) {
			continue
		}
		if inv.Status.KeycloakUserID == "" || inv.Status.KeycloakUserID == id {
			found = append(found, "AccountInvitation "+inv.Namespace+"/"+inv.Name)
		}
	}
	if len(found) > 0 {
		return userlifecyclev1alpha1.ReasonDeletionInvitation, fmt.Sprintf("%s would make the account again or has not finished with it. Withdraw it, or pause the deletion", listed(found))
	}
	reqs := &accessrequestv1alpha1.AccessRequestList{}
	if err := e.apiReader.List(ctx, reqs); err != nil {
		return userlifecyclev1alpha1.ReasonDeletionUnreadable, fmt.Sprintf("the access requests cannot be read (%s): the account is not deleted", publicText(err))
	}
	for i := range reqs.Items {
		r := &reqs.Items[i]
		if !strings.EqualFold(r.Spec.Username, username) || !r.DeletionTimestamp.IsZero() || r.Spec.Decision != accessrequestv1alpha1.DecisionApproved {
			continue
		}
		if r.Namespace == e.requests && accessrequest.EndsWithAccount(r, id, username) {
			continue // it goes before the account (ownRequestGone)
		}
		if r.Status.KeycloakUserID == "" || (r.Status.KeycloakUserID == id && r.Status.OnboardedAt == nil) {
			found = append(found, "AccessRequest "+r.Namespace+"/"+r.Name)
		}
	}
	if len(found) > 0 {
		return userlifecyclev1alpha1.ReasonDeletionRequest, fmt.Sprintf("%s is approved and would make the account again or has not finished with it. Wait for it, or pause the deletion", listed(found))
	}
	return "", ""
}

// endsWithAccount: the invitation made this very account, nobody has used it, it is not making another one, and nothing would make the
// invitation again. Only then is its object deleted right before the account; any other open invitation keeps the account.
func endsWithAccount(inv *accountinvitationv1alpha1.AccountInvitation, cr *userlifecyclev1alpha1.UserLifecycle) bool {
	return cr.Status.AccountID != "" && inv.Status.KeycloakUserID == cr.Status.AccountID && strings.EqualFold(inv.Spec.Username, cr.Spec.Username) &&
		inv.Status.SignedInAt == nil && inv.Status.Phase != accountinvitationv1alpha1.PhaseSignedIn && inv.Status.Replacement == nil && declared.By(inv) == ""
}

// ownRequestGone reports whether the access request that made the account is gone. The sweep of the AccessRequest controller cleans it up and
// deletes it once the deletion of the account is recorded and stored, as its retention would; here it is only waited for, one that somebody
// else is deleting included.
func (e *external) ownRequestGone(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle, d *userlifecyclev1alpha1.AccountDeletionStatus) bool {
	if e.requests == "" {
		return true
	}
	reqs := &accessrequestv1alpha1.AccessRequestList{}
	if err := e.apiReader.List(ctx, reqs, client.InNamespace(e.requests)); err != nil {
		d.State, d.Reason = userlifecyclev1alpha1.AccountDeletionBlocked, userlifecyclev1alpha1.ReasonDeletionUnreadable
		d.Message = fmt.Sprintf("the access requests cannot be read (%s): the account is not deleted", publicText(err))
		return false
	}
	for i := range reqs.Items {
		r := &reqs.Items[i]
		if r.Status.KeycloakUserID != cr.Status.AccountID || !strings.EqualFold(r.Spec.Username, cr.Spec.Username) ||
			r.Spec.Decision != accessrequestv1alpha1.DecisionApproved || r.Status.OnboardedAt != nil {
			continue
		}
		d.State, d.Reason = userlifecyclev1alpha1.AccountDeletionBlocked, userlifecyclev1alpha1.ReasonDeletionRequestEnding
		d.Message = fmt.Sprintf("AccessRequest %s/%s made the account and is cleaned up and deleted first; the account is deleted after it", r.Namespace, r.Name)
		if why := accessrequest.Waiting(r); why != "" {
			d.Message += ". It waits: " + why
		}
		return false
	}
	return true
}

// removeOwnInvitations deletes the invitations that end with the account. The deletion is recorded and stored before, which is how the
// invitation controller knows that nothing is to be withdrawn. Before each one the status is stored as it is (asStored): that fails when the
// object changed meanwhile. It reports whether the account can go.
func (e *external) removeOwnInvitations(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle, d, asStored *userlifecyclev1alpha1.AccountDeletionStatus) (bool, error) {
	held := func(reason, msg string) {
		d.State, d.Reason, d.Message = userlifecyclev1alpha1.AccountDeletionBlocked, reason, msg
	}
	invs := &accountinvitationv1alpha1.AccountInvitationList{}
	if err := e.apiReader.List(ctx, invs); err != nil {
		held(userlifecyclev1alpha1.ReasonDeletionUnreadable, fmt.Sprintf("the invitations cannot be read (%s): the account is not deleted", publicText(err)))
		return false, nil
	}
	for i := range invs.Items {
		inv := &invs.Items[i]
		if !e.invitations || !inv.DeletionTimestamp.IsZero() || !endsWithAccount(inv, cr) {
			continue
		}
		if err := e.storeDeletion(ctx, cr, asStored); err != nil {
			return false, err
		}
		ok, err := e.removeAccountObject(ctx, cr, e.typedObject(inv, auditActionRemoveInvitation, accountinvitationv1alpha1.AccountInvitationResource, "AccountInvitation"))
		switch {
		case err != nil:
			held(userlifecyclev1alpha1.ReasonDeletionInvitation, fmt.Sprintf("the invitation that made the account could not be deleted (%s): the account is not deleted; tried again at the next pass", publicText(err)))
			return false, errortext.With(err, "cannot delete the invitation that made the account")
		case !ok:
			held(userlifecyclev1alpha1.ReasonDeletionAuditUnconfirmed, "the audit trail did not accept the record of the deletion of the invitation that made the account: neither is deleted; tried again at the next pass")
			return false, nil
		}
	}
	return true, nil
}

// publicText is an error as a status may say it: the code of an answer or the class of a failure, never an address or an id.
func publicText(err error) string { return errortext.PublicText(err, errortext.Object{}, "") }

func listed(names []string) string {
	if len(names) <= namesInMessage {
		return strings.Join(names, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(names[:namesInMessage], ", "), len(names)-namesInMessage)
}

// declaredObjects are the declared account objects (userLifecycle.accountDeletion.declaredUsers) that have this account's id in their
// status, or the same realm and username in their spec: an object that has no status yet is the one that would make the account.
func (e *external) declaredObjects(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle) ([]string, error) {
	d := e.ul.AccountDeletion.DeclaredUsers
	gv, err := schema.ParseGroupVersion(d.APIVersion)
	if err != nil || d.Resource == "" {
		return nil, errortext.New("declaredUsers is not group/version and a resource")
	}
	if e.dyn == nil {
		return nil, errortext.New("no dynamic client")
	}
	gvr := gv.WithResource(d.Resource)
	realm := cr.Spec.IdentityProvider.Realm
	var out []string
	opts := metav1.ListOptions{Limit: 500}
	for {
		list, err := e.dyn.Resource(gvr).List(ctx, opts)
		if err != nil {
			return nil, err
		}
		for i := range list.Items {
			if declaresAccount(&list.Items[i], realm, cr.Spec.Username, cr.Status.AccountID) {
				out = append(out, fmt.Sprintf("%s %s", d.Resource, objName(&list.Items[i])))
			}
		}
		if list.GetContinue() == "" {
			return out, nil
		}
		opts.Continue = list.GetContinue()
	}
}

func objName(o *unstructured.Unstructured) string {
	if o.GetNamespace() == "" {
		return o.GetName()
	}
	return o.GetNamespace() + "/" + o.GetName()
}

// declaresAccount: the object has this account's id in status.id, or is for the same username in the same realm. An object that names no realm is
// taken to be for this one: it is not deleted around.
func declaresAccount(o *unstructured.Unstructured, realm, username, id string) bool {
	if sid, _, _ := unstructured.NestedString(o.Object, "status", "id"); id != "" && sid == id {
		return true
	}
	name, _, _ := unstructured.NestedString(o.Object, "spec", "username")
	if name == "" || !strings.EqualFold(name, username) {
		return false
	}
	r, _, _ := unstructured.NestedString(o.Object, "spec", "realm")
	return r == "" || r == realm
}

// deleteAccount is Update's part: it deletes the account once everything holds, from a fresh read of the object.
func (e *external) deleteAccount(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle) error {
	ctx, end := e.span(ctx, "userlifecycle.account-deletion")
	defer end()
	e.deleteDue = false
	now := e.clock()

	// What is stored is what counts: the date must have been SHOWN (stored) and be due, and the object must still ask for it.
	stored := &userlifecyclev1alpha1.UserLifecycle{}
	if err := e.apiReader.Get(ctx, client.ObjectKeyFromObject(cr), stored); err != nil {
		return errortext.With(err, "cannot read the stored object before deleting the account")
	}
	sd := stored.Status.AccountDeletion
	if stored.UID != cr.UID || stored.Spec.State != userlifecyclev1alpha1.StateDeactivated || stored.Spec.AccountDeletionPaused ||
		stored.Spec.AccountDeletionRequested != cr.Spec.AccountDeletionRequested ||
		sd == nil || sd.DueAt == nil || sd.ShownAt == nil || now.Before(sd.DueAt.Time) || now.Before(sd.ShownAt.Time.Add(e.deletionHold())) ||
		stored.Status.AccountID != cr.Status.AccountID {
		// not shown yet, not due, paused, asked for or taken back, or changed: the date is stored by this pass and looked at by the next
		return nil
	}
	d := cr.Status.AccountDeletion
	if d == nil {
		return nil
	}
	if reason, msg := e.accountBlock(ctx, cr); reason != "" {
		d.State, d.Reason, d.Message = userlifecyclev1alpha1.AccountDeletionBlocked, reason, msg
		return nil
	}
	id := cr.Status.AccountID
	if d.RequestID == "" {
		d.RequestID = audit.NewRequestID()
	}
	announced := d.IntentRecordedAt != nil // by an earlier pass
	if !announced || e.list != nil {
		// An account that is enabled or unreadable is not announced as "to be deleted".
		if _, blocked := e.accountStands(ctx, id, d); blocked {
			return nil
		}
	}
	if !e.deletionListed(cr, d) {
		return nil // also when the record was made before a list was kept
	}
	if !announced {
		if !e.sink.Confirm(ctx, e.deletionEvent(cr, audit.RecordPhaseIntent, "", 0)) {
			d.State, d.Reason = userlifecyclev1alpha1.AccountDeletionBlocked, userlifecyclev1alpha1.ReasonDeletionAuditUnconfirmed
			d.Message = "the audit trail did not accept the record that says the account is to be deleted: it is not deleted; tried again at the next pass"
			return nil
		}
		at := metav1.NewTime(e.clock()) // after the trail accepted it: the confirmation can wait
		d.IntentRecordedAt = &at
		gone := e.ownRequestGone(ctx, cr, d) // the intent is stored with what is waited for
		if err := e.storeDeletion(ctx, cr, d); err != nil {
			return err // the account is not deleted until the intent is stored
		}
		if !gone {
			return nil
		}
	}
	// Read the account again directly before the call, by id: it may be gone, or enabled again since (a crash between the intent and the call
	// is picked up here, where the account is not read otherwise).
	found, blocked := e.accountStands(ctx, id, d)
	if blocked || !e.ownRequestGone(ctx, cr, d) {
		return nil
	}
	// The status is stored with the resource version of this pass before EVERY deletion, so that a change to Active or a pause made meanwhile makes
	// the store fail and nothing is deleted. Before the invitations, and for an account that is gone, it is stored as it is, which changes
	// nothing; it says Deleting only when the call to the identity provider is the next step.
	asStored := *d
	if announced {
		asStored = *sd
	}
	if ok, err := e.removeOwnInvitations(ctx, cr, d, &asStored); err != nil || !ok {
		return err
	}
	if found {
		before := *d
		d.State, d.Reason = userlifecyclev1alpha1.AccountDeletionDeleting, ""
		if err := e.storeDeletion(ctx, cr, d); err != nil {
			*d = before
			return err
		}
	} else if err := e.storeDeletion(ctx, cr, &asStored); err != nil {
		return err
	}
	var w idp.Write
	var err error
	if found {
		w, err = e.gw.(accountDeleter).DeleteUser(ctx, id)
	} else {
		w = idp.Write{Method: http.MethodDelete, Status: http.StatusNotFound} // gone already: nothing is sent
	}
	outcome, status := audit.OutcomeSuccess, w.Status
	if err != nil {
		outcome = audit.OutcomeFailure
	}
	e.audit.Emit(ctx, e.deletionEvent(cr, audit.RecordPhaseResult, outcome, status))
	if err != nil {
		d.State, d.Reason, d.Message = userlifecyclev1alpha1.AccountDeletionBlocked, userlifecyclev1alpha1.ReasonDeletionFailed,
			"the identity provider did not delete the account; it is tried again at the next pass"
		e.rec.Event(cr, plumbingevent.Warning(reasonAccountDeleteFailed, actionDeleteAccount, errortext.With(err, "cannot delete the account")))
		return errortext.With(err, "cannot delete the account")
	}
	at := metav1.NewTime(e.clock()) // after the identity provider answered
	d.State, d.Reason, d.DeletedAt = userlifecyclev1alpha1.AccountDeletionDeleted, "", &at
	d.Message = "the account is deleted"
	cr.Status.RemovedGroups = nil // never kept longer than the account
	cr.SetConditions(commonv1.Available().WithMessage("the account is deleted"))
	e.rec.Event(cr, plumbingevent.Normal(reasonAccountDeleted, actionDeleteAccount, fmt.Sprintf("deleted the account of user %q at the identity provider", cr.Spec.Username)))
	if w.Status == http.StatusNotFound {
		d.Message = "the account was gone already"
	}
	return nil
}

// accountStands reads the account by its id and holds the deletion back while it cannot be read or is enabled.
func (e *external) accountStands(ctx context.Context, id string, d *userlifecyclev1alpha1.AccountDeletionStatus) (found, blocked bool) {
	found, enabled, err := e.gw.(accountReader).AccountEnabled(ctx, id)
	switch {
	case err != nil:
		d.State, d.Reason = userlifecyclev1alpha1.AccountDeletionBlocked, userlifecyclev1alpha1.ReasonDeletionUnreadable
		d.Message = fmt.Sprintf("the account cannot be read just before it is deleted (%s): it is not deleted", publicText(err))
		return found, true
	case found && enabled:
		d.State, d.Reason = userlifecyclev1alpha1.AccountDeletionBlocked, userlifecyclev1alpha1.ReasonDeletionAccountEnabled
		d.Message = "the account is enabled: it is not deleted"
		return found, true
	}
	return found, false
}

// deletionEvent is the record of the deletion: the person (name, the account's id and its realm), the UserLifecycle as the cause, the provider's host.
func (e *external) deletionEvent(cr *userlifecyclev1alpha1.UserLifecycle, phase, outcome string, status int) audit.Event {
	ev := audit.Event{
		Message:          bodyAccountIntent,
		AffectedUser:     cr.Spec.Username,
		AffectedUserUID:  cr.Status.AccountID,
		IdentityProvider: realmOf(cr),
		ServerAddress:    e.idpAddress,
		Cause:            causeOf(cr),
		Action:           auditActionUserDelete,
		Verb:             "delete",
		HTTPMethod:       http.MethodDelete,
		RequestID:        cr.Status.AccountDeletion.RequestID,
		RecordPhase:      phase,
	}
	if phase == audit.RecordPhaseResult {
		ev.Outcome, ev.StatusCode = outcome, status
		ev.Message = bodyAccountDeleted
		if outcome != audit.OutcomeSuccess {
			ev.Message = bodyAccountDeleteFail
		}
	}
	return ev
}

// storeDeletion writes status.accountDeletion at once, with the resourceVersion that was read: the intent is stored before the call. A reason and a
// message that are not there (any more) are taken out.
func (e *external) storeDeletion(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle, d *userlifecyclev1alpha1.AccountDeletionStatus) error {
	rv := cr.GetResourceVersion()
	if rv == "" {
		return errortext.New("cannot record the deletion: the object has no resourceVersion")
	}
	deletion, err := withNulls(d, "reason", "message")
	if err != nil {
		return err
	}
	body, err := json.Marshal(map[string]any{"status": map[string]any{"accountDeletion": deletion}, "metadata": map[string]any{"resourceVersion": rv}})
	if err != nil {
		return err
	}
	written := &userlifecyclev1alpha1.UserLifecycle{ObjectMeta: metav1.ObjectMeta{Name: cr.Name, Namespace: cr.Namespace}}
	if err := e.kube.Status().Patch(ctx, written, client.RawPatch(types.MergePatchType, body)); err != nil {
		if apierrors.IsConflict(err) {
			return errortext.With(err, "cannot record the deletion: the object changed; the pass is repeated")
		}
		return errortext.With(err, "cannot record the deletion")
	}
	cr.SetResourceVersion(written.GetResourceVersion())
	return nil
}

// heldReasons are the reasons a deletion is held back for, as the gauge names them.
var heldReasons = []string{
	userlifecyclev1alpha1.ReasonDeletionNoAuditPlane, userlifecyclev1alpha1.ReasonDeletionNotOurs, userlifecyclev1alpha1.ReasonDeletionAccountEnabled,
	userlifecyclev1alpha1.ReasonDeletionNamesUnsettled, userlifecyclev1alpha1.ReasonDeletionDeclaredUser, userlifecyclev1alpha1.ReasonDeletionDeclaredUnreadable,
	userlifecyclev1alpha1.ReasonDeletionInvitation, userlifecyclev1alpha1.ReasonDeletionRequest, userlifecyclev1alpha1.ReasonDeletionUnreadable,
	userlifecyclev1alpha1.ReasonDeletionAuditUnconfirmed, userlifecyclev1alpha1.ReasonDeletionFailed, userlifecyclev1alpha1.ReasonDeletionNoGateway,
	userlifecyclev1alpha1.ReasonDeletionLinked, userlifecyclev1alpha1.ReasonDeletionLinksUnreadable, userlifecyclev1alpha1.ReasonDeletionAccessNotEnded,
	userlifecyclev1alpha1.ReasonDeletionRequestEnding, userlifecyclev1alpha1.ReasonDeletionNotListed,
}

// retirementReasons are the reasons a retirement does not go on for, as the gauge names them; only with userLifecycle.platformUsername.retire.
var retirementReasons = []string{
	userlifecyclev1alpha1.ReasonUsernameNamesUnclear, userlifecyclev1alpha1.ReasonUsernameNotRetired, userlifecyclev1alpha1.ReasonRetirementOwnerObjects,
	userlifecyclev1alpha1.ReasonRetirementAccountExists, userlifecyclev1alpha1.ReasonUsernameTaken, userlifecyclev1alpha1.ReasonUsernameOfAnother, userlifecyclev1alpha1.ReasonUsernameNotProven,
	userlifecyclev1alpha1.ReasonRetirementNotAvailable,
	userlifecyclev1alpha1.ReasonRetirementDeclared, userlifecyclev1alpha1.ReasonRetirementObjectsLeft,
	userlifecyclev1alpha1.ReasonRetirementUnreadable, userlifecyclev1alpha1.ReasonRetirementAuditNotTaken,
}

// heldAccounts are the deletions that are due and held back: state Blocked past its date. A pause somebody set is not overdue.
func heldAccounts(items []userlifecyclev1alpha1.UserLifecycle, now time.Time) []overdue.Item {
	var out []overdue.Item
	for i := range items {
		d := items[i].Status.AccountDeletion
		if r := items[i].Status.UsernameRetirement; d != nil && d.DeletedAt != nil && r != nil && r.Reason != "" && items[i].DeletionTimestamp.IsZero() {
			out = append(out, overdue.Item{Reason: r.Reason, DueAt: d.DeletedAt.Time})
			continue
		}
		if d == nil || d.State != userlifecyclev1alpha1.AccountDeletionBlocked || d.DueAt == nil || now.Before(d.DueAt.Time) || !items[i].DeletionTimestamp.IsZero() {
			continue
		}
		out = append(out, overdue.Item{Reason: d.Reason, DueAt: d.DueAt.Time})
	}
	return out
}

// reportHeld registers the gauge and the leader-only loop that fills it from the objects, once per interval. Only with the deletion switched on.
func reportHeld(mgr ctrl.Manager, o *option.UserLifecycleOptions) error {
	if o == nil || !o.AccountDeletion.On() {
		return nil
	}
	const every = 30 * time.Second
	reasons := heldReasons
	if o.PlatformUsername.Retire {
		reasons = slices.Concat(heldReasons, retirementReasons)
		slices.Sort(reasons)
		reasons = slices.Compact(reasons) // two of them are in both lists
	}
	g, err := overdue.New(otel.GetMeterProvider(), tracerName, overdue.KindAccount, reasons, 3*every, nil)
	if err != nil {
		return err
	}
	return mgr.Add(manager.RunnableFunc(func(ctx context.Context) error {
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			l := &userlifecyclev1alpha1.UserLifecycleList{}
			if err := mgr.GetClient().List(ctx, l); err == nil {
				g.Set(heldAccounts(l.Items, time.Now()))
			}
			select {
			case <-ctx.Done():
				return nil
			case <-t.C:
			}
		}
	}))
}

// observeDeleted is the pass over a person whose account is deleted. It reads nothing about the old account and writes nothing at a pass, except
// ONE read of the username per pass: if an account has the name again, that is said in Ready and in UsernameOfAnotherAccount (it is a new account, this lifecycle does not
// touch it), and said no more once it is gone. A read that fails changes nothing.
func (e *external) observeDeleted(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle) {
	if cr.Spec.IdentityProvider == nil {
		return
	}
	acc, err := e.gw.Account(ctx, cr.Spec.Username)
	if err != nil {
		return
	}
	other := acc.Found && acc.ID != cr.Status.AccountID
	if other {
		by, err := e.lifecycleOf(ctx, cr, acc.ID)
		if err != nil {
			return
		}
		e.sayOther(cr, acc, releaseText(by, releaseDeleted))
	} else {
		dropOther(cr)
	}
	if acc.Found && (acc.Enabled || !other) {
		cr.SetConditions(commonv1.Unavailable().WithMessage(fmt.Sprintf("an account with the username %q exists again: it is a new account, not the one this lifecycle deleted, and it is not touched. Set this UserLifecycle Active and Deactivated again to end its access", cr.Spec.Username)))
		return
	}
	if c := cr.GetCondition(commonv1.TypeReady); c.Status != metav1.ConditionTrue {
		cr.SetConditions(commonv1.Available().WithMessage("the account is deleted"))
	}
}
