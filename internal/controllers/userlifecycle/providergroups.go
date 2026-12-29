package userlifecycle

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"

	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/plumbing/kubeutil/errortext"
	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"

	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/krateo-platformops/identity-lifecycle/internal/declared"
)

// Taking a Deactivated person out of their groups at the identity provider (option.ProviderGroupsOptions, off by default). A group
// that the settings keep is left. A group that an object still declares is left too, because the object would put the person back.
// The account is always found by the id noted at the deactivation (status.accountID), never by its name. With the step off no line
// of this file runs except clearProviderGroups.

const (
	reasonProviderGroupLeft plumbingevent.Reason = "IdentityProviderGroupLeft"
	reasonProviderGroupKept plumbingevent.Reason = "IdentityProviderGroupKept"

	actionLeaveGroup plumbingevent.Action = "LeaveGroup"

	auditActionLeaveGroup = audit.ActionMembershipLeave

	// maxGroupsPerPass is how many removals one pass of one person sends; the rest follow at the next pass.
	maxGroupsPerPass = 20

	// groupsInMessage and groupsTextLimit limit a list of group paths in a message.
	groupsInMessage = 5
	groupsTextLimit = 300
)

func (e *external) providerGroupsOn() bool { return e.ul != nil && e.ul.ProviderGroups.Enabled }

// leaveView is what one read of a person's groups says.
type leaveView struct {
	unread  error                    // something could not be read: nothing is known about what is left
	special commonv1.ConditionReason // AccountUnknown or Unsupported: no group is looked at
	note    string                   // what to say when no list of groups explains the answer
	gone    bool                     // the account does not exist

	remove   []idp.AccountGroup  // to be left
	refused  []idp.AccountGroup  // the provider refused the last try; tried again, after the others
	declared []idp.AccountGroup  // an object still declares the membership: left alone
	leaving  []idp.AccountGroup  // the object that declares it is being deleted: its controller takes the person out
	kept     []idp.AccountGroup  // kept by the settings
	status   map[string]string   // group id -> the status the provider refused with
	by       map[string][]string // group path -> the objects that declare it
}

// groupsVerdict is what the rest of the pass needs of a leaveView.
type groupsVerdict struct {
	status  metav1.ConditionStatus
	reason  commonv1.ConditionReason
	message string
	// holds: the person is not Deprovisioned, and GrantsRemoved is not True, while this stands.
	holds bool
	// note is what is said beside an end that is reported: the groups kept by the settings, or that none was looked at.
	note string
}

// remaining is how many groups are left that are neither kept by the settings nor being left by the object's own controller.
func (v leaveView) remaining() int { return len(v.remove) + len(v.refused) + len(v.declared) }

func (v leaveView) verdict() groupsVerdict {
	out := groupsVerdict{status: metav1.ConditionFalse, holds: true}
	switch {
	case v.unread != nil:
		out.reason = userlifecyclev1alpha1.ReasonWorking
		out.message = "the person's groups at the identity provider, or what declares them, could not be read, so it is not known whether any is left"
		return out
	case v.special != "":
		out.reason, out.message = v.special, v.note
		if v.special == userlifecyclev1alpha1.ReasonUnsupported {
			// There is nothing this controller can do, ever: it does not hold the end of access back, and the end says so.
			out.holds, out.note = false, v.note
		}
		return out
	}
	var parts []string
	if len(v.refused) > 0 {
		var list []string
		for _, g := range v.refused {
			list = append(list, g.Path+" (status "+v.status[g.ID]+")")
		}
		parts = append(parts, "the identity provider refused to take the person out of: "+groupList(list))
	}
	if len(v.declared) > 0 {
		parts = append(parts, "still declared by an object, so the person is not taken out of: "+groupList(pathsOf(v.declared)))
	}
	if n := len(v.remove); n > 0 {
		parts = append(parts, fmt.Sprintf("%d group(s) are still to be left: %s", n, groupList(pathsOf(v.remove))))
	}
	if n := len(v.leaving); n > 0 {
		parts = append(parts, fmt.Sprintf("%d removal(s) in progress: %s", n, groupList(pathsOf(v.leaving))))
	}
	if len(v.kept) > 0 {
		out.note = "kept by the settings: " + groupList(pathsOf(v.kept))
		parts = append(parts, out.note)
	}
	switch {
	case len(v.refused) > 0:
		out.reason = userlifecyclev1alpha1.ReasonRefused
	case len(v.declared) > 0:
		out.reason = userlifecyclev1alpha1.ReasonDeclaredElsewhere
	case len(v.remove) > 0 || len(v.leaving) > 0:
		out.reason = userlifecyclev1alpha1.ReasonWorking
	default:
		out.status, out.reason, out.holds = metav1.ConditionTrue, userlifecyclev1alpha1.ReasonNothingLeft, false
		if v.note != "" {
			parts = append([]string{v.note}, parts...)
		} else {
			parts = append([]string{"the person is in no group at the identity provider that is not kept by the settings"}, parts...)
		}
	}
	out.message = joinSentences(parts...)
	return out
}

func pathsOf(gs []idp.AccountGroup) []string {
	out := make([]string, len(gs))
	for i, g := range gs {
		out[i] = g.Path
	}
	return out
}

// groupList names at most groupsInMessage groups in at most groupsTextLimit characters and counts the rest.
func groupList(paths []string) string {
	sorted := slices.Clone(paths)
	sort.Strings(sorted)
	var shown []string
	length := 0
	for _, p := range sorted {
		if r := []rune(p); len(r) > groupsTextLimit-3 {
			p = string(r[:groupsTextLimit-3]) + "..."
		}
		n := len([]rune(p))
		if len(shown) > 0 {
			n += 2
		}
		if len(shown) == groupsInMessage || length+n > groupsTextLimit {
			break
		}
		shown, length = append(shown, p), length+n
	}
	out := strings.Join(shown, ", ")
	if rest := len(sorted) - len(shown); rest > 0 {
		out += fmt.Sprintf(" and %d more", rest)
	}
	return out
}

// keptPath: the path, or a group above it, is one the settings keep.
func keptPath(keep []string, path string) bool {
	return slices.ContainsFunc(keep, func(k string) bool { return path == k || strings.HasPrefix(path, k+"/") })
}

// readProviderGroups reads the groups of the person and sorts them. It writes nothing. beforeRemoval reads the groups again after
// what declares them: a membership object that is gone by then had already taken the person out, so the list read last does not
// name that group and no removal is sent (and recorded) for a change that was made already.
func (e *external) readProviderGroups(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle, names personNames, beforeRemoval bool) leaveView {
	none := func(reason commonv1.ConditionReason, note string) leaveView {
		return leaveView{special: reason, note: note}
	}
	if cr.Spec.IdentityProvider == nil {
		return none(userlifecyclev1alpha1.ReasonUnsupported, "no identity provider is named for this person, so no group is looked at")
	}
	id := cr.Status.AccountID
	gw := idp.Pinned(e.gw, id)
	leaver, ok := gw.(idp.GroupLeaver)
	if !ok {
		return none(userlifecyclev1alpha1.ReasonUnsupported, "this identity provider cannot list or change a person's groups, so no group is looked at")
	}
	if names.changed {
		return none(userlifecyclev1alpha1.ReasonAccountUnknown, "the username belongs to another account now: no group is read or taken out")
	}
	username := cr.Spec.Username
	if id == "" {
		switch acc, err := e.gw.Account(ctx, username); {
		case err != nil:
			return leaveView{unread: err}
		case !acc.Found:
			return leaveView{note: "the identity provider has no such account"}
		}
		return none(userlifecyclev1alpha1.ReasonAccountUnknown, "the id of the account is not noted yet: no group is read or taken out by name")
	}

	view, err := e.listAccountGroups(ctx, leaver, id)
	if err != nil {
		return leaveView{unread: err}
	}
	if !beforeRemoval {
		e.noteWhatIsGone(cr, view)
	}
	// A refusal remembered for a group the person is not in any more is forgotten.
	present := map[string]bool{}
	for _, g := range view.remove {
		present[g.ID] = true
	}
	e.back.keepFailed(cr.UID, []string{auditActionLeaveGroup}, present)
	if len(view.remove) == 0 {
		return view
	}
	acc, err := gw.Account(ctx, username)
	if err != nil {
		return leaveView{unread: err}
	}
	if acc.Username != "" {
		username = acc.Username // renamed since: what names the account names it as it is called now
	}
	decls, err := e.declarations(ctx, cr, username, id)
	if err != nil {
		return leaveView{unread: err}
	}
	if beforeRemoval {
		if view, err = e.listAccountGroups(ctx, leaver, id); err != nil {
			return leaveView{unread: err}
		}
	}

	candidates := view.remove
	view.remove = nil
	for _, g := range candidates {
		var held, going []string
		for _, d := range decls {
			switch {
			case !d.isFor(g.Path):
			case d.leaving:
				going = append(going, d.object)
			default:
				held = append(held, d.object)
			}
		}
		switch {
		case len(held) > 0:
			view.declared = append(view.declared, g)
			if view.by == nil {
				view.by = map[string][]string{}
			}
			view.by[g.Path] = held
		case len(going) > 0:
			view.leaving = append(view.leaving, g)
		default:
			if kind, ok := e.back.failedKind(cr.UID, failureKey(auditActionLeaveGroup, g.ID)); ok && refusedStatus(kind) {
				view.refused = append(view.refused, g)
				if view.status == nil {
					view.status = map[string]string{}
				}
				view.status[g.ID] = kind
				continue
			}
			view.remove = append(view.remove, g)
		}
	}
	return view
}

// noteWhatIsGone dates the entries of status.removedGroups whose group the account is not in; the list goes with the account.
func (e *external) noteWhatIsGone(cr *userlifecyclev1alpha1.UserLifecycle, view leaveView) {
	if view.gone {
		cr.Status.RemovedGroups = nil
		return
	}
	present := map[string]bool{}
	for _, g := range append(slices.Clone(view.remove), view.kept...) {
		present[g.ID] = true
	}
	e.markRemoved(cr, present)
}

// listAccountGroups: the groups of the account, those the settings keep set aside; all the others are in remove.
func (e *external) listAccountGroups(ctx context.Context, leaver idp.GroupLeaver, id string) (leaveView, error) {
	list, err := leaver.AccountGroups(ctx, id)
	switch {
	case errors.Is(err, idp.ErrUserNotFound):
		return leaveView{gone: true, note: "the account does not exist any more, and its memberships went with it"}, nil
	case err != nil:
		return leaveView{}, err
	}
	var view leaveView
	for _, g := range list {
		if keptPath(e.ul.ProviderGroups.Keep, g.Path) {
			view.kept = append(view.kept, g)
		} else {
			view.remove = append(view.remove, g)
		}
	}
	return view, nil
}

// refusedStatus: the provider said no, and saying it again will not help by itself.
func refusedStatus(kind string) bool {
	n, err := strconv.Atoi(kind)
	return err == nil && n >= 400 && n < 500 && n != http.StatusNotFound && n != http.StatusRequestTimeout && n != http.StatusTooManyRequests
}

// A declaration is one object that says the person is a member of a group.
type declaration struct {
	object  string // "Kind namespace/name"
	group   string // of a KOG object: the group as it names it
	gm      *groupmembershipv1alpha1.GroupMembership
	leaving bool // it is being deleted
}

func (d declaration) isFor(path string) bool {
	if d.gm != nil {
		return declared.GroupIs(d.gm, path)
	}
	return declared.PathIs(d.group, path)
}

// declarations reads, from the API server and never from a cache, every object of the realm that declares a membership of this
// person: the membership objects of keycloak-config-kog and the GroupMemberships. An id an object declares decides alone, for and
// against; without one, the id the provider reported or the name it names.
func (e *external) declarations(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle, username, id string) ([]declaration, error) {
	o := e.ul.ProviderGroups
	realm := cr.Spec.IdentityProvider.Realm

	gms := &groupmembershipv1alpha1.GroupMembershipList{}
	if err := e.apiReader.List(ctx, gms); err != nil {
		return nil, fmt.Errorf("cannot list GroupMemberships: %w", err)
	}
	var out []declaration
	terminating := map[types.UID]bool{}
	for i := range gms.Items {
		g := &gms.Items[i]
		if !g.DeletionTimestamp.IsZero() {
			terminating[g.UID] = true
		}
		if g.Spec.IdentityProvider.Realm != realm {
			continue
		}
		person := g.Status.UserID == id || declared.NamesPerson(g, username)
		if ids := nonEmpty(g.Spec.AccountID, g.Spec.ExpectedUserID); len(ids) > 0 {
			person = slices.Contains(ids, id)
		}
		if person {
			out = append(out, declaration{object: fmt.Sprintf("%s %s/%s", groupmembershipv1alpha1.GroupMembershipKind, g.Namespace, g.Name),
				gm: g, leaving: !g.DeletionTimestamp.IsZero()})
		}
	}

	kogs, served, err := declared.ListKOG(ctx, e.apiReader, e.kube.RESTMapper(), o.KOGGroup, o.KOGKind)
	if err != nil {
		return nil, err
	}
	if !served && e.warned.first("kog-not-served/"+o.KOGGroup+"/"+o.KOGKind) {
		e.log.Info("The membership kind of keycloak-config-kog is not served, so no object of it declares a membership", "group", o.KOGGroup, "kind", o.KOGKind)
	}
	for i := range kogs {
		k := &kogs[i]
		str := func(path ...string) string { s, _, _ := unstructured.NestedString(k.Object, path...); return s }
		group := str("spec", "group")
		if r := str("spec", "realm"); group == "" || (r != "" && r != realm) {
			continue
		}
		name := str("spec", "username")
		person := str("status", "userId") == id || (name != "" && strings.EqualFold(name, username))
		if ids := nonEmpty(str("spec", "accountId"), str("spec", "expectedUserId")); len(ids) > 0 {
			person = slices.Contains(ids, id)
		}
		if !person {
			continue
		}
		leaving := k.GetDeletionTimestamp() != nil
		for _, r := range k.GetOwnerReferences() {
			leaving = leaving || (r.Kind == groupmembershipv1alpha1.GroupMembershipKind && terminating[r.UID])
		}
		out = append(out, declaration{object: fmt.Sprintf("%s %s/%s", o.KOGKind, k.GetNamespace(), k.GetName()), group: group, leaving: leaving})
	}
	return out, nil
}

func nonEmpty(v ...string) []string {
	return slices.DeleteFunc(v, func(s string) bool { return s == "" })
}

// setProviderGroups writes the condition and the count. The lastTransitionTime moves only when the status does.
func (e *external) setProviderGroups(cr *userlifecyclev1alpha1.UserLifecycle, v leaveView, g groupsVerdict) {
	cond := commonv1.Condition{Type: userlifecyclev1alpha1.TypeProviderGroupsRemoved, Status: g.status, Reason: g.reason, Message: g.message,
		LastTransitionTime: metav1.NewTime(e.clock())}
	if old := cr.Status.GetCondition(userlifecyclev1alpha1.TypeProviderGroupsRemoved); old.Status == cond.Status && !old.LastTransitionTime.IsZero() {
		cond.LastTransitionTime = old.LastTransitionTime
	}
	if e.noList(cr) {
		cond.Message = joinSentences(noListText, cond.Message)
	}
	cr.SetConditions(cond)
	cr.Status.RemainingProviderGroups = nil
	if v.unread == nil && v.special == "" {
		n := v.remaining()
		cr.Status.RemainingProviderGroups = &n
	}
}

// clearProviderGroups takes away what only a Deactivated person has with the step on.
func clearProviderGroups(cr *userlifecyclev1alpha1.UserLifecycle) {
	cr.Status.RemainingProviderGroups = nil
	cr.Status.Conditions = slices.DeleteFunc(cr.Status.Conditions, func(c commonv1.Condition) bool {
		return c.Type == userlifecyclev1alpha1.TypeProviderGroupsRemoved
	})
}

// observeProviderGroups is the part of Observe: the condition, the count, and one Warning event per object that declares a group
// the person is left in, and per group the settings keep them in.
func (e *external) observeProviderGroups(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle, names personNames) *groupsVerdict {
	v := e.readProviderGroups(ctx, cr, names, false)
	if v.unread != nil {
		e.log.Info("Cannot read the groups of the account, or what declares them", "error", v.unread.Error())
	}
	g := v.verdict()
	e.setProviderGroups(cr, v, g)
	for _, group := range v.declared {
		for _, object := range v.by[group.Path] {
			if e.warned.first("groups-declared/" + string(cr.UID) + "/" + object) {
				e.rec.Event(cr, plumbingevent.Warning(reasonProviderGroupKept, actionLeaveGroup,
					fmt.Errorf("user %q stays in group %q: %s declares the membership", cr.Spec.Username, group.Path, object)))
			}
		}
	}
	for _, group := range v.kept {
		if e.warned.first("groups-kept/" + string(cr.UID) + "/" + group.ID) {
			e.rec.Event(cr, plumbingevent.Warning(reasonProviderGroupKept, actionLeaveGroup,
				fmt.Errorf("user %q stays in group %q: the settings keep it (userLifecycle.providerGroups.keep)", cr.Spec.Username, group.Path)))
		}
	}
	return &g
}

// stillDeactivated reads the stored object, from the API server. It is asked once, before the first removal of a pass: when the
// desired state is Active by then nothing is taken out, and a pass that has started removing finishes.
func (e *external) stillDeactivated(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle) (bool, error) {
	fresh := &userlifecyclev1alpha1.UserLifecycle{}
	if err := e.apiReader.Get(ctx, client.ObjectKeyFromObject(cr), fresh); err != nil {
		if apierrors.IsNotFound(err) {
			return false, nil
		}
		return false, errortext.With(err, "cannot read the UserLifecycle before taking the person out of a group")
	}
	return fresh.UID == cr.UID && fresh.DeletionTimestamp == nil && fresh.Spec.State == userlifecyclev1alpha1.StateDeactivated, nil
}

// leaveProviderGroups is the part of Update: at most maxGroupsPerPass removals, one record for each one sent. Every group is
// tried whatever happened to the ones before it; the errors are returned together.
func (e *external) leaveProviderGroups(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle, names personNames) error {
	v := e.readProviderGroups(ctx, cr, names, true)
	if v.unread != nil {
		e.setProviderGroups(cr, v, v.verdict())
		e.log.Info("Cannot read the groups of the account, or what declares them", "error", v.unread.Error())
		return errortext.New("the person's groups at the identity provider, or what declares them, could not be read")
	}
	attempts := append(slices.Clone(v.remove), v.refused...)
	if len(attempts) == 0 {
		e.setProviderGroups(cr, v, v.verdict())
		return nil
	}
	if still, err := e.stillDeactivated(ctx, cr); err != nil || !still {
		return err
	}
	id := cr.Status.AccountID
	leaver, ok := idp.Pinned(e.gw, id).(idp.GroupLeaver)
	if !ok {
		return nil // readProviderGroups said so
	}

	var errs []error
	gone := map[string]bool{}
	for _, g := range attempts[:min(len(attempts), maxGroupsPerPass)] {
		w, err := leaver.LeaveGroup(ctx, id, g.ID)
		if err != nil {
			e.emitGroupLeave(ctx, cr, id, g, w, err)
			e.log.Info("Cannot take the person out of a group", "group", g.Path, "error", err.Error())
			errs = append(errs, errortext.With(err, "cannot take the person out of a group at the identity provider"))
			continue
		}
		gone[g.ID] = true
		if !w.Sent() || w.Status == http.StatusNotFound {
			e.forgetFailure(cr, auditActionLeaveGroup, g.ID)
			e.excluded.Add(ctx, auditActionLeaveGroup, auditing.ReasonAlreadyApplied, 1)
			continue
		}
		e.emitGroupLeave(ctx, cr, id, g, w, nil)
		e.log.Info("Took the person out of a group", "group", g.Path)
		e.rec.Event(cr, plumbingevent.Normal(reasonProviderGroupLeft, actionLeaveGroup,
			fmt.Sprintf("took user %q out of group %q at the identity provider", cr.Spec.Username, g.Path)))
	}

	// What is left now: what was not tried, what failed, what is declared.
	after := v
	after.remove, after.refused, after.status = nil, nil, map[string]string{}
	for _, g := range attempts {
		if gone[g.ID] {
			continue
		}
		if kind, ok := e.back.failedKind(cr.UID, failureKey(auditActionLeaveGroup, g.ID)); ok && refusedStatus(kind) {
			after.refused, after.status[g.ID] = append(after.refused, g), kind
			continue
		}
		after.remove = append(after.remove, g)
	}
	verdict := after.verdict()
	if len(gone) > 0 {
		// Nothing is reported as done before a read says so.
		text := fmt.Sprintf("the person was taken out of %d group(s) in this pass; the groups are read again at the next pass", len(gone))
		if verdict.status == metav1.ConditionTrue {
			verdict = groupsVerdict{status: metav1.ConditionFalse, reason: userlifecyclev1alpha1.ReasonWorking, message: joinSentences(text, verdict.note), holds: true}
		} else {
			verdict.message = joinSentences(text, verdict.message)
		}
	}
	e.setProviderGroups(cr, after, verdict)
	return errors.Join(errs...)
}

// emitGroupLeave records one removal sent to the identity provider, a failed one included. A refusal that repeats unchanged is
// recorded once.
func (e *external) emitGroupLeave(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle, id string, g idp.AccountGroup, w idp.Write, err error) {
	key := failureKey(auditActionLeaveGroup, g.ID)
	if err == nil {
		e.back.clearFailure(cr.UID, key)
	} else if e.back.sameFailure(cr.UID, key, strconv.Itoa(w.Status)) {
		return
	}
	outcome, status := auditing.IdPOutcome(w, err)
	e.audit.Emit(ctx, audit.Event{
		Message:         body(auditActionLeaveGroup, outcome),
		AffectedUser:    cr.Spec.Username,
		AffectedUserUID: id,
		MembershipGroup: g.Path,
		ServerAddress:   e.idpAddress,
		Cause:           causeOf(cr),
		Action:          auditActionLeaveGroup,
		Verb:            "delete",
		HTTPMethod:      w.Method,
		StatusCode:      status,
		Outcome:         outcome,
	})
}
