package userlifecycle

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/krateo-platformops/identity-lifecycle/internal/actionable"
	"github.com/krateo-platformops/plumbing/kubeutil/errortext"
	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	"github.com/krateo-platformops/plumbing/usernames"
	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	"github.com/krateo-platformops/provider-runtime/pkg/meta"
	"go.opentelemetry.io/otel/trace"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/option"
)

// Ending a person's access. The grants that name a Deactivated person are deleted; with the access mark on, the person's
// namespaces carry a label first, so that the policies that make bindings do not make them again; the bindings are searched again
// after the last deletion, and only then is GrantsRemoved True. Everything here is off until the chart turns a part on (see
// option.UserLifecycleOptions); with all of it off no line of this file runs.

const (
	reasonAccessMarked      plumbingevent.Reason = "AccessMarked"
	reasonOwnerNoAnnotation plumbingevent.Reason = "NamespaceOwnerUnknown"
	reasonOwnerUnproven     plumbingevent.Reason = "NamespaceOwnerUnproven"
	reasonAccessUnmarked    plumbingevent.Reason = "AccessUnmarked"
	reasonGrantsCameBack    plumbingevent.Reason = "GrantsCameBack"

	actionMarkAccess plumbingevent.Action = "MarkAccess"

	// backWarnAfter is after how many passes in a row with a binding that came back one Warning event names them.
	backWarnAfter = 5

	// namesInMessage is how many grants a condition message names; the rest are counted.
	namesInMessage = 5
)

func (e *external) searchEverywhere() bool {
	return e.ul != nil && e.ul.Search == option.SearchEverywhere
}
func (e *external) markOn() bool { return e.ul != nil && e.ul.AccessMark.Enabled }
func (e *external) reportShared() bool {
	return e.ul != nil && e.ul.SharedBindings == option.SharedReport
}

// windowOn is endOn for the options before an external exists.
func windowOn(ul *option.UserLifecycleOptions) bool {
	return ul != nil && (ul.PlatformUsername.Block || ul.AccessMark.Enabled || ul.Search == option.SearchEverywhere || ul.SharedBindings == option.SharedReport)
}

// endOn: some part of the end of access is switched on, so GrantsRemoved is computed.
func (e *external) endOn() bool {
	return e.markOn() || e.searchEverywhere() || e.reportShared() || e.blockOn()
}

// signInWindow is how long after the account was disabled the person's names are asked again (an answer counts for windowAnswerKept at
// most) and GrantsRemoved cannot be True, so that a sign-in that was being processed at that moment is covered too: what it writes is
// found and deleted. After the window one fresh answer is always needed.
const signInWindow = 10 * time.Minute

// disabledFrom is the moment from which the account has been disabled, as far as it is known: the latest of the time the lifecycle
// disabled it, the first pass that found somebody else's disabling, and the time the sessions were ended after it. Until one of them is
// known, the first pass that saw the state.
func disabledFrom(cr *userlifecyclev1alpha1.UserLifecycle) (time.Time, bool) {
	var from time.Time
	for _, t := range []*metav1.Time{cr.Status.AccountDisabledAt, cr.Status.AccountDisabledSeenAt, cr.Status.SessionsLoggedOutAt} {
		if t != nil && t.Time.After(from) {
			from = t.Time
		}
	}
	if from.IsZero() && cr.Status.DeactivatedAt != nil {
		from = cr.Status.DeactivatedAt.Time
	}
	return from, !from.IsZero()
}

// windowEnd is when the window of this deactivation ends: counted from the moment the account was disabled (see disabledFrom).
func windowEnd(cr *userlifecyclev1alpha1.UserLifecycle) (time.Time, bool) {
	from, ok := disabledFrom(cr)
	if !ok {
		return time.Time{}, false
	}
	return from.Add(signInWindow), true
}

// inWindow: the end of access is on and the window of this deactivation is still open.
func (e *external) inWindow(cr *userlifecyclev1alpha1.UserLifecycle) bool {
	if !e.endOn() {
		return false
	}
	end, ok := windowEnd(cr)
	return ok && e.clock().Before(end)
}

func (e *external) secondLook() time.Duration {
	if e.ul != nil && e.ul.SecondLook > 0 {
		return e.ul.SecondLook
	}
	return DefaultSecondLook
}

// deletionClock remembers, per UserLifecycle, when the controller last changed something the policies may answer (a deletion, a
// mark): the second look comes only after the second look time. It is gone after a restart; Observe then takes the persisted
// condition for what it was (see observeEnd). A nil *deletionClock remembers nothing.
type deletionClock struct {
	mu sync.Mutex
	at map[types.UID]time.Time
}

func (d *deletionClock) note(uid types.UID, t time.Time) {
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.at == nil {
		d.at = map[types.UID]time.Time{}
	}
	d.at[uid] = t
}

func (d *deletionClock) last(uid types.UID) (time.Time, bool) {
	if d == nil {
		return time.Time{}, false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	t, ok := d.at[uid]
	return t, ok
}

// passCounter counts, per UserLifecycle, the passes in a row in which a binding was found again after it was deleted.
//
// It also remembers, per UserLifecycle, the uids of the bindings whose deletion failed: such a binding is still there, it has not come back.
// This is in memory only: after a restart the set is empty, and it costs one pass in which a binding made shortly before the deletion that
// is refused counts as come back once.
type passCounter struct {
	mu      sync.Mutex
	n       map[types.UID]int
	refused map[types.UID]map[string]bool
	failed  map[types.UID]map[string]string // per UserLifecycle: action and object -> the kind of the last failure recorded in the audit trail
}

// sameFailure says whether a failure of this kind is the one that was recorded last for the key; if it is not, it is noted as the one
// recorded now. An unchanged refusal is recorded once, not on every try. Memory only: after a restart one record is written again.
func (c *passCounter) sameFailure(uid types.UID, key, kind string) bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if last, ok := c.failed[uid][key]; ok && last == kind {
		return true
	}
	if c.failed == nil {
		c.failed = map[types.UID]map[string]string{}
	}
	if c.failed[uid] == nil {
		c.failed[uid] = map[string]string{}
	}
	c.failed[uid][key] = kind
	return false
}

// failedKind is the kind of the failure recorded last for the key.
func (c *passCounter) failedKind(uid types.UID, key string) (string, bool) {
	if c == nil {
		return "", false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	kind, ok := c.failed[uid][key]
	return kind, ok
}

// clearFailure: the write worked, or the object is gone: the next failure for the key is recorded again.
func (c *passCounter) clearFailure(uid types.UID, key string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.failed[uid], key)
	if len(c.failed[uid]) == 0 {
		delete(c.failed, uid)
	}
}

// keepFailed forgets the refusals of deletions of objects that are not listed any more, so that the set cannot grow: only the keys of
// the actions given are looked at.
func (c *passCounter) keepFailed(uid types.UID, actions []string, there map[string]bool) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for key := range c.failed[uid] {
		for _, a := range actions {
			if object, ok := strings.CutPrefix(key, a+"/"); ok && !there[object] {
				delete(c.failed[uid], key)
			}
		}
	}
	if len(c.failed[uid]) == 0 {
		delete(c.failed, uid)
	}
}

// refuse notes a grant whose deletion failed.
func (c *passCounter) refuse(uid types.UID, grant string) {
	if c == nil || grant == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.refused == nil {
		c.refused = map[types.UID]map[string]bool{}
	}
	if c.refused[uid] == nil {
		c.refused[uid] = map[string]bool{}
	}
	c.refused[uid][grant] = true
}

func (c *passCounter) wasRefused(uid types.UID, grant string) bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.refused[uid][grant]
}

// keepRefused forgets the grants that are not there any more, so that the set cannot grow.
func (c *passCounter) keepRefused(uid types.UID, there []grantRef) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for g := range c.refused[uid] {
		if !slices.ContainsFunc(there, func(r grantRef) bool { return r.uid == g }) {
			delete(c.refused[uid], g)
		}
	}
	if len(c.refused[uid]) == 0 {
		delete(c.refused, uid)
	}
}

// forget drops what belonged to the leaving of the person: the counts, the refused grants and the refusals that were recorded. The
// refusal of taking the mark off stays while it lasts, as the mark is taken off in the passes of an Active person: one record, not one
// per pass.
func (c *passCounter) forget(uid types.UID) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.n, uid)
	delete(c.refused, uid)
	for key := range c.failed[uid] {
		if !strings.HasPrefix(key, auditActionMarkRemove+"/") {
			delete(c.failed[uid], key)
		}
	}
	if len(c.failed[uid]) == 0 {
		delete(c.failed, uid)
	}
}

// drop drops everything about the person, the refusal of taking the mark off included (the object is gone).
func (c *passCounter) drop(uid types.UID) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.n, uid)
	delete(c.refused, uid)
	delete(c.failed, uid)
}

func (c *passCounter) add(uid types.UID) int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.n == nil {
		c.n = map[types.UID]int{}
	}
	c.n[uid]++
	return c.n[uid]
}

func (c *passCounter) reset(uid types.UID) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.n, uid)
}

// nextLook is how long until the second look of the UserLifecycle is due, if it is waiting for one: the runtime asks again then, not at
// the poll interval.
func nextLook(d *deletionClock, uid types.UID, look time.Duration, now time.Time) (time.Duration, bool) {
	last, ok := d.last(uid)
	if !ok || now.Sub(last) >= look {
		return 0, false
	}
	return look - now.Sub(last) + time.Second, true
}

// grantRef names a grant that is still there.
type grantRef struct {
	apiVersion, kind, namespace, name string
	reason                            string // Shared or NotDeleted
	waiting                           bool   // its deletion is in progress: the apiserver keeps it until the objects it owns are gone
	created                           time.Time
	uid                               string
}

func (r grantRef) String() string {
	if r.namespace != "" {
		return r.kind + " " + r.namespace + "/" + r.name
	}
	return r.kind + " " + r.name
}

func refsText(refs []grantRef) string {
	names := make([]string, 0, len(refs))
	for _, r := range refs {
		names = append(names, r.String())
	}
	sort.Strings(names)
	if len(names) > namesInMessage {
		return strings.Join(names[:namesInMessage], ", ") + fmt.Sprintf(" and %d more", len(names)-namesInMessage)
	}
	return strings.Join(names, ", ")
}

// isShared: the binding names the person and somebody else (another user, a group, a ServiceAccount). The controller never edits
// such a binding: changing a RoleBinding needs the right to bind its role, which the controller must not have.
func isShared(subjects []rbacv1.Subject, names []string) bool {
	person, other := false, false
	for _, s := range subjects {
		if s.Kind == rbacv1.UserKind && slices.Contains(names, s.Name) {
			person = true
		} else {
			other = true
		}
	}
	return person && other
}

// splitShared takes the bindings out of g that the controller does not delete: with sharedBindings=report, those that name others too.
// Without it nothing is taken out and shared is empty.
func (e *external) splitShared(g grants, names []string) (rest grants, shared []grantRef) {
	if !e.reportShared() {
		return g, nil
	}
	rest = g
	rest.roleBindings, rest.clusterRoleBindings = nil, nil
	for _, rb := range g.roleBindings {
		if isShared(rb.Subjects, names) {
			shared = append(shared, grantRef{apiVersion: rbacv1.SchemeGroupVersion.String(), kind: "RoleBinding", namespace: rb.Namespace, name: rb.Name, reason: userlifecyclev1alpha1.LeftShared})
			continue
		}
		rest.roleBindings = append(rest.roleBindings, rb)
	}
	for _, crb := range g.clusterRoleBindings {
		if isShared(crb.Subjects, names) {
			shared = append(shared, grantRef{apiVersion: rbacv1.SchemeGroupVersion.String(), kind: "ClusterRoleBinding", name: crb.Name, reason: userlifecyclev1alpha1.LeftShared})
			continue
		}
		rest.clusterRoleBindings = append(rest.clusterRoleBindings, crb)
	}
	return rest, shared
}

// refsOf lists the grants g, each with why it is still there.
func refsOf(g grants) []grantRef {
	var out []grantRef
	for _, rb := range g.roleBindings {
		out = append(out, grantRef{apiVersion: rbacv1.SchemeGroupVersion.String(), kind: "RoleBinding", namespace: rb.Namespace, name: rb.Name,
			reason: userlifecyclev1alpha1.LeftNotDeleted, waiting: rb.DeletionTimestamp != nil, created: rb.CreationTimestamp.Time, uid: string(rb.UID)})
	}
	for _, crb := range g.clusterRoleBindings {
		out = append(out, grantRef{apiVersion: rbacv1.SchemeGroupVersion.String(), kind: "ClusterRoleBinding", name: crb.Name,
			reason: userlifecyclev1alpha1.LeftNotDeleted, waiting: crb.DeletionTimestamp != nil, created: crb.CreationTimestamp.Time, uid: string(crb.UID)})
	}
	for _, it := range g.identities {
		out = append(out, grantRef{apiVersion: it.gvr.GroupVersion().String(), kind: it.kind, namespace: it.namespace, name: it.name, reason: userlifecyclev1alpha1.LeftNotDeleted, created: it.created, uid: it.uid})
	}
	return out
}

// --- the mark ---------------------------------------------------------------

// ownerNamespaces reads the namespaces the selector finds (from the API server, never from a cache: it is what decides whether a
// namespace is marked) and sorts them by the owner annotation, which alone says whose a namespace is. owned are the ones whose annotation
// is exactly one of the names; unattributed are the ones that carry none (never marked, named in the status); the others are somebody
// else's and are not looked at again.
func (e *external) ownerNamespaces(ctx context.Context, names []string) (owned []corev1.Namespace, unattributed []string, err error) {
	m := e.ul.AccessMark
	list := &corev1.NamespaceList{}
	if err := e.apiReader.List(ctx, list, client.MatchingLabels(m.NamespaceSelector)); err != nil {
		return nil, nil, errortext.With(err, "cannot list the namespaces of people")
	}
	sort.Slice(list.Items, func(i, j int) bool { return list.Items[i].Name < list.Items[j].Name })
	for _, ns := range list.Items {
		switch who, ok := ns.Annotations[m.OwnerAnnotation]; {
		case !ok || who == "":
			unattributed = append(unattributed, ns.Name)
		case slices.Contains(names, who):
			owned = append(owned, ns)
		}
	}
	return owned, unattributed, nil
}

// markNames are the names a mark is set or taken off by: only the ones that are proven to be this person's on the platform. spec.username
// of a person of the identity provider is the provider's name, which may be somebody else's name on the platform, so it is not one of
// them unless authn was not asked and the name is already the platform's form (the pass then says nothing more than that).
func (n personNames) markNames() []string {
	var names []string
	switch {
	case n.determined:
		names = n.platform
	case n.ok:
		names = inPlatformForm(n.search)
	}
	// A name that could not be noted is not marked: its mark could not be found again. One that another account has is not marked either.
	return slices.DeleteFunc(slices.Clone(names), func(x string) bool { return slices.Contains(n.over, x) || slices.Contains(n.others, x) })
}

// unprovenNames are spec.username and its form on the platform, where no mark is set by them. A namespace that carries one of them is
// named, not marked, when nobodyHolds the name.
func (n personNames) unprovenNames(username string) []string {
	if !n.ok {
		return nil // what keeps the names from being certain is said by itself
	}
	mark := n.markNames()
	return slices.DeleteFunc(unionOfNames([]string{username, usernames.Normalize(username)}), func(x string) bool {
		return x == "" || slices.Contains(mark, x) || slices.Contains(n.over, x)
	})
}

// nobodyHolds: nobody holds the name on the platform, so a namespace that carries it may be named. A name of a local user, a reserved one,
// another identity's, or one of which it cannot be told, is not this person's to speak of. The answer of the pass that determined the names
// is used. A settled pass has none: authn is asked, only for a name that a namespace carries, and the answer is used again as every answer
// of authn is (askAuthn), so a person who is long gone costs no question at each pass. Where authn is not asked at all, there is no such
// answer to go by.
func (e *external) nobodyHolds(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle, n personNames, name string) (bool, error) {
	if n.notAsked || e.names == nil {
		return true, nil
	}
	who, answered := n.holders[name]
	if !answered {
		v, err := e.askAuthn(withoutLimit(ctx), cr, name, nil)
		if err != nil {
			return false, errortext.With(err, "authn did not say who holds a username that a namespace carries")
		}
		who = heldFor(cr, name, v)
	}
	return who == holderNobody, nil
}

// inPlatformForm keeps the names that are already the platform's own form: without authn's answer that is the only case in which a
// provider's name is taken to be the platform's (a name that is not in that form, and so would have to be rewritten, may be somebody
// else's name once it is).
func inPlatformForm(names []string) []string {
	var out []string
	for _, n := range names {
		if n != "" && n == usernames.Normalize(n) {
			out = append(out, n)
		}
	}
	return out
}

// markNamesOf are the names under which the person's namespaces are looked for when a mark is taken off: every name noted during the
// deactivation (status.notedUsernames) and the ones authn confirmed at the last pass that determined them.
func markNamesOf(cr *userlifecyclev1alpha1.UserLifecycle) []string {
	if len(cr.Status.NotedUsernames) > 0 || len(cr.Status.PlatformUsernames) > 0 {
		return unionOfNames(cr.Status.NotedUsernames, cr.Status.PlatformUsernames)
	}
	if cr.Status.GetCondition(userlifecyclev1alpha1.TypeNamesChecked).Reason == userlifecyclev1alpha1.ReasonNamesNotAsked {
		return inPlatformForm([]string{cr.Spec.Username})
	}
	return nil
}

func (e *external) isMarked(ns *corev1.Namespace) bool {
	v, ok := ns.Labels[e.ul.AccessMark.Label]
	return ok && v == e.ul.AccessMark.Value
}

// patchOf patches ns only as the namespace it was read as: it names the UID, which the API server never changes, so it is refused
// when another namespace has the name now (otherNamespace). It does not carry the resourceVersion: a namespace has many writers, and
// the mark must not wait for them.
func patchOf(ns *corev1.Namespace, lbls, annotations map[string]any) client.Patch {
	meta := map[string]any{"uid": ns.GetUID()}
	if lbls != nil {
		meta["labels"] = lbls
	}
	if annotations != nil {
		meta["annotations"] = annotations
	}
	body, _ := json.Marshal(map[string]any{"metadata": meta})
	return client.RawPatch(types.MergePatchType, body)
}

// otherNamespace: the patch was refused because of the UID it names. Another namespace has the name now, and the next pass reads it. The
// API server answers 422 with the cause metadata.uid ("field is immutable"; Kubernetes 1.34 and 1.37). A conflict with that cause counts as well.
func otherNamespace(err error) bool {
	var st apierrors.APIStatus
	if !errors.As(err, &st) || (!apierrors.IsInvalid(err) && !apierrors.IsConflict(err)) || st.Status().Details == nil {
		return false
	}
	return slices.ContainsFunc(st.Status().Details.Causes, func(c metav1.StatusCause) bool { return c.Field == "metadata.uid" })
}

// markNamespaces sets the mark on the person's namespaces that lack it. Right before, authn is asked anew whose the names are, as it is
// before a deletion: an answer it gave earlier may not hold any more. A pass in which no namespace lacks the mark asks nothing, and neither
// does one in which no mark can be set because the policy that limits the controller is not in force.
//
// Where there is no new answer (authn or the identity provider is silent), the names that authn confirmed for this account before, at most
// an hour ago (answersKept), are marked all the same: a person who has left must not keep access because authn is silent. A name that was
// not confirmed for the account is not marked then, and the next pass tries again.
//
// after are the names for the rest of the pass: the new ones when there was an answer.
func (e *external) markNamespaces(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle, names personNames) (after personNames, owned []corev1.Namespace, marked int, err error) {
	if owned, _, err = e.ownerNamespaces(ctx, names.markNames()); err != nil {
		return names, nil, 0, err
	}
	i := slices.IndexFunc(owned, func(ns corev1.Namespace) bool { return !e.isMarked(&ns) })
	if i < 0 {
		return names, owned, 0, nil
	}
	// No mark before it is proven that the policy that limits the controller is in force.
	if err = e.policyInForce(ctx, &owned[i]); err != nil {
		return names, owned, 0, err
	}
	after, toMark := names, names.markNames()
	if !names.notAsked {
		switch anew := e.platformNames(askedAnew(withoutLimit(ctx)), cr); {
		case !anew.unanswered:
			after, toMark = anew, anew.markNames()
			noteNames(cr, after) // stored with the first mark
			if slices.ContainsFunc(names.markNames(), func(name string) bool { return !slices.Contains(toMark, name) }) {
				dropDetermined(cr) // a settled name does not hold any more: the next pass determines them, from this answer
			}
		case !names.determined:
			return names, owned, 0, errortext.New("authn did not say whose the person's name on the platform is, so no mark is set; it is asked again")
		default:
			// What authn did say before it went silent counts.
			toMark = slices.DeleteFunc(toMark, func(name string) bool {
				who, said := anew.holders[name]
				return said && who != holderPerson
			})
		}
	}
	if owned, _, err = e.ownerNamespaces(ctx, toMark); err != nil {
		return after, nil, 0, err
	}
	marked, err = e.setMarks(ctx, cr, owned)
	return after, owned, marked, err
}

// setMarks puts the mark on every namespace that lacks it, before anything is deleted. One record and one event per namespace really
// changed; a namespace that has the mark is not written. Every namespace is tried and the failures are joined; the pass goes on with the deletions
// all the same: a leaver must not keep access because a mark could not be set. GrantsRemoved says MarkMissing then. Only markNamespaces
// calls it, which has proven the policy and the names first.
func (e *external) setMarks(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle, nss []corev1.Namespace) (int, error) {
	set := 0
	var errs []error
	if slices.ContainsFunc(nss, func(ns corev1.Namespace) bool { return !e.isMarked(&ns) }) {
		// The time of the first mark is on the object before it is set: after a restart the second look still counts from it.
		if err := e.commitLastMark(ctx, cr); err != nil {
			return 0, err
		}
	}
	for i := range nss {
		ns := &nss[i]
		if e.isMarked(ns) {
			continue
		}
		err := e.kube.Patch(ctx, ns, patchOf(ns, map[string]any{e.ul.AccessMark.Label: e.ul.AccessMark.Value}, nil))
		e.emitMark(ctx, cr, auditActionMarkSet, ns, err)
		if err != nil {
			// The condition names the namespace; the text the runtime shows does not, and the log does.
			e.log.Info("Cannot mark namespace", "namespace", ns.Name, "error", err.Error())
			if otherNamespace(err) {
				errs = append(errs, &grantNotDeleted{what: fmt.Sprintf("cannot mark namespace %q: it is another one since it was read, the next pass reads it", ns.Name), err: err, public: errortext.With(err, "cannot mark a namespace of the person: it is another one since it was read, the next pass reads it")})
			} else if apierrors.IsForbidden(err) || apierrors.IsInvalid(err) {
				// The control for a policy that refuses everything, which would also pass the dry run: the real write.
				errs = append(errs, &grantNotDeleted{what: fmt.Sprintf("cannot mark namespace %q: the admission policy refuses the mark itself", ns.Name), err: err, public: errortext.With(err, "cannot mark a namespace of the person: the admission policy refuses the mark itself")})
			} else {
				errs = append(errs, &grantNotDeleted{what: fmt.Sprintf("cannot mark namespace %q", ns.Name), err: err, public: errortext.With(err, "cannot mark a namespace of the person")})
			}
			continue // the others are tried all the same
		}
		set++
		e.log.Info("Marked namespace", "namespace", ns.Name)
		e.rec.Event(cr, plumbingevent.Normal(reasonAccessMarked, actionMarkAccess,
			fmt.Sprintf("marked namespace %q (%s=%s): policies that make bindings for user %q do not make them again", ns.Name, e.ul.AccessMark.Label, e.ul.AccessMark.Value, cr.Spec.Username)))
	}
	return set, errors.Join(errs...)
}

// removeMarks takes the mark (and the trigger annotation) off the namespaces that carry it.
func (e *external) removeMarks(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle, nss []corev1.Namespace) error {
	m := e.ul.AccessMark
	var errs []error
	for i := range nss {
		ns := &nss[i]
		if !e.isMarked(ns) {
			continue
		}
		var annotations map[string]any
		if _, ok := ns.Annotations[m.TriggerAnnotation]; ok {
			annotations = map[string]any{m.TriggerAnnotation: nil}
		}
		err := e.kube.Patch(ctx, ns, patchOf(ns, map[string]any{m.Label: nil}, annotations))
		e.emitMark(ctx, cr, auditActionMarkRemove, ns, err)
		if err != nil {
			e.log.Info("Cannot take the mark off namespace", "namespace", ns.Name, "error", err.Error())
			errs = append(errs, &grantNotDeleted{what: fmt.Sprintf("cannot take the mark off namespace %q", ns.Name), err: err, public: errortext.With(err, "cannot take the mark off a namespace of the person")})
			continue
		}
		e.log.Info("Took the mark off namespace", "namespace", ns.Name)
		e.rec.Event(cr, plumbingevent.Normal(reasonAccessUnmarked, actionMarkAccess,
			fmt.Sprintf("took the mark off namespace %q: user %q is Active again", ns.Name, cr.Spec.Username)))
	}
	return errors.Join(errs...)
}

// retrigger changes the trigger annotation of the namespaces, so that the policies that watch them look again: a policy that missed
// the mark would otherwise not look at the namespace until something else changes it.
func (e *external) retrigger(ctx context.Context, nss []corev1.Namespace) error {
	for i := range nss {
		ns := &nss[i]
		stamp := e.clock().UTC().Format(time.RFC3339Nano)
		if err := e.kube.Patch(ctx, ns, patchOf(ns, nil, map[string]any{e.ul.AccessMark.TriggerAnnotation: stamp})); otherNamespace(err) {
			continue // the one that was marked is gone; the next pass finds the other one unmarked, and marks it
		} else if err != nil {
			e.log.Info("Cannot change the trigger annotation of namespace", "namespace", ns.Name, "error", err.Error())
			return errortext.With(err, "cannot change the trigger annotation of a namespace of the person")
		}
	}
	return nil
}

// markedOnActive are the namespaces that carry the mark of a person who is Active: read once per pass, from the API server, only the
// namespaces of people that carry the mark (the mark label is a selector too), so that a pass over an Active person with no mark
// anywhere costs one read of nothing. A marked namespace is this person's when its owner is one of the names noted in the status, or
// the person's own username already in the platform's form; and not when a Deactivated person of another UserLifecycle has the same
// name (that person's mark stays: Deactivated wins). A mark whose owner is neither is not touched.
func (e *external) markedOnActive(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle) ([]corev1.Namespace, error) {
	m := e.ul.AccessMark
	sel := map[string]string{m.Label: m.Value}
	for k, v := range m.NamespaceSelector {
		sel[k] = v
	}
	list := &corev1.NamespaceList{}
	if err := e.apiReader.List(ctx, list, client.MatchingLabels(sel)); err != nil {
		return nil, errortext.With(err, "cannot list the marked namespaces")
	}
	if len(list.Items) == 0 {
		return nil, nil
	}
	mine := append(slices.Clone(markNamesOf(cr)), inPlatformForm([]string{cr.Spec.Username})...)
	kept, err := e.keptByOthers(ctx, cr)
	if err != nil {
		return nil, err
	}
	sort.Slice(list.Items, func(i, j int) bool { return list.Items[i].Name < list.Items[j].Name })
	var out []corev1.Namespace
	for _, ns := range list.Items {
		who := ns.Annotations[m.OwnerAnnotation]
		if who != "" && slices.Contains(mine, who) && !slices.Contains(kept, who) {
			out = append(out, ns)
		}
	}
	return out, nil
}

// keptByOthers are the names whose mark another UserLifecycle that is Deactivated keeps: the names it noted, and, while its names are not
// settled, its username in the platform's form and its account id.
func (e *external) keptByOthers(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle) ([]string, error) {
	list := &userlifecyclev1alpha1.UserLifecycleList{}
	if err := e.kube.List(ctx, list); err != nil {
		return nil, errortext.With(err, "cannot list the UserLifecycles")
	}
	var kept []string
	for i := range list.Items {
		o := &list.Items[i]
		if o.UID == cr.UID || o.Spec.State != userlifecyclev1alpha1.StateDeactivated || meta.WasDeleted(o) {
			continue
		}
		kept = append(kept, markNamesOf(o)...)
		if len(o.Status.PlatformUsernames) == 0 {
			kept = append(kept, inPlatformForm([]string{o.Spec.Username})...)
			if o.Status.AccountID != "" {
				kept = append(kept, o.Status.AccountID)
			}
		}
	}
	return kept, nil
}

// --- GrantsRemoved ----------------------------------------------------------

// endState is what GrantsRemoved is decided from.
type endState struct {
	names          personNames
	username       string
	hasIdP         bool
	enabled        bool // the account exists and is not disabled (at this moment): nothing has ended yet
	signedOut      bool // the sign-out of the account is recorded
	sessionsUnread bool // the open sessions of the account could not be read: it is not known whether the sign-out holds
	markOn         bool
	everyWhere     bool
	unmarked       []string       // the person's namespaces without the mark
	unproven       []string       // namespaces without the mark that carry a name not proven to be the person's
	markByHand     string         // what an administrator does about them
	ownerUnknown   bool           // authn did not say who holds a name that a namespace carries
	deletable      []grantRef     // still there, and the controller deletes them
	shared         []grantRef     // still there, and the controller leaves them
	owned          []string       // memberships that what they belong to takes away
	notBlocked     string         // why the person's usernames are not all blocked at authn ("": they are, or the step is off)
	undecided      []string       // memberships found by account id that are not told apart yet
	pending        bool           // the second look is not due yet
	prevLimited    bool           // the verdict of the pass before was Limited: it does not swing back to Working because a second look is due
	came           []grantRef     // the grants that were made again after the last deletion
	window         bool           // a sign-in that was already in progress may still finish
	groups         *groupsVerdict // the person's groups at the identity provider (nil: the step is off)
	look           time.Duration
}

type verdict struct {
	status          metav1.ConditionStatus
	reason          commonv1.ConditionReason
	message         string
	limitedByConfig bool
}

// decide: True only when nothing is left, the mark is on every namespace of the person, the names are certain, nothing is limited by
// the settings, and the second look is done. The first reason that applies wins, in this order.
func decide(s endState) verdict {
	no := func(r commonv1.ConditionReason, msg string) verdict {
		return verdict{status: metav1.ConditionFalse, reason: r, message: msg}
	}
	switch {
	case s.hasIdP && s.enabled:
		// An account that can sign in has not ended anything, whatever was true before: the next pass disables it and the window counts from then.
		return no(userlifecyclev1alpha1.ReasonWorking, "the account is not disabled at the identity provider (yet, or again): it is disabled at the next pass, and the window of a sign-in in progress counts from then")
	case s.hasIdP && !s.signedOut:
		return no(userlifecyclev1alpha1.ReasonWorking, "the sign-out of the sessions is not recorded yet")
	case s.sessionsUnread:
		return no(userlifecyclev1alpha1.ReasonWorking, "the account or its sessions could not be read at the identity provider, so it is not known whether the sign-out holds")
	case !s.names.ok:
		return no(s.names.reason, s.names.message)
	case s.hasIdP && s.names.reason == userlifecyclev1alpha1.ReasonNamesNotAsked && usernames.Normalize(s.username) != s.username:
		return no(userlifecyclev1alpha1.ReasonNameNotMapped, fmt.Sprintf(
			"authn is not asked which username the person has on the platform, and %q is not in the form authn gives (lower case, letters and digits): grants under another name may exist and are not looked for%s", s.username, notDone))
	case len(s.unmarked) > 0:
		return no(userlifecyclev1alpha1.ReasonMarkMissing, fmt.Sprintf(
			"namespace(s) %s of the person are not marked: bindings that policies make would come back", refsTextNames(s.unmarked)))
	case len(s.came) > 0 && !s.window && (!s.markOn || !s.everyWhere):
		// Deleting does not finish this by itself: with the settings as they are, whatever makes the bindings makes them again.
		v := no(userlifecyclev1alpha1.ReasonLimited, fmt.Sprintf("%d grant(s) are there again after they were deleted: something makes them again, and the settings do not stop that (%s): %s",
			len(s.came), limitedText(s), refsText(s.came)))
		if n := len(s.undecided); n > 0 {
			v.message += fmt.Sprintf("; %d more GroupMembership(s) are not decided yet", n)
		}
		return v // not limitedByConfig: the person has access, and the alert must see this line
	case len(s.undecided) > 0:
		return no(userlifecyclev1alpha1.ReasonMembershipUndecided, fmt.Sprintf(
			"%d GroupMembership(s) hold an account id that is not this person's and may be old, so these are not deleted yet and the search is repeated: %s", len(s.undecided), undecidedText(s.undecided)))
	case len(s.deletable) > 0:
		return no(userlifecyclev1alpha1.ReasonWorking, fmt.Sprintf("%d grant(s) are still there and are being deleted: %s; the search is repeated at least %s after the last deletion",
			len(s.deletable), refsText(s.deletable), s.look))
	case s.groups != nil && s.groups.holds && s.groups.reason == userlifecyclev1alpha1.ReasonWorking:
		return no(userlifecyclev1alpha1.ReasonWorking, s.groups.message)
	case len(s.owned) > 0:
		return no(userlifecyclev1alpha1.ReasonMembershipOwned, fmt.Sprintf(
			"%d GroupMembership(s) of the person belong to something else, which takes them away: they are not deleted, and waited for: %s", len(s.owned), refsTextNames(s.owned)))
	case s.notBlocked != "":
		return no(userlifecyclev1alpha1.ReasonUsernameNotBlocked, s.notBlocked)
	case s.window:
		return no(userlifecyclev1alpha1.ReasonWorking, "a sign-in that was already in progress may still finish: the person's names are asked again until the window ends")
	case s.pending && !(s.prevLimited && (!s.markOn || !s.everyWhere)):
		return no(userlifecyclev1alpha1.ReasonWorking, fmt.Sprintf("nothing is left; the search is repeated once more, at least %s after the last change", s.look))
	case len(s.unproven) > 0:
		return no(userlifecyclev1alpha1.ReasonNamespaceOwnerUnproven, fmt.Sprintf(
			"namespace(s) %s carry the person's name, which is not proven to be this person's on the platform, and are not marked: %s", refsTextNames(s.unproven), s.markByHand))
	case s.ownerUnknown:
		return no(userlifecyclev1alpha1.ReasonIdentityNotChecked, "authn did not say who holds a name that a namespace carries: nothing is reported as done; it is asked again")
	case len(s.shared) > 0:
		return no(userlifecyclev1alpha1.ReasonSharedBindings, fmt.Sprintf(
			"%d binding(s) name the person and others, so they are not touched: an administrator takes the person out of them: %s", len(s.shared), refsText(s.shared)))
	case s.groups != nil && s.groups.holds:
		// Before what the settings leave open: the person still has what these groups give.
		return no(s.groups.reason, s.groups.message)
	case !s.markOn || !s.everyWhere:
		v := no(userlifecyclev1alpha1.ReasonLimited, limitedText(s))
		v.limitedByConfig = true
		return v
	}
	return verdict{status: metav1.ConditionTrue, reason: userlifecyclev1alpha1.ReasonNothingLeft,
		message: "nothing names the person any more, the person's namespaces are marked, and the search was repeated after the last change"}
}

// limitedText says which settings leave the end open.
func limitedText(s endState) string {
	var not []string
	if !s.markOn {
		not = append(not, "the namespaces of the person are not marked (the access mark is off), so bindings that policies make may come back")
	}
	if !s.everyWhere {
		not = append(not, "only bindings that carry the user label, and those in the target namespaces, were looked for (search is not everywhere)")
	}
	return strings.Join(not, "; ")
}

// setGrantsRemoved writes the condition. Its lastTransitionTime moves only when the status does: the runtime's SetConditions writes a
// new time when only the reason or the message changes, which would make an object that swings between two reasons look young for
// ever, and the alert is about how long the end has been unfinished.
func setGrantsRemoved(cr *userlifecyclev1alpha1.UserLifecycle, v verdict, now metav1.Time) {
	cond := commonv1.Condition{Type: userlifecyclev1alpha1.TypeGrantsRemoved, Status: v.status, Reason: v.reason, Message: v.message, LastTransitionTime: now}
	if old := cr.Status.GetCondition(userlifecyclev1alpha1.TypeGrantsRemoved); old.Status == cond.Status && !old.LastTransitionTime.IsZero() {
		cond.LastTransitionTime = old.LastTransitionTime
	}
	cr.SetConditions(cond)
}

// setLeft writes what is still there: at most MaxLeft entries, and how many there are.
func setLeft(cr *userlifecyclev1alpha1.UserLifecycle, refs []grantRef) {
	sort.Slice(refs, func(i, j int) bool {
		a, b := refs[i], refs[j]
		if a.kind != b.kind {
			return a.kind < b.kind
		}
		if a.namespace != b.namespace {
			return a.namespace < b.namespace
		}
		return a.name < b.name
	})
	total := len(refs)
	cr.Status.LeftTotal = &total
	cr.Status.Left = nil
	for _, r := range refs[:min(total, userlifecyclev1alpha1.MaxLeft)] {
		cr.Status.Left = append(cr.Status.Left, userlifecyclev1alpha1.Left{APIVersion: r.apiVersion, Kind: r.kind, Namespace: r.namespace, Name: r.name, Reason: r.reason})
	}
}

// cameBackTolerance is how far before our own record of the last deletion a binding may have been made by the API server's clock and still
// count as made again. The two clocks are not the same: without it a binding made again within the second of the deletion would count as an
// old one for ever when the server's clock is behind. A binding that comes back and is made earlier than that by the server's clock is
// reported as Working, never as True, so nothing is reported as done too early.
const cameBackTolerance = 30 * time.Second

// cameBack: a binding that is not being deleted already, and was made (by the API server's clock) not before the last deletion we recorded
// minus the tolerance, and whose deletion did not fail. One that is simply still there, because its deletion was refused or has not
// happened, has not come back.
func cameBack(lastDeletion *metav1.Time, refs []grantRef, refused func(uid string) bool) []grantRef {
	if lastDeletion == nil {
		return nil
	}
	cut := lastDeletion.Add(-cameBackTolerance)
	var out []grantRef
	for _, r := range refs {
		if !r.waiting && !r.created.Before(cut) && !refused(r.uid) {
			out = append(out, r)
		}
	}
	return out
}

// observeEnd computes GrantsRemoved and what the page shows from it, once per pass. It reports whether a namespace of the person lacks
// the mark, which the pass must then put right (Observe answers "not up to date").
func (e *external) observeEnd(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle, names personNames, found grants, disabled, sessionsUnread bool) (bool, error) {
	ctx, end := e.span(ctx, "userlifecycle.grants-removed")
	defer end()
	now := e.clock()
	prev := cr.Status.GetCondition(userlifecyclev1alpha1.TypeGrantsRemoved)

	var unmarked, unproven, unattributed []string
	markByHand := ""
	ownerUnknown := false
	owned := 0
	if e.markOn() {
		byName := names.unprovenNames(cr.Spec.Username)
		nss, un, err := e.ownerNamespaces(ctx, append(names.markNames(), byName...))
		if err != nil {
			// A leaver must not keep access because the namespaces cannot be listed: the pass goes on (Update deletes), and says so.
			rest, shared := e.splitShared(found, names.search)
			setLeft(cr, append(refsOf(rest), shared...)) // what is still there is said in this pass too
			e.setMarkListFailed(cr, err, now)
			return true, nil
		}
		unattributed, owned = un, len(nss)
		// Each name is asked about once in a pass, however many namespaces carry it, and also when there was no answer.
		type answer struct {
			nobody bool
			err    error
		}
		answers := map[string]answer{}
		for i := range nss {
			owner := nss[i].Annotations[e.ul.AccessMark.OwnerAnnotation]
			switch {
			case e.isMarked(&nss[i]):
			case slices.Contains(names.others, owner) && e.newcomer.renamed && !slices.Contains(names.suspects, owner):
				owned-- // the name was given up after this person's access had ended
			case slices.Contains(names.others, owner) && slices.Contains(names.platform, owner):
				unproven = append(unproven, nss[i].Name) // authn holds the name for this person, and another account has it
			case slices.Contains(byName, owner):
				a, done := answers[owner]
				if !done {
					a.nobody, a.err = e.nobodyHolds(ctx, cr, names, owner)
					answers[owner] = a
					if a.err != nil {
						e.log.Info("authn did not say who holds a username that a namespace carries", "error", a.err.Error())
					}
				}
				// No answer: the namespace is not named and nothing is reported as done. The pass goes on: what is this person's is
				// marked and deleted all the same.
				if a.err != nil {
					ownerUnknown = true
					continue
				}
				if !a.nobody {
					owned-- // somebody else's: not named, and not one of this person's
					continue
				}
				unproven = append(unproven, nss[i].Name)
			default:
				unmarked = append(unmarked, nss[i].Name)
			}
		}
		key := "owner-unproven/" + string(cr.UID)
		if len(unproven) > 0 {
			markByHand = fmt.Sprintf("an administrator sets the label %s=%s on each, or corrects or removes its annotation %s", e.ul.AccessMark.Label, e.ul.AccessMark.Value, e.ul.AccessMark.OwnerAnnotation)
			if e.warned.changed(key, strings.Join(unproven, ",")) {
				e.rec.Event(cr, plumbingevent.Warning(reasonOwnerUnproven, actionMarkAccess,
					fmt.Errorf("namespace(s) %s carry the name of user %q, which is not proven to be this person's on the platform, and are not marked: %s", refsTextNames(unproven), cr.Spec.Username, markByHand)))
			}
		} else if !ownerUnknown {
			e.warned.drop(key) // with no answer, what was said stays said
		}
	}

	rest, shared := e.splitShared(found, names.search)
	deletable := refsOf(rest)
	// Came back: a binding made after the last deletion we recorded (status.lastGrantDeletedAt). One that is simply still there, because the
	// disabling or the sign-out has not worked yet, or because its deletion was refused, has not come back.
	came := cameBack(cr.Status.LastGrantDeletedAt, deletable, func(g string) bool { return e.back.wasRefused(cr.UID, g) })
	e.cameBack = len(came) > 0
	if e.cameBack {
		if e.back.add(cr.UID) == backWarnAfter {
			e.rec.Event(cr, plumbingevent.Warning(reasonGrantsCameBack, actionRevokeGrant,
				fmt.Errorf("grants of user %q came back in %d passes in a row, after they were deleted (something makes them again): %s",
					cr.Spec.Username, backWarnAfter, refsText(came))))
		}
	} else {
		e.back.reset(cr.UID) // "in a row" is in a row
	}
	e.back.keepRefused(cr.UID, deletable)
	thereNow := map[string]bool{}
	for _, g := range deletable {
		thereNow[g.uid] = true
	}
	e.back.keepFailed(cr.UID, []string{auditActionRevokeBinding, auditActionRevokeIdentity}, thereNow)

	// The second look: not before the look time after the last change. After a restart nothing is remembered, and a stored time may be
	// older than a deletion whose time was not written yet (a refused deletion that works now is committed only after it is made): a
	// condition that is False, whatever its reason, then says the end was not finished, so there may have been a change, and the time
	// is taken from now. An empty condition (the first pass) and a True one do not wait longer.
	pending := false
	last, ok := e.deletions.last(cr.UID)
	remembered := ok
	if !ok && prev.Status == metav1.ConditionFalse {
		e.deletions.note(cr.UID, now)
		last, ok, remembered = now, true, true
	}
	for _, at := range []*metav1.Time{cr.Status.LastGrantDeletedAt, cr.Status.LastMarkSetAt} {
		if at != nil && at.Time.After(last) {
			last, ok = at.Time, true // committed before the deletion or the mark: also after a restart
		}
	}
	if ok && !remembered {
		// Taken from the stored times: remembered, so that the rule above is only for the first pass of a process.
		e.deletions.note(cr.UID, last)
	}
	if ok {
		pending = now.Sub(last) < e.secondLook()
	}

	notBlocked := ""
	if e.blockDue(cr) {
		notBlocked = notBlockedText(cr)
	}
	v := decide(endState{owned: found.owned, notBlocked: notBlocked, names: names, username: cr.Spec.Username, hasIdP: cr.Spec.IdentityProvider != nil, enabled: !disabled, signedOut: cr.Status.SessionsLoggedOutAt != nil, sessionsUnread: sessionsUnread, markOn: e.markOn(), everyWhere: e.searchEverywhere(),
		unmarked: unmarked, unproven: unproven, markByHand: markByHand, ownerUnknown: ownerUnknown, undecided: found.undecided, deletable: deletable, shared: shared, pending: pending, prevLimited: prev.Status == metav1.ConditionFalse && prev.Reason == userlifecyclev1alpha1.ReasonLimited, came: came, window: e.inWindow(cr), groups: e.groups, look: e.secondLook()})
	// The read from the API server is made when the condition becomes True (or the generation changed); afterwards the search in the cache
	// is enough, and it sets the condition back to False when something appears.
	if v.status == metav1.ConditionTrue && (prev.Status != metav1.ConditionTrue || cr.Status.GrantsRemovedObservedGeneration != cr.Generation) {
		v = e.finalRead(ctx, finalReadNames(names), v)
	}
	if v.status == metav1.ConditionTrue && e.groups != nil {
		v.message = joinSentences(v.message, e.groups.note) // the groups the person is left in are said beside the end
	}
	var notes []string
	if e.markOn() {
		switch {
		case len(unattributed) > 0:
			// Never marked, and named; it does not keep GrantsRemoved from being True by itself (one broken namespace would block every
			// leaver): the second look is what catches bindings that come back there.
			note := fmt.Sprintf("owner unknown (no %s): %s", e.ul.AccessMark.OwnerAnnotation, refsTextNames(unattributed))
			v.message = joinSentences(v.message, note)
			notes = append(notes, note)
			if e.warned.changed("owner-unknown/"+string(cr.UID), strings.Join(unattributed, ",")) {
				e.rec.Event(cr, plumbingevent.Warning(reasonOwnerNoAnnotation, actionMarkAccess,
					fmt.Errorf("namespace(s) of people without %s are not marked: %s", e.ul.AccessMark.OwnerAnnotation, refsTextNames(unattributed))))
			}
		}
		if owned == 0 {
			note := fmt.Sprintf("no namespace of this person was found (owner annotation %s)", e.ul.AccessMark.OwnerAnnotation)
			v.message = joinSentences(v.message, note)
			notes = append(notes, note)
		}
	}
	e.endNotes = joinSentences(notes...) // the deleting pass of this same reconcile keeps them in its own text
	cr.Status.GrantsRemovedObservedGeneration = cr.Generation
	setLeft(cr, append(deletable, shared...))
	setGrantsRemoved(cr, v, metav1.NewTime(now))
	e.reportNotRemoved(ctx, cr, v, now)
	return len(unmarked) > 0, nil
}

// reportNotRemoved writes the one line per pass and object that the alert reads: fixed text, the reason, how long GrantsRemoved has been
// False, the uid, the trace. No name, no username, no namespace: the logger has none of the object's values.
func (e *external) reportNotRemoved(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle, v verdict, now time.Time) {
	if v.status != metav1.ConditionFalse || e.plainLog == nil {
		return
	}
	age := now.Sub(cr.Status.GetCondition(userlifecyclev1alpha1.TypeGrantsRemoved).LastTransitionTime.Time)
	kv := []any{"reason", string(v.reason), "ageSeconds", int64(max(age, 0) / time.Second), "uid", string(cr.UID)}
	if v.limitedByConfig {
		kv = append(kv, "limitedByConfig", true)
	}
	if sc := trace.SpanContextFromContext(ctx); sc.HasTraceID() {
		kv = append(kv, "traceId", sc.TraceID().String())
	}
	e.plainLog.Info("grants not removed", kv...)
}

// clearEnd takes away what only a Deactivated person has.
func clearEnd(cr *userlifecyclev1alpha1.UserLifecycle) {
	cr.Status.DeactivatedAt, cr.Status.AccessEndsBy, cr.Status.AccountDisabledSeenAt, cr.Status.LastGrantDeletedAt, cr.Status.LastMarkSetAt = nil, nil, nil, nil, nil
	cr.Status.GrantsRemovedObservedGeneration, cr.Status.Left, cr.Status.LeftTotal = 0, nil, nil
	cr.Status.GrantsRemovedNotBefore = nil
	cr.Status.AccountDeletion = nil
	cr.Status.Conditions = slices.DeleteFunc(cr.Status.Conditions, func(c commonv1.Condition) bool {
		return c.Type == userlifecyclev1alpha1.TypeGrantsRemoved
	})
	clearProviderGroups(cr)
}

// workReason is whether the GrantsRemoved verdict of this pass is still the one about the work (nothing written yet, Working, or a mark that
// was missing and has just been set), and not a reason about the names or the settings that the work does not change.
func workReason(cr *userlifecyclev1alpha1.UserLifecycle) bool {
	c := cr.GetCondition(userlifecyclev1alpha1.TypeGrantsRemoved)
	switch c.Reason {
	case "", userlifecyclev1alpha1.ReasonWorking, userlifecyclev1alpha1.ReasonMarkMissing:
		return true
	}
	return false
}

// refsTextNames lists at most five names and counts the rest.
func refsTextNames(names []string) string {
	if len(names) <= namesInMessage {
		return strings.Join(names, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(names[:namesInMessage], ", "), len(names)-namesInMessage)
}

// commitLastDeletion writes status.lastGrantDeletedAt to the API server, as a write of its own, before the first deletion of a pass is
// sent: the status of Update is saved by the runtime only afterwards, and would be lost in a crash. The write carries the resourceVersion of the
// object in hand: when the stored object is newer, or the write fails for any other reason, nothing is deleted in this pass. The object in
// hand takes over the new resourceVersion, so that the runtime's own write after the pass does not conflict.
func (e *external) commitLastDeletion(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle) error {
	return e.commitChange(ctx, cr, "lastGrantDeletedAt", "deletion", func(at *metav1.Time) { cr.Status.LastGrantDeletedAt = at })
}

// commitLastMark is the same for the first mark of a pass: status.lastMarkSetAt, before the mark is set. Both also store status.notedUsernames.
func (e *external) commitLastMark(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle) error {
	return e.commitChange(ctx, cr, "lastMarkSetAt", "mark", func(at *metav1.Time) { cr.Status.LastMarkSetAt = at })
}

func (e *external) commitChange(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle, field, what string, keep func(*metav1.Time)) error {
	at := metav1.NewTime(e.clock())
	rv := cr.GetResourceVersion()
	if rv == "" {
		return errortext.New("cannot record the time: the object has no resourceVersion; the pass ends here")
	}
	// Only on the object as it was read: a status that was written since (a return to Active, the time of a disabling) is not
	// overwritten, and nothing is changed by a pass that started from an older state. The conflict ends the pass; the next one
	// starts from the newer object.
	status := map[string]any{field: at}
	if len(cr.Status.NotedUsernames) > 0 {
		// The names noted at this pass are stored before anything is marked or deleted on their account: the status of Update is saved by
		// the runtime only afterwards.
		status["notedUsernames"] = cr.Status.NotedUsernames
	}
	patch := map[string]any{"status": status, "metadata": map[string]any{"resourceVersion": rv}}
	body, err := json.Marshal(patch)
	if err != nil {
		return err
	}
	written := &userlifecyclev1alpha1.UserLifecycle{ObjectMeta: metav1.ObjectMeta{Name: cr.Name, Namespace: cr.Namespace}}
	if err := e.kube.Status().Patch(ctx, written, client.RawPatch(types.MergePatchType, body)); err != nil {
		if apierrors.IsConflict(err) {
			return &staleObjectError{what: "the time of the " + what, err: err}
		}
		return errortext.With(err, "cannot record the time; the pass ends here")
	}
	keep(&at)
	cr.SetResourceVersion(written.GetResourceVersion())
	e.deletions.note(cr.UID, at.Time)
	return nil
}

// staleObjectError is a pass that started from an object that is not the stored one any more (another version, or another object of the
// same name): nothing is changed in that pass. It is not a failure of the work, and it is not the refusal of a namespace.
type staleObjectError struct {
	what     string
	err      error
	recorded bool // what the pass wanted to record is stored on the newer object
}

func (e *staleObjectError) Error() string {
	if e.recorded {
		return e.err.Error()
	}
	return fmt.Sprintf("cannot record %s: the object is not the stored one any more; the pass ends here: %v", e.what, e.err)
}

func (e *staleObjectError) Unwrap() error {
	if e.recorded {
		return e.err
	}
	return errortext.With(e.err, "the object is not the stored one any more; the pass ends here")
}

// disabledTries is how often commitDisabled reads the stored object and writes again, when the object keeps changing.
const disabledTries = 5

// commitDisabled stores at once that this lifecycle disabled the account: status.accountDisabledAt, status.accountID (the account belongs to
// the fact: a return to Active enables that account), and sessionsLoggedOutAt removed (there may be sessions from after an earlier logout).
//
// First on the object as it was read, with its resourceVersion. When the stored object is newer, the fact is still stored, because it cannot
// be found out again, and it is stored on the object that is there now: that object is read from the API server (never from the cache), and
// written only if it is the same object (the uid; an object of the same name made anew is another one, and nothing is written), if its
// status.accountID is empty or this account, and without replacing a later accountDisabledAt that is stored (that one stays, and counts as
// recorded). It is written with the resourceVersion of what was read, and when that conflicts too it is read again, disabledTries times,
// then the pass fails. The object may be Active again by then (spec.state): the fact is written all the same, since it is what lets the
// return enable the account.
//
// Whatever the way, once the object in hand was not the stored one the version is not taken over, and an error ends the pass before
// anything else is done: the next pass starts from the stored object.
func (e *external) commitDisabled(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle) error {
	rv := cr.GetResourceVersion()
	if rv == "" {
		return errortext.New("cannot record that the account was disabled: the object has no resourceVersion")
	}
	at, id := cr.Status.AccountDisabledAt, cr.Status.AccountID
	write := func(version string) (string, error) {
		status := map[string]any{"accountDisabledAt": at, "sessionsLoggedOutAt": nil}
		if id != "" {
			status["accountID"] = id
		}
		body, err := json.Marshal(map[string]any{"status": status, "metadata": map[string]any{"resourceVersion": version}})
		if err != nil {
			return "", err
		}
		written := &userlifecyclev1alpha1.UserLifecycle{ObjectMeta: metav1.ObjectMeta{Name: cr.Name, Namespace: cr.Namespace}}
		err = e.kube.Status().Patch(ctx, written, client.RawPatch(types.MergePatchType, body))
		return written.GetResourceVersion(), err
	}
	newRV, err := write(rv)
	if err == nil {
		cr.SetResourceVersion(newRV)
		return nil
	}
	stale := func(why error) error {
		return &staleObjectError{what: "that the account was disabled", err: why}
	}
	if apierrors.IsNotFound(err) {
		return stale(errortext.New("the object is gone"))
	}
	if !apierrors.IsConflict(err) {
		return errortext.With(err, "cannot record that the account was disabled")
	}
	for try := 0; try < disabledTries; try++ {
		fresh := &userlifecyclev1alpha1.UserLifecycle{}
		if err := e.apiReader.Get(ctx, client.ObjectKeyFromObject(cr), fresh); err != nil {
			if apierrors.IsNotFound(err) {
				return stale(errortext.New("the object is gone"))
			}
			return errortext.With(err, "cannot record that the account was disabled: the stored object cannot be read")
		}
		if fresh.GetUID() != cr.GetUID() {
			return stale(errortext.New("an object of the same name was made anew, and it is not written to"))
		}
		if fresh.Status.AccountID != "" && fresh.Status.AccountID != id {
			return errortext.New("cannot record that the account was disabled: the stored object is about another account, and it is not written to")
		}
		if fresh.Status.AccountDisabledAt != nil && at != nil && fresh.Status.AccountDisabledAt.Time.After(at.Time) {
			return stale(errortext.New("a later disabling is stored and is kept"))
		}
		if _, err := write(fresh.GetResourceVersion()); err == nil {
			return &staleObjectError{what: "that the account was disabled", err: errortext.New("the disabling was recorded on the newer object; this pass ends here"), recorded: true}
		} else if !apierrors.IsConflict(err) {
			return errortext.With(err, "cannot record that the account was disabled")
		}
	}
	return errortext.New("cannot record that the account was disabled: the object changed several times in a row, so nothing else is done in this pass")
}

// joinSentences puts the parts of a message together with "; ", leaving out the empty ones.
func joinSentences(parts ...string) string {
	var out []string
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return strings.Join(out, "; ")
}

func (e *external) setMarkListFailed(cr *userlifecyclev1alpha1.UserLifecycle, err error, now time.Time) {
	cr.Status.GrantsRemovedObservedGeneration = cr.Generation
	setGrantsRemoved(cr, verdict{status: metav1.ConditionFalse, reason: userlifecyclev1alpha1.ReasonMarkMissing, message: actionable.Text(err)}, metav1.NewTime(now))
}

// policyProbeLabel is a label the controller must not write: the admission policy allows it the mark label and the trigger annotation only.
const policyProbeLabel = "identity.krateo.io/policy-probe"

// policyInForce proves that the admission policy is in force: a server-side dry run of a write it must refuse. Only a refusal that names
// the policy counts; accepted, or refused for another reason, is "not in force" and no mark is set (the deletions go on). This covers the
// policy, its binding and its failure policy in one, changes nothing, and needs no right to read policies.
func (e *external) policyInForce(ctx context.Context, ns *corev1.Namespace) error {
	name := e.ul.AccessMark.PolicyName
	err := e.kube.Patch(ctx, ns.DeepCopy(), patchOf(ns, map[string]any{policyProbeLabel: "probe"}, nil), client.DryRunAll)
	if err != nil && (apierrors.IsForbidden(err) || apierrors.IsInvalid(err)) && strings.Contains(err.Error(), "'"+name+"'") {
		return nil
	}
	if err == nil {
		return actionable.With(errortext.New("the admission policy is not in force: a write it must refuse was accepted, so no mark is set"),
			fmt.Sprintf("the admission policy %q is not in force: a write it must refuse was accepted, so no mark is set", name))
	}
	return actionable.With(errortext.With(err, "the admission policy is not in force: a write it must refuse was refused for another reason, so no mark is set"),
		fmt.Sprintf("the admission policy %q is not in force: a write it must refuse was refused for another reason (%s), so no mark is set", name,
			errortext.PublicText(err, errortext.Object{}, "")))
}

// setAccessEndsBy works out status.accessEndsBy: the moment the account was really disabled, plus the session lifetime and the margin.
// The moment is status.accountDisabledAt; when somebody else disabled the account it is the first pass that found it disabled, which is
// kept. Missing while the account is not disabled, without an identity-provider hook, and with a lifetime of zero. Worked out at every
// pass, so that a changed setting gives a new time.
func (e *external) setAccessEndsBy(cr *userlifecyclev1alpha1.UserLifecycle, disabled bool) {
	cr.Status.AccessEndsBy = nil
	if !disabled {
		// Nothing has ended while the account can sign in: a time noted for an earlier disabling by somebody else is not this one's.
		cr.Status.AccountDisabledSeenAt = nil
		return
	}
	if cr.Status.AccountDisabledAt == nil && cr.Status.AccountDisabledSeenAt == nil && (e.endOn() || e.list != nil || (e.ul != nil && e.ul.SessionLifetimeSeconds > 0)) {
		at := metav1.NewTime(e.clock())
		cr.Status.AccountDisabledSeenAt = &at // somebody else disabled it: the first pass that found it so
	}
	from, ok := disabledFrom(cr)
	if !ok || cr.Spec.IdentityProvider == nil || e.ul == nil || e.ul.SessionLifetimeSeconds <= 0 {
		return
	}
	if cr.Status.SessionsLoggedOutAt == nil {
		return // the time counts from the sign-out too: there is none until it is recorded
	}
	end := metav1.NewTime(from.Add(time.Duration(e.ul.SessionLifetimeSeconds+e.ul.SessionEndMarginSeconds) * time.Second))
	cr.Status.AccessEndsBy = &end
}

// setGrantsRemovedNotBefore notes the end of the window, for whoever shows how far a deactivation is. Before the account is
// disabled there is no window yet: a time counted from anything else could be earlier than the true one.
func (e *external) setGrantsRemovedNotBefore(cr *userlifecyclev1alpha1.UserLifecycle, disabled bool) {
	cr.Status.GrantsRemovedNotBefore = nil
	if !disabled || !e.endOn() {
		return
	}
	if end, ok := windowEnd(cr); ok {
		at := metav1.NewTime(end)
		cr.Status.GrantsRemovedNotBefore = &at
	}
}

// finalReadNames: the names the last read looks for: the person's, and the ones of which it cannot be told whose they are (a binding
// under one of those keeps the end from being reported either).
func finalReadNames(n personNames) []string {
	return append(slices.Clone(n.search), n.suspects...)
}

// finalPageSize is the page of the read that comes before True.
const finalPageSize = 500

// finalRead is the one read straight from the API server (never the cache) that comes before GrantsRemoved becomes True: every
// RoleBinding and ClusterRoleBinding, in pages, looked at for a subject that is one of the person's names. A binding found, or a page
// that fails (any error, a 410 included, ends the whole read; the next pass starts from the beginning), keeps it from being True. It runs
// only when everything else says True, not at every pass while it is False.
func (e *external) finalRead(ctx context.Context, names []string, v verdict) verdict {
	working := func(msg string) verdict {
		return verdict{status: metav1.ConditionFalse, reason: userlifecyclev1alpha1.ReasonWorking, message: msg}
	}
	named := func(subjects []rbacv1.Subject) bool {
		return slices.ContainsFunc(subjects, func(s rbacv1.Subject) bool {
			return s.Kind == rbacv1.UserKind && slices.Contains(names, s.Name)
		})
	}
	var found []grantRef
	token := ""
	for {
		list := &rbacv1.RoleBindingList{}
		if err := e.apiReader.List(ctx, list, client.Limit(finalPageSize), client.Continue(token)); err != nil {
			return working(fmt.Sprintf("the last read of all bindings from the API server failed (%v): nothing is reported as done until it has been read to the end", err))
		}
		for _, rb := range list.Items {
			if named(rb.Subjects) {
				found = append(found, grantRef{kind: "RoleBinding", namespace: rb.Namespace, name: rb.Name})
			}
		}
		if token = list.Continue; token == "" {
			break
		}
	}
	for {
		list := &rbacv1.ClusterRoleBindingList{}
		if err := e.apiReader.List(ctx, list, client.Limit(finalPageSize), client.Continue(token)); err != nil {
			return working(fmt.Sprintf("the last read of all bindings from the API server failed (%v): nothing is reported as done until it has been read to the end", err))
		}
		for _, crb := range list.Items {
			if named(crb.Subjects) {
				found = append(found, grantRef{kind: "ClusterRoleBinding", name: crb.Name})
			}
		}
		if token = list.Continue; token == "" {
			break
		}
	}
	if len(found) > 0 {
		return working(fmt.Sprintf("the last read of all bindings from the API server still finds %d: %s", len(found), refsText(found)))
	}
	return v
}

// errorTextLimit is how many characters of one error a message keeps.
const errorTextLimit = 300

// collectedErrors is what a pass that tried every grant returns: the first namesInMessage errors, each cut, and how many more there are. The
// text is the same in the condition and in the error; errors.Is and errors.As find every one of them. The order is stable (by text, the
// conflicts last: an API error found first in the tree is not a conflict while another kind is there), so the text does not change from one
// pass to the next.
type collectedErrors struct{ errs []error }

func collect(errs []error) error {
	if len(errs) == 0 {
		return nil
	}
	sorted := slices.Clone(errs)
	sort.SliceStable(sorted, func(i, j int) bool {
		ci, cj := apierrors.IsConflict(sorted[i]), apierrors.IsConflict(sorted[j])
		if ci != cj {
			return !ci
		}
		return sorted[i].Error() < sorted[j].Error()
	})
	return &collectedErrors{errs: sorted}
}

func (c *collectedErrors) Error() string {
	var parts []string
	for _, err := range c.errs[:min(len(c.errs), namesInMessage)] {
		text := err.Error()
		if r := []rune(text); len(r) > errorTextLimit {
			text = string(r[:errorTextLimit]) + "..."
		}
		parts = append(parts, text)
	}
	out := strings.Join(parts, "; ")
	if len(c.errs) > namesInMessage {
		out += fmt.Sprintf("; and %d more", len(c.errs)-namesInMessage)
	}
	return out
}

func (c *collectedErrors) Unwrap() []error { return c.errs }
