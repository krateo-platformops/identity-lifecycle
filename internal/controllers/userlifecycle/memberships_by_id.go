package userlifecycle

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/plumbing/kubeutil/errortext"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// The memberships of a person who leaves are found by the id of the account, as well as by the label.
//
// Where the id comes from: only status.accountID, the account this deactivation is pinned to (found by the username,
// kept across a rename), and status.earlierAccounts, the ones it was about before. Nothing is asked of the identity provider or of authn for this: with no id, nothing is
// matched by id and the label finds what it finds, as before.
//
// An object of a GroupMembership list is looked at when its kind is one of spec.identityResources (in that
// resource's namespace if it names one) or the search is everywhere. For each one in the realm of the UserLifecycle:
//
//   - A DECLARED id (spec.accountId, spec.expectedUserId) decides alone, for and against: equal to the account's id it is the
//     person's, any other one it is somebody else's and is never deleted, also when its label or username say otherwise.
//   - Without a declared id, status.userId is an observation, and can be old (the account behind a name may have been
//     deleted and made again): equal, it is the person's. Another id, observed after the account was disabled: somebody
//     else's, left alone. Another id observed earlier, or with no time: undecided, nothing is deleted, GrantsRemoved says
//     which object it waits for, and the next pass looks again (it settles at the next report of the provider).
//   - No id of any kind: the label alone, as before.
//
// The realm and the provider are compared as the controller resolves them (an empty provider is keycloak); an object whose
// realm is empty is undecided. Not covered: KeycloakUserGroupMembership objects somebody declares without a GroupMembership,
// which only a label finds.
func (e *external) membershipsByID(ctx context.Context, cr *userlifecyclev1alpha1.UserLifecycle, g *grants, searched []string) error {
	ids := accountIDs(cr)
	hook := cr.Spec.IdentityProvider
	if cr.Status.AccountID == "" || hook == nil {
		return nil
	}
	gvr := groupmembershipv1alpha1.GroupMembershipGroupVersionResource
	var namespaces []string // "" is every namespace
	switch {
	case e.searchEverywhere():
		namespaces = []string{""}
	default:
		for _, ref := range cr.Spec.IdentityResources {
			if ref.Group == gvr.Group && ref.Resource == gvr.Resource && ref.Version == gvr.Version {
				namespaces = append(namespaces, ref.Namespace)
			}
		}
	}
	if len(namespaces) == 0 {
		return nil
	}
	for _, ns := range namespaces {
		if ns == "" {
			namespaces = []string{""}
			break
		}
	}

	names := append(append([]string{cr.Spec.Username}, cr.Status.PlatformUsernames...), searched...) // only to link an object to the person; nothing is added to any list
	byUID := map[string]identityItem{}                                                               // what the label (or a previous scope) already found
	for _, it := range g.identities {
		if it.gvr == gvr {
			byUID[it.uid] = it
		}
	}
	var keep []identityItem
	for _, it := range g.identities {
		if it.gvr != gvr {
			keep = append(keep, it)
		}
	}
	seen := map[string]bool{}
	var mine []identityItem
	for _, ns := range namespaces {
		var list *unstructured.UnstructuredList
		var err error
		if ns != "" {
			list, err = e.dyn.Resource(gvr).Namespace(ns).List(ctx, metav1.ListOptions{})
		} else {
			list, err = e.dyn.Resource(gvr).List(ctx, metav1.ListOptions{})
		}
		if err != nil {
			if apierrors.IsNotFound(err) && ns == "" && !e.listsGroupMemberships(cr) {
				return nil // searched for everywhere, and the cluster has no such kind (the controller is not installed): nothing to find
			}
			e.log.Info("Cannot list identity resources", "resource", gvr.String(), "error", err.Error())
			return errortext.With(err, "cannot list identity resources")
		}
		for i := range list.Items {
			o := &list.Items[i]
			uid := string(o.GetUID())
			if seen[uid] {
				continue
			}
			seen[uid] = true
			item := identityItem{gvr: gvr, kind: o.GetKind(), namespace: o.GetNamespace(), name: o.GetName(), uid: uid, resourceVersion: o.GetResourceVersion(), terminating: o.GetDeletionTimestamp() != nil, owned: e.heldByOwner(o.GetLabels())}
			_, foundByLabel := byUID[uid]
			linked := foundByLabel || namesOf(o, names) || declares(o, ids)
			switch d, why := e.decideMembership(o, hook, ids, cr.Status.AccountDisabledAt, linked); d {
			case membershipMine:
				mine = append(mine, item)
			case membershipOther:
				// Never deleted, even when found by the label: it is dropped from what the label found.
				delete(byUID, uid)
				if e.warned.first("membership-other/" + uid) {
					e.log.Info("A GroupMembership of another account is left alone", "namespace", item.namespace, "name", item.name, "why", why)
				}
			case membershipUndecided:
				delete(byUID, uid)
				g.undecided = append(g.undecided, fmt.Sprintf("%s/%s (%s)", item.namespace, item.name, why))
			case membershipLabelOnly:
				if lab, ok := byUID[uid]; ok {
					mine = append(mine, lab)
				}
			}
		}
	}
	// What the label found outside the lists above stays (another namespace of the same kind), as it was.
	for uid, it := range byUID {
		if !seen[uid] {
			keep = append(keep, it)
		}
	}
	g.identities = append(keep, mine...)
	sort.Strings(g.undecided)
	return nil
}

// listsGroupMemberships: spec.identityResources names the kind (an error to list it is then an error, not an absence).
func (e *external) listsGroupMemberships(cr *userlifecyclev1alpha1.UserLifecycle) bool {
	gvr := groupmembershipv1alpha1.GroupMembershipGroupVersionResource
	for _, ref := range cr.Spec.IdentityResources {
		if ref.Group == gvr.Group && ref.Resource == gvr.Resource && ref.Version == gvr.Version {
			return true
		}
	}
	return false
}

type membershipDecision int

const (
	membershipLabelOnly membershipDecision = iota // names no id: left to the label
	membershipMine
	membershipOther
	membershipUndecided
)

// observedMargin: an id observed on a GroupMembership counts as read after the account was disabled only from this long
// after the disabling: one poll of the identity provider plus reserve, so that a report made just before the change
// reached the provider is not taken for a later one.
const observedMargin = 5 * time.Minute

// namesOf: the object's username (declared, or the account's current name the provider reported) is one of the person's names.
func namesOf(o *unstructured.Unstructured, names []string) bool {
	for _, path := range [][]string{{"spec", "username"}, {"status", "username"}} {
		if s, _, _ := unstructured.NestedString(o.Object, path...); s != "" && slices.Contains(names, s) {
			return true
		}
	}
	return false
}

// declares: the object declares the account's id itself.
func declares(o *unstructured.Unstructured, ids []string) bool {
	for _, path := range [][]string{{"spec", "accountId"}, {"spec", "expectedUserId"}} {
		if s, _, _ := unstructured.NestedString(o.Object, path...); slices.Contains(ids, s) {
			return true
		}
	}
	return false
}

// decideMembership: linked says the object has a link to this person (found by the label, or named with one of the person's
// names). "Undecided" needs a link: the memberships of everybody else in the realm are looked at too, and an object of
// somebody else must never hold a leave back.
func (e *external) decideMembership(o *unstructured.Unstructured, hook *userlifecyclev1alpha1.IdentityProviderHook, ids []string, disabledAt *metav1.Time, linked bool) (membershipDecision, string) {
	str := func(path ...string) string { s, _, _ := unstructured.NestedString(o.Object, path...); return s }
	typ := str("spec", "identityProvider", "type")
	if typ == "" {
		typ = "keycloak"
	}
	wantType := hook.Type
	if wantType == "" {
		wantType = "keycloak"
	}
	realm := str("spec", "identityProvider", "realm")
	switch {
	case realm == "" && !linked:
		return membershipLabelOnly, ""
	case realm == "":
		return membershipUndecided, "its realm cannot be told"
	case typ != wantType || realm != hook.Realm:
		return membershipOther, "another provider or realm"
	}
	var declared []string
	for _, v := range []string{str("spec", "accountId"), str("spec", "expectedUserId")} {
		if v != "" {
			declared = append(declared, v)
		}
	}
	if len(declared) > 0 {
		for _, d := range declared {
			if slices.Contains(ids, d) {
				return membershipMine, ""
			}
		}
		return membershipOther, "it declares another account id"
	}
	observed := str("status", "userId")
	switch {
	case observed == "":
		return membershipLabelOnly, ""
	case slices.Contains(ids, observed):
		return membershipMine, ""
	}
	at := observedAt(str("status", "userIdObservedAt"))
	if !linked {
		return membershipOther, "another account id, and nothing links it to this person"
	}
	if disabledAt != nil && !at.IsZero() && at.After(disabledAt.Time.Add(observedMargin)) {
		return membershipOther, "another account id, observed after the account was disabled"
	}
	if at.IsZero() {
		return membershipUndecided, "another account id was observed, with no time"
	}
	return membershipUndecided, "another account id was observed before the account was disabled"
}

func observedAt(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}
	}
	return t
}

// undecidedText names the objects the leave waits for.
func undecidedText(u []string) string { return strings.Join(u, ", ") }
