package groups

import (
	"context"
	"errors"
	"fmt"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"net"
	"sort"
	"strings"

	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	rbacv1 "k8s.io/api/rbac/v1"

	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
)

// A Binding is a role binding or cluster role binding that names a group.
type Binding struct {
	// Kind is "RoleBinding" or "ClusterRoleBinding".
	Kind      string
	Namespace string
	Name      string
}

// Field is the contract's causes[].field: namespace/name, or only the name for a cluster role binding.
func (b Binding) Field() string {
	if b.Namespace == "" {
		return b.Name
	}
	return b.Namespace + "/" + b.Name
}

// Declared is what the installation's settings declare, and would put back: groups of keycloak-config-kog,
// and memberships (a KOG membership nothing else owns, or a GroupMembership that carries Helm ownership).
type Declared struct {
	groups      map[string]bool
	memberships map[string]bool
	gms         []*groupmembershipv1alpha1.GroupMembership // Helm-owned, matched by group at query time
}

// NewDeclared builds a Declared; for tests and for the cluster reader.
func NewDeclared() *Declared {
	return &Declared{groups: map[string]bool{}, memberships: map[string]bool{}}
}

// AddGroup declares a group by its full name.
func (d *Declared) AddGroup(name string) { d.groups[name] = true }

// AddMembership declares that username is a member of the group.
func (d *Declared) AddMembership(group, username string) {
	d.memberships[group+"\x00"+strings.ToLower(username)] = true
}

// HasGroup reports whether the settings declare the group.
func (d *Declared) HasGroup(name string) bool { return d != nil && d.groups[name] }

// HasMembership reports whether the settings declare the membership.
func (d *Declared) HasMembership(group, username string) bool {
	if d == nil {
		return false
	}
	if d.memberships[group+"\x00"+strings.ToLower(username)] {
		return true
	}
	for _, g := range d.gms {
		if gmGroupIs(g, group) && strings.EqualFold(g.Spec.Username, username) {
			return true
		}
	}
	return false
}

// A MembershipObject is a GroupMembership that asks for a person's membership of a group.
type MembershipObject struct {
	Namespace string
	Name      string
}

// Installation is what the service reads from the cluster, and the one thing it ends there.
// Every method fails, never guesses: an unreadable answer is not "nothing found".
type Installation interface {
	// Bindings lists the bindings that name each group, by the group's full name.
	Bindings(ctx context.Context) (map[string][]Binding, error)
	// Declared reads what the installation's settings declare.
	Declared(ctx context.Context) (*Declared, error)
	// Memberships lists the GroupMemberships of the person in the group that the installation does NOT own
	// (no Helm ownership): the ones an access request made, which end with the person's removal.
	Memberships(ctx context.Context, group, username string) ([]MembershipObject, error)
	// End deletes one such GroupMembership. One already gone is not an error.
	End(ctx context.Context, m MembershipObject) error
}

// KOG kinds of keycloak-config-kog the installation declares groups and memberships with.
const (
	kogGroupKind      = "KeycloakGroup"
	kogSubGroupKind   = "KeycloakSubGroup"
	kogMembershipKind = "KeycloakUserGroupMembership"
)

// Cluster implements Installation on the API server.
type Cluster struct {
	// Client reads without a cache: an answer that is minutes old is not good enough before a delete.
	Client client.Client
	// KOGGroup and KOGVersion: the API group and version keycloak-config-kog serves its kinds in.
	KOGGroup   string
	KOGVersion string
	// Realm is the service's realm: an object of another realm is not this realm's (a second realm has its own
	// groups, declared and not). A KOG object that names no realm counts as this one's.
	Realm string
}

var _ Installation = (*Cluster)(nil)

// Bindings implements Installation.
func (c *Cluster) Bindings(ctx context.Context) (map[string][]Binding, error) {
	out := map[string][]Binding{}
	var rbs rbacv1.RoleBindingList
	if err := c.Client.List(ctx, &rbs); err != nil {
		return nil, fmt.Errorf("cannot list role bindings: %w", err)
	}
	for i := range rbs.Items {
		for _, s := range rbs.Items[i].Subjects {
			if s.Kind == rbacv1.GroupKind {
				out[s.Name] = append(out[s.Name], Binding{Kind: "RoleBinding", Namespace: rbs.Items[i].Namespace, Name: rbs.Items[i].Name})
			}
		}
	}
	var crbs rbacv1.ClusterRoleBindingList
	if err := c.Client.List(ctx, &crbs); err != nil {
		return nil, fmt.Errorf("cannot list cluster role bindings: %w", err)
	}
	for i := range crbs.Items {
		for _, s := range crbs.Items[i].Subjects {
			if s.Kind == rbacv1.GroupKind {
				out[s.Name] = append(out[s.Name], Binding{Kind: "ClusterRoleBinding", Name: crbs.Items[i].Name})
			}
		}
	}
	for _, b := range out {
		sort.Slice(b, func(i, j int) bool { return b[i].Field() < b[j].Field() })
	}
	return out, nil
}

func (c *Cluster) listKOG(ctx context.Context, kind string) ([]unstructured.Unstructured, error) {
	l := &unstructured.UnstructuredList{}
	l.SetGroupVersionKind(schema.GroupVersionKind{Group: c.KOGGroup, Version: c.KOGVersion, Kind: kind + "List"})
	if err := c.Client.List(ctx, l); err != nil {
		if meta.IsNoMatchError(err) {
			return nil, nil // keycloak-config-kog is not installed here: it declares nothing
		}
		return nil, fmt.Errorf("cannot list %s: %w", kind, err)
	}
	return l.Items, nil
}

func str(u *unstructured.Unstructured, fields ...string) string {
	s, _, _ := unstructured.NestedString(u.Object, fields...)
	return s
}

func helmOwned(o client.Object) bool {
	return o.GetLabels()["app.kubernetes.io/managed-by"] == "Helm" || o.GetAnnotations()["meta.helm.sh/release-name"] != ""
}

// mine: the KOG object is of the service's realm (or names none).
func (c *Cluster) mine(u *unstructured.Unstructured) bool {
	r := str(u, "spec", "realm")
	return c.Realm == "" || r == "" || r == c.Realm
}

func (c *Cluster) mineGM(g *groupmembershipv1alpha1.GroupMembership) bool {
	return c.Realm == "" || g.Spec.IdentityProvider.Realm == c.Realm
}

// gmGroupIs: the GroupMembership is for the group. A path is compared whole; a legacy bare name resolved to a
// path (status.groupPath) by that path; one not resolved yet is for every group with that last part, the safe side.
func gmGroupIs(g *groupmembershipv1alpha1.GroupMembership, name string) bool {
	switch {
	case strings.HasPrefix(g.Spec.Group, "/"):
		return g.Spec.Group == name
	case g.Status.GroupPath != "":
		return g.Status.GroupPath == name
	}
	return name[strings.LastIndexByte(name, '/')+1:] == g.Spec.Group
}

func (d *Declared) addGM(g *groupmembershipv1alpha1.GroupMembership) {
	d.gms = append(d.gms, g.DeepCopy())
}

func ownedByGroupMembership(u *unstructured.Unstructured) bool {
	for _, r := range u.GetOwnerReferences() {
		if r.Kind == groupmembershipv1alpha1.GroupMembershipKind {
			return true
		}
	}
	return false
}

// Declared implements Installation.
func (c *Cluster) Declared(ctx context.Context) (*Declared, error) {
	d := NewDeclared()
	gs, err := c.listKOG(ctx, kogGroupKind)
	if err != nil {
		return nil, err
	}
	for i := range gs {
		if !c.mine(&gs[i]) {
			continue
		}
		if n := str(&gs[i], "spec", "name"); n != "" {
			if n[0] != '/' {
				n = "/" + n
			}
			d.AddGroup(n)
		}
	}
	subs, err := c.listKOG(ctx, kogSubGroupKind)
	if err != nil {
		return nil, err
	}
	for i := range subs {
		if !c.mine(&subs[i]) {
			continue
		}
		parent, n := str(&subs[i], "spec", "parent"), str(&subs[i], "spec", "name")
		if parent != "" && n != "" {
			d.AddGroup(Join(parent, n))
		}
	}
	ms, err := c.listKOG(ctx, kogMembershipKind)
	if err != nil {
		return nil, err
	}
	for i := range ms {
		if ownedByGroupMembership(&ms[i]) || !c.mine(&ms[i]) {
			continue // the GroupMembership decides (below), or another realm's
		}
		if g, u := str(&ms[i], "spec", "group"), str(&ms[i], "spec", "username"); g != "" && u != "" {
			d.AddMembership(g, u)
		}
	}
	var gms groupmembershipv1alpha1.GroupMembershipList
	if err := c.Client.List(ctx, &gms); err != nil {
		return nil, fmt.Errorf("cannot list GroupMemberships: %w", err)
	}
	for i := range gms.Items {
		g := &gms.Items[i]
		if !c.mineGM(g) || !helmOwned(g) {
			continue
		}
		d.addGM(g)
	}
	return d, nil
}

// Memberships implements Installation.
func (c *Cluster) Memberships(ctx context.Context, group, username string) ([]MembershipObject, error) {
	var gms groupmembershipv1alpha1.GroupMembershipList
	if err := c.Client.List(ctx, &gms); err != nil {
		return nil, fmt.Errorf("cannot list GroupMemberships: %w", err)
	}
	var out []MembershipObject
	for i := range gms.Items {
		g := &gms.Items[i]
		if c.mineGM(g) && gmGroupIs(g, group) && strings.EqualFold(g.Spec.Username, username) && !helmOwned(g) {
			out = append(out, MembershipObject{Namespace: g.Namespace, Name: g.Name})
		}
	}
	return out, nil
}

// End implements Installation.
func (c *Cluster) End(ctx context.Context, m MembershipObject) error {
	gm := &groupmembershipv1alpha1.GroupMembership{}
	gm.Namespace, gm.Name = m.Namespace, m.Name
	if err := c.Client.Delete(ctx, gm); err != nil && !isNotFound(err) {
		return fmt.Errorf("cannot end GroupMembership %s/%s: %w", m.Namespace, m.Name, err)
	}
	return nil
}

func isNotFound(err error) bool {
	return client.IgnoreNotFound(err) == nil
}

// endUnknown: ending an object may have been done although the call failed: a timeout, a cut connection or a 5xx
// from the API server. A clear 4xx, or a connection that was never made, did nothing.
func endUnknown(err error) bool {
	var st apierrors.APIStatus
	if errors.As(err, &st) {
		return st.Status().Code >= 500
	}
	var oe *net.OpError
	if errors.As(err, &oe) && oe.Op == "dial" {
		return false
	}
	return true
}
