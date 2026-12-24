package groups

import (
	"context"
	"errors"
	"fmt"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"log/slog"
	"net"
	"sort"
	"strings"
	"sync"

	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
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

// An Object is an object on the cluster that declares a group or a membership.
type Object struct {
	Kind      string
	Namespace string
	Name      string
}

// String is "Kind namespace/name".
func (o Object) String() string { return o.Kind + " " + o.Field() }

// Field is "namespace/name".
func (o Object) Field() string {
	if o.Namespace == "" {
		return o.Name
	}
	return o.Namespace + "/" + o.Name
}

// Declared is what objects on the cluster declare and would put back: groups of keycloak-config-kog (the
// installation's settings, a tenant platform's chart, another blueprint: whoever made them), and memberships (a KOG
// membership nothing else owns, or a GroupMembership that carries Helm ownership). It remembers WHICH objects.
type Declared struct {
	groups      map[string][]Object
	memberships map[string][]Object
	gms         []*groupmembershipv1alpha1.GroupMembership // Helm-owned, matched by group at query time
}

// NewDeclared builds a Declared; for tests and for the cluster reader.
func NewDeclared() *Declared {
	return &Declared{groups: map[string][]Object{}, memberships: map[string][]Object{}}
}

// AddGroup declares a group by its full name, by the objects given (none: a declaration of no known object).
func (d *Declared) AddGroup(name string, by ...Object) {
	d.groups[name] = append(d.groups[name], by...)
}

// AddMembership declares that username is a member of the group.
func (d *Declared) AddMembership(group, username string, by ...Object) {
	k := group + "\x00" + strings.ToLower(username)
	d.memberships[k] = append(d.memberships[k], by...)
}

// HasGroup reports whether the cluster declares the group.
func (d *Declared) HasGroup(name string) bool {
	if d == nil {
		return false
	}
	_, ok := d.groups[name]
	return ok
}

// GroupBy: the objects that declare the group, sorted.
func (d *Declared) GroupBy(name string) []Object {
	if d == nil {
		return nil
	}
	return sortedObjects(d.groups[name])
}

// declaresName: the object names its person, and by this name. A membership by account id whose name the provider has not reported
// yet names nobody: it must never match an empty username.
func declaresName(g *groupmembershipv1alpha1.GroupMembership, username string) bool {
	n := g.DeclaredUsername()
	return n != "" && strings.EqualFold(n, username)
}

// HasMembership reports whether the cluster declares the membership.
func (d *Declared) HasMembership(group, username string) bool {
	if d == nil {
		return false
	}
	if _, ok := d.memberships[group+"\x00"+strings.ToLower(username)]; ok {
		return true
	}
	for _, g := range d.gms {
		if gmGroupIs(g, group) && declaresName(g, username) {
			return true
		}
	}
	return false
}

// MembershipBy: the objects that declare the membership, sorted.
func (d *Declared) MembershipBy(group, username string) []Object {
	if d == nil {
		return nil
	}
	out := append([]Object(nil), d.memberships[group+"\x00"+strings.ToLower(username)]...)
	for _, g := range d.gms {
		if gmGroupIs(g, group) && declaresName(g, username) {
			out = append(out, Object{Kind: groupmembershipv1alpha1.GroupMembershipKind, Namespace: g.Namespace, Name: g.Name})
		}
	}
	return sortedObjects(out)
}

func sortedObjects(in []Object) []Object {
	out := append([]Object(nil), in...)
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].Field() < out[j].Field()
	})
	return out
}

// A MembershipObject is a GroupMembership that asks for a person's membership of a group.
type MembershipObject struct {
	Namespace string
	Name      string
	UID       types.UID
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
	// End deletes one such GroupMembership, the object that was listed. One already gone is not an error; another one
	// made under its name since is a conflict, and stays.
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
	// KOGGroup: the API group keycloak-config-kog serves its kinds in. The VERSION is looked up through the REST
	// mapper (whatever the cluster serves), never configured: a wrong version would switch this protection off.
	KOGGroup string
	// Realm is the service's realm: an object of another realm is not this realm's (a second realm has its own
	// groups, declared and not). A KOG object that names no realm counts as this one's.
	Realm string
	// Log says, once per kind and whenever it changes, that a kind of keycloak-config-kog is not served (nil: silent).
	Log *slog.Logger

	mu     sync.Mutex
	served map[string]bool
}

// noteKind logs ONE line when a kind is found not served (the first time, and again when it stops being served), and
// one when it is served again after that. A wrong groupMemberships.kog.group looks exactly like an installation
// without the KOG, and would switch the protection of declared groups off without a word.
func (c *Cluster) noteKind(kind string, served bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.served == nil {
		c.served = map[string]bool{}
	}
	was, seen := c.served[kind]
	c.served[kind] = served
	if c.Log == nil || (seen && was == served) {
		return
	}
	if !served {
		c.Log.Warn("groups: a kind of keycloak-config-kog is not served, so nothing is declared by it: check groupMemberships.kog.group if the installation uses the KOG",
			"group", c.KOGGroup, "kind", kind)
	} else if seen {
		c.Log.Info("groups: a kind of keycloak-config-kog is served now", "group", c.KOGGroup, "kind", kind)
	}
}

// Probe looks up the three kinds once, at start, so that a kind that is not served is said at once and not at the first
// delete. It changes nothing and ignores errors (they are the reads' to report).
func (c *Cluster) Probe(ctx context.Context) {
	for _, k := range []string{kogGroupKind, kogSubGroupKind, kogMembershipKind} {
		_, _ = c.listKOG(ctx, k)
	}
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

// listKOG lists the objects of a kind of keycloak-config-kog in every namespace, in the version the cluster serves.
// Only when the kind is not served at all is nothing declared; any other discovery or list error is an error.
func (c *Cluster) listKOG(ctx context.Context, kind string) ([]unstructured.Unstructured, error) {
	m, err := c.Client.RESTMapper().RESTMapping(schema.GroupKind{Group: c.KOGGroup, Kind: kind})
	if err != nil {
		if meta.IsNoMatchError(err) {
			c.noteKind(kind, false)
			return nil, nil // keycloak-config-kog does not serve this kind here: it declares nothing
		}
		return nil, fmt.Errorf("cannot look up %s: %w", kind, err)
	}
	l := &unstructured.UnstructuredList{}
	l.SetGroupVersionKind(m.GroupVersionKind.GroupVersion().WithKind(kind + "List"))
	if err := c.Client.List(ctx, l); err != nil {
		if meta.IsNoMatchError(err) {
			c.noteKind(kind, false)
			return nil, nil
		}
		return nil, fmt.Errorf("cannot list %s: %w", kind, err)
	}
	c.noteKind(kind, true)
	return l.Items, nil
}

func objectOf(kind string, u *unstructured.Unstructured) Object {
	return Object{Kind: kind, Namespace: u.GetNamespace(), Name: u.GetName()}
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
			d.AddGroup(n, objectOf(kogGroupKind, &gs[i]))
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
			d.AddGroup(Join(parent, n), objectOf(kogSubGroupKind, &subs[i]))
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
			d.AddMembership(g, u, objectOf(kogMembershipKind, &ms[i]))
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
		if c.mineGM(g) && gmGroupIs(g, group) && declaresName(g, username) && !helmOwned(g) {
			out = append(out, MembershipObject{Namespace: g.Namespace, Name: g.Name, UID: g.UID})
		}
	}
	return out, nil
}

// End implements Installation.
func (c *Cluster) End(ctx context.Context, m MembershipObject) error {
	gm := &groupmembershipv1alpha1.GroupMembership{}
	gm.Namespace, gm.Name = m.Namespace, m.Name
	if err := c.Client.Delete(ctx, gm, client.Preconditions{UID: &m.UID}); err != nil && !isNotFound(err) {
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
