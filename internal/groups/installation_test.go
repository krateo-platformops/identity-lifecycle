package groups

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
)

func kog(kind, name string, spec map[string]any, owner bool) *unstructured.Unstructured {
	u := &unstructured.Unstructured{Object: map[string]any{"spec": spec}}
	u.SetGroupVersionKind(schema.GroupVersionKind{Group: "keycloak.ogen.krateo.io", Version: "v1", Kind: kind})
	u.SetName(name)
	u.SetNamespace("ns1")
	if owner {
		u.SetOwnerReferences([]metav1.OwnerReference{{APIVersion: "x/v1", Kind: groupmembershipv1alpha1.GroupMembershipKind, Name: "o", UID: "1"}})
	}
	return u
}

func gm(name, group, user string, helm bool) *groupmembershipv1alpha1.GroupMembership {
	m := &groupmembershipv1alpha1.GroupMembership{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "ns1"}}
	m.Spec.Group, m.Spec.Username = group, user
	if helm {
		m.Labels = map[string]string{"app.kubernetes.io/managed-by": "Helm"}
	}
	return m
}

func newClusterOn(t *testing.T, objs ...client.Object) *Cluster {
	s := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(s)
	_ = groupmembershipv1alpha1.SchemeBuilder.AddToScheme(s)
	for _, k := range []string{kogGroupKind, kogSubGroupKind, kogMembershipKind} {
		gvk := schema.GroupVersionKind{Group: "keycloak.ogen.krateo.io", Version: "v1", Kind: k}
		s.AddKnownTypeWithName(gvk, &unstructured.Unstructured{})
		s.AddKnownTypeWithName(gvk.GroupVersion().WithKind(k+"List"), &unstructured.UnstructuredList{})
	}
	mapper := meta.NewDefaultRESTMapper([]schema.GroupVersion{{Group: "keycloak.ogen.krateo.io", Version: "v1"}})
	for _, k := range []string{kogGroupKind, kogSubGroupKind, kogMembershipKind} {
		mapper.Add(schema.GroupVersionKind{Group: "keycloak.ogen.krateo.io", Version: "v1", Kind: k}, meta.RESTScopeNamespace)
	}
	for _, gvk := range []schema.GroupVersionKind{{Group: "rbac.authorization.k8s.io", Version: "v1", Kind: "RoleBinding"}, {Group: "rbac.authorization.k8s.io", Version: "v1", Kind: "ClusterRoleBinding"}} {
		mapper.Add(gvk, meta.RESTScopeNamespace)
	}
	c := fake.NewClientBuilder().WithScheme(s).WithRESTMapper(mapper).WithObjects(objs...).Build()
	return &Cluster{Client: c, KOGGroup: "keycloak.ogen.krateo.io"}
}

func TestClusterBindings(t *testing.T) {
	c := newClusterOn(t,
		&rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "rb", Namespace: "ns1"}, Subjects: []rbacv1.Subject{{Kind: "Group", Name: "/projects"}, {Kind: "User", Name: "/projects"}}},
		&rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "crb"}, Subjects: []rbacv1.Subject{{Kind: "Group", Name: "/projects"}}},
	)
	b, err := c.Bindings(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	got := b["/projects"]
	if len(got) != 2 || got[0].Field() != "crb" && got[1].Field() != "crb" {
		t.Fatalf("%+v", got)
	}
	f := map[string]string{}
	for _, x := range got {
		f[x.Kind] = x.Field()
	}
	if f["RoleBinding"] != "ns1/rb" || f["ClusterRoleBinding"] != "crb" {
		t.Fatalf("%v", f)
	}
}

func TestClusterDeclared(t *testing.T) {
	c := newClusterOn(t,
		kog(kogGroupKind, "g", map[string]any{"name": "tenants"}, false),
		kog(kogSubGroupKind, "s", map[string]any{"parent": "/tenants", "name": "team"}, false),
		kog(kogMembershipKind, "m1", map[string]any{"group": "/tenants", "username": "alice"}, false),
		kog(kogMembershipKind, "m2", map[string]any{"group": "/tenants", "username": "owned"}, true), // an access request's: not declared
		gm("helm", "/tenants", "carol", true),
		gm("req", "/tenants", "bob", false),
	)
	d, err := c.Declared(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range []string{"/tenants", "/tenants/team"} {
		if !d.HasGroup(g) {
			t.Errorf("%s not declared", g)
		}
	}
	if d.HasGroup("/other") {
		t.Error("/other")
	}
	for u, want := range map[string]bool{"alice": true, "carol": true, "bob": false, "owned": false} {
		if d.HasMembership("/tenants", u) != want {
			t.Errorf("%s: %v", u, !want)
		}
	}
}

func TestClusterMemberships(t *testing.T) {
	c := newClusterOn(t, gm("req-join", "/tenants", "bob", false), gm("helm", "/tenants", "bob", true), gm("other", "/tenants", "carol", false))
	ms, err := c.Memberships(context.Background(), "/tenants", "bob")
	if err != nil || len(ms) != 1 || ms[0].Name != "req-join" {
		t.Fatalf("%+v %v", ms, err)
	}
	if err := c.End(context.Background(), ms[0]); err != nil {
		t.Fatal(err)
	}
	if err := c.End(context.Background(), ms[0]); err != nil {
		t.Fatalf("ending twice: %v", err)
	}
	left, _ := c.Memberships(context.Background(), "/tenants", "bob")
	if len(left) != 0 {
		t.Fatalf("%+v", left)
	}
}

type failingMapper struct{ meta.RESTMapper }

func (failingMapper) RESTMapping(schema.GroupKind, ...string) (*meta.RESTMapping, error) {
	return nil, errors.New("discovery failed")
}

// Nothing is declared only when the kind is not served at all; any other lookup error is an error (a 503 and nothing
// is changed): a wrong version must never switch the protection off silently.
func TestDeclaredDiscovery(t *testing.T) {
	s := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(s)
	_ = groupmembershipv1alpha1.SchemeBuilder.AddToScheme(s)
	empty := fake.NewClientBuilder().WithScheme(s).WithRESTMapper(meta.NewDefaultRESTMapper(nil)).Build()
	d, err := (&Cluster{Client: empty, KOGGroup: "keycloak.ogen.krateo.io"}).Declared(context.Background())
	if err != nil || d.HasGroup("/x") {
		t.Fatalf("kind not served: %v", err)
	}
	broken := fake.NewClientBuilder().WithScheme(s).WithRESTMapper(failingMapper{meta.NewDefaultRESTMapper(nil)}).Build()
	if _, err := (&Cluster{Client: broken, KOGGroup: "keycloak.ogen.krateo.io"}).Declared(context.Background()); err == nil {
		t.Fatal("a discovery error was read as nothing declared")
	}
	r := newRig(t)
	g := r.prov.add("/projects")
	r.kube.fail["Declared"] = errors.New("discovery failed")
	refused(t, r.change("DELETE", "/"+g.ID+"?people=0", ""), 503, CodeUnavailable)
	if r.prov.byName("/projects") == nil {
		t.Fatal("deleted")
	}
}

// A kind that is not served is said ONCE per kind (and again only when it changes), naming the group and the kind.
func TestNotServedKindIsWarnedOnce(t *testing.T) {
	s := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(s)
	_ = groupmembershipv1alpha1.SchemeBuilder.AddToScheme(s)
	var buf lockedBuf
	c := &Cluster{
		Client:   fake.NewClientBuilder().WithScheme(s).WithRESTMapper(meta.NewDefaultRESTMapper(nil)).Build(),
		KOGGroup: "wrong.example.io", Log: slog.New(slog.NewTextHandler(&buf, nil)),
	}
	c.Probe(context.Background())
	for i := 0; i < 3; i++ {
		if _, err := c.Declared(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	for _, k := range []string{kogGroupKind, kogSubGroupKind, kogMembershipKind} {
		if n := strings.Count(buf.String(), "kind="+k); n != 1 {
			t.Fatalf("%s said %d times:\n%s", k, n, buf.String())
		}
	}
	if !strings.Contains(buf.String(), "group=wrong.example.io") || strings.Count(buf.String(), "level=WARN") != 3 {
		t.Fatal(buf.String())
	}
}
