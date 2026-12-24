package main

import (
	"strings"
	"testing"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/reference"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"

	"github.com/krateo-platformops/identity-lifecycle/apis"

	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/option"
)

// TestManagerOptionsSchemeCoversTheCache: every cache-by-object key resolves
// in the scheme the manager is created with. The first live run of the
// AccessRequest controller exited at startup because the AccessRequest type
// was added to the scheme only after the manager existed.
func TestManagerOptionsSchemeCoversTheCache(t *testing.T) {
	for name, ar := range map[string]*option.AccessRequestOptions{
		"AccessRequest off": nil,
		"AccessRequest on":  {Namespace: "krateo-access-requests"},
	} {
		t.Run(name, func(t *testing.T) {
			o, err := managerOptions(ar, nil, false, time.Hour, false)
			if err != nil {
				t.Fatal(err)
			}
			if o.Scheme == nil {
				t.Fatal("the manager gets no scheme: it would build its own, without this project's types")
			}
			if ar != nil && len(o.Cache.ByObject) == 0 {
				t.Fatal("no AccessRequest cache restriction")
			}
			for obj := range o.Cache.ByObject {
				if _, err := apiutil.GVKForObject(obj, o.Scheme); err != nil {
					t.Fatalf("%T is not in the manager's scheme: %v", obj, err)
				}
			}
			if o.Cache.SyncPeriod == nil || *o.Cache.SyncPeriod != time.Hour {
				t.Fatal("sync period not carried")
			}
		})
	}
}

// TestEventTypesAreRegistered: every project type, read with an empty
// TypeMeta as a typed client returns it, gets an Event reference through
// client-go's scheme, the one plumbing's recorder uses.
func TestEventTypesAreRegistered(t *testing.T) {
	if err := registerEventTypes(); err != nil {
		t.Fatal(err)
	}
	own, err := apis.NewScheme()
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for gvk := range own.AllKnownTypes() {
		if gvk.Group != "identity.krateo.io" || strings.HasSuffix(gvk.Kind, "List") {
			continue
		}
		obj, err := own.New(gvk)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := obj.(metav1.Object); !ok {
			continue // the group's options kinds (UpdateOptions, ...)
		}
		if _, err := reference.GetReference(clientgoscheme.Scheme, obj); err != nil {
			t.Fatalf("%s: no Event reference: %v", gvk.Kind, err)
		}
		n++
	}
	if n < 3 {
		t.Fatalf("only %d project kinds checked", n)
	}
}

// With the GroupMembership controller off, the AccessRequest controller's watch of
// GroupMemberships is cached in the requests' namespace only; with it on, the
// cache stays cluster-wide (that controller reconciles every namespace).
func TestManagerOptionsScopesTheMembershipCache(t *testing.T) {
	ar := &option.AccessRequestOptions{Namespace: "krateo-access-requests"}
	has := func(gmEnabled bool) bool {
		o, err := managerOptions(ar, nil, gmEnabled, time.Hour, false)
		if err != nil {
			t.Fatal(err)
		}
		for obj, by := range o.Cache.ByObject {
			if _, ok := obj.(*groupmembershipv1alpha1.GroupMembership); ok {
				if _, ok := by.Namespaces["krateo-access-requests"]; !ok || len(by.Namespaces) != 1 {
					t.Fatalf("want exactly the requests' namespace, got %v", by.Namespaces)
				}
				return true
			}
		}
		return false
	}
	if !has(false) {
		t.Error("GroupMembership controller off: the membership cache must be restricted to the requests' namespace")
	}
	if has(true) {
		t.Error("GroupMembership controller on: the membership cache must stay cluster-wide")
	}
}

// The search "everywhere" finds a binding that carries no label: the cache of RoleBindings and ClusterRoleBindings carries no selector
// and no namespace limit, whatever else is switched on. A cache scoped by a label would give the same answer as the labelled search,
// with every test that labels its fixtures green.
func TestRoleBindingCachesAreNotScoped(t *testing.T) {
	for name, ar := range map[string]*option.AccessRequestOptions{"AccessRequest off": nil, "AccessRequest on": {Namespace: "krateo-access-requests"}} {
		t.Run(name, func(t *testing.T) {
			o, err := managerOptions(ar, &option.AgentClientRequestOptions{Namespace: "agent-requests"}, true, time.Hour, false)
			if err != nil {
				t.Fatal(err)
			}
			if c := o.Cache; c.DefaultLabelSelector != nil && !c.DefaultLabelSelector.Empty() || len(c.DefaultNamespaces) > 0 {
				t.Fatalf("the default cache is scoped: %+v", c)
			}
			for obj, by := range o.Cache.ByObject {
				switch obj.(type) {
				case *rbacv1.RoleBinding, *rbacv1.ClusterRoleBinding:
					t.Fatalf("%T has its own cache settings: %+v", obj, by)
				}
			}
		})
	}
}
