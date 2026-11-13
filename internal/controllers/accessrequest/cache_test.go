package accessrequest

import (
	"testing"

	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"

	"github.com/krateo-platformops/identity-lifecycle/apis"
)

// TestCacheByObjectResolvesInTheManagerScheme: the manager resolves every
// cache-by-object key in its scheme when it is created. A type added to the
// scheme only afterwards made the controller exit at startup ("no kind is
// registered for the type v1alpha1.AccessRequest"), seen on the first live run.
func TestCacheByObjectResolvesInTheManagerScheme(t *testing.T) {
	scheme, err := apis.NewScheme()
	if err != nil {
		t.Fatal(err)
	}
	by := CacheByObject("krateo-access-requests")
	if len(by) == 0 {
		t.Fatal("no cache restriction")
	}
	for obj, o := range by {
		gvk, err := apiutil.GVKForObject(obj, scheme)
		if err != nil {
			t.Fatalf("%T is not in the manager's scheme: %v", obj, err)
		}
		if _, ok := o.Namespaces["krateo-access-requests"]; !ok || len(o.Namespaces) != 1 {
			t.Fatalf("%s: want exactly the requests' namespace, got %v", gvk.Kind, o.Namespaces)
		}
	}
	// The manager's other types are there too (client-go's).
	for _, k := range []string{"Secret", "RoleBinding", "Namespace"} {
		found := false
		for gvk := range scheme.AllKnownTypes() {
			if gvk.Kind == k {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("%s missing from the manager's scheme", k)
		}
	}
}
