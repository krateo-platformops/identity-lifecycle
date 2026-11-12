package main

import (
	"testing"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"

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
			o, err := managerOptions(ar, time.Hour, false)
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
