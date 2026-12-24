package groups

import (
	"context"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
)

var changedSince = apierrors.NewConflict(schema.GroupResource{Resource: "groupmemberships"}, "req-join", nil)

// The membership that was listed is ended, never one made again under its name since: that one stays, and ending it
// is not reported as done. The fake client does not check the UID a deletion is for; the API server does, and so does
// this.
func TestEndDeletesOnlyTheObjectThatWasListed(t *testing.T) {
	ctx := context.Background()
	first := gm("req-join", "/tenants", "bob", false)
	first.UID = "first"
	c := newClusterOn(t, first)
	kube := c.Client
	c.Client = interceptor.NewClient(kube.(client.WithWatch), interceptor.Funcs{
		Delete: func(ctx context.Context, w client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			o, cur := (&client.DeleteOptions{}).ApplyOptions(opts), &groupmembershipv1alpha1.GroupMembership{}
			if err := w.Get(ctx, client.ObjectKeyFromObject(obj), cur); err != nil {
				return err
			}
			if o.Preconditions != nil && o.Preconditions.UID != nil && *o.Preconditions.UID != cur.UID {
				return changedSince
			}
			return w.Delete(ctx, obj)
		},
	})
	ms, err := c.Memberships(ctx, "/tenants", "bob")
	if err != nil || len(ms) != 1 {
		t.Fatalf("%+v %v", ms, err)
	}
	if err := kube.Delete(ctx, first.DeepCopy()); err != nil {
		t.Fatal(err)
	}
	second := gm("req-join", "/tenants", "bob", false)
	second.UID = "second"
	if err := kube.Create(ctx, second); err != nil {
		t.Fatal(err)
	}
	if err := c.End(ctx, ms[0]); !apierrors.IsConflict(err) || endUnknown(err) {
		t.Errorf("want a conflict that changed nothing, got %v", err)
	}
	if ms, err = c.Memberships(ctx, "/tenants", "bob"); err != nil || len(ms) != 1 || ms[0].UID != "second" {
		t.Fatalf("the membership made since must stay: %+v %v", ms, err)
	}
	if err := c.End(ctx, ms[0]); err != nil {
		t.Fatalf("listed again, it is ended: %v", err)
	}
}

// A membership given again since the page was read: the person stays in the group and the answer says to look again.
func TestRefusal_membership_changed(t *testing.T) {
	setup := func() (*rig, *Group, Person) {
		r := newRig(t)
		g := r.prov.add("/projects")
		p := r.prov.person("bob")
		r.prov.join(g, p)
		r.kube.memberships = []MembershipObject{{Namespace: "ns1", Name: "one"}, {Namespace: "ns1", Name: "two"}}
		return r, g, p
	}
	t.Run("nothing ended yet: nothing was changed", func(t *testing.T) {
		r, g, p := setup()
		r.kube.fail["End"], r.kube.endFailAt = changedSince, 1
		m := refused(t, r.change("DELETE", "/"+g.ID+"/people/"+p.ID, ""), 409, CodeMembership)
		// A page knows the code by the start of the message.
		if m["message"] != "membership_changed: the membership was changed in the meantime; nothing was changed" || len(causesOf(m)) != 0 {
			t.Errorf("%v", m)
		}
		if e := lastEntry(r); e.Unknown || e.Success {
			t.Errorf("%+v", e)
		}
		if !r.prov.members[g.ID][p.ID] || len(r.kube.memberships) != 2 {
			t.Error("something was changed")
		}
	})
	t.Run("after another one was ended", func(t *testing.T) {
		r, g, p := setup()
		r.kube.fail["End"], r.kube.endFailAt = changedSince, 2
		unknownBody(t, r.change("DELETE", "/"+g.ID+"/people/"+p.ID, ""))
		if !r.prov.members[g.ID][p.ID] {
			t.Error("taken out although a membership stands")
		}
	})
}
