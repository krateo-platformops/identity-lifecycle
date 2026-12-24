package groupmembership

import (
	"context"
	"encoding/json"
	"testing"

	kerrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
)

// meddle runs f right before the label is patched. The fake client writes a
// UID that a patch names; the API server refuses a change of it, as this does.
func (r *labelRig) meddle(f func()) {
	r.c.kube = interceptor.NewClient(r.kube.(client.WithWatch), interceptor.Funcs{
		Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, p client.Patch, opts ...client.PatchOption) error {
			f()
			b, err := p.Data(obj)
			if err != nil {
				return err
			}
			var named struct {
				Metadata struct {
					UID types.UID `json:"uid"`
				} `json:"metadata"`
			}
			if err := json.Unmarshal(b, &named); err != nil {
				return err
			}
			cur := &groupmembershipv1alpha1.GroupMembership{}
			if err := c.Get(ctx, client.ObjectKeyFromObject(obj), cur); err != nil {
				return err
			}
			if u := named.Metadata.UID; u != "" && u != cur.UID {
				return kerrors.NewInvalid(schema.GroupKind{Kind: "GroupMembership"}, obj.GetName(), nil)
			}
			return c.Patch(ctx, obj, p, opts...)
		},
	})
}

// The label is written to the object that was read, never to the next one of
// its name.
func TestTheLabelIsNotWrittenToTheNextObjectOfTheName(t *testing.T) {
	ctx := context.Background()
	cr := gm("alice", func(cr *groupmembershipv1alpha1.GroupMembership) { cr.UID = "first" })
	rig := newLabelRig(t, cr)
	next := gm("bob", func(cr *groupmembershipv1alpha1.GroupMembership) { cr.UID = "second" })
	rig.meddle(func() {
		if err := rig.kube.Delete(ctx, gm("alice", nil)); err != nil {
			t.Fatal(err)
		}
		if err := rig.kube.Create(ctx, next); err != nil {
			t.Fatal(err)
		}
	})
	if err := rig.c.ensureUserLabel(ctx, cr); err == nil {
		t.Error("a refused label is reported")
	}
	if got := rig.stored(t, cr); got.UID != "second" || len(got.Labels) != 0 {
		t.Errorf("the next object of the name was written to: %s %v", got.UID, got.Labels)
	}
}

// Other controllers write to a new GroupMembership at the same time: the label
// does not collide with them, and keeps a label they set.
func TestTheLabelDoesNotCollideWithAnotherWriter(t *testing.T) {
	ctx := context.Background()
	cr := gm("alice", func(cr *groupmembershipv1alpha1.GroupMembership) { cr.UID = "first" })
	rig := newLabelRig(t, cr)
	rig.meddle(func() {
		cur := rig.stored(t, cr)
		cur.Labels = map[string]string{"example.com/other": "kept"}
		if err := rig.kube.Update(ctx, cur); err != nil {
			t.Fatal(err)
		}
	})
	if err := rig.c.ensureUserLabel(ctx, cr); err != nil {
		t.Fatal(err)
	}
	if got := rig.stored(t, cr); got.Labels[userlifecyclev1alpha1.UserLabel] != "alice" || got.Labels["example.com/other"] != "kept" {
		t.Errorf("labels %v", got.Labels)
	}
}
