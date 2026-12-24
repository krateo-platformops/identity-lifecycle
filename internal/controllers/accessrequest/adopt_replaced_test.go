package accessrequest

import (
	"context"
	"testing"

	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	"github.com/krateo-platformops/provider-runtime/pkg/meta"
)

// between is what somebody else does right before (or, for deleted, right
// after) a write of the adoption. Each runs once.
type between struct{ status, resume, deletion, deleted func() }

func once(f *func()) {
	if g := *f; g != nil {
		*f = nil
		g()
	}
}

// meddle puts b between the adoption and the API server. The fake client does
// not check the UID a deletion is for; the API server does, and so does this.
func (h *adoptHarness) meddle(b between) {
	h.c.kube = interceptor.NewClient(h.kube.(client.WithWatch), interceptor.Funcs{
		SubResourcePatch: func(ctx context.Context, c client.Client, sub string, obj client.Object, p client.Patch, opts ...client.SubResourcePatchOption) error {
			once(&b.status)
			return c.SubResource(sub).Patch(ctx, obj, p, opts...)
		},
		Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, p client.Patch, opts ...client.PatchOption) error {
			once(&b.resume)
			return c.Patch(ctx, obj, p, opts...)
		},
		Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			once(&b.deletion)
			o := (&client.DeleteOptions{}).ApplyOptions(opts)
			cur := &groupmembershipv1alpha1.GroupMembership{}
			if err := c.Get(ctx, client.ObjectKeyFromObject(obj), cur); err != nil {
				return err
			}
			if o.Preconditions != nil && o.Preconditions.UID != nil && *o.Preconditions.UID != cur.UID {
				return kerrors.NewConflict(schema.GroupResource{Resource: "groupmemberships"}, obj.GetName(), nil)
			}
			err := c.Delete(ctx, obj)
			once(&b.deleted)
			return err
		},
	})
}

const stoppedName = "adopted-ada"

// stoppedAdoption is an adoption that stopped before the end.
func stoppedAdoption(mutate func(*groupmembershipv1alpha1.GroupMembership)) *groupmembershipv1alpha1.GroupMembership {
	gm := existingGM(stoppedName, "ada")
	gm.UID = "first"
	gm.Annotations = map[string]string{AnnotationAdopted: DefaultGroup, meta.AnnotationKeyReconciliationPaused: "true"}
	if mutate != nil {
		mutate(gm)
	}
	return gm
}

func knownMember(gm *groupmembershipv1alpha1.GroupMembership) {
	member := true
	gm.Status = groupmembershipv1alpha1.GroupMembershipStatus{Member: &member, Phase: groupmembershipv1alpha1.PhaseMember, GroupPath: DefaultGroup}
}

// replace deletes the adoption and makes another object of its name, which
// somebody paused on purpose.
func (h *adoptHarness) replace() { h.replaceWith(nil) }

// replaceWithAnAdoption is replace by an adoption that is unfinished as well:
// only its UID tells it apart.
func (h *adoptHarness) replaceWithAnAdoption() {
	h.replaceWith(func(gm *groupmembershipv1alpha1.GroupMembership) { gm.Annotations[AnnotationAdopted] = DefaultGroup })
}

func (h *adoptHarness) replaceWith(mutate func(*groupmembershipv1alpha1.GroupMembership)) {
	h.t.Helper()
	ctx := context.Background()
	if err := h.kube.Delete(ctx, existingGM(stoppedName, "ada")); err != nil && !kerrors.IsNotFound(err) {
		h.t.Fatal(err)
	}
	next := existingGM(stoppedName, "ada")
	next.UID = "second"
	next.Annotations = map[string]string{meta.AnnotationKeyReconciliationPaused: "true"}
	if mutate != nil {
		mutate(next)
	}
	if err := h.kube.Create(ctx, next); err != nil {
		h.t.Fatal(err)
	}
}

// change is another writer of the same object.
func (h *adoptHarness) change(status bool, f func(*groupmembershipv1alpha1.GroupMembership)) {
	h.t.Helper()
	ctx, gm := context.Background(), &groupmembershipv1alpha1.GroupMembership{}
	if err := h.kube.Get(ctx, client.ObjectKeyFromObject(existingGM(stoppedName, "ada")), gm); err != nil {
		h.t.Fatal(err)
	}
	f(gm)
	var err error
	if status {
		err = h.kube.Status().Update(ctx, gm)
	} else {
		err = h.kube.Update(ctx, gm)
	}
	if err != nil {
		h.t.Fatal(err)
	}
}

// secondUntouched checks that the other object of the name is as it was made.
func (h *adoptHarness) secondUntouched() {
	h.t.Helper()
	gm, ok := h.gms()[stoppedName]
	if !ok || gm.UID != "second" {
		h.t.Fatalf("the other object is gone: %v %q", ok, gm.UID)
	}
	if !meta.IsPaused(&gm) || gm.Status.Member != nil || gm.Status.Phase != "" {
		h.t.Errorf("the other object was written to: %v %+v", gm.Annotations, gm.Status)
	}
}

// What the adoption found out about one object is never written to the next
// object of its name, which is neither resumed nor deleted either.
func TestAdoptWritesOnlyToTheObjectItRead(t *testing.T) {
	for name, tc := range map[string]struct {
		member  bool
		start   func(*groupmembershipv1alpha1.GroupMembership)
		between func(*adoptHarness) between
	}{
		"replaced before the status":                     {true, nil, func(h *adoptHarness) between { return between{status: h.replace} }},
		"replaced before the resume":                     {true, nil, func(h *adoptHarness) between { return between{resume: h.replace} }},
		"replaced before the resume, status known since": {true, knownMember, func(h *adoptHarness) between { return between{resume: h.replace} }},
		"replaced by an adoption before the status":      {true, nil, func(h *adoptHarness) between { return between{status: h.replaceWithAnAdoption} }},
		"replaced by an adoption before the resume":      {true, nil, func(h *adoptHarness) between { return between{resume: h.replaceWithAnAdoption} }},
		"replaced before the withdrawal":                 {false, nil, func(h *adoptHarness) between { return between{deletion: h.replace} }},
		"replaced after the withdrawal":                  {false, nil, func(h *adoptHarness) between { return between{deleted: h.replace} }},
	} {
		t.Run(name, func(t *testing.T) {
			h := newAdoptHarness(t, stoppedAdoption(tc.start))
			if tc.member {
				h.member("ada")
			}
			h.meddle(tc.between(h))
			_ = h.adopt() // the withdrawal of an object that is gone is an error, the rest is not
			h.secondUntouched()
		})
	}
}

// The GroupMembership controller writes the condition of a paused object at
// about the time the adoption writes: the adoption still ends in one pass, and
// keeps the condition.
func TestAdoptEndsInOnePassNextToAnotherWriter(t *testing.T) {
	for name, at := range map[string]func(func()) between{
		"before the status": func(f func()) between { return between{status: f} },
		"before the resume": func(f func()) between { return between{resume: f} },
	} {
		t.Run(name, func(t *testing.T) {
			h := newAdoptHarness(t, stoppedAdoption(nil))
			h.member("ada")
			h.meddle(at(func() {
				h.change(true, func(gm *groupmembershipv1alpha1.GroupMembership) { gm.Status.UserID = "written-since" })
			}))
			h.mustAdopt()
			gm := h.gms()[stoppedName]
			if meta.IsPaused(&gm) || gm.Status.Member == nil || !*gm.Status.Member || gm.Status.UserID != "written-since" {
				t.Errorf("want adopted, resumed, and the other writer's status kept: %v %+v", gm.Annotations, gm.Status)
			}
		})
	}
}

// An adoption somebody finished, or began to delete, since it was read is left
// as it is.
func TestAdoptStopsWhenTheObjectIsNoLongerItsToFinish(t *testing.T) {
	t.Run("taken over", func(t *testing.T) {
		h := newAdoptHarness(t, stoppedAdoption(nil))
		h.member("ada")
		h.meddle(between{status: func() {
			h.change(false, func(gm *groupmembershipv1alpha1.GroupMembership) { delete(gm.Annotations, AnnotationAdopted) })
		}})
		h.mustAdopt()
		if gm := h.gms()[stoppedName]; !meta.IsPaused(&gm) || gm.Status.Member != nil {
			t.Errorf("written to: %v %+v", gm.Annotations, gm.Status)
		}
	})
	t.Run("being deleted", func(t *testing.T) {
		h := newAdoptHarness(t, stoppedAdoption(func(gm *groupmembershipv1alpha1.GroupMembership) { gm.Finalizers = []string{"example.com/held"} }))
		h.member("ada")
		h.meddle(between{status: func() {
			if err := h.kube.Delete(context.Background(), &groupmembershipv1alpha1.GroupMembership{ObjectMeta: metav1.ObjectMeta{Name: stoppedName, Namespace: testNamespace}}); err != nil {
				t.Fatal(err)
			}
		}})
		h.mustAdopt()
		if gm := h.gms()[stoppedName]; !meta.WasDeleted(&gm) || !meta.IsPaused(&gm) || gm.Status.Member != nil {
			t.Errorf("written to: %v %v %+v", gm.DeletionTimestamp, gm.Annotations, gm.Status)
		}
	})
}
