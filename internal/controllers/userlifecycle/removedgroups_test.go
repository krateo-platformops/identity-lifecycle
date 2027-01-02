package userlifecycle

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/provider-runtime/pkg/reconciler"
	"github.com/krateo-platformops/provider-runtime/pkg/resource"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	at "github.com/krateo-platformops/identity-lifecycle/internal/auditing/auditingtest"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
)

type rmFx struct {
	*pgFixture
	now    time.Time
	events *eventLog
}

func newRemovedFx(t *testing.T, gw *groupGateway, funcs *interceptor.Funcs, keep ...string) *rmFx {
	t.Helper()
	x := &rmFx{pgFixture: newGroupsFixture(t, gw, funcs, keep...), now: time.Date(2027, 1, 12, 9, 0, 0, 0, time.UTC), events: &eventLog{}}
	x.e.now = func() time.Time { return x.now }
	x.e.rec = x.events
	return x
}

func (x *rmFx) list(t *testing.T) *userlifecyclev1alpha1.RemovedGroupsStatus {
	t.Helper()
	cr, err := x.get(t)
	if err != nil {
		t.Fatal(err)
	}
	return cr.Status.RemovedGroups
}

// items renders the entries as "path", with "+" when removedAt is set.
func items(r *userlifecyclev1alpha1.RemovedGroupsStatus) []string {
	if r == nil {
		return nil
	}
	var out []string
	for _, i := range r.Items {
		s := i.Path
		if i.RemovedAt != nil {
			s += "+"
		}
		out = append(out, s)
	}
	slices.Sort(out)
	return out
}

func expectList(t *testing.T, r *userlifecyclev1alpha1.RemovedGroupsStatus, state, reason string, want ...string) {
	t.Helper()
	if r == nil || r.State != state || r.Reason != reason || !slices.Equal(items(r), want) {
		t.Fatalf("list %+v items %v, want %s/%s %v", r, items(r), state, reason, want)
	}
}

func (x *rmFx) reactivate(t *testing.T) {
	t.Helper()
	x.setState(t, userlifecyclev1alpha1.StateActive)
	x.gw.disabled = false
	x.passes(t, 2)
}

func (x *rmFx) deactivateAgain(t *testing.T) {
	t.Helper()
	x.now = x.now.Add(time.Hour)
	x.setState(t, userlifecyclev1alpha1.StateDeactivated)
	x.gw.disabled = true
}

func TestRemovedGroupsAreStoredBeforeTheFirstRemoval(t *testing.T) {
	gw := newGroupGateway("/devs", "/platform/admins", "/tenant")
	x := newRemovedFx(t, gw, nil, "/platform")
	x.decls.gms = []groupmembershipv1alpha1.GroupMembership{membership("declares", "/tenant")}
	var atFirst []string
	gw.onLeave = func() {
		if atFirst == nil {
			atFirst = items(x.list(t))
		}
	}
	x.passes(t, 4)
	if !slices.Equal(atFirst, []string{"/devs", "/tenant"}) {
		t.Fatalf("stored at the first removal: %v", atFirst)
	}
	r := x.list(t)
	expectList(t, r, "Kept", "", "/devs+", "/tenant")
	if r.AccountID != pgAccount || r.DeactivatedAt == nil || r.Items[0].ID != "id-devs" || r.Items[1].DeclaredBy != "GroupMembership tenant-b/declares" || r.Items[0].DeclaredBy != "" {
		t.Fatalf("%+v", r)
	}
	// A group the person is put into later, while still Deactivated, is taken out and not listed.
	x.gw.add("/late")
	x.passes(t, 4)
	expectList(t, x.list(t), "Kept", "", "/devs+", "/tenant")
}

func TestRemovedGroupsNoneToGiveBack(t *testing.T) {
	x := newRemovedFx(t, newGroupGateway(), nil)
	x.passes(t, 3)
	expectList(t, x.list(t), "Kept", "")
}

func TestRemovedGroupsReadRefusedForGood(t *testing.T) {
	gw := newGroupGateway("/devs")
	gw.listErr = errors.New("unexpected status 403")
	x := newRemovedFx(t, gw, nil)
	cr := x.passes(t, 3)
	if cr.Status.RemovedGroups != nil {
		t.Fatalf("%+v", cr.Status.RemovedGroups)
	}
	x.expect(t, cr, metav1.ConditionFalse, "Working", "nobody is taken out of a group yet")
	if x.events.count(reasonGroupsNotKept) != 0 {
		t.Fatal("given up too early")
	}
	x.now = x.now.Add(2 * time.Minute)
	cr = x.passes(t, 3)
	expectList(t, x.list(t), "NotKept", "ReadFailed")
	x.expect(t, cr, metav1.ConditionFalse, "Working", noListText)
	if n := x.events.count(reasonGroupsNotKept); n != 1 {
		t.Fatalf("%d events", n)
	}
}

// While the list cannot be stored nobody is taken out of a group and no membership object is deleted; bindings go; after two
// minutes from the stored time, which a new process reads, it is given up.
func refuseTheList() interceptor.Funcs {
	return interceptor.Funcs{SubResourcePatch: func(ctx context.Context, c client.Client, sub string, obj client.Object, p client.Patch, o ...client.SubResourcePatchOption) error {
		if data, _ := p.Data(obj); strings.Contains(string(data), `"removedGroups"`) {
			return errors.New("refused")
		}
		return c.SubResource(sub).Patch(ctx, obj, p, o...)
	}}
}

func TestRemovedGroupsStoreRefusedForGood(t *testing.T) {
	refuse := refuseTheList()
	gw := newGroupGateway("/devs")
	x := newRemovedFx(t, gw, &refuse)
	object := x.addMembershipObject(t)
	x.passes(t, 3)
	err := x.e.kube.Get(t.Context(), client.ObjectKey{Namespace: "tenant-b", Name: "grant-b"}, &rbacv1.RoleBinding{})
	if len(gw.removed) != 0 || !object() || !apierrors.IsNotFound(err) {
		t.Fatalf("removed %v, membership object there %v, binding: %v", gw.removed, object(), err)
	}
	// A restart: nothing is remembered; the time the account was found disabled is in the object.
	x.e.warned, x.e.back = &onceSet{}, &passCounter{}
	x.now = x.now.Add(time.Minute + 50*time.Second)
	x.passes(t, 2)
	if len(gw.removed) != 0 || !object() {
		t.Fatal("given up before two minutes")
	}
	x.now = x.now.Add(10 * time.Second)
	x.passes(t, 3)
	if !slices.Contains(gw.removed, "id-devs") || object() {
		t.Fatalf("not removed after two minutes: %v, object there %v", gw.removed, object())
	}
	expectList(t, x.list(t), "NotKept", "StoreFailed")
	if n := x.events.count(reasonGroupsNotKept); n != 1 {
		t.Fatalf("%d events", n)
	}
}

// olderCRD answers as an API server whose CRD does not have the two fields, while *old is true: after every write of the status,
// however it was made, they are gone from the stored object and from what the writer gets back. These funcs sit inside the wrapper
// that hands the fake client typed objects (prtest.TypedStatusWrites), so what arrives here is a typed object.
func olderCRD(old *bool) interceptor.Funcs {
	prune := func(ctx context.Context, c client.Client, obj client.Object) error {
		written, ok := obj.(*userlifecyclev1alpha1.UserLifecycle)
		if !*old || !ok {
			return nil
		}
		stored := &userlifecyclev1alpha1.UserLifecycle{}
		if err := c.Get(ctx, client.ObjectKeyFromObject(written), stored); err != nil {
			return err
		}
		stored.Status.RemovedGroups, stored.Status.GroupRemovalBegun = nil, nil
		if err := c.Status().Update(ctx, stored); err != nil {
			return err
		}
		stored.DeepCopyInto(written)
		return nil
	}
	return interceptor.Funcs{SubResourcePatch: func(ctx context.Context, c client.Client, sub string, obj client.Object, p client.Patch, o ...client.SubResourcePatchOption) error {
		if err := c.SubResource(sub).Patch(ctx, obj, p, o...); err != nil {
			return err
		}
		return prune(ctx, c, obj)
	}, SubResourceUpdate: func(ctx context.Context, c client.Client, sub string, obj client.Object, o ...client.SubResourceUpdateOption) error {
		if err := c.SubResource(sub).Update(ctx, obj, o...); err != nil {
			return err
		}
		return prune(ctx, c, obj)
	}}
}

// The stand-in itself: both fields written by a patch, a typed update and an unstructured update are gone while it is old, and stay
// while it is not.
func TestOlderCRDStandIn(t *testing.T) {
	old := true
	funcs := olderCRD(&old)
	x := newRemovedFx(t, newGroupGateway(), &funcs)
	list := map[string]any{"state": userlifecyclev1alpha1.RemovedGroupsKept}
	writes := map[string]func(cr *userlifecyclev1alpha1.UserLifecycle) (client.Object, error){
		"patch": func(cr *userlifecyclev1alpha1.UserLifecycle) (client.Object, error) {
			body := fmt.Sprintf(`{"status":{"groupRemovalBegun":true,"removedGroups":{"state":%q}}}`, userlifecyclev1alpha1.RemovedGroupsKept)
			return cr, x.e.kube.Status().Patch(t.Context(), cr, client.RawPatch(types.MergePatchType, []byte(body)))
		},
		"typed update": func(cr *userlifecyclev1alpha1.UserLifecycle) (client.Object, error) {
			cr.Status.GroupRemovalBegun = ptr.To(true)
			cr.Status.RemovedGroups = &userlifecyclev1alpha1.RemovedGroupsStatus{State: userlifecyclev1alpha1.RemovedGroupsKept}
			return cr, x.e.kube.Status().Update(t.Context(), cr)
		},
		"unstructured update": func(cr *userlifecyclev1alpha1.UserLifecycle) (client.Object, error) {
			u := &unstructured.Unstructured{}
			u.SetGroupVersionKind(userlifecyclev1alpha1.UserLifecycleGroupVersionKind)
			if err := x.e.kube.Get(t.Context(), x.key, u); err != nil {
				return nil, err
			}
			if err := unstructured.SetNestedField(u.Object, true, "status", "groupRemovalBegun"); err != nil {
				return nil, err
			}
			if err := unstructured.SetNestedMap(u.Object, list, "status", "removedGroups"); err != nil {
				return nil, err
			}
			return u, x.e.kube.Status().Update(t.Context(), u)
		},
	}
	// has reports which of the two fields an object carries.
	has := func(o client.Object) (bool, bool) {
		if u, ok := o.(*unstructured.Unstructured); ok {
			_, begun, _ := unstructured.NestedFieldNoCopy(u.Object, "status", "groupRemovalBegun")
			_, listed, _ := unstructured.NestedFieldNoCopy(u.Object, "status", "removedGroups")
			return begun, listed
		}
		status := o.(*userlifecyclev1alpha1.UserLifecycle).Status
		return status.GroupRemovalBegun != nil, status.RemovedGroups != nil
	}
	for _, older := range []bool{true, false} {
		for name, write := range writes {
			old = true // start from an object without the fields
			cr, err := x.get(t)
			if err != nil {
				t.Fatal(err)
			}
			if err := x.e.kube.Status().Update(t.Context(), cr); err != nil {
				t.Fatal(err)
			}
			old = older
			if cr, err = x.get(t); err != nil {
				t.Fatal(err)
			}
			back, err := write(cr)
			if err != nil {
				t.Fatalf("%s, older %v: %v", name, older, err)
			}
			if begun, listed := has(back); begun == older || listed == older {
				t.Fatalf("%s, older %v: the writer got back mark %v list %v", name, older, begun, listed)
			}
			stored, err := x.get(t)
			if err != nil {
				t.Fatal(err)
			}
			if begun, listed := has(stored); begun == older || listed == older {
				t.Fatalf("%s, older %v: stored mark %v list %v", name, older, begun, listed)
			}
		}
	}
}

// removeWithoutList runs a deactivation under an older CRD to the removal of its group, two minutes later.
func removeWithoutList(t *testing.T, readErr error) (*rmFx, *bool) {
	t.Helper()
	old := true
	funcs := olderCRD(&old)
	gw := newGroupGateway("/devs")
	gw.listErr = readErr
	x := newRemovedFx(t, gw, &funcs)
	x.passes(t, 3)
	if len(gw.removed) != 0 {
		t.Fatalf("removed although the field is not kept: %v", gw.removed)
	}
	x.now = x.now.Add(2 * time.Minute)
	x.passes(t, 1) // given up
	gw.listErr = nil
	cr := x.passes(t, 6)
	if !slices.Contains(gw.removed, "id-devs") || cr.Status.Phase != userlifecyclev1alpha1.PhaseDeprovisioned {
		t.Fatalf("removed %v, phase %s", gw.removed, cr.Status.Phase)
	}
	if cr.Status.RemovedGroups != nil || cr.Status.GroupRemovalBegun != nil {
		t.Fatalf("control: the older CRD kept a field: %+v", cr.Status)
	}
	return x, &old
}

// The CRDs are upgraded after the groups went without a list: no list is claimed afterwards, also not after a later restart.
func TestRemovedGroupsFieldPrunedByOlderCRD(t *testing.T) {
	for name, c := range map[string]struct {
		restartFirst bool
		readErr      error
		reason       string
	}{
		"upgraded while the controller runs":                      {reason: "StoreFailed"},
		"upgraded while the controller runs, after a failed read": {readErr: errors.New("unexpected status 503"), reason: "ReadFailed"},
		"upgraded after a restart":                                {restartFirst: true, reason: "AlreadyDeactivated"},
	} {
		t.Run(name, func(t *testing.T) {
			x, old := removeWithoutList(t, c.readErr)
			restart := func() { x.e.warned, x.e.back = &onceSet{}, &passCounter{} }
			if c.restartFirst {
				restart()
			}
			*old = false
			cr := x.passes(t, 3)
			expectList(t, cr.Status.RemovedGroups, "NotKept", c.reason)
			if b := cr.Status.GroupRemovalBegun; b == nil || !*b {
				t.Fatalf("the mark: %v", b)
			}
			restart()
			x.passes(t, 3)
			expectList(t, x.list(t), "NotKept", c.reason)
		})
	}
}

// A deactivation that an earlier release saw, or one the step is switched on for later, gets no list: a removal may have begun.
func TestRemovedGroupsFoundDeactivatedEarlier(t *testing.T) {
	// With the finalizer is what an earlier release left; without it, the runtime writes it between Observe and Update.
	for name, c := range map[string]struct {
		groups    []string
		finalizer bool
	}{
		"nothing left to remove":               {finalizer: true},
		"groups still there":                   {groups: []string{"/devs"}, finalizer: true},
		"nothing left to remove, no finalizer": {},
		"groups still there, no finalizer":     {groups: []string{"/devs"}},
	} {
		t.Run(name, func(t *testing.T) {
			groups := c.groups
			gw := newGroupGateway(groups...)
			x := newRemovedFx(t, gw, nil)
			cr, _ := x.get(t)
			long := metav1.NewTime(x.now.Add(-24 * time.Hour))
			cr.Status.DeactivatedAt, cr.Status.AccountDisabledSeenAt, cr.Status.AccountID = &long, &long, pgAccount
			cr.Status.Phase = userlifecyclev1alpha1.PhaseDeprovisioned
			if err := x.e.kube.Status().Update(t.Context(), cr); err != nil {
				t.Fatal(err)
			}
			if c.finalizer {
				cr, _ = x.get(t)
				cr.Finalizers = []string{"finalizer.managedresource.krateo.io"}
				if err := x.e.kube.Update(t.Context(), cr); err != nil {
					t.Fatal(err)
				}
			}
			x.passes(t, 4)
			expectList(t, x.list(t), "NotKept", "AlreadyDeactivated")
			if len(gw.removed) != len(groups) || x.events.count(reasonGroupsNotKept) != 0 {
				t.Fatalf("removed %v", gw.removed)
			}
		})
	}
}

// The limit is on the waiting only: a controller that was away for longer makes the whole list as long as nothing was removed.
func TestRemovedGroupsListedAfterAnAbsence(t *testing.T) {
	gw := newGroupGateway("/a", "/b")
	gw.listErr = errors.New("unexpected status 503")
	x := newRemovedFx(t, gw, nil)
	x.passes(t, 1)
	gw.listErr = nil
	x.e.warned, x.e.back = &onceSet{}, &passCounter{}
	x.now = x.now.Add(5 * time.Minute)
	x.passes(t, 4)
	expectList(t, x.list(t), "Kept", "", "/a+", "/b+")
}

func TestRemovedGroupsNoSecondListOnceRemovalBegan(t *testing.T) {
	for name, fail := range map[string]bool{"after a list": false, "after giving up": true} {
		t.Run(name, func(t *testing.T) {
			refusing := fail
			inner := refuseTheList()
			funcs := interceptor.Funcs{SubResourcePatch: func(ctx context.Context, c client.Client, sub string, obj client.Object, p client.Patch, o ...client.SubResourcePatchOption) error {
				if refusing {
					return inner.SubResourcePatch(ctx, c, sub, obj, p, o...)
				}
				return c.SubResource(sub).Patch(ctx, obj, p, o...)
			}}
			gw := newGroupGateway("/a", "/b")
			gw.fail["id-b"] = 403 // one group stays, so there would be something for a second list
			x := newRemovedFx(t, gw, &funcs)
			var begunAtFirst *bool
			gw.onLeave = func() {
				if begunAtFirst == nil {
					cr, _ := x.get(t)
					begunAtFirst = cr.Status.GroupRemovalBegun
				}
			}
			x.passes(t, 1)
			if fail {
				x.now = x.now.Add(2 * time.Minute)
			}
			x.passes(t, 2)
			if begunAtFirst == nil || (!fail && !*begunAtFirst) {
				t.Fatalf("the mark at the first removal: %v", begunAtFirst)
			}
			refusing = false
			x.e.warned, x.e.back = &onceSet{}, &passCounter{}
			gw.add("/late")
			x.passes(t, 3)
			if fail {
				expectList(t, x.list(t), "NotKept", "StoreFailed")
				return
			}
			expectList(t, x.list(t), "Kept", "", "/a+", "/b")
		})
	}
}

// With the default poll interval of three minutes a group is gone two minutes after the start, when the list cannot be stored.
func TestRemovedGroupsGiveUpDoesNotWaitForThePoll(t *testing.T) {
	refuse := refuseTheList()
	gw := newGroupGateway("/devs")
	x := newRemovedFx(t, gw, &refuse)
	start := x.now
	r := reconciler.NewReconciler(stubMgr{c: x.e.kube, s: x.e.kube.Scheme()},
		resource.ManagedKind(userlifecyclev1alpha1.UserLifecycleGroupVersionKind),
		reconciler.WithExternalConnecter(freshConnector{x.e}),
		reconciler.WithPollInterval(3*time.Minute),
		reconciler.WithPollIntervalHook(pollHook(x.e.ul, &deletionClock{}, newNameAnswers(), DefaultSecondLook, func() time.Time { return x.now }, x.e.warned, nil)))
	for i := 0; i < 100 && len(gw.removed) == 0; i++ {
		res, err := r.Reconcile(t.Context(), reconcile.Request{NamespacedName: x.key})
		if err != nil {
			t.Fatal(err)
		}
		if len(gw.removed) == 0 {
			x.now = x.now.Add(res.RequeueAfter)
		}
	}
	if took := x.now.Sub(start); len(gw.removed) != 1 || took < 2*time.Minute || took > 2*time.Minute+15*time.Second {
		t.Fatalf("removed %v after %s", gw.removed, took)
	}
}

func TestRemovedGroupsWhileActiveAndAfterASecondDeactivation(t *testing.T) {
	gw := newGroupGateway("/a", "/b", "/declared")
	x := newRemovedFx(t, gw, nil)
	x.decls.gms = []groupmembershipv1alpha1.GroupMembership{membership("m", "/declared")}
	x.passes(t, 4)
	first := x.list(t)
	expectList(t, first, "Kept", "", "/a+", "/b+", "/declared")

	x.reactivate(t)
	// Never left: dropped. The two that were removed stay, with their dates.
	expectList(t, x.list(t), "Kept", "", "/a+", "/b+")

	gw.add("/a")
	x.passes(t, 1)
	expectList(t, x.list(t), "Kept", "", "/b+")

	gw.add("/c")
	x.decls.gms = nil
	x.gw.groups = slices.DeleteFunc(x.gw.groups, func(g1 idp.AccountGroup) bool { return g1.Path == "/declared" })
	x.deactivateAgain(t)
	x.passes(t, 4)
	r := x.list(t)
	// /a was given back before the second deactivation, so it is noted again; /b keeps the date of the first one.
	expectList(t, r, "Kept", "", "/a+", "/b+", "/c+")
	noted := map[string]metav1.Time{}
	for _, i := range r.Items {
		noted[i.Path] = i.NotedAt
	}
	a, b := noted["/a"], noted["/b"]
	if !b.Before(&a) {
		t.Fatalf("the entry of the first deactivation keeps its own date: %+v", r.Items)
	}
}

func TestRemovedGroupsOfAnotherAccountReplace(t *testing.T) {
	gw := newGroupGateway("/a")
	x := newRemovedFx(t, gw, nil)
	x.passes(t, 4)
	x.reactivate(t)
	gw.accountID = "dddddddd-0000-4000-8000-000000000004"
	gw.groups = nil
	gw.add("/z")
	x.deactivateAgain(t)
	x.passes(t, 4)
	r := x.list(t)
	expectList(t, r, "Kept", "", "/z+")
	if r.AccountID != gw.accountID {
		t.Fatalf("%+v", r)
	}
}

func TestRemovedGroupsExpire(t *testing.T) {
	gw := newGroupGateway("/a")
	x := newRemovedFx(t, gw, nil)
	x.passes(t, 4)
	x.now = x.now.Add(DefaultRemovedKept - time.Minute)
	x.passes(t, 2)
	expectList(t, x.list(t), "Kept", "", "/a+")
	x.e.ul.ProviderGroups.Enabled = false // the age limit holds with the step off
	x.now = x.now.Add(time.Minute)
	x.passes(t, 2)
	r := x.list(t)
	expectList(t, r, "Expired", "")
	if r.AccountID != "" || r.DeactivatedAt != nil {
		t.Fatalf("%+v", r)
	}
	x.e.ul.ProviderGroups.Enabled = true
	x.passes(t, 3)
	expectList(t, x.list(t), "Expired", "")
}

func TestRemovedGroupsLimit(t *testing.T) {
	var paths []string
	for i := 0; i < 105; i++ {
		paths = append(paths, fmt.Sprintf("/g%03d", i))
	}
	x := newRemovedFx(t, newGroupGateway(paths...), nil)
	x.passes(t, 1)
	r := x.list(t)
	if r == nil || len(r.Items) != 100 || r.Omitted != 5 {
		t.Fatalf("%+v", r)
	}
}

// addMembershipObject gives the person a GroupMembership that is one of the identity resources; the returned func says whether it is there.
func (x *rmFx) addMembershipObject(t *testing.T) func() bool {
	t.Helper()
	ri := x.dyn.Resource(gmGVR).Namespace("tenant-b")
	object := groupMembership("adopted", "tenant-b", at.Affected)
	for value, path := range map[string][]string{"r1": {"spec", "identityProvider", "realm"}, pgAccount: {"spec", "accountId"}} {
		if err := unstructured.SetNestedField(object.Object, value, path...); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := ri.Create(t.Context(), object, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	cr, err := x.get(t)
	if err != nil {
		t.Fatal(err)
	}
	cr.Spec.IdentityProvider.Realm = "r1"
	cr.Spec.IdentityResources = append(cr.Spec.IdentityResources,
		userlifecyclev1alpha1.IdentityResourceRef{Group: gmGVR.Group, Version: gmGVR.Version, Resource: gmGVR.Resource})
	if err := x.e.kube.Update(t.Context(), cr); err != nil {
		t.Fatal(err)
	}
	return func() bool {
		_, err := ri.Get(t.Context(), "adopted", metav1.GetOptions{})
		return err == nil
	}
}

func TestRemovedGroupsGoWithTheAccount(t *testing.T) {
	f := newDelFx(t, delPeriod)
	f.ended(t)
	cr, _ := f.get(t)
	cr.Status.RemovedGroups = &userlifecyclev1alpha1.RemovedGroupsStatus{State: userlifecyclev1alpha1.RemovedGroupsKept, AccountID: accountID,
		Items: []userlifecyclev1alpha1.RemovedGroup{{ID: "g", Path: "/g", NotedAt: metav1.NewTime(f.clk.Now())}}}
	if err := f.e.kube.Status().Update(t.Context(), cr); err != nil {
		t.Fatal(err)
	}
	f.passes(t, 2)
	if cr, _ = f.get(t); cr.Status.RemovedGroups == nil {
		t.Fatal("control: the list is gone before the account")
	}
	f.clk.Advance(delPeriod)
	f.passes(t, 4)
	cr, _ = f.get(t)
	if len(f.gw.deleted) != 1 || cr.Status.RemovedGroups != nil {
		t.Fatalf("deleted %v, list %+v", f.gw.deleted, cr.Status.RemovedGroups)
	}
}

// An account that is found disabled has no stored time: one refused write gives nothing up.
func TestRemovedGroupsFoundDisabledOneConflict(t *testing.T) {
	refusing := true
	inner := func(ctx context.Context, c client.Client, sub string, obj client.Object, p client.Patch, o ...client.SubResourcePatchOption) error {
		if refusing {
			return apierrors.NewConflict(schema.GroupResource{Group: userlifecyclev1alpha1.UserLifecycleGroupVersionKind.Group, Resource: "userlifecycles"}, obj.GetName(), errors.New("changed"))
		}
		return c.SubResource(sub).Patch(ctx, obj, p, o...)
	}
	gw := newGroupGateway("/devs")
	x := newRemovedFx(t, gw, &interceptor.Funcs{SubResourcePatch: inner})
	x.passes(t, 1)
	if len(gw.removed) != 0 || x.list(t) != nil {
		t.Fatalf("after one refused write: removed %v, list %+v", gw.removed, x.list(t))
	}
	refusing = false
	x.now = x.now.Add(10 * time.Second)
	x.passes(t, 3)
	expectList(t, x.list(t), "Kept", "", "/devs+")
}

// Where no status write ever works, the groups are left two minutes after the first try: not earlier, and not never.
func TestRemovedGroupsFoundDisabledNoWriteEver(t *testing.T) {
	gw := newGroupGateway("/devs")
	x := newRemovedFx(t, gw, &interceptor.Funcs{
		SubResourcePatch: func(context.Context, client.Client, string, client.Object, client.Patch, ...client.SubResourcePatchOption) error {
			return errors.New("refused")
		},
		SubResourceUpdate: func(context.Context, client.Client, string, client.Object, ...client.SubResourceUpdateOption) error {
			return errors.New("refused")
		},
	})
	x.passes(t, 2)
	cr, err := x.get(t)
	if err != nil || cr.Status.DeactivatedAt != nil {
		t.Fatalf("control: a status was written: %+v %v", cr.Status, err)
	}
	cr.Status.GroupRemovalBegun = new(bool)
	if got := heldPoll(cr, 3*time.Minute, x.now, x.e.warned); got != groupsHoldRetry {
		t.Fatalf("comes back after %s", got)
	}
	x.now = x.now.Add(groupsHoldLimit - time.Second)
	x.passes(t, 2)
	if len(gw.removed) != 0 {
		t.Fatalf("removed before two minutes: %v", gw.removed)
	}
	x.now = x.now.Add(time.Second)
	x.passes(t, 2)
	if !slices.Contains(gw.removed, "id-devs") {
		t.Fatalf("not removed after two minutes: %v", gw.removed)
	}
}

// A list given up belongs to its deactivation: after a return to Active, also one whose enable fails, a new one is made.
func TestRemovedGroupsListedAgainAfterAFailedEnable(t *testing.T) {
	gw := newGroupGateway("/devs")
	gw.listErr = errors.New("unexpected status 403")
	x := newRemovedFx(t, gw, nil)
	gw.disabled = false // this lifecycle is the one that disables the account
	x.passes(t, 3)
	x.now = x.now.Add(2 * time.Minute)
	x.passes(t, 3)
	expectList(t, x.list(t), "NotKept", "ReadFailed")

	gw.enableErr, gw.listErr = errors.New("bad gateway"), nil
	x.setState(t, userlifecyclev1alpha1.StateActive)
	x.passes(t, 3)
	if cr, _ := x.get(t); cr.Status.AccountDisabledAt == nil {
		t.Fatal("the control: the account stays disabled by this lifecycle")
	}
	gw.add("/new")
	x.deactivateAgain(t)
	x.passes(t, 4)
	// Nothing left a group while they could not be read: both are listed now.
	expectList(t, x.list(t), "Kept", "", "/devs+", "/new+")
}

// conflictAt answers the writes of the list that say state with a conflict, as an API server does for an object that changed.
func conflictAt(state string, left *int) interceptor.Funcs {
	return interceptor.Funcs{SubResourcePatch: func(ctx context.Context, c client.Client, sub string, obj client.Object, p client.Patch, o ...client.SubResourcePatchOption) error {
		data, _ := p.Data(obj)
		if strings.Contains(string(data), `"removedGroups"`) {
			switch {
			case strings.Contains(string(data), `"state":"`+state+`"`) && *left > 0:
				*left--
				return apierrors.NewConflict(schema.GroupResource{Group: userlifecyclev1alpha1.UserLifecycleGroupVersionKind.Group, Resource: "userlifecycles"}, obj.GetName(), errors.New("changed"))
			case state == "NotKept" && strings.Contains(string(data), `"state":"Kept"`):
				return errors.New("refused")
			}
		}
		return c.SubResource(sub).Patch(ctx, obj, p, o...)
	}}
}

// Long after the two minutes, a write of the list that meets a newer object gives nothing up: the list is made at the next pass.
func TestRemovedGroupsConflictAfterTheLimitGivesNothingUp(t *testing.T) {
	left := 2
	funcs := conflictAt("Kept", &left)
	gw := newGroupGateway("/a", "/b")
	gw.listErr = errors.New("unexpected status 503")
	x := newRemovedFx(t, gw, &funcs)
	object := x.addMembershipObject(t)
	x.passes(t, 1)
	gw.listErr = nil
	x.e.warned, x.e.back = &onceSet{}, &passCounter{}
	x.now = x.now.Add(5 * time.Minute)
	for want := 1; want >= 0; want-- {
		// The pass ends as a conflict, so it is repeated at once and not at the next poll.
		res, err := x.r.Reconcile(t.Context(), reconcile.Request{NamespacedName: x.key})
		//nolint:staticcheck // the runtime answers a conflict with a rate-limited requeue
		if err != nil || !res.Requeue || res.RequeueAfter != 0 {
			t.Fatalf("the pass answered %+v, %v", res, err)
		}
		if left != want || len(gw.removed) != 0 || !object() || x.list(t) != nil || x.events.count(reasonGroupsNotKept) != 0 {
			t.Fatalf("conflicts left %d, removed %v, membership object there %v, list %+v, %d events", left, gw.removed, object(), x.list(t),
				x.events.count(reasonGroupsNotKept))
		}
	}
	x.passes(t, 4)
	expectList(t, x.list(t), "Kept", "", "/a+", "/b+")
	if n := x.events.count(reasonGroupsNotKept); n != 0 || object() {
		t.Fatalf("%d events, membership object there %v", n, object())
	}
}

// The same for the write that says that there is no list: nothing is decided on an object that changed.
func TestRemovedGroupsConflictWhileGivingUp(t *testing.T) {
	left := 1
	funcs := conflictAt("NotKept", &left)
	gw := newGroupGateway("/devs")
	x := newRemovedFx(t, gw, &funcs)
	x.passes(t, 1)
	x.now = x.now.Add(2 * time.Minute)
	x.passes(t, 1)
	if left != 0 || len(gw.removed) != 0 || x.events.count(reasonGroupsNotKept) != 0 {
		t.Fatalf("conflicts left %d, removed %v, %d events", left, gw.removed, x.events.count(reasonGroupsNotKept))
	}
	x.passes(t, 3)
	expectList(t, x.list(t), "NotKept", "StoreFailed")
	if n := x.events.count(reasonGroupsNotKept); n != 1 || !slices.Contains(gw.removed, "id-devs") {
		t.Fatalf("%d events, removed %v", n, gw.removed)
	}
}

// The groups were removed without a list and no status of that pass was written: a later pass still says so.
func TestRemovedGroupsNotKeptIsSaidAfterALostStatus(t *testing.T) {
	refusing, losing := true, false
	conflict := func(obj client.Object) error {
		return apierrors.NewConflict(schema.GroupResource{Group: userlifecyclev1alpha1.UserLifecycleGroupVersionKind.Group, Resource: "userlifecycles"}, obj.GetName(), errors.New("changed"))
	}
	gw := newGroupGateway("/devs")
	x := newRemovedFx(t, gw, &interceptor.Funcs{
		SubResourcePatch: func(ctx context.Context, c client.Client, sub string, obj client.Object, p client.Patch, o ...client.SubResourcePatchOption) error {
			if data, _ := p.Data(obj); refusing && strings.Contains(string(data), `"removedGroups"`) {
				return errors.New("refused")
			}
			if losing {
				return conflict(obj)
			}
			return c.SubResource(sub).Patch(ctx, obj, p, o...)
		},
		SubResourceUpdate: func(ctx context.Context, c client.Client, sub string, obj client.Object, o ...client.SubResourceUpdateOption) error {
			if losing {
				return conflict(obj)
			}
			return c.SubResource(sub).Update(ctx, obj, o...)
		},
	})
	x.passes(t, 1)
	x.now, losing = x.now.Add(2*time.Minute), true
	cr := x.passes(t, 1)
	if b := cr.Status.GroupRemovalBegun; !slices.Contains(gw.removed, "id-devs") || cr.Status.RemovedGroups != nil || b == nil || *b {
		t.Fatalf("control: removed %v, list %+v, mark %v", gw.removed, cr.Status.RemovedGroups, b)
	}
	refusing, losing = false, false
	cr = x.passes(t, 2)
	expectList(t, cr.Status.RemovedGroups, "NotKept", "StoreFailed")
	if b := cr.Status.GroupRemovalBegun; b == nil || !*b || x.events.count(reasonGroupsNotKept) != 1 {
		t.Fatalf("mark %v, %d events", b, x.events.count(reasonGroupsNotKept))
	}
}
