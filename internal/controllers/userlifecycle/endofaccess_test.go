package userlifecycle

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	at "github.com/krateo-platformops/identity-lifecycle/internal/auditing/auditingtest"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/authn"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/option"
)

// The end of a person's access: the mark, the search, the shared bindings, the second look, GrantsRemoved. Driven through the real
// provider-runtime Reconciler over the fake API server, with a clock the test moves.

const (
	testPolicy  = "test-access-mark"
	tenantLabel = "example.com/tenant"
	ownerAnn    = "example.com/tenant-username"
	markLabel   = "example.com/access"
	markValue   = "none"
	trigger     = "example.com/rechecked-at"
	someoneNS   = "someone-ns"
)

// fullEnd: everything on, as an installation that wants the end of access to be proven would run it.
func fullEnd() *option.UserLifecycleOptions {
	return &option.UserLifecycleOptions{
		Search:           option.SearchEverywhere,
		SharedBindings:   option.SharedDelete,
		AccountMadeAgain: option.AccountMadeAgainReport,
		AccessMark:       option.AccessMarkOptions{Enabled: true, PolicyName: testPolicy, NamespaceSelector: map[string]string{tenantLabel: "true"}, OwnerAnnotation: ownerAnn, Label: markLabel, Value: markValue, TriggerAnnotation: trigger},
	}
}

type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// logLine is what the controller's plain logger was given.
type logLine struct {
	msg string
	kv  map[string]any
}

// recLog keeps what Info is given; a logger made with WithValues is another one, as in the real thing.
type recLog struct {
	logging.Logger
	mu    *sync.Mutex
	lines *[]logLine
}

func newRecLog() *recLog {
	return &recLog{Logger: logging.NewNopLogger(), mu: &sync.Mutex{}, lines: &[]logLine{}}
}

func (l *recLog) Info(msg string, kv ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	m := map[string]any{}
	for i := 0; i+1 < len(kv); i += 2 {
		m[fmt.Sprint(kv[i])] = kv[i+1]
	}
	*l.lines = append(*l.lines, logLine{msg: msg, kv: m})
}

func (l *recLog) notRemoved() []logLine {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []logLine
	for _, ln := range *l.lines {
		if ln.msg == "grants not removed" {
			out = append(out, ln)
		}
	}
	return out
}

type endFx struct {
	*reconcileFixture
	clk             *testClock
	ev              *eventLog
	log             *recLog
	failPatch       bool   // a write to a Namespace is refused
	failName        string // only a write to this Namespace is refused
	failList        bool   // listing Namespaces is refused
	conflictNS      bool   // a write to a Namespace answers a conflict
	uidSeq          int
	serverBehind    time.Duration   // the clock of the API server is this far behind: bindings made by makeBinding carry its time
	refuse          map[string]bool // the deletion of these bindings is refused
	lost            map[string]bool // these bindings are deleted, and the answer is a timeout
	statusConflicts int             // this many status patches of the UserLifecycle answer a conflict
	noPolicy        bool            // the dry run is accepted: no policy is in force
	policyElsewhere bool            // the dry run is refused, but not by our policy
	failFinal       bool            // the paged read before True fails (410)
	finalReads      int             // how many such pages were read
	failStatusPatch bool            // a status patch of the UserLifecycle is refused
	beforeNSWrite   func()          // runs once, right before a Namespace is written
	calls           []string        // "patch ns/<name>" and "delete <name>", in order
}

func (x *endFx) funcs() *interceptor.Funcs {
	return &interceptor.Funcs{
		Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, p client.Patch, opts ...client.PatchOption) error {
			if _, ok := obj.(*corev1.Namespace); ok {
				if po := (&client.PatchOptions{}); func() bool { po.ApplyOptions(opts); return len(po.DryRun) > 0 }() {
					switch {
					case x.noPolicy:
						return nil // a dry run that nothing refuses
					case x.policyElsewhere:
						return apierrors.NewForbidden(corev1.Resource("namespaces"), obj.GetName(), errors.New("denied by some other rule"))
					}
					return apierrors.NewForbidden(corev1.Resource("namespaces"), obj.GetName(), errors.New("ValidatingAdmissionPolicy '"+testPolicy+"' with binding 'b' denied request: the controller may change the access mark label"))
				}
				if x.conflictNS {
					return apierrors.NewConflict(corev1.Resource("namespaces"), obj.GetName(), errors.New("the object has been modified"))
				}
				if x.failPatch || (x.failName != "" && obj.GetName() == x.failName) {
					return apierrors.NewForbidden(corev1.Resource("namespaces"), obj.GetName(), errors.New("refused: "+at.Identity))
				}
				if f := x.beforeNSWrite; f != nil {
					x.beforeNSWrite = nil
					f()
				}
				if err := sameUID(ctx, c, obj, p); err != nil {
					return err
				}
				x.calls = append(x.calls, "patch ns/"+obj.GetName())
			}
			return c.Patch(ctx, obj, p, opts...)
		},
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if lo := (&client.ListOptions{}); func() bool { lo.ApplyOptions(opts); return lo.Limit > 0 }() {
				x.finalReads++
				if x.failFinal {
					return apierrors.NewResourceExpired("too old resource version")
				}
			}
			if _, ok := list.(*corev1.NamespaceList); ok && x.failList {
				return apierrors.NewServiceUnavailable("namespaces cannot be listed")
			}
			return c.List(ctx, list, opts...)
		},
		SubResourcePatch: func(ctx context.Context, c client.Client, sub string, obj client.Object, p client.Patch, opts ...client.SubResourcePatchOption) error {
			if _, ok := obj.(*userlifecyclev1alpha1.UserLifecycle); ok && sub == "status" {
				if x.failStatusPatch {
					return apierrors.NewServiceUnavailable("status write refused")
				}
				x.calls = append(x.calls, "status patch")
				// A patch of the status of a custom resource has no precondition on metadata.uid: the apiserver ignores it, and so does the fixture.
				if x.statusConflicts > 0 {
					x.statusConflicts--
					return apierrors.NewConflict(userlifecyclev1alpha1.SchemeGroupVersion.WithResource("userlifecycles").GroupResource(), obj.GetName(), errors.New("the object has been modified"))
				}
			}
			return c.SubResource(sub).Patch(ctx, obj, p, opts...)
		},
		Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			x.calls = append(x.calls, "delete "+obj.GetName())
			if x.lost[obj.GetName()] {
				_ = c.Delete(ctx, obj, opts...)
				return apierrors.NewTimeoutError("the answer is lost", 1)
			}
			if x.refuse[obj.GetName()] {
				return apierrors.NewForbidden(rbacv1.Resource("rolebindings"), obj.GetName(), errors.New("refused: "+at.Identity))
			}
			return c.Delete(ctx, obj, opts...)
		},
	}
}

// newEndFx is a person with three grants made by "policies" (labelled bindings, one of them a ClusterRoleBinding), a namespace of
// her own and a namespace of somebody else, with a binding in it (the control).
// tenantNS is a namespace of a person: the selector's label, and the owner annotation with the exact platform username.
func tenantNS(name, owner string) *corev1.Namespace {
	n := corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name, UID: types.UID("uid-" + name), Labels: map[string]string{tenantLabel: "true"}}}
	if owner != "" {
		n.Annotations = map[string]string{ownerAnn: owner}
	}
	return &n
}

func newEndFx(t *testing.T, ul *option.UserLifecycleOptions, change ...func(*userlifecyclev1alpha1.UserLifecycle)) *endFx {
	t.Helper()
	x := &endFx{clk: &testClock{t: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)}, ev: &eventLog{}, log: newRecLog()}
	gw := sent()
	gw.disabled = true
	cr := deactivated()
	cr.Spec.IdentityResources = nil
	over := metav1.NewTime(x.clk.Now().Add(-time.Hour))
	cr.Status.DeactivatedAt, cr.Status.AccountDisabledSeenAt, cr.Status.SessionsLoggedOutAt = &over, &over, &over // the window of a sign-in in progress is over, unless a test says otherwise
	for _, c := range change {
		c(cr)
	}
	x.reconcileFixture = newReconcileFixture(t, gw, x.funcs(), cr)
	x.e.ul, x.e.deletions, x.e.back, x.e.warned = ul, &deletionClock{}, &passCounter{}, &onceSet{}
	x.e.now, x.e.rec, x.e.plainLog = x.clk.Now, x.ev, x.log
	ctx := context.Background()
	for _, ns := range []*corev1.Namespace{
		tenantNS("owned", at.Affected),
		tenantNS(someoneNS, "someone-else"),
	} {
		if err := x.e.kube.Create(ctx, ns); err != nil {
			t.Fatal(err)
		}
	}
	x.bind(t, userBinding("of-someone-else", "someone-else"), someoneNS)
	return x
}

func (x *endFx) bind(t *testing.T, rb *rbacv1.RoleBinding, ns string) {
	t.Helper()
	rb.Namespace = ns
	if err := x.e.kube.Create(context.Background(), rb); err != nil {
		t.Fatal(err)
	}
}

// policy is what the policies that make bindings do: a binding for the person in each namespace that is not marked.
func (x *endFx) policy(t *testing.T) {
	t.Helper()
	nss := &corev1.NamespaceList{}
	if err := x.e.kube.List(context.Background(), nss, client.MatchingLabels{tenantLabel: "true"}); err != nil {
		t.Fatal(err)
	}
	for _, ns := range nss.Items {
		if _, marked := ns.Labels[markLabel]; !marked && ns.Annotations[ownerAnn] == at.Affected {
			x.makeBinding(t, ns.Name)
		}
	}
}

// makeBinding is a policy that did not see the mark.
func (x *endFx) makeBinding(t *testing.T, ns string) {
	t.Helper()
	rb := userBinding("generated", at.Affected)
	rb.Namespace = ns
	rb.CreationTimestamp = metav1.NewTime(x.clk.Now().Add(-x.serverBehind))
	x.uidSeq++
	rb.UID = types.UID(fmt.Sprintf("binding-uid-%d", x.uidSeq))
	if err := x.e.kube.Create(context.Background(), rb); err != nil && !apierrors.IsAlreadyExists(err) {
		t.Fatal(err)
	}
}

func (x *endFx) ns(t *testing.T, name string) *corev1.Namespace {
	t.Helper()
	ns := &corev1.Namespace{}
	if err := x.e.kube.Get(context.Background(), client.ObjectKey{Name: name}, ns); err != nil {
		t.Fatal(err)
	}
	return ns
}

func (x *endFx) marked(t *testing.T, name string) bool {
	_, ok := x.ns(t, name).Labels[markLabel]
	return ok
}

func (x *endFx) cond(t *testing.T) (string, string) {
	t.Helper()
	cr, err := x.get(t)
	if err != nil {
		t.Fatal(err)
	}
	c := cr.GetCondition(userlifecyclev1alpha1.TypeGrantsRemoved)
	return string(c.Status), string(c.Reason)
}

func (x *endFx) wantCond(t *testing.T, status, reason string) {
	t.Helper()
	cr, _ := x.get(t)
	c := cr.GetCondition(userlifecyclev1alpha1.TypeGrantsRemoved)
	if string(c.Status) != status || string(c.Reason) != reason {
		t.Fatalf("GrantsRemoved = %s/%s (%s), want %s/%s", c.Status, c.Reason, c.Message, status, reason)
	}
}

func (x *endFx) hasBinding(t *testing.T, ns, name string) bool {
	t.Helper()
	err := x.e.kube.Get(context.Background(), client.ObjectKey{Namespace: ns, Name: name}, &rbacv1.RoleBinding{})
	if err != nil && !apierrors.IsNotFound(err) {
		t.Fatal(err)
	}
	return err == nil
}

// bindingsOfPerson counts the bindings that still name the person, wherever they are.
func (x *endFx) bindingsOfPerson(t *testing.T) int {
	t.Helper()
	n := 0
	all := &rbacv1.RoleBindingList{}
	if err := x.e.kube.List(context.Background(), all); err != nil {
		t.Fatal(err)
	}
	for _, rb := range all.Items {
		for _, s := range rb.Subjects {
			if s.Kind == rbacv1.UserKind && s.Name == at.Affected {
				n++
			}
		}
	}
	crbs := &rbacv1.ClusterRoleBindingList{}
	if err := x.e.kube.List(context.Background(), crbs); err != nil {
		t.Fatal(err)
	}
	for _, crb := range crbs.Items {
		for _, s := range crb.Subjects {
			if s.Kind == rbacv1.UserKind && s.Name == at.Affected {
				n++
			}
		}
	}
	return n
}

func (x *endFx) mustNotBeTrue(t *testing.T, passes int) {
	t.Helper()
	for i := 0; i < passes; i++ {
		x.clk.Advance(time.Minute)
		x.pass(t)
		if s, r := x.cond(t); s == "True" {
			t.Fatalf("GrantsRemoved became True (%s) at pass %d", r, i+1)
		}
	}
}

// --- off by default ---------------------------------------------------------

// With every setting at its default nothing of the end of access happens: no condition, no list, no namespace written. What the
// controller always did stays.
func TestEndOfAccessOffByDefault(t *testing.T) {
	for name, ul := range map[string]*option.UserLifecycleOptions{
		"no options": nil,
		"the defaults": {Search: option.SearchLabelled, SharedBindings: option.SharedDelete,
			AccessMark: option.AccessMarkOptions{NamespaceSelector: map[string]string{tenantLabel: "true"}, OwnerAnnotation: ownerAnn, Label: markLabel, Value: markValue}},
	} {
		t.Run(name, func(t *testing.T) {
			x := newEndFx(t, ul)
			x.makeBinding(t, "owned")
			before := x.ns(t, "owned")
			x.passes(t, 5)
			cr, _ := x.get(t)
			if c := cr.GetCondition(userlifecyclev1alpha1.TypeGrantsRemoved); c.Status != metav1.ConditionUnknown {
				t.Fatalf("GrantsRemoved written with everything off: %+v", c)
			}
			if cr.Status.Left != nil || cr.Status.LeftTotal != nil || cr.Status.GrantsRemovedObservedGeneration != 0 || cr.Status.AccessEndsBy != nil {
				t.Fatalf("end-of-access status written with everything off: %+v", cr.Status)
			}
			if after := x.ns(t, "owned"); x.marked(t, "owned") || !reflect.DeepEqual(after.Labels, before.Labels) || !reflect.DeepEqual(after.Annotations, before.Annotations) ||
				after.ResourceVersion != before.ResourceVersion {
				t.Fatalf("a namespace was written with the mark off: %v -> %v", before.ObjectMeta, after.ObjectMeta)
			}
			if n := len(x.log.notRemoved()); n != 0 {
				t.Fatalf("%d 'grants not removed' lines with everything off", n)
			}
			if cr.Status.Phase != userlifecyclev1alpha1.PhaseDeprovisioned {
				t.Fatalf("phase %q: what the controller always did changed", cr.Status.Phase)
			}
			if !x.hasBinding(t, someoneNS, "of-someone-else") {
				t.Fatal("the control binding is gone")
			}
		})
	}
}

// --- the mark ---------------------------------------------------------------

// The mark is set before anything is deleted, and the pass that does so is one record per namespace.
func TestMarkIsSetBeforeAnythingIsDeleted(t *testing.T) {
	x := newEndFx(t, fullEnd())
	x.makeBinding(t, "owned")
	x.pass(t)
	// The time of the mark is written first; the mark comes before the first deletion, and is the only namespace write.
	mark, firstDelete := slices.Index(x.calls, "patch ns/owned"), slices.IndexFunc(x.calls, func(c string) bool { return strings.HasPrefix(c, "delete") })
	if mark < 0 || firstDelete < 0 || mark > firstDelete {
		t.Fatalf("calls %v: the mark must come before the first deletion", x.calls)
	}
	for i, c := range x.calls {
		if strings.HasPrefix(c, "patch") && i != mark {
			t.Fatalf("calls %v: a second namespace write", x.calls)
		}
	}
	if !x.marked(t, "owned") || x.marked(t, someoneNS) {
		t.Fatalf("owned marked %v, somebody else's marked %v", x.marked(t, "owned"), x.marked(t, someoneNS))
	}
	if got := x.ns(t, "owned").Labels[markLabel]; got != markValue {
		t.Fatalf("the mark is %q", got)
	}
	if n := recordsOf(x.reconcileFixture, auditActionMarkSet, audit.OutcomeSuccess); n != 1 {
		t.Fatalf("%d access.mark.set records, want one", n)
	}
	x.wantCond(t, "False", "Working")
}

// A namespace that cannot be marked stops the pass before the first deletion, is never reported as done, and is a failure record.
func TestMarkFailureStillDeletes(t *testing.T) {
	x := newEndFx(t, fullEnd())
	x.failPatch = true
	x.passes(t, 3)
	if after := x.bindingsOfPerson(t); after != 0 {
		t.Fatalf("%d bindings of the person are left: a mark that is refused must not keep the access", after)
	}
	x.wantCond(t, "False", "MarkMissing")
	cr, _ := x.get(t)
	if m := cr.GetCondition(userlifecyclev1alpha1.TypeGrantsRemoved).Message; !strings.Contains(m, "owned") || !strings.Contains(m, "refuses the mark itself") {
		t.Fatalf("the message does not name the namespace and say that the policy refuses the mark itself: %q", m)
	}
	if n := recordsOf(x.reconcileFixture, auditActionMarkSet, audit.OutcomeFailure); n == 0 {
		t.Fatal("no failure record for the refused mark")
	}
	if n := recordsOf(x.reconcileFixture, auditActionMarkSet, audit.OutcomeSuccess); n != 0 {
		t.Fatalf("%d success records for a mark that was refused", n)
	}
	x.mustNotBeTrue(t, 5)
}

// Somebody takes the mark off: it is set again at the next pass, and that is a record of its own. A pass that finds the mark does not
// write and does not record.
func TestMarkIsSetAgainAndRecordedPerChange(t *testing.T) {
	x := newEndFx(t, fullEnd())
	x.passes(t, 2)
	if n := recordsOf(x.reconcileFixture, auditActionMarkSet, audit.OutcomeSuccess); n != 1 {
		t.Fatalf("%d records after two passes, want one", n)
	}
	ns := x.ns(t, "owned")
	delete(ns.Labels, markLabel)
	if err := x.e.kube.Update(context.Background(), ns); err != nil {
		t.Fatal(err)
	}
	x.pass(t)
	if !x.marked(t, "owned") {
		t.Fatal("the mark was not set again")
	}
	if n := recordsOf(x.reconcileFixture, auditActionMarkSet, audit.OutcomeSuccess); n != 2 {
		t.Fatalf("%d records, want two: one per real change", n)
	}
	x.passes(t, 3)
	if n := recordsOf(x.reconcileFixture, auditActionMarkSet, audit.OutcomeSuccess); n != 2 {
		t.Fatalf("%d records after passes that changed nothing, want two", n)
	}
}

// The record is about the namespace, names the person as the affected user and the UserLifecycle as the cause, and conforms to the schema.
func TestMarkRecordShape(t *testing.T) {
	x := newEndFx(t, fullEnd())
	x.pass(t)
	recs := at.Pick(x.records(), auditActionMarkSet, "patch", audit.OutcomeSuccess)
	x.AssertRecords(t, recs, 1, allBodies)
	a := at.Attrs(recs[0])
	if a[audit.KeyObjectResource] != "namespaces" || a[audit.KeyObjectName] != "owned" || a[audit.KeyAffectedUser] != at.Affected ||
		a[audit.KeyCauseResource] != "userlifecycles" || a[audit.KeyCauseUID] != "uid-lifecycle" {
		t.Fatalf("the record: %v", a)
	}
}

// --- the search -------------------------------------------------------------

// The search "everywhere" finds a binding that names the person and carries no label, in a namespace nobody listed; "labelled" does not.
func TestSearchEverywhereFindsWhatLabelledDoesNot(t *testing.T) {
	for _, c := range []struct {
		search string
		gone   bool
	}{{option.SearchEverywhere, true}, {option.SearchLabelled, false}} {
		t.Run(c.search, func(t *testing.T) {
			ul := fullEnd()
			ul.Search = c.search
			x := newEndFx(t, ul)
			x.bind(t, userBinding("by-hand", at.Affected), someoneNS)
			x.passes(t, 3)
			if gone := !x.hasBinding(t, someoneNS, "by-hand"); gone != c.gone {
				t.Fatalf("the unlabelled binding deleted: %v, want %v", gone, c.gone)
			}
			if !x.hasBinding(t, someoneNS, "of-someone-else") {
				t.Fatal("the control binding is gone")
			}
		})
	}
}

// --- the second look --------------------------------------------------------

// GrantsRemoved is True only at a pass that is at least ten seconds after the last deletion, read back from the API server; the
// runtime is told to come back then, and not a poll later.
func TestSecondLookAndNothingLeft(t *testing.T) {
	x := newEndFx(t, fullEnd())
	x.makeBinding(t, "owned")
	x.pass(t)
	x.wantCond(t, "False", "Working")
	if d, ok := nextLook(x.e.deletions, "uid-lifecycle", DefaultSecondLook, x.clk.Now()); !ok || d != DefaultSecondLook+time.Second {
		t.Fatalf("the runtime would come back in %v (%v), want the second look in %v", d, ok, DefaultSecondLook+time.Second)
	}
	x.clk.Advance(3 * time.Second)
	x.pass(t)
	x.wantCond(t, "False", "Working") // nothing is left, but the look is not due
	x.clk.Advance(8 * time.Second)
	x.pass(t)
	x.wantCond(t, "True", "NothingLeft")

	cr, _ := x.get(t)
	if cr.Status.GrantsRemovedObservedGeneration != cr.Generation || cr.Generation == 0 {
		t.Fatalf("observedGeneration %d, generation %d", cr.Status.GrantsRemovedObservedGeneration, cr.Generation)
	}
	if cr.Status.LeftTotal == nil || *cr.Status.LeftTotal != 0 || len(cr.Status.Left) != 0 {
		t.Fatalf("left %v total %v", cr.Status.Left, cr.Status.LeftTotal)
	}
	if n := x.bindingsOfPerson(t); n != 0 {
		t.Fatalf("%d bindings of the person are left", n)
	}
	if _, ok := nextLook(x.e.deletions, "uid-lifecycle", DefaultSecondLook, x.clk.Now()); ok {
		t.Fatal("the runtime is still told to come back early")
	}
	if !x.hasBinding(t, someoneNS, "of-someone-else") {
		t.Fatal("the control binding is gone")
	}
	// The zero is written, so that "none left" differs from "not computed": read from the API server as it is stored.
	u := &unstructured.Unstructured{}
	u.SetGroupVersionKind(userlifecyclev1alpha1.UserLifecycleGroupVersionKind)
	if err := x.e.kube.Get(context.Background(), x.key, u); err != nil {
		t.Fatal(err)
	}
	total, found, _ := unstructured.NestedInt64(u.Object, "status", "leftTotal")
	_, hasLeft, _ := unstructured.NestedSlice(u.Object, "status", "left")
	if !found || total != 0 || hasLeft {
		t.Fatalf("stored leftTotal %v (found %v), left present %v", total, found, hasLeft)
	}
}

// A restart forgets the in-process clock: a condition that is False says the end was not finished, so the look time counts from the first
// pass after the restart, whatever the stored time of the last deletion says (the one of a deletion that was made after it may not be
// written). Two seconds or an hour after the stored time, the first pass waits, and the look is done once the look time has passed.
func TestSecondLookAfterARestart(t *testing.T) {
	for name, after := range map[string]time.Duration{
		"two seconds after the deletion": 2 * time.Second,
		"an hour after the deletion":     time.Hour,
	} {
		t.Run(name, func(t *testing.T) {
			x := newEndFx(t, fullEnd())
			x.makeBinding(t, "owned")
			x.passes(t, 2)
			x.clk.Advance(after)
			x.e.deletions, x.e.back = &deletionClock{}, &passCounter{}
			x.pass(t)
			x.wantCond(t, "False", "Working")
			x.clk.Advance(11 * time.Second)
			x.pass(t)
			x.wantCond(t, "True", "NothingLeft")
		})
	}
}

// --- a binding that came back -----------------------------------------------

// A binding made again after it was deleted is deleted once more, the trigger annotation of the namespace changes so that the policies
// look again, and the fifth pass in a row raises one Warning that names it. A pass that finds nothing starts the count over.
func TestBindingComesBack(t *testing.T) {
	x := newEndFx(t, fullEnd())
	x.makeBinding(t, "owned")
	x.pass(t)
	x.clk.Advance(11 * time.Second)
	x.pass(t)
	x.wantCond(t, "True", "NothingLeft")
	if _, ok := x.ns(t, "owned").Annotations[trigger]; ok {
		t.Fatal("the trigger annotation is written before anything came back")
	}

	var stamps []string
	for i := 1; i <= backWarnAfter; i++ {
		x.clk.Advance(2 * time.Minute)
		x.makeBinding(t, "owned") // the policy that missed the mark
		x.pass(t)
		if x.hasBinding(t, "owned", "generated") {
			t.Fatalf("pass %d: the binding that came back was not deleted", i)
		}
		x.wantCond(t, "False", "Working")
		stamps = append(stamps, x.ns(t, "owned").Annotations[trigger])
		warnings := 0
		for _, e := range x.ev.events {
			if e.Reason == reasonGrantsCameBack {
				warnings++
				if e.Type != plumbingevent.TypeWarning || !strings.Contains(e.Message, "RoleBinding owned/generated") {
					t.Fatalf("the warning: %+v", e)
				}
			}
		}
		if want := map[bool]int{true: 1, false: 0}[i >= backWarnAfter]; warnings != want {
			t.Fatalf("pass %d: %d warnings, want %d", i, warnings, want)
		}
	}
	for i, s := range stamps {
		if s == "" || slices.Contains(stamps[:i], s) {
			t.Fatalf("the trigger annotation did not change at pass %d: %q", i+1, stamps)
		}
	}
	// One more, and still one warning; then a clean pass, and the count starts over.
	x.clk.Advance(2 * time.Minute)
	x.makeBinding(t, "owned")
	x.pass(t)
	x.clk.Advance(11 * time.Second)
	x.passes(t, 2)
	x.wantCond(t, "True", "NothingLeft")
	n := 0
	for _, e := range x.ev.events {
		if e.Reason == reasonGrantsCameBack {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d warnings, want one for the whole episode", n)
	}
	if got := x.e.back.add("uid-lifecycle"); got != 1 {
		t.Fatalf("the count after a clean pass is %d, want it started over", got-1)
	}
}

// --- reasons ----------------------------------------------------------------

// Without the mark GrantsRemoved is never True (the negative control), however many passes there are, and says Limited, by the settings.
func TestWithoutTheMarkNeverTrue(t *testing.T) {
	ul := fullEnd()
	ul.AccessMark.Enabled = false
	x := newEndFx(t, ul)
	x.makeBinding(t, "owned")
	x.pass(t)
	x.mustNotBeTrue(t, 6)
	x.wantCond(t, "False", "Limited")
	if x.marked(t, "owned") {
		t.Fatal("a namespace was marked with the mark off")
	}
	if n := x.bindingsOfPerson(t); n != 0 {
		t.Fatalf("with the search everywhere the bindings go all the same: %d left", n)
	}
	lines := x.log.notRemoved()
	if len(lines) == 0 || lines[len(lines)-1].kv["limitedByConfig"] != true {
		t.Fatalf("a Limited line must say limitedByConfig: %v", lines)
	}
}

// With the labelled search, GrantsRemoved is never True either: what was not looked for is not known to be gone.
func TestLabelledSearchNeverTrue(t *testing.T) {
	ul := fullEnd()
	ul.Search = option.SearchLabelled
	x := newEndFx(t, ul)
	x.pass(t)
	x.mustNotBeTrue(t, 5)
	x.wantCond(t, "False", "Limited")
	cr, _ := x.get(t)
	if m := cr.GetCondition(userlifecyclev1alpha1.TypeGrantsRemoved).Message; !strings.Contains(m, "search is not everywhere") {
		t.Fatalf("the message does not say what was not looked for: %q", m)
	}
}

// A binding that names the person and others is never touched with sharedBindings=report: not edited, not deleted, named in the status,
// and the others keep their access. With "delete" it goes, as it always did.
func TestSharedBindings(t *testing.T) {
	shared := func() *rbacv1.RoleBinding {
		return &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "team"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "view"},
			Subjects: []rbacv1.Subject{
				{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: at.Affected},
				{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: "colleague"},
			},
		}
	}
	t.Run("report", func(t *testing.T) {
		ul := fullEnd()
		ul.SharedBindings = option.SharedReport
		x := newEndFx(t, ul)
		x.bind(t, shared(), someoneNS)
		x.makeBinding(t, "owned")
		before := &rbacv1.RoleBinding{}
		if err := x.e.kube.Get(context.Background(), client.ObjectKey{Namespace: someoneNS, Name: "team"}, before); err != nil {
			t.Fatal(err)
		}
		x.pass(t)
		x.mustNotBeTrue(t, 6)
		x.wantCond(t, "False", "SharedBindings")
		after := &rbacv1.RoleBinding{}
		if err := x.e.kube.Get(context.Background(), client.ObjectKey{Namespace: someoneNS, Name: "team"}, after); err != nil {
			t.Fatal(err)
		}
		if after.ResourceVersion != before.ResourceVersion || len(after.Subjects) != 2 || after.UID != before.UID {
			t.Fatalf("the shared binding was written: %+v", after)
		}
		if x.hasBinding(t, "owned", "generated") {
			t.Fatal("a binding of the person alone is still there")
		}
		cr, _ := x.get(t)
		if len(cr.Status.Left) != 1 || cr.Status.Left[0] != (userlifecyclev1alpha1.Left{
			APIVersion: "rbac.authorization.k8s.io/v1", Kind: "RoleBinding", Namespace: someoneNS, Name: "team", Reason: "Shared"}) ||
			cr.Status.LeftTotal == nil || *cr.Status.LeftTotal != 1 {
			t.Fatalf("left %+v total %v", cr.Status.Left, cr.Status.LeftTotal)
		}
		if m := cr.GetCondition(userlifecyclev1alpha1.TypeGrantsRemoved).Message; !strings.Contains(m, "RoleBinding someone-ns/team") {
			t.Fatalf("the message does not name the binding: %q", m)
		}
		for _, ev := range x.ev.events {
			if strings.Contains(ev.Message, "team") && ev.Reason == reasonGrantRevoked {
				t.Fatalf("an event says it was deleted: %+v", ev)
			}
		}
	})
	t.Run("delete", func(t *testing.T) {
		x := newEndFx(t, fullEnd())
		x.bind(t, shared(), someoneNS)
		x.pass(t)
		x.clk.Advance(11 * time.Second)
		x.pass(t)
		if x.hasBinding(t, someoneNS, "team") {
			t.Fatal("with sharedBindings=delete the binding stays as it never did")
		}
		x.wantCond(t, "True", "NothingLeft")
	})
}

// isShared: the person and anybody else, whatever the kind.
func TestIsShared(t *testing.T) {
	u := func(n string) rbacv1.Subject { return rbacv1.Subject{Kind: rbacv1.UserKind, Name: n} }
	for name, c := range map[string]struct {
		subjects []rbacv1.Subject
		shared   bool
	}{
		"the person alone":      {[]rbacv1.Subject{u("a")}, false},
		"the person twice":      {[]rbacv1.Subject{u("a"), u("a")}, false},
		"both of her names":     {[]rbacv1.Subject{u("a"), u("b")}, false},
		"and another user":      {[]rbacv1.Subject{u("a"), u("z")}, true},
		"and a group":           {[]rbacv1.Subject{u("a"), {Kind: rbacv1.GroupKind, Name: "a"}}, true},
		"and a ServiceAccount":  {[]rbacv1.Subject{u("a"), {Kind: rbacv1.ServiceAccountKind, Name: "a"}}, true},
		"somebody else's alone": {[]rbacv1.Subject{u("z")}, false},
		"no subject":            {nil, false},
	} {
		if got := isShared(c.subjects, []string{"a", "b"}); got != c.shared {
			t.Errorf("%s: %v, want %v", name, got, c.shared)
		}
	}
}

// At most twenty are listed, in order, and leftTotal counts them all.
func TestLeftIsCutAtTwenty(t *testing.T) {
	ul := fullEnd()
	ul.SharedBindings = option.SharedReport
	x := newEndFx(t, ul)
	for i := 0; i < 25; i++ {
		rb := userBinding(fmt.Sprintf("team-%02d", i), at.Affected)
		rb.Subjects = append(rb.Subjects, rbacv1.Subject{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: "colleague"})
		x.bind(t, rb, someoneNS)
	}
	x.passes(t, 3)
	cr, _ := x.get(t)
	if cr.Status.LeftTotal == nil || *cr.Status.LeftTotal != 25 || len(cr.Status.Left) != userlifecyclev1alpha1.MaxLeft {
		t.Fatalf("left %d total %v", len(cr.Status.Left), cr.Status.LeftTotal)
	}
	if cr.Status.Left[0].Name != "team-00" || cr.Status.Left[19].Name != "team-19" {
		t.Fatalf("the list is not in order: %v", cr.Status.Left)
	}
}

// --- how long it has been unfinished ----------------------------------------

// The age of an unfinished end is the time since GrantsRemoved turned False. It goes on across a swing between reasons and across a
// restart, so the alert after an hour fires; the line has the fixed text and no name, no username, no namespace.
func TestAgeSurvivesTwoReasonsAndARestart(t *testing.T) {
	x := newEndFx(t, fullEnd())
	t0 := x.clk.Now()
	x.makeBinding(t, "owned")

	x.failPatch = true
	x.pass(t) // MarkMissing
	x.wantCond(t, "False", "MarkMissing")
	x.clk.Advance(30 * time.Minute)
	x.pass(t)
	x.failPatch = false
	x.clk.Advance(time.Minute)
	x.pass(t) // marks, deletes: Working

	x.e.deletions, x.e.back = &deletionClock{}, &passCounter{} // restart
	x.clk.Advance(time.Minute)
	x.makeBinding(t, "owned") // came back
	x.pass(t)
	x.wantCond(t, "False", "Working")
	x.clk.Advance(30 * time.Minute)
	x.makeBinding(t, "owned")
	x.pass(t)

	cr, _ := x.get(t)
	c := cr.GetCondition(userlifecyclev1alpha1.TypeGrantsRemoved)
	if !c.LastTransitionTime.Time.Equal(t0) {
		t.Fatalf("lastTransitionTime %v moved from %v across two reasons and a restart", c.LastTransitionTime.Time, t0)
	}
	lines := x.log.notRemoved()
	reasons := map[string]bool{}
	var last int64
	for i, ln := range lines {
		reasons[fmt.Sprint(ln.kv["reason"])] = true
		age, ok := ln.kv["ageSeconds"].(int64)
		if !ok || age < last {
			t.Fatalf("line %d: ageSeconds %v after %d", i, ln.kv["ageSeconds"], last)
		}
		last = age
		for k, v := range ln.kv {
			if s := fmt.Sprint(v); strings.Contains(s, at.Affected) || strings.Contains(s, "owned") || strings.Contains(s, someoneNS) {
				t.Fatalf("line %d carries %s=%q: a name, a username or a namespace", i, k, s)
			}
		}
		if ln.kv["uid"] != "uid-lifecycle" {
			t.Fatalf("line %d has uid %v", i, ln.kv["uid"])
		}
	}
	if last < 3600 || !reasons["MarkMissing"] || !reasons["Working"] {
		t.Fatalf("last age %d, reasons %v: want more than an hour over two reasons", last, reasons)
	}
	if len(lines) != 5 {
		t.Fatalf("%d lines for five passes", len(lines))
	}
}

// One line per pass and object while it is False, none once it is True.
func TestNoLineOnceTrue(t *testing.T) {
	x := newEndFx(t, fullEnd())
	x.pass(t)
	x.clk.Advance(11 * time.Second)
	x.pass(t)
	x.wantCond(t, "True", "NothingLeft")
	n := len(x.log.notRemoved())
	x.passes(t, 3)
	if got := len(x.log.notRemoved()); got != n {
		t.Fatalf("%d lines after it was True, had %d", got, n)
	}
}

// --- names ------------------------------------------------------------------

// Wrong or missing names never reach True, whatever the bindings and marks say; the reason is the one NamesChecked gives.
func TestNamesNeverReachTrue(t *testing.T) {
	found := idp.Account{Found: true, ID: "id-1", Issuer: testIssuer}
	for name, c := range map[string]struct {
		acc    idp.Account
		names  nameChecker
		user   string
		reason string
	}{
		"another identity's":        {found, &fakeNames{answers: map[string]authn.Verdict{onPlatform: claimedBy(authn.ClaimedByAnother)}}, atProvider, "NameHeldByAnother"},
		"authn does not know":       {found, &fakeNames{answers: map[string]authn.Verdict{onPlatform: {Reason: authn.ReasonNameHeldLegacy}}}, atProvider, "IdentityNotChecked"},
		"authn is down":             {found, &fakeNames{err: errors.New("503")}, atProvider, "IdentityNotChecked"},
		"the issuer is not certain": {idp.Account{Found: true, ID: "id-1"}, &fakeNames{}, atProvider, "IdentityNotChecked"},
		"no such account":           {idp.Account{}, &fakeNames{}, atProvider, "UserNotFound"},
		"a name nobody has signed in with, a grant is there": {found, &fakeNames{}, atProvider, "OwnerUnknown"},
		"authn is not asked, the name is not in its form":    {found, nil, atProvider, "NameNotMapped"},
	} {
		t.Run(name, func(t *testing.T) {
			f := namesFixture(t, c.acc, c.names, func(cr *userlifecyclev1alpha1.UserLifecycle) { cr.Spec.Username = c.user }, atProvider, onPlatform)
			clk := &testClock{t: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)}
			f.e.ul, f.e.deletions, f.e.back, f.e.now = fullEnd(), &deletionClock{}, &passCounter{}, clk.Now
			f.pass(t) // the runtime adds its finalizer first
			for i := 0; i < 6; i++ {
				clk.Advance(time.Minute)
				f.pass(t)
				cr, _ := f.get(t)
				got := cr.GetCondition(userlifecyclev1alpha1.TypeGrantsRemoved)
				if got.Status != metav1.ConditionFalse || string(got.Reason) != c.reason {
					t.Fatalf("pass %d: GrantsRemoved %s/%s (%s), want False/%s", i+1, got.Status, got.Reason, got.Message, c.reason)
				}
			}
		})
	}
}

// With authn not asked, a username that is already in authn's form is the platform's name: it can be True.
func TestNotAskedButInThePlatformsForm(t *testing.T) {
	f := namesFixture(t, idp.Account{Found: true, ID: "id-1", Issuer: testIssuer}, nil,
		func(cr *userlifecyclev1alpha1.UserLifecycle) {
			cr.Spec.Username = onPlatform
			over := metav1.NewTime(time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC))
			cr.Status.DeactivatedAt, cr.Status.AccountDisabledSeenAt, cr.Status.SessionsLoggedOutAt = &over, &over, &over
		}, onPlatform)
	clk := &testClock{t: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)}
	f.e.ul, f.e.deletions, f.e.back, f.e.now = fullEnd(), &deletionClock{}, &passCounter{}, clk.Now
	f.pass(t)
	clk.Advance(11 * time.Second)
	f.pass(t)
	cr, _ := f.get(t)
	if got := cr.GetCondition(userlifecyclev1alpha1.TypeGrantsRemoved); got.Status != metav1.ConditionTrue {
		t.Fatalf("GrantsRemoved %s/%s (%s)", got.Status, got.Reason, got.Message)
	}
}

// The mark goes on the namespaces whose owner annotation is exactly a name of the proven list, nobody else's (the provider's own name is not proven); when the platform's
// name belongs to another identity nothing at all is marked.
func TestMarkFollowsTheConfirmedNames(t *testing.T) {
	found := idp.Account{Found: true, ID: "id-1", Issuer: testIssuer}
	for name, c := range map[string]struct {
		names  nameChecker
		marked []string
	}{
		"confirmed":         {&fakeNames{answers: map[string]authn.Verdict{onPlatform: claimedBy(authn.ClaimedByYou)}}, []string{"ns-platform"}},
		"another's":         {&fakeNames{answers: map[string]authn.Verdict{onPlatform: claimedBy(authn.ClaimedByAnother)}}, nil},
		"authn is down":     {&fakeNames{err: errors.New("503")}, nil},
		"nobody has signed": {&fakeNames{}, nil}, // nobody has signed in with the provider's name: it is not proven to be the platform's, so nothing is marked by it
	} {
		t.Run(name, func(t *testing.T) {
			f := namesFixture(t, found, c.names, nil, atProvider, onPlatform)
			for ns, owner := range map[string]string{"ns-platform": onPlatform, "ns-provider": atProvider, "ns-other": "somebody"} {
				if err := f.e.kube.Create(context.Background(), tenantNS(ns, owner)); err != nil {
					t.Fatal(err)
				}
			}
			clk := &testClock{t: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)}
			f.e.ul, f.e.deletions, f.e.back, f.e.now = fullEnd(), &deletionClock{}, &passCounter{}, clk.Now
			f.passes(t, 3)
			var got []string
			nss := &corev1.NamespaceList{}
			if err := f.e.kube.List(context.Background(), nss, client.HasLabels{markLabel}); err != nil {
				t.Fatal(err)
			}
			for _, ns := range nss.Items {
				got = append(got, ns.Name)
			}
			slices.Sort(got)
			if !slices.Equal(got, c.marked) {
				t.Fatalf("marked %v, want %v", got, c.marked)
			}
			if name == "another's" && !f.has(t, onPlatform) {
				t.Fatal("a grant under a name that is another's was deleted")
			}
		})
	}
}

// --- the other status fields ------------------------------------------------

// deactivatedAt: set once, from the account's disable time when it is known, kept over passes and over a change of reason, removed with
// Active. accessEndsBy: the moment the account was disabled plus the lifetime and the margin; from the first pass that found it disabled
// when somebody else disabled it, and then it does not move; missing without a lifetime, whatever the margin is.
func TestDeactivatedAtAndAccessEndsBy(t *testing.T) {
	disabled := metav1.NewTime(time.Date(2026, 11, 3, 8, 0, 0, 0, time.UTC))
	for name, c := range map[string]struct {
		lifetime, margin int64
		change           func(*userlifecyclev1alpha1.UserLifecycle)
		wantDeactivated  func(*testClock) time.Time
		wantEnds         func(*testClock) *time.Time
	}{
		"found disabled at the first pass": {3600, 900, nil, func(c *testClock) time.Time { return c.Now() },
			func(c *testClock) *time.Time { t := c.Now().Add(75 * time.Minute); return &t }},
		"margin zero": {3600, 0, nil, func(c *testClock) time.Time { return c.Now() },
			func(c *testClock) *time.Time { t := c.Now().Add(time.Hour); return &t }},
		"lifetime zero, a margin": {0, 900, nil, func(c *testClock) time.Time { return c.Now() }, func(*testClock) *time.Time { return nil }},
		"deactivated by an old release": {3600, 900, func(cr *userlifecyclev1alpha1.UserLifecycle) {
			cr.Status.AccountDisabledAt, cr.Status.SessionsLoggedOutAt = &disabled, &disabled
		},
			func(*testClock) time.Time { return disabled.Time }, func(*testClock) *time.Time { t := disabled.Add(75 * time.Minute); return &t }},
	} {
		t.Run(name, func(t *testing.T) {
			ul := fullEnd()
			ul.SessionLifetimeSeconds, ul.SessionEndMarginSeconds = c.lifetime, c.margin
			x := newEndFx(t, ul, func(cr *userlifecyclev1alpha1.UserLifecycle) {
				cr.Status.DeactivatedAt, cr.Status.AccountDisabledSeenAt, cr.Status.SessionsLoggedOutAt = nil, nil, nil
				if c.change != nil {
					c.change(cr)
				}
			})
			wantDeactivated, wantEnds := c.wantDeactivated(x.clk), c.wantEnds(x.clk)
			x.pass(t) // the runtime adds its finalizer first
			x.pass(t)
			for i := 0; i < 4; i++ {
				x.clk.Advance(20 * time.Minute)
				x.makeBinding(t, "owned") // another reason on the way
				x.pass(t)
			}
			cr, _ := x.get(t)
			if cr.Status.DeactivatedAt == nil || !cr.Status.DeactivatedAt.Time.Equal(wantDeactivated) {
				t.Fatalf("deactivatedAt %v, want %v", cr.Status.DeactivatedAt, wantDeactivated)
			}
			switch got := cr.Status.AccessEndsBy; {
			case wantEnds == nil && got != nil:
				t.Fatalf("accessEndsBy %v, want none", got)
			case wantEnds != nil && (got == nil || !got.Time.Equal(*wantEnds)):
				t.Fatalf("accessEndsBy %v, want %v (it must not move over passes)", got, wantEnds)
			}
		})
	}
	t.Run("without any end-of-access setting", func(t *testing.T) {
		x := newEndFx(t, nil)
		x.passes(t, 2)
		if cr, _ := x.get(t); cr.Status.DeactivatedAt == nil || cr.Status.AccessEndsBy != nil {
			t.Fatalf("deactivatedAt %v accessEndsBy %v", cr.Status.DeactivatedAt, cr.Status.AccessEndsBy)
		}
	})
}

// Active again: the mark and the trigger come off the namespaces, the end-of-access status is gone, deactivatedAt and deprovisionedAt
// with it, and a second deactivation starts with dates of its own. A mark that cannot be taken off is tried again, and the pass
// does not claim the person is Active until it is off.
func TestActiveTakesTheMarkOff(t *testing.T) {
	x := newEndFx(t, fullEnd())
	x.makeBinding(t, "owned")
	x.pass(t)
	x.clk.Advance(11 * time.Second)
	x.pass(t)
	x.makeBinding(t, "owned")
	x.clk.Advance(time.Minute)
	x.pass(t) // came back: the trigger annotation is written
	x.clk.Advance(11 * time.Second)
	x.pass(t)
	x.wantCond(t, "True", "NothingLeft")
	first, _ := x.get(t)
	if first.Status.DeactivatedAt == nil || first.Status.DeprovisionedAt == nil || x.ns(t, "owned").Annotations[trigger] == "" {
		t.Fatalf("the starting point: %+v", first.Status)
	}

	x.setState(t, userlifecyclev1alpha1.StateActive)
	x.failPatch = true
	x.passes(t, 2)
	cr, _ := x.get(t)
	if !x.marked(t, "owned") || cr.Status.Phase == userlifecyclev1alpha1.PhaseActive {
		t.Fatalf("the mark is %v and the phase %q while taking it off is refused", x.marked(t, "owned"), cr.Status.Phase)
	}
	x.failPatch = false
	x.passes(t, 2)
	ns := x.ns(t, "owned")
	if _, ok := ns.Labels[markLabel]; ok {
		t.Fatal("the mark is still on")
	}
	if _, ok := ns.Annotations[trigger]; ok {
		t.Fatal("the trigger annotation is still on")
	}
	if ns.Annotations[ownerAnn] != at.Affected || ns.Labels[tenantLabel] != "true" {
		t.Fatalf("the owner annotation or the selector label was touched: %v %v", ns.Annotations, ns.Labels)
	}
	if n := recordsOf(x.reconcileFixture, auditActionMarkRemove, audit.OutcomeSuccess); n != 1 {
		t.Fatalf("%d access.mark.remove records, want one", n)
	}
	cr, _ = x.get(t)
	if cr.Status.Phase != userlifecyclev1alpha1.PhaseActive || cr.GetCondition(userlifecyclev1alpha1.TypeGrantsRemoved).Status != metav1.ConditionUnknown ||
		cr.Status.Left != nil || cr.Status.LeftTotal != nil || cr.Status.DeactivatedAt != nil || cr.Status.DeprovisionedAt != nil ||
		cr.Status.GrantsRemovedObservedGeneration != 0 {
		t.Fatalf("what is left of the deactivation: %+v", cr.Status)
	}
	passesBefore := x.calls
	x.passes(t, 2)
	if len(x.calls) != len(passesBefore) {
		t.Fatalf("an Active person's pass wrote: %v", x.calls[len(passesBefore):])
	}
	if x.marked(t, someoneNS) {
		t.Fatal("somebody else's namespace is marked")
	}

	// The second deactivation has its own dates, and the mark goes on again.
	x.clk.Advance(48 * time.Hour)
	x.setState(t, userlifecyclev1alpha1.StateDeactivated)
	x.pass(t)
	cr, _ = x.get(t)
	if cr.Status.DeactivatedAt == nil || !cr.Status.DeactivatedAt.Time.Equal(x.clk.Now()) || !x.marked(t, "owned") {
		t.Fatalf("second deactivation: deactivatedAt %v marked %v", cr.Status.DeactivatedAt, x.marked(t, "owned"))
	}
	if n := recordsOf(x.reconcileFixture, auditActionMarkSet, audit.OutcomeSuccess); n != 2 {
		t.Fatalf("%d access.mark.set records over two deactivations, want two", n)
	}
}

// --- pure pieces ------------------------------------------------------------

func TestDecideOrder(t *testing.T) {
	ok := personNames{ok: true, reason: userlifecyclev1alpha1.ReasonNamesConfirmed}
	base := endState{names: ok, username: "alice", signedOut: true, markOn: true, everyWhere: true, look: DefaultSecondLook}
	ref := grantRef{kind: "RoleBinding", namespace: "n", name: "b"}
	for name, c := range map[string]struct {
		mutate func(*endState)
		status metav1.ConditionStatus
		reason string
	}{
		"nothing left":      {func(*endState) {}, metav1.ConditionTrue, "NothingLeft"},
		"names not certain": {func(s *endState) { s.names = personNames{reason: "IdentityNotChecked", message: "m"} }, metav1.ConditionFalse, "IdentityNotChecked"},
		"names first": {func(s *endState) {
			s.names = personNames{reason: "NameHeldByAnother"}
			s.unmarked = []string{"n"}
			s.deletable = []grantRef{ref}
		}, metav1.ConditionFalse, "NameHeldByAnother"},
		"mark missing before work": {func(s *endState) { s.unmarked = []string{"n"}; s.deletable = []grantRef{ref} }, metav1.ConditionFalse, "MarkMissing"},
		"working before shared":    {func(s *endState) { s.deletable = []grantRef{ref}; s.shared = []grantRef{ref} }, metav1.ConditionFalse, "Working"},
		"second look not due":      {func(s *endState) { s.pending = true }, metav1.ConditionFalse, "Working"},
		"shared":                   {func(s *endState) { s.shared = []grantRef{ref} }, metav1.ConditionFalse, "SharedBindings"},
		"shared before limited":    {func(s *endState) { s.shared = []grantRef{ref}; s.markOn = false }, metav1.ConditionFalse, "SharedBindings"},
		"mark off":                 {func(s *endState) { s.markOn = false }, metav1.ConditionFalse, "Limited"},
		"search labelled":          {func(s *endState) { s.everyWhere = false }, metav1.ConditionFalse, "Limited"},
		"not asked, not its form":  {func(s *endState) { s.hasIdP, s.username = true, "Alice.Smith"; s.names.reason = "NotAsked" }, metav1.ConditionFalse, "NameNotMapped"},
		"not asked, its form":      {func(s *endState) { s.hasIdP, s.username = true, "alice"; s.names.reason = "NotAsked" }, metav1.ConditionTrue, "NothingLeft"},
		"not asked, no provider":   {func(s *endState) { s.hasIdP, s.username = false, "Alice.Smith"; s.names.reason = "NotAsked" }, metav1.ConditionTrue, "NothingLeft"},
	} {
		s := base
		c.mutate(&s)
		if v := decide(s); v.status != c.status || string(v.reason) != c.reason {
			t.Errorf("%s: %s/%s (%s), want %s/%s", name, v.status, v.reason, v.message, c.status, c.reason)
		}
	}
	if v := decide(func() endState { s := base; s.markOn = false; return s }()); !v.limitedByConfig {
		t.Error("Limited by the settings must say so")
	}
}

func TestOptionsFromEnv(t *testing.T) {
	set := func(kv map[string]string) {
		for _, k := range []string{"ACCESS_MARK", "OWNER_ANNOTATION", "POLICY_NAME", "NAMESPACE_SELECTOR", "MARK_LABEL", "MARK_VALUE", "TRIGGER_ANNOTATION", "SEARCH", "SHARED_BINDINGS", "SESSION_LIFETIME_SECONDS"} {
			t.Setenv(EnvPrefix+k, kv[k])
		}
	}
	set(nil)
	o, err := OptionsFromEnv()
	if err != nil || o.AccessMark.Enabled || o.Search != option.SearchLabelled || o.SharedBindings != option.SharedDelete || o.SessionLifetimeSeconds != 0 || o.SessionEndMarginSeconds != 900 {
		t.Fatalf("unset must mean off: %+v, %v", o, err)
	}
	set(map[string]string{"ACCESS_MARK": "true", "OWNER_ANNOTATION": "example.com/owner", "POLICY_NAME": "p", "NAMESPACE_SELECTOR": "example.com/tenant=true", "SEARCH": "everywhere", "SHARED_BINDINGS": "report", "SESSION_LIFETIME_SECONDS": "3600"})
	o, err = OptionsFromEnv()
	if err != nil || !o.AccessMark.Enabled || o.AccessMark.Label != DefaultMarkLabel || o.AccessMark.Value != DefaultMarkValue ||
		o.Search != option.SearchEverywhere || o.SharedBindings != option.SharedReport || o.SessionLifetimeSeconds != 3600 {
		t.Fatalf("%+v, %v", o, err)
	}
	for name, kv := range map[string]map[string]string{
		"the mark without the owner annotation": {"ACCESS_MARK": "true", "NAMESPACE_SELECTOR": "example.com/tenant=true"},
		"the mark without a policy name":        {"ACCESS_MARK": "true", "OWNER_ANNOTATION": "example.com/owner", "NAMESPACE_SELECTOR": "example.com/tenant=true", "POLICY_NAME": ""},
		"the mark without a selector":           {"ACCESS_MARK": "true", "OWNER_ANNOTATION": "example.com/owner"},
		"a mark that is not a label":            {"ACCESS_MARK": "true", "OWNER_ANNOTATION": "example.com/owner", "POLICY_NAME": "p", "NAMESPACE_SELECTOR": "example.com/tenant=true", "MARK_LABEL": "not a label"},
		"the mark in the selector":              {"ACCESS_MARK": "true", "OWNER_ANNOTATION": "example.com/owner", "POLICY_NAME": "p", "NAMESPACE_SELECTOR": "example.com/tenant=true", "MARK_LABEL": "example.com/tenant"},
		"the owner annotation as the trigger":   {"ACCESS_MARK": "true", "OWNER_ANNOTATION": "example.com/owner", "POLICY_NAME": "p", "NAMESPACE_SELECTOR": "example.com/tenant=true", "TRIGGER_ANNOTATION": "example.com/owner"},
		"a selector that is no pairs":           {"ACCESS_MARK": "true", "OWNER_ANNOTATION": "example.com/owner", "POLICY_NAME": "p", "NAMESPACE_SELECTOR": "tenant"},
		"a value that is not a value":           {"ACCESS_MARK": "true", "OWNER_ANNOTATION": "example.com/owner", "POLICY_NAME": "p", "NAMESPACE_SELECTOR": "example.com/tenant=true", "MARK_VALUE": "no spaces allowed"},
		"a search that does not exist":          {"SEARCH": "mostly"},
		"shared bindings, another word":         {"SHARED_BINDINGS": "ignore"},
		"not a boolean":                         {"ACCESS_MARK": "sometimes"},
		"a negative lifetime":                   {"SESSION_LIFETIME_SECONDS": "-1"},
		"a lifetime that is not a number":       {"SESSION_LIFETIME_SECONDS": "an hour"},
	} {
		set(kv)
		if _, err := OptionsFromEnv(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The status as the API server stores it carries the zero of leftTotal, which is what tells "none left" from "not computed".
func TestLeftTotalZeroIsStored(t *testing.T) {
	cr := &userlifecyclev1alpha1.UserLifecycle{}
	setLeft(cr, nil)
	b, err := json.Marshal(cr.Status)
	if err != nil || !strings.Contains(string(b), `"leftTotal":0`) || strings.Contains(string(b), `"left":`) {
		t.Fatalf("%s, %v", b, err)
	}
}

func TestNextLook(t *testing.T) {
	d := &deletionClock{}
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	if _, ok := nextLook(d, "u", 10*time.Second, now); ok {
		t.Fatal("a person nothing was deleted for waits for nothing")
	}
	d.note("u", now)
	if got, ok := nextLook(d, "u", 10*time.Second, now.Add(4*time.Second)); !ok || got != 7*time.Second {
		t.Fatalf("%v %v", got, ok)
	}
	if _, ok := nextLook(d, "u", 10*time.Second, now.Add(10*time.Second)); ok {
		t.Fatal("still waiting when the look is due")
	}
	var none *deletionClock
	if _, ok := nextLook(none, "u", 10*time.Second, now); ok {
		t.Fatal("a nil clock remembers nothing")
	}
}

// --- whose a namespace is ---------------------------------------------------

// The owner annotation alone decides: another person's annotation, a namespace outside the selector with the right annotation, and a
// namespace without any annotation are never marked; the last one is named, with one Warning event however many passes follow.
func TestOwnerAnnotationDecides(t *testing.T) {
	x := newEndFx(t, fullEnd())
	outside := tenantNS("outside-the-selector", at.Affected)
	outside.Labels = map[string]string{"example.com/other": "x"}
	for _, ns := range []*corev1.Namespace{tenantNS("no-annotation", ""), tenantNS("long-name", at.Affected+at.Affected+at.Affected), outside} {
		if err := x.e.kube.Create(context.Background(), ns); err != nil {
			t.Fatal(err)
		}
	}
	x.passes(t, 4)
	for name, want := range map[string]bool{"owned": true, someoneNS: false, "no-annotation": false, "long-name": false, "outside-the-selector": false} {
		if got := x.marked(t, name); got != want {
			t.Errorf("namespace %s marked = %v, want %v", name, got, want)
		}
	}
	cr, _ := x.get(t)
	if m := cr.GetCondition(userlifecyclev1alpha1.TypeGrantsRemoved).Message; !strings.Contains(m, "owner unknown") || !strings.Contains(m, "no-annotation") {
		t.Errorf("the message does not name the namespace without an owner: %q", m)
	}
	if n := x.ev.count(reasonOwnerNoAnnotation); n != 1 {
		t.Errorf("%d Warning events for one namespace over four passes, want one", n)
	}
}

// A namespace without an owner does not keep GrantsRemoved from being True, and a binding that comes back there is caught by the second
// look: it is not True again until nothing is left.
func TestUnattributedNamespaceDoesNotBlockButIsWatched(t *testing.T) {
	x := newEndFx(t, fullEnd())
	if err := x.e.kube.Create(context.Background(), tenantNS("no-annotation", "")); err != nil {
		t.Fatal(err)
	}
	x.pass(t)
	x.pass(t)
	x.clk.Advance(11 * time.Second)
	x.pass(t)
	x.wantCond(t, "True", "NothingLeft")
	x.makeBinding(t, "no-annotation") // a policy makes it: nobody marked the namespace
	x.clk.Advance(time.Minute)
	x.pass(t)
	if s, _ := x.cond(t); s == "True" {
		t.Fatal("GrantsRemoved stayed True with a binding that came back in a namespace without an owner")
	}
}

// With no namespace of the person at all, the message says so (a wrong selector or annotation is then visible); it is not an error.
func TestNoNamespaceOfThePersonIsSaid(t *testing.T) {
	x := newEndFx(t, fullEnd())
	if err := x.e.kube.Delete(context.Background(), x.ns(t, "owned")); err != nil {
		t.Fatal(err)
	}
	x.passes(t, 3)
	cr, _ := x.get(t)
	if m := cr.GetCondition(userlifecyclev1alpha1.TypeGrantsRemoved).Message; !strings.Contains(m, "no namespace of this person was found") || !strings.Contains(m, ownerAnn) {
		t.Errorf("message %q", m)
	}
}

// The time of the last deletion is committed to the API server (a status write of its own) before the first delete is sent; when that
// write fails nothing is deleted in the pass. The second look counts from it also when the process does not remember anything.
func TestLastDeletionIsCommittedBeforeTheFirstDelete(t *testing.T) {
	x := newEndFx(t, fullEnd())
	x.passes(t, 2)
	first := slices.IndexFunc(x.calls, func(c string) bool { return strings.HasPrefix(c, "delete") })
	commit := slices.Index(x.calls, "status patch")
	if first < 0 || commit < 0 || commit > first {
		t.Fatalf("calls %v: the status write must come before the first delete", x.calls)
	}
	cr, _ := x.get(t)
	if cr.Status.LastGrantDeletedAt == nil {
		t.Fatal("status.lastGrantDeletedAt not written")
	}
}

func TestLastDeletionFailureDeletesNothing(t *testing.T) {
	x := newEndFx(t, fullEnd())
	x.failStatusPatch = true
	before := x.bindingsOfPerson(t)
	x.passes(t, 3)
	if after := x.bindingsOfPerson(t); after != before {
		t.Fatalf("bindings went from %d to %d with the status write refused", before, after)
	}
	x.failStatusPatch = false
	x.passes(t, 2)
	if x.bindingsOfPerson(t) != 0 {
		t.Fatal("nothing was deleted once the write works")
	}
}

// After a restart (nothing in memory) the second look still counts from the committed time.
func TestSecondLookCountsFromTheCommittedTime(t *testing.T) {
	x := newEndFx(t, fullEnd())
	x.passes(t, 2)
	x.e.deletions = &deletionClock{} // a restart
	x.pass(t)
	x.wantCond(t, "False", "Working")
	x.clk.Advance(11 * time.Second)
	x.pass(t)
	x.wantCond(t, "True", "NothingLeft")
}

// A namespace that is refused does not leave the person's others unmarked, and the bindings are deleted all the same.
func TestOneRefusedMarkDoesNotStopTheOthers(t *testing.T) {
	x := newEndFx(t, fullEnd())
	for _, n := range []string{"a-first", "b-second", "c-third"} {
		if err := x.e.kube.Create(context.Background(), tenantNS(n, at.Affected)); err != nil {
			t.Fatal(err)
		}
	}
	x.failName = "a-first"
	x.passes(t, 3)
	for n, want := range map[string]bool{"a-first": false, "b-second": true, "c-third": true, "owned": true} {
		if x.marked(t, n) != want {
			t.Errorf("namespace %s marked = %v, want %v", n, !want, want)
		}
	}
	x.wantCond(t, "False", "MarkMissing")
	if x.bindingsOfPerson(t) != 0 {
		t.Fatal("bindings of the person are left")
	}
}

// The namespaces cannot be listed: the bindings are deleted all the same, it is never True, and it says MarkMissing.
func TestMarkListRefusedStillDeletes(t *testing.T) {
	x := newEndFx(t, fullEnd())
	x.failList = true
	x.passes(t, 4)
	if x.bindingsOfPerson(t) != 0 {
		t.Fatal("bindings of the person are left because the namespaces cannot be listed")
	}
	x.wantCond(t, "False", "MarkMissing")
	x.mustNotBeTrue(t, 3)
}

// Without authn's answer a provider's name is the platform's only when it already is in the platform's form: a namespace whose owner is
// that name in another spelling is never marked by the provider's name.
func TestNotAskedMarksOnlyAPlatformFormName(t *testing.T) {
	f := namesFixture(t, idp.Account{Found: true, ID: "id-1", Issuer: testIssuer}, nil,
		func(cr *userlifecyclev1alpha1.UserLifecycle) { cr.Spec.Username = atProvider }, atProvider)
	if err := f.e.kube.Create(context.Background(), tenantNS("ns-provider", atProvider)); err != nil {
		t.Fatal(err)
	}
	clk := &testClock{t: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)}
	f.e.ul, f.e.deletions, f.e.back, f.e.now = fullEnd(), &deletionClock{}, &passCounter{}, clk.Now
	f.passes(t, 3)
	nss := &corev1.NamespaceList{}
	if err := f.e.kube.List(context.Background(), nss, client.HasLabels{markLabel}); err != nil {
		t.Fatal(err)
	}
	if len(nss.Items) != 0 {
		t.Fatalf("marked by a name that is not in the platform's form: %d namespace(s)", len(nss.Items))
	}
}

// A sign-in that was already in progress when the account was disabled may still finish and write a binding: for ten minutes after the
// disabling GrantsRemoved cannot be True, whatever the passes find; the pass after the window can.
func TestNotTrueInsideTheSignInWindow(t *testing.T) {
	x := newEndFx(t, fullEnd(), func(cr *userlifecyclev1alpha1.UserLifecycle) {
		cr.Status.DeactivatedAt, cr.Status.AccountDisabledSeenAt = nil, nil
	})
	x.passes(t, 2)
	for _, minutes := range []int{1, 2, 2, 3} {
		x.clk.Advance(time.Minute * time.Duration(minutes))
		x.pass(t)
		x.wantCond(t, "False", "Working")
		if cr, _ := x.get(t); !strings.Contains(cr.GetCondition(userlifecyclev1alpha1.TypeGrantsRemoved).Message, "sign-in") {
			t.Fatalf("the message does not say why: %q", cr.GetCondition(userlifecyclev1alpha1.TypeGrantsRemoved).Message)
		}
	}
	x.clk.Advance(5 * time.Minute) // past the window
	x.pass(t)
	x.wantCond(t, "True", "NothingLeft")
}

func TestWindowEnd(t *testing.T) {
	disabled := metav1.NewTime(time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC))
	seen := metav1.NewTime(time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC))
	cr := &userlifecyclev1alpha1.UserLifecycle{}
	if _, ok := windowEnd(cr); ok {
		t.Fatal("a window without a start")
	}
	cr.Status.DeactivatedAt = &seen
	if end, _ := windowEnd(cr); !end.Equal(seen.Add(signInWindow)) {
		t.Fatalf("window from the first pass: %v", end)
	}
	cr.Status.AccountDisabledAt = &disabled
	if end, _ := windowEnd(cr); !end.Equal(disabled.Add(signInWindow)) {
		t.Fatalf("window from the disabling: %v", end)
	}
}

// No policy in force (the dry run is accepted, or refused by something else): no mark is set, no write is tried, the bindings are
// deleted all the same, and the message says the policy is not in force.
func TestPolicyNotInForceNoMarkButDeletes(t *testing.T) {
	for name, set := range map[string]func(*endFx){
		"the dry run is accepted":        func(x *endFx) { x.noPolicy = true },
		"refused, but not by our policy": func(x *endFx) { x.policyElsewhere = true },
	} {
		t.Run(name, func(t *testing.T) {
			x := newEndFx(t, fullEnd())
			set(x)
			x.passes(t, 3)
			if x.marked(t, "owned") {
				t.Fatal("a namespace was marked without a policy in force")
			}
			if slices.Contains(x.calls, "patch ns/owned") {
				t.Fatalf("a real write was tried: %v", x.calls)
			}
			if x.bindingsOfPerson(t) != 0 {
				t.Fatal("bindings are left because no policy is in force")
			}
			x.wantCond(t, "False", "MarkMissing")
			cr, _ := x.get(t)
			if m := cr.GetCondition(userlifecyclev1alpha1.TypeGrantsRemoved).Message; !strings.Contains(m, "is not in force") {
				t.Fatalf("message %q", m)
			}
			x.mustNotBeTrue(t, 3)
		})
	}
}

// The read before True goes to the API server in pages, and a page that fails (a 410 included) keeps it from being True; it is made only
// when everything else already says True, so not at every pass while it is False.
func TestFinalReadBeforeTrue(t *testing.T) {
	x := newEndFx(t, fullEnd())
	x.failFinal = true
	x.passes(t, 2)
	x.clk.Advance(time.Minute)
	for i := 0; i < 3; i++ {
		x.pass(t)
		if s, _ := x.cond(t); s == "True" {
			t.Fatal("True with the final read failing")
		}
	}
	if x.finalReads == 0 {
		t.Fatal("the final read was never made")
	}
	x.failFinal = false
	x.pass(t)
	x.wantCond(t, "True", "NothingLeft")
}

func TestFinalReadNotWhileFalse(t *testing.T) {
	x := newEndFx(t, fullEnd())
	x.passes(t, 2) // deleting: still Working
	if x.finalReads != 0 {
		t.Fatalf("%d final reads while it is not True yet", x.finalReads)
	}
}

// activeFx is an Active person whose namespace carries the mark, with no earlier deactivation in the status.
func activeFx(t *testing.T, ul *option.UserLifecycleOptions, change ...func(*userlifecyclev1alpha1.UserLifecycle)) *endFx {
	t.Helper()
	all := append([]func(*userlifecyclev1alpha1.UserLifecycle){func(cr *userlifecyclev1alpha1.UserLifecycle) {
		cr.Spec.Username, cr.Spec.State = "jane", userlifecyclev1alpha1.StateActive
		cr.Spec.IdentityProvider = nil
		cr.Status = userlifecyclev1alpha1.UserLifecycleStatus{}
	}}, change...)
	x := newEndFx(t, ul, all...)
	ns := tenantNS("janes", "jane")
	ns.Labels[markLabel] = markValue
	if err := x.e.kube.Create(context.Background(), ns); err != nil {
		t.Fatal(err)
	}
	return x
}

// A mark on an Active person is found without any earlier phase or noted names, and taken off.
func TestActiveMarkWithoutHistoryIsTakenOff(t *testing.T) {
	x := activeFx(t, fullEnd())
	x.passes(t, 3)
	if x.marked(t, "janes") {
		t.Fatal("the mark of an Active person is still on")
	}
	if x.ns(t, "janes").Annotations[ownerAnn] != "jane" {
		t.Fatal("the owner annotation was touched")
	}
}

// Off with marks: nothing is written at all. Then on: the mark of the Active person goes.
func TestActiveWhileOffThenOn(t *testing.T) {
	off := fullEnd()
	off.AccessMark.Enabled = false
	x := activeFx(t, off)
	before := x.ns(t, "janes").DeepCopy()
	x.passes(t, 3)
	if after := x.ns(t, "janes"); !reflect.DeepEqual(before.Labels, after.Labels) || before.ResourceVersion != after.ResourceVersion {
		t.Fatal("a namespace was written while the mark is off")
	}
	x.e.ul = fullEnd()
	x.passes(t, 3)
	if x.marked(t, "janes") {
		t.Fatal("the mark is still on after the switch is on")
	}
}

// A person who was deactivated and is Active again after the switch went off and on keeps nothing: the Deactivated one, through off and
// on, keeps the mark and gets no second record.
func TestDeactivatedThroughOffAndOn(t *testing.T) {
	x := newEndFx(t, fullEnd())
	x.passes(t, 3)
	if !x.marked(t, "owned") {
		t.Fatal("not marked")
	}
	records := recordsOf(x.reconcileFixture, auditActionMarkSet, audit.OutcomeSuccess)
	off := fullEnd()
	off.AccessMark.Enabled = false
	x.e.ul = off
	x.passes(t, 2)
	x.e.ul = fullEnd()
	x.passes(t, 3)
	if !x.marked(t, "owned") {
		t.Fatal("the mark of a Deactivated person went")
	}
	if got := recordsOf(x.reconcileFixture, auditActionMarkSet, audit.OutcomeSuccess); got != records {
		t.Fatalf("access.mark.set records %d, then %d: a second one", records, got)
	}
}

// Two lifecycles with the same name: Deactivated wins, so the Active one does not take the mark off.
func TestDeactivatedSiblingKeepsTheMark(t *testing.T) {
	x := activeFx(t, fullEnd())
	sibling := deactivated()
	sibling.Name, sibling.UID = "offboarding-2", "uid-sibling"
	sibling.Spec.Username = "jane"
	sibling.Spec.IdentityProvider = nil
	if err := x.e.kube.Create(context.Background(), sibling); err != nil {
		t.Fatal(err)
	}
	x.passes(t, 3)
	if !x.marked(t, "janes") {
		t.Fatal("the Active lifecycle took the mark of the Deactivated one off")
	}
}

// The records of the mark conform to the library's schema for the controller writer (required keys, enums, the cause, the affected user,
// the closed set of texts, the recorded span), for a success and for a failure; a pass that changes nothing writes none.
func TestMarkRecordsConform(t *testing.T) {
	t.Run("success and removal", func(t *testing.T) {
		x := newEndFx(t, fullEnd())
		x.passes(t, 3)
		sets := at.Pick(x.records(), auditActionMarkSet, "patch", audit.OutcomeSuccess)
		x.AssertRecords(t, sets, 1, allBodies)
		x.setState(t, userlifecyclev1alpha1.StateActive)
		x.passes(t, 3)
		x.AssertRecords(t, at.Pick(x.records(), auditActionMarkRemove, "patch", audit.OutcomeSuccess), 1, allBodies)
	})
	t.Run("failure", func(t *testing.T) {
		x := newEndFx(t, fullEnd())
		x.failPatch = true
		x.passes(t, 3)
		recs := at.Pick(x.records(), auditActionMarkSet, "patch", audit.OutcomeFailure)
		if len(recs) == 0 {
			t.Fatal("no failure record")
		}
		x.AssertRecords(t, recs, len(recs), allBodies)
	})
	t.Run("a pass that changes nothing writes no record", func(t *testing.T) {
		x := newEndFx(t, fullEnd())
		x.passes(t, 3)
		n := len(x.records())
		x.passes(t, 3)
		if got := len(at.Pick(x.records(), auditActionMarkSet, "patch", audit.OutcomeSuccess)) + len(at.Pick(x.records(), auditActionMarkRemove, "patch", audit.OutcomeSuccess)); got != 1 {
			t.Fatalf("%d mark records after more passes, want the 1 of the change", got)
		}
		_ = n
	})
}

// A sign-in that finishes at minute 4 writes a binding after the person was deactivated: it is found and deleted, GrantsRemoved is not
// True before minute 10, and it is True afterwards with nothing left.
func TestSignInFinishingInsideTheWindow(t *testing.T) {
	x := newEndFx(t, fullEnd(), func(cr *userlifecyclev1alpha1.UserLifecycle) {
		cr.Status.DeactivatedAt, cr.Status.AccountDisabledSeenAt = nil, nil
	})
	x.passes(t, 2)
	x.clk.Advance(4 * time.Minute)
	x.makeBinding(t, "owned")
	x.pass(t)
	if x.hasBinding(t, "owned", "generated") {
		t.Fatal("the binding written by the sign-in was not deleted")
	}
	for _, m := range []int{2, 2, 1} {
		x.clk.Advance(time.Duration(m) * time.Minute)
		x.pass(t)
		if s, _ := x.cond(t); s == "True" {
			t.Fatal("True inside the window")
		}
	}
	x.clk.Advance(3 * time.Minute) // minute 13
	x.passes(t, 2)
	x.wantCond(t, "True", "NothingLeft")
	if x.hasBinding(t, "owned", "generated") {
		t.Fatal("a binding is left")
	}
}

// Disabling fails for two hours and then works: accessEndsBy and the window count from the success, not from the first try.
func TestDisablingFailsThenWorks(t *testing.T) {
	ul := fullEnd()
	ul.SessionLifetimeSeconds, ul.SessionEndMarginSeconds = 3600, 900
	x := newEndFx(t, ul, func(cr *userlifecyclev1alpha1.UserLifecycle) {
		cr.Status.DeactivatedAt, cr.Status.AccountDisabledSeenAt = nil, nil
	})
	gw := x.e.gw.(*scriptGateway)
	gw.disabled, gw.disableErr = false, errors.New("identity provider unreachable")
	x.passes(t, 3)
	if cr, _ := x.get(t); cr.Status.AccountDisabledAt != nil || cr.Status.AccessEndsBy != nil {
		t.Fatalf("a time before the disabling worked: %v %v", cr.Status.AccountDisabledAt, cr.Status.AccessEndsBy)
	}
	x.clk.Advance(2 * time.Hour)
	gw.disableErr = nil
	worked := x.clk.Now()
	x.pass(t)
	gw.disabled = true
	x.passes(t, 2)
	cr, _ := x.get(t)
	if cr.Status.AccountDisabledAt == nil || !cr.Status.AccountDisabledAt.Time.Equal(worked) {
		t.Fatalf("accountDisabledAt %v, want %v", cr.Status.AccountDisabledAt, worked)
	}
	if want := worked.Add(75 * time.Minute); cr.Status.AccessEndsBy == nil || !cr.Status.AccessEndsBy.Time.Equal(want) {
		t.Fatalf("accessEndsBy %v, want %v", cr.Status.AccessEndsBy, want)
	}
	x.clk.Advance(9 * time.Minute)
	x.pass(t)
	if s, _ := x.cond(t); s == "True" {
		t.Fatal("True before the window of the success has ended")
	}
	x.clk.Advance(2 * time.Minute)
	x.passes(t, 2)
	x.wantCond(t, "True", "NothingLeft")
}

// The read from the API server is made when the condition becomes True: two more passes at True make none, and a binding that appears
// is still found by the search in the cache and sets the condition back.
func TestFinalReadOnlyWhenBecomingTrue(t *testing.T) {
	x := newEndFx(t, fullEnd())
	x.passes(t, 2)
	x.clk.Advance(time.Minute)
	x.passes(t, 2)
	x.wantCond(t, "True", "NothingLeft")
	reads := x.finalReads
	if reads == 0 {
		t.Fatal("no final read when it became True")
	}
	x.passes(t, 3)
	x.wantCond(t, "True", "NothingLeft")
	if x.finalReads != reads {
		t.Fatalf("%d more final reads while it stayed True", x.finalReads-reads)
	}
	x.makeBinding(t, "owned")
	x.pass(t)
	if s, _ := x.cond(t); s == "True" {
		t.Fatal("still True with a binding back")
	}
}

// namesFx is an end-of-access fixture whose names are asked of authn; the person has the account's id and issuer, and the username is
// already in the platform's form.
func namesFx(t *testing.T, names *fakeNames) *endFx {
	t.Helper()
	x := newEndFx(t, fullEnd(), func(cr *userlifecyclev1alpha1.UserLifecycle) {
		cr.Status.DeactivatedAt, cr.Status.AccountDisabledSeenAt = nil, nil
	})
	x.e.gw = &accountGateway{scriptGateway: x.e.gw.(*scriptGateway), acc: idp.Account{Found: true, ID: "id-1", Issuer: testIssuer}}
	x.e.names, x.e.answers = names, &nameAnswers{}
	return x
}

func (x *endFx) clockPass(t *testing.T, d time.Duration) {
	t.Helper()
	x.clk.Advance(d)
	x.pass(t)
}

// Inside the window a kept answer is used for 30 seconds only: a claim that appears at 42 seconds is found within the next minute, the
// mark is set and the bindings go, and True waits for the window to end.
func TestALateSignInIsSeenInsideTheWindow(t *testing.T) {
	names := &fakeNames{answers: map[string]authn.Verdict{}}
	x := namesFx(t, names)
	x.passes(t, 2)
	names.answers[at.Affected] = claimedBy(authn.ClaimedByYou) // the sign-in finishes
	x.clockPass(t, 42*time.Second)
	x.makeBinding(t, "owned") // what it writes
	x.clockPass(t, 20*time.Second)
	x.passes(t, 2)
	if !x.marked(t, "owned") {
		t.Fatal("the late sign-in's name was not found: no mark")
	}
	if x.hasBinding(t, "owned", "generated") {
		t.Fatal("the binding the sign-in wrote was not deleted")
	}
	if s, _ := x.cond(t); s == "True" {
		t.Fatal("True inside the window")
	}
	x.clk.Advance(11 * time.Minute)
	x.passes(t, 3)
	x.wantCond(t, "True", "NothingLeft")
}

// A claim that appears at 9 minutes 50 seconds is found after the window: an answer from before its end is not used then.
func TestAnAnswerFromInsideTheWindowIsNotUsedAfterIt(t *testing.T) {
	names := &fakeNames{answers: map[string]authn.Verdict{}}
	x := namesFx(t, names)
	x.passes(t, 2)
	for i := 0; i < 19; i++ { // 19 x 30 s = 9 minutes 30 s
		x.clockPass(t, 30*time.Second)
	}
	names.answers[at.Affected] = claimedBy(authn.ClaimedByYou)
	x.clockPass(t, 20*time.Second) // 9:50, an answer is kept until 10:20 at most
	if s, _ := x.cond(t); s == "True" {
		t.Fatal("True inside the window")
	}
	x.clockPass(t, 15*time.Second) // 10:05: after the window, an answer from before 10:00 is not used
	x.clockPass(t, 5*time.Second)
	x.passes(t, 2)
	if !x.marked(t, "owned") {
		t.Fatal("the claim that appeared before the window ended was not found after it")
	}
}

// Questions inside a full window: at most two per name and minute at a pass every twenty seconds.
func TestQuestionsInsideTheWindowAreLimited(t *testing.T) {
	names := &fakeNames{answers: map[string]authn.Verdict{}}
	x := namesFx(t, names)
	x.passes(t, 2)
	for i := 0; i < 30; i++ { // 10 minutes
		x.clockPass(t, 20*time.Second)
	}
	if n := len(names.asked); n > 2*10+2 {
		t.Fatalf("%d questions in a window of ten minutes: %v", n, names.asked)
	}
	if len(names.asked) < 10 {
		t.Fatalf("only %d questions: the answer was kept for the whole window", len(names.asked))
	}
}

// An error of authn inside the window is never True, and the question is asked again.
func TestAuthnErrorInsideTheWindowIsNeverTrue(t *testing.T) {
	names := &fakeNames{err: errors.New("503"), answers: map[string]authn.Verdict{at.Affected: claimedBy(authn.ClaimedByYou)}}
	x := namesFx(t, names)
	x.passes(t, 2)
	for i := 0; i < 4; i++ {
		x.clockPass(t, 20*time.Second)
		if s, _ := x.cond(t); s == "True" {
			t.Fatal("True with authn not answering")
		}
	}
	if len(names.asked) < 3 {
		t.Fatalf("authn was asked %d times", len(names.asked))
	}
	names.err = nil
	x.clk.Advance(11 * time.Minute)
	for i := 0; i < 4; i++ {
		x.clockPass(t, 11*time.Second) // the second look is at least ten seconds after the last change
	}
	x.wantCond(t, "True", "NothingLeft")
}

// --- what the message of a deleting pass says ----------------------------------

func (x *endFx) message(t *testing.T) string {
	t.Helper()
	cr, err := x.get(t)
	if err != nil {
		t.Fatal(err)
	}
	return cr.GetCondition(userlifecyclev1alpha1.TypeGrantsRemoved).Message
}

const cameBackText = "had come back since the last deletion"

// A pass that deletes keeps what is known about the person's namespaces in its text: a namespace without an owner is named, with the
// reason Working, and the end is never reported; then, when the bindings are made again at every pass, the text says that too.
func TestTheMessageOfADeletingPassKeepsTheUnknownOwner(t *testing.T) {
	x := newEndFx(t, fullEnd())
	if err := x.e.kube.Create(context.Background(), tenantNS("no-annotation", "")); err != nil {
		t.Fatal(err)
	}
	var messages []string
	for i := 1; i <= 4; i++ {
		x.makeBinding(t, "no-annotation") // the policies make it again: nobody marked the namespace
		x.clk.Advance(11 * time.Second)
		x.pass(t)
		x.wantCond(t, "False", "Working")
		m := x.message(t)
		if !strings.Contains(m, "owner unknown") || !strings.Contains(m, "no-annotation") {
			t.Fatalf("pass %d: the message does not name the namespace without an owner: %q", i, m)
		}
		switch {
		case i == 1 && strings.Contains(m, cameBackText):
			t.Fatalf("pass 1: nothing had come back yet: %q", m)
		case i >= 3 && !strings.Contains(m, cameBackText):
			t.Fatalf("pass %d: the bindings come back at every pass and the message does not say so: %q", i, m)
		}
		messages = append(messages, m)
	}
	// The same text from pass to pass while nothing changes: the status is not written for it.
	if messages[2] != messages[3] {
		t.Fatalf("the message changes from pass to pass:\n%q\n%q", messages[2], messages[3])
	}
}

// Without an owner that is unknown the text is the one it always was, and a binding that came back says so.
func TestTheMessageOfADeletingPassWithoutAnUnknownOwner(t *testing.T) {
	x := newEndFx(t, fullEnd())
	x.makeBinding(t, "owned")
	x.pass(t)
	if m := x.message(t); strings.Contains(m, "owner unknown") || strings.Contains(m, cameBackText) {
		t.Fatalf("a first deletion: %q", m)
	}
	x.clk.Advance(11 * time.Second)
	x.pass(t)
	x.wantCond(t, "True", "NothingLeft")
	x.clk.Advance(2 * time.Minute)
	x.makeBinding(t, "owned")
	x.pass(t)
	x.wantCond(t, "False", "Working")
	m := x.message(t)
	if !strings.Contains(m, cameBackText) || strings.Contains(m, "owner unknown") || !strings.HasPrefix(m, "marked 0 namespace(s) and deleted 1 grant(s)") {
		t.Fatalf("a binding that came back: %q", m)
	}
}

// --- an account that can sign in has not ended anything -------------------------

func (x *endFx) gateway(t *testing.T) *scriptGateway {
	t.Helper()
	g, ok := x.e.gw.(*scriptGateway)
	if !ok {
		t.Fatalf("the gateway is %T", x.e.gw)
	}
	return g
}

// The account is enabled again after GrantsRemoved was True, and disabling it fails: the condition says so at every pass, never True.
func TestAnEnabledAccountIsNeverReportedAsEnded(t *testing.T) {
	x := newEndFx(t, fullEnd())
	x.passes(t, 2)
	x.clk.Advance(11 * time.Second)
	x.pass(t)
	x.wantCond(t, "True", "NothingLeft")
	g := x.gateway(t)
	g.disabled, g.disableErr = false, errors.New("the identity provider is down")
	for i := 0; i < 3; i++ {
		x.clk.Advance(time.Minute)
		x.pass(t)
		x.wantCond(t, "False", "Working")
	}
}

// The first deactivation, disabling fails for longer than the window, and nothing of the person is there: not True, and the end of
// the window counts from the disabling that finally happens, not from the first pass.
func TestTheWindowCountsFromTheDisablingThatHappened(t *testing.T) {
	x := newEndFx(t, fullEnd(), func(cr *userlifecyclev1alpha1.UserLifecycle) {
		cr.Status.AccountDisabledAt = nil
	})
	g := x.gateway(t)
	g.disabled, g.disableErr = false, errors.New("the identity provider is down")
	x.pass(t) // the runtime adds its finalizer first
	for i := 0; i < 4; i++ {
		x.clk.Advance(5 * time.Minute) // twenty minutes: longer than the window counted from the first pass
		x.pass(t)
		x.wantCond(t, "False", "Working")
	}
	cr, _ := x.get(t)
	if cr.Status.AccountDisabledSeenAt != nil || cr.Status.AccessEndsBy != nil {
		t.Fatalf("an account that is not disabled has a time of its disabling: %v %v", cr.Status.AccountDisabledSeenAt, cr.Status.AccessEndsBy)
	}
	g.disableErr = nil // it works again: the lifecycle disables the account
	x.clk.Advance(time.Minute)
	x.pass(t)
	cr, _ = x.get(t)
	if cr.Status.AccountDisabledAt == nil || !cr.Status.AccountDisabledAt.Time.Equal(x.clk.Now()) {
		t.Fatalf("accountDisabledAt = %v, want now", cr.Status.AccountDisabledAt)
	}
	g.disabled = true
	for i := 0; i < 4; i++ {
		x.clk.Advance(2 * time.Minute)
		x.pass(t)
		if s, _ := x.cond(t); s == "True" {
			t.Fatalf("True %d minutes after the account was disabled", 2*(i+1))
		}
	}
	x.clk.Advance(3 * time.Minute)
	x.passes(t, 3)
	x.wantCond(t, "True", "NothingLeft")
}

// The time of a deletion is written to the object as it was read: when the stored object is newer, the pass ends before anything is
// deleted, and what was written meanwhile stays.
func TestAPassFromAnOlderObjectDeletesNothing(t *testing.T) {
	x := newEndFx(t, fullEnd())
	x.makeBinding(t, "owned")
	stale, err := x.get(t)
	if err != nil {
		t.Fatal(err)
	}
	newer, _ := x.get(t)
	when := metav1.NewTime(x.clk.Now().Add(-time.Minute))
	newer.Status.AccountDisabledAt, newer.Status.SessionsLoggedOutAt = &when, &when
	if err := x.e.kube.Status().Update(context.Background(), newer); err != nil {
		t.Fatal(err)
	}
	err = x.e.Update(context.Background(), stale)
	if !apierrors.IsConflict(err) {
		t.Fatalf("Update from an older object: %v, want a conflict", err)
	}
	if !x.hasBinding(t, "owned", "generated") {
		t.Fatal("a binding was deleted by a pass that started from an older object")
	}
	got, _ := x.get(t)
	if got.Status.AccountDisabledAt == nil || !got.Status.AccountDisabledAt.Time.Equal(when.Time) || got.Status.SessionsLoggedOutAt == nil || !got.Status.SessionsLoggedOutAt.Time.Equal(when.Time) {
		t.Fatalf("the newer status was overwritten: disabled %v, logged out %v", got.Status.AccountDisabledAt, got.Status.SessionsLoggedOutAt)
	}
	if got.Status.LastGrantDeletedAt != nil {
		t.Fatal("the time of a deletion was written although nothing was deleted")
	}
	// The next pass starts from the newer object and deletes.
	x.pass(t)
	if x.hasBinding(t, "owned", "generated") {
		t.Fatal("the next pass did not delete the binding")
	}
}

// The time of a mark is on the object before the mark is set, so that after a restart (nothing remembered, no condition that says
// Working) the second look still counts from it.
func TestTheSecondLookCountsFromTheMarkAfterARestart(t *testing.T) {
	x := newEndFx(t, fullEnd())
	x.pass(t) // marks the namespaces of the person
	cr, err := x.get(t)
	if err != nil {
		t.Fatal(err)
	}
	if cr.Status.LastMarkSetAt == nil || !cr.Status.LastMarkSetAt.Time.Equal(x.clk.Now()) {
		t.Fatalf("lastMarkSetAt = %v, want the time of the mark", cr.Status.LastMarkSetAt)
	}
	if !x.marked(t, "owned") {
		t.Fatal("the namespace is not marked")
	}
	// A restart: the memory of the controller is gone, and the object has no condition of an earlier pass.
	cr.Status.Conditions = slices.DeleteFunc(cr.Status.Conditions, func(c commonv1.Condition) bool { return c.Type == userlifecyclev1alpha1.TypeGrantsRemoved })
	if err := x.e.kube.Status().Update(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	x.e.deletions = &deletionClock{}
	x.clk.Advance(3 * time.Second)
	x.pass(t)
	x.wantCond(t, "False", "Working")
	x.clk.Advance(11 * time.Second)
	x.pass(t)
	x.wantCond(t, "True", "NothingLeft")
}

// When the namespaces cannot be listed, what is still there is in status.left of the same pass, not what an earlier pass left.
func TestMarkListRefusedStillSaysWhatIsLeft(t *testing.T) {
	x := newEndFx(t, fullEnd())
	x.failList = true
	cr, err := x.get(t)
	if err != nil {
		t.Fatal(err)
	}
	cr.Status.Left, cr.Status.LeftTotal = nil, nil
	if _, err := x.e.Observe(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, l := range cr.Status.Left {
		got = append(got, l.Kind+"/"+l.Namespace+"/"+l.Name)
	}
	want := []string{"ClusterRoleBinding//cluster-grant", "RoleBinding/tenant-b/grant-b", "RoleBinding/" + at.SandboxNamespace + "/grant-sandbox"}
	if !slices.Equal(got, want) || cr.Status.LeftTotal == nil || *cr.Status.LeftTotal != len(want) {
		t.Fatalf("left %v (total %v), want %v", got, cr.Status.LeftTotal, want)
	}
	if c := cr.GetCondition(userlifecyclev1alpha1.TypeGrantsRemoved); c.Reason != userlifecyclev1alpha1.ReasonMarkMissing {
		t.Fatalf("GrantsRemoved %s/%s, want MarkMissing", c.Status, c.Reason)
	}
}

// The last read looks for the names of which it cannot be told whose they are as well.
func TestTheLastReadLooksForTheNamesOfUnknownOwners(t *testing.T) {
	x := newEndFx(t, fullEnd())
	names := personNames{search: []string{"alice"}, suspects: []string{"alicia"}}
	if got := finalReadNames(names); !slices.Equal(got, []string{"alice", "alicia"}) {
		t.Fatalf("names of the last read: %v", got)
	}
	rb := userBinding("of-suspect", "alicia")
	rb.Namespace = "owned"
	if err := x.e.kube.Create(context.Background(), rb); err != nil {
		t.Fatal(err)
	}
	x.e.apiReader = x.e.kube
	v := x.e.finalRead(context.Background(), finalReadNames(names), verdict{status: metav1.ConditionTrue, reason: userlifecyclev1alpha1.ReasonNothingLeft})
	if v.status == metav1.ConditionTrue {
		t.Fatal("True with a binding under the name of an unknown owner")
	}
}

// --- the facts of a pass that is cut short -----------------------------------------

// hookedDisable runs something right before the account is disabled (somebody edits the object meanwhile).
type hookedDisable struct {
	*enableGateway
	before func()
}

func (h *hookedDisable) Disable(ctx context.Context, username string) (idp.Write, error) {
	if h.before != nil {
		h.before()
	}
	return h.enableGateway.Disable(ctx, username)
}

func (x *endFx) enablingGateway(t *testing.T) *enableGateway {
	t.Helper()
	g := x.gateway(t)
	eg := &enableGateway{scriptGateway: g, enable: idp.Write{Method: http.MethodPut, Status: http.StatusNoContent}}
	x.e.gw = eg
	return eg
}

// A pass from an older object disables the account and then stops at the conflict: that the account was disabled is stored all the
// same, what was written meanwhile stays, and the return to Active enables the account again.
func TestAStaleObjectStillRecordsTheDisabling(t *testing.T) {
	x := newEndFx(t, fullEnd(), func(cr *userlifecyclev1alpha1.UserLifecycle) {
		cr.Status.AccountDisabledAt, cr.Status.SessionsLoggedOutAt = nil, nil
	})
	x.gateway(t).disabled = false
	eg := x.enablingGateway(t)
	x.makeBinding(t, "owned")
	stale, err := x.get(t)
	if err != nil {
		t.Fatal(err)
	}
	newer, _ := x.get(t)
	when := metav1.NewTime(x.clk.Now().Add(-time.Minute))
	newer.Status.LastGrantDeletedAt = &when
	if err := x.e.kube.Status().Update(context.Background(), newer); err != nil {
		t.Fatal(err)
	}
	wantStale(t, x.e.Update(context.Background(), stale))
	if !x.hasBinding(t, "owned", "generated") {
		t.Fatal("a binding was deleted by a pass that started from an older object")
	}
	got, _ := x.get(t)
	if got.Status.AccountDisabledAt == nil || !got.Status.AccountDisabledAt.Time.Equal(x.clk.Now()) || got.Status.SessionsLoggedOutAt != nil {
		t.Fatalf("the disabling is not recorded: disabledAt %v, loggedOutAt %v", got.Status.AccountDisabledAt, got.Status.SessionsLoggedOutAt)
	}
	if got.Status.LastGrantDeletedAt == nil || !got.Status.LastGrantDeletedAt.Time.Equal(when.Time) {
		t.Fatalf("what was written meanwhile did not stay: %v", got.Status.LastGrantDeletedAt)
	}
	x.setState(t, userlifecyclev1alpha1.StateActive)
	x.passes(t, 3)
	if eg.enables != 1 {
		t.Fatalf("%d enables after the return to Active, want 1", eg.enables)
	}
}

// The object is edited between the disabling and the first deletion: the same.
func TestAnEditBetweenTheDisablingAndTheDeletionKeepsTheRecord(t *testing.T) {
	x := newEndFx(t, fullEnd(), func(cr *userlifecyclev1alpha1.UserLifecycle) {
		cr.Status.AccountDisabledAt, cr.Status.SessionsLoggedOutAt = nil, nil
	})
	x.gateway(t).disabled = false
	eg := x.enablingGateway(t)
	hook := &hookedDisable{enableGateway: eg}
	x.e.gw = hook
	hook.before = func() {
		cr, _ := x.get(t)
		cr.Labels = map[string]string{"edited": "meanwhile"}
		if err := x.e.kube.Update(context.Background(), cr); err != nil {
			t.Error(err)
		}
	}
	x.makeBinding(t, "owned")
	cr, _ := x.get(t)
	wantStale(t, x.e.Update(context.Background(), cr))
	if !x.hasBinding(t, "owned", "generated") {
		t.Fatal("a binding was deleted by a pass whose object was edited meanwhile")
	}
	got, _ := x.get(t)
	if got.Status.AccountDisabledAt == nil || got.Labels["edited"] != "meanwhile" {
		t.Fatalf("disabledAt %v, labels %v", got.Status.AccountDisabledAt, got.Labels)
	}
}

// The window and the end of the sessions count from the latest of the times that mark a disabling.
func TestTheWindowCountsFromTheLatestDisablingTime(t *testing.T) {
	base := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	ts := func(d time.Duration) *metav1.Time { m := metav1.NewTime(base.Add(d)); return &m }
	cr := &userlifecyclev1alpha1.UserLifecycle{}
	cr.Status.AccountDisabledAt, cr.Status.AccountDisabledSeenAt, cr.Status.SessionsLoggedOutAt = ts(-time.Hour), ts(-30*time.Minute), ts(-time.Minute)
	end, ok := windowEnd(cr)
	if !ok || !end.Equal(base.Add(-time.Minute+signInWindow)) {
		t.Fatalf("window end %v (%v), want one minute before base plus the window", end, ok)
	}
	cr.Status.SessionsLoggedOutAt = nil
	if end, _ = windowEnd(cr); !end.Equal(base.Add(-30*time.Minute + signInWindow)) {
		t.Fatalf("window end %v without a sign-out time", end)
	}
}

// With a hook, nothing is reported as ended before the sign-out is recorded.
func TestTheEndWaitsForTheSignOutToBeRecorded(t *testing.T) {
	x := newEndFx(t, fullEnd(), func(cr *userlifecyclev1alpha1.UserLifecycle) { cr.Status.SessionsLoggedOutAt = nil })
	g := x.gateway(t)
	g.logoutErr = errors.New("the identity provider is down")
	x.pass(t) // the runtime adds its finalizer first
	for i := 0; i < 3; i++ {
		x.clk.Advance(5 * time.Minute)
		x.pass(t)
		x.wantCond(t, "False", "Working")
	}
	g.logoutErr = nil
	x.passes(t, 3)
	x.clk.Advance(11 * time.Minute)
	x.passes(t, 3)
	x.wantCond(t, "True", "NothingLeft")
}

// The control for the tests above: the fixture itself refuses a status patch and a status update that carry an old resourceVersion.
func TestTheFixtureEnforcesResourceVersions(t *testing.T) {
	x := newEndFx(t, fullEnd())
	old, err := x.get(t)
	if err != nil {
		t.Fatal(err)
	}
	newer, _ := x.get(t)
	when := metav1.NewTime(x.clk.Now())
	newer.Status.LastGrantDeletedAt = &when
	if err := x.e.kube.Status().Update(context.Background(), newer); err != nil {
		t.Fatal(err)
	}
	body := fmt.Sprintf(`{"metadata":{"resourceVersion":%q},"status":{"lastMarkSetAt":%q}}`, old.GetResourceVersion(), when.Format(time.RFC3339))
	written := &userlifecyclev1alpha1.UserLifecycle{ObjectMeta: metav1.ObjectMeta{Name: old.Name}}
	if err := x.e.kube.Status().Patch(context.Background(), written, client.RawPatch(types.MergePatchType, []byte(body))); !apierrors.IsConflict(err) {
		t.Fatalf("a status patch with an old resourceVersion: %v, want a conflict", err)
	}
	old.Status.LastMarkSetAt = &when
	if err := x.e.kube.Status().Update(context.Background(), old); !apierrors.IsConflict(err) {
		t.Fatalf("a status update with an old resourceVersion: %v, want a conflict", err)
	}
}

// A pass from an older object ends at the conflict of the mark's time: no mark, and no MarkMissing either.
func TestAStaleObjectSetsNoMark(t *testing.T) {
	x := newEndFx(t, fullEnd())
	ctx := context.Background()
	rbs := &rbacv1.RoleBindingList{}
	if err := x.e.kube.List(ctx, rbs); err != nil {
		t.Fatal(err)
	}
	for i := range rbs.Items {
		for _, s := range rbs.Items[i].Subjects {
			if s.Name == at.Affected {
				if err := x.e.kube.Delete(ctx, &rbs.Items[i]); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	crbs := &rbacv1.ClusterRoleBindingList{}
	if err := x.e.kube.List(ctx, crbs); err != nil {
		t.Fatal(err)
	}
	for i := range crbs.Items {
		for _, s := range crbs.Items[i].Subjects {
			if s.Name == at.Affected {
				if err := x.e.kube.Delete(ctx, &crbs.Items[i]); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	if x.bindingsOfPerson(t) != 0 {
		t.Fatal("the person still has bindings")
	}
	stale, _ := x.get(t)
	newer, _ := x.get(t)
	when := metav1.NewTime(x.clk.Now().Add(-time.Minute))
	newer.Status.LastGrantDeletedAt = &when
	if err := x.e.kube.Status().Update(ctx, newer); err != nil {
		t.Fatal(err)
	}
	if err := x.e.Update(ctx, stale); !apierrors.IsConflict(err) {
		t.Fatalf("Update from an older object: %v, want a conflict", err)
	}
	if x.marked(t, "owned") {
		t.Fatal("a mark was set by a pass that started from an older object")
	}
	if c := stale.GetCondition(userlifecyclev1alpha1.TypeGrantsRemoved); c.Reason == userlifecyclev1alpha1.ReasonMarkMissing {
		t.Fatalf("the conflict was taken for a mark that could not be set: %q", c.Message)
	}
}

// Every path that stores the names has the time of the answer: the names that are determined carry one; a person without an account
// has none stored (nothing is determined).
func TestDeterminedNamesCarryTheTimeOfTheAnswer(t *testing.T) {
	names := &fakeNames{answers: map[string]authn.Verdict{onPlatform: claimedBy(authn.ClaimedByYou)}}
	f := namesFixture(t, idp.Account{Found: true, ID: "id-1", Issuer: testIssuer}, names, nil, onPlatform)
	now := time.Now().Truncate(time.Second)
	f.e.now = func() time.Time { return now }
	cr, _ := f.get(t)
	if n := f.e.platformNames(context.Background(), cr); !n.determined || !n.answeredAt.Equal(now) {
		t.Fatalf("determined %v, answered at %v, want %v", n.determined, n.answeredAt, now)
	}
	none := namesFixture(t, idp.Account{}, &fakeNames{}, nil)
	cr2, _ := none.get(t)
	if n := none.e.platformNames(context.Background(), cr2); n.determined {
		t.Fatalf("names of a person without an account are determined: %+v", n)
	}
}
