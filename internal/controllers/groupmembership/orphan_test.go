package groupmembership

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/krateo-platformops/audit"
	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
	at "github.com/krateo-platformops/identity-lifecycle/internal/auditing/auditingtest"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp/idptest"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

// Two GroupMemberships for one membership: deleting one must not take the person out of the group while another
// one that is not being deleted declares it and is a Member. Every case below runs a real Delete of the controller
// over a fake API server and reads what was written: the annotation as it stood AT THE MOMENT of the delete, the
// events, the audit records and the counter.

const personID = "0b7c1d2e-0000-4000-8000-000000000001" // the id memberKOG reports

// other is a GroupMembership of the same person, in the same realm and group, that is a Member.
func other(name string, mutate func(*groupmembershipv1alpha1.GroupMembership)) *groupmembershipv1alpha1.GroupMembership {
	m := true
	o := &groupmembershipv1alpha1.GroupMembership{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: at.SandboxNamespace, UID: types.UID("uid-" + name)},
		Spec: groupmembershipv1alpha1.GroupMembershipSpec{
			AccountID: personID, Group: testGroup,
			IdentityProvider: groupmembershipv1alpha1.GroupMembershipIdentityProvider{Realm: idptest.Realm},
		},
		Status: groupmembershipv1alpha1.GroupMembershipStatus{
			Phase: groupmembershipv1alpha1.PhaseMember, Member: &m, UserID: personID, GroupPath: testGroup, Username: "alice-renamed",
		},
	}
	if mutate != nil {
		mutate(o)
	}
	return o
}

func deleting(o *groupmembershipv1alpha1.GroupMembership) {
	now := metav1.Now()
	o.DeletionTimestamp = &now
	o.Finalizers = []string{"test/hold"}
}

// leaveRun is one Delete of the controller: the fixture, the events, and what the delete saw.
type leaveRun struct {
	*auditFixture
	ev *events
	// annotationAtDelete is krateo.io/deletion-policy on the object at the moment it was deleted; deleted says it was.
	annotationAtDelete string
	deleted            bool
	patches            int
}

func newLeaveRun(t *testing.T, member bool, withKOG func(*unstructured.Unstructured), objs ...client.Object) *leaveRun {
	t.Helper()
	f := newAuditFixture(t, nil, nil)
	kog := memberKOG(f, member)
	if withKOG != nil {
		withKOG(kog)
	}
	f2 := newAuditFixture(t, nil, nil, append([]client.Object{kog}, objs...)...)
	r := &leaveRun{auditFixture: f2, ev: &events{}}
	f2.e.rec = r.ev
	r.wrap(interceptor.Funcs{})
	f2.settle(t)
	return r
}

// wrap puts spies (and the faults in f) on the client of the controller, over the fixture's own.
func (r *leaveRun) wrap(f interceptor.Funcs) {
	base := r.auditFixture.kube.(client.WithWatch)
	f2 := interceptor.Funcs{
		Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, o ...client.DeleteOption) error {
			if f.Delete != nil {
				if err := f.Delete(ctx, c, obj, o...); err != nil {
					return err
				}
			}
			if u, ok := obj.(*unstructured.Unstructured); ok && u.GetKind() == "KeycloakUserGroupMembership" {
				cur := newKOG(testOpts())
				if err := c.Get(ctx, client.ObjectKeyFromObject(u), cur); err == nil {
					r.annotationAtDelete = cur.GetAnnotations()[orphanAnnotation]
				}
				r.deleted = true
			}
			return c.Delete(ctx, obj, o...)
		},
		Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, p client.Patch, o ...client.PatchOption) error {
			r.patches++
			if f.Patch != nil {
				if err := f.Patch(ctx, c, obj, p, o...); err != nil {
					return err
				}
			}
			return c.Patch(ctx, obj, p, o...)
		},
	}
	r.e.kube = interceptor.NewClient(base, f2)
}

func (r *leaveRun) del(t *testing.T) error {
	t.Helper()
	return r.e.Delete(context.Background(), r.cr)
}

func (r *leaveRun) left() int {
	return len(at.Pick(r.records(), auditActionLeaveGroup, "delete", audit.OutcomeSuccess))
}

func (r *leaveRun) koGone(t *testing.T) bool {
	t.Helper()
	return !kogExists(t, r.kube, r.cr)
}

// The membership stays: the own object goes with the annotation, nothing is recorded as a leave, the event, the
// condition and the counter say why.
func TestAnotherMemberMembershipKeepsThePerson(t *testing.T) {
	for name, o := range map[string]*groupmembershipv1alpha1.GroupMembership{
		"the same person by account id":           other("other", nil),
		"the same person by username":             other("other", func(o *groupmembershipv1alpha1.GroupMembership) { o.Spec.AccountID, o.Spec.Username = "", "alice" }),
		"in another namespace (the list is wide)": other("other", func(o *groupmembershipv1alpha1.GroupMembership) { o.Namespace = "elsewhere" }),
	} {
		t.Run(name, func(t *testing.T) {
			r := newLeaveRun(t, true, nil, o)
			if err := r.del(t); err != nil {
				t.Fatal(err)
			}
			if !r.deleted || r.annotationAtDelete != orphanValue {
				t.Fatalf("deleted %v, annotation at the delete %q: the object must go with %s=%s", r.deleted, r.annotationAtDelete, orphanAnnotation, orphanValue)
			}
			if !r.koGone(t) {
				t.Fatal("the own object must go")
			}
			if n := r.left(); n != 0 || len(r.records()) != 0 {
				t.Fatalf("%d leave records (%d in all): the person did not leave", n, len(r.records()))
			}
			if r.ev.has(reasonGroupLeft) || !r.ev.has(reasonGroupKept) {
				t.Fatalf("events %v: want Kept, never Left", r.ev.reasons)
			}
			c := r.cr.GetCondition("Ready")
			if !strings.Contains(c.Message, "stays") || !strings.Contains(c.Message, o.Namespace+"/"+o.Name) {
				t.Fatalf("the condition does not say why: %q", c.Message)
			}
			if n := r.ExcludedCount(t, auditActionLeaveGroup, auditing.ReasonAlreadyApplied); n != 1 {
				t.Fatalf("excluded{leave,already_applied} = %d, want 1", n)
			}
		})
	}
}

// Both objects are deleted: the person leaves, annotation off, one record. Also: the other one is a Member but
// is itself on its way out (the same moment, seen from either side).
func TestBothDeletedTheGroupIsLeft(t *testing.T) {
	r := newLeaveRun(t, true, nil, other("other", deleting))
	if err := r.del(t); err != nil {
		t.Fatal(err)
	}
	if !r.deleted || r.annotationAtDelete != "" {
		t.Fatalf("deleted %v annotation %q: want a plain delete", r.deleted, r.annotationAtDelete)
	}
	if r.left() != 1 || !r.ev.has(reasonGroupLeft) || r.ev.has(reasonGroupKept) {
		t.Fatalf("leave records %d, events %v", r.left(), r.ev.reasons)
	}
}

// What does not cover: the other is not (yet) a Member, is another person, another group, another realm.
func TestWhatDoesNotCoverLetsThePersonLeave(t *testing.T) {
	no, yes := false, true
	for name, mutate := range map[string]func(*groupmembershipv1alpha1.GroupMembership){
		"phase Pending": func(o *groupmembershipv1alpha1.GroupMembership) {
			o.Status.Phase, o.Status.Member = groupmembershipv1alpha1.PhasePending, &no
		},
		"phase WaitingForUser": func(o *groupmembershipv1alpha1.GroupMembership) {
			o.Status.Phase, o.Status.Member = groupmembershipv1alpha1.PhaseWaitingForUser, nil
		},
		"member false, phase Member":    func(o *groupmembershipv1alpha1.GroupMembership) { o.Status.Member = &no },
		"member true, phase not Member": func(o *groupmembershipv1alpha1.GroupMembership) { o.Status.Phase, o.Status.Member = "Pending", &yes },
		"no status at all": func(o *groupmembershipv1alpha1.GroupMembership) {
			o.Status = groupmembershipv1alpha1.GroupMembershipStatus{}
		},
		"another person": func(o *groupmembershipv1alpha1.GroupMembership) {
			o.Spec.AccountID, o.Spec.Username, o.Status.UserID = "", "bob", "someone-else"
		},
		"another group": func(o *groupmembershipv1alpha1.GroupMembership) { o.Status.GroupPath = "/org-b/dev" },
		"another realm": func(o *groupmembershipv1alpha1.GroupMembership) { o.Spec.IdentityProvider.Realm = "other-realm" },
	} {
		t.Run(name, func(t *testing.T) {
			r := newLeaveRun(t, true, nil, other("other", mutate))
			if err := r.del(t); err != nil {
				t.Fatal(err)
			}
			if r.annotationAtDelete != "" || r.left() != 1 || r.ev.has(reasonGroupKept) {
				t.Fatalf("annotation %q, leave records %d, events %v: the person must leave", r.annotationAtDelete, r.left(), r.ev.reasons)
			}
		})
	}
}

// Another Member whose person is not known (no status.userId) could be the same membership: not decided.
func TestAnotherMemberWithoutAPersonIDIsNotDecided(t *testing.T) {
	r := newLeaveRun(t, true, nil, other("other", func(o *groupmembershipv1alpha1.GroupMembership) {
		o.Spec.AccountID, o.Spec.Username, o.Status.UserID = "", "alice", ""
	}))
	if err := r.del(t); err == nil || !strings.Contains(err.Error(), "cannot tell") || r.deleted || r.patches != 0 {
		t.Fatalf("err %v deleted %v patches %d", err, r.deleted, r.patches)
	}
}

// A membership that is not in effect needs no decision: the other one is not even looked at.
func TestNotAMemberReadsNothing(t *testing.T) {
	r := newLeaveRun(t, false, nil, other("other", nil))
	r.e.nsReader = failingReader{}
	if err := r.del(t); err != nil {
		t.Fatal(err)
	}
	if r.annotationAtDelete != "" || r.patches != 0 || !r.koGone(t) {
		t.Fatalf("annotation %q patches %d", r.annotationAtDelete, r.patches)
	}
}

// failingReader: every read fails.
type failingReader struct{}

func (failingReader) Get(context.Context, client.ObjectKey, client.Object, ...client.GetOption) error {
	return errors.New("the API server is not answering")
}
func (failingReader) List(context.Context, client.ObjectList, ...client.ListOption) error {
	return errors.New("the API server is not answering")
}

// A list that fails: not decided, nothing removed, nothing released, and it says so.
func TestAListThatFailsDecidesNothing(t *testing.T) {
	r := newLeaveRun(t, true, nil, other("other", nil))
	r.e.nsReader = failingReader{}
	err := r.del(t)
	if err == nil || !strings.Contains(err.Error(), "cannot tell") {
		t.Fatalf("want an error that says it cannot tell, got %v", err)
	}
	if r.deleted || !kogExists(t, r.kube, r.cr) || r.patches != 0 || len(r.records()) != 0 || r.ev.has(reasonGroupLeft) || r.ev.has(reasonGroupKept) {
		t.Fatalf("deleted %v patches %d records %d events %v: nothing may change", r.deleted, r.patches, len(r.records()), r.ev.reasons)
	}
	if c := r.cr.GetCondition("Ready"); !strings.Contains(c.Message, "cannot tell") {
		t.Fatalf("the condition does not say it: %q", c.Message)
	}
	// And it converges once the list answers: the same object leaves.
	r.e.nsReader = r.kube
	if err := r.del(t); err != nil {
		t.Fatal(err)
	}
	if r.annotationAtDelete != orphanValue {
		t.Fatalf("annotation %q", r.annotationAtDelete)
	}
}

// Without the id of the person (nothing reported yet) it cannot be told ONLY when another Member could be the same
// membership; with none, the delete is as it always was.
func TestNoPersonIDDecidesOnlyWhenAnotherCouldCover(t *testing.T) {
	noID := func(k *unstructured.Unstructured) {
		_ = unstructured.SetNestedMap(k.Object, map[string]any{"member": true}, "status")
	}
	r := newLeaveRun(t, true, noID, other("other", nil))
	err := r.del(t)
	if err == nil || !strings.Contains(err.Error(), "cannot tell") || r.deleted || r.patches != 0 {
		t.Fatalf("err %v deleted %v patches %d", err, r.deleted, r.patches)
	}
	alone := newLeaveRun(t, true, noID)
	if err := alone.del(t); err != nil || !alone.deleted || alone.annotationAtDelete != "" || alone.left() != 1 {
		t.Fatalf("alone: err %v deleted %v annotation %q leave records %d", err, alone.deleted, alone.annotationAtDelete, alone.left())
	}
	// Others that cannot be the same membership do not hold it: not a Member, being deleted, another realm.
	no := false
	for name, mutate := range map[string]func(*groupmembershipv1alpha1.GroupMembership){
		"not a member": func(o *groupmembershipv1alpha1.GroupMembership) { o.Status.Member = &no },
		"deleting":     deleting,
		"other realm":  func(o *groupmembershipv1alpha1.GroupMembership) { o.Spec.IdentityProvider.Realm = "other-realm" },
	} {
		x := newLeaveRun(t, true, noID, other("other", mutate))
		if err := x.del(t); err != nil || !x.deleted || x.left() != 1 {
			t.Fatalf("%s: err %v deleted %v", name, err, x.deleted)
		}
	}
}

// The other one is deleted while this one waits (the annotation could not be written the first time): the decision
// is made again, and the person leaves.
func TestTheOtherIsDeletedWhileThisOneWaits(t *testing.T) {
	o := other("other", nil)
	r := newLeaveRun(t, true, nil, o)
	r.wrap(interceptor.Funcs{Patch: func(context.Context, client.WithWatch, client.Object, client.Patch, ...client.PatchOption) error {
		return errors.New("patch refused")
	}})
	if err := r.del(t); err == nil || r.deleted {
		t.Fatalf("first attempt: err %v deleted %v, want a refusal and no delete", err, r.deleted)
	}
	// The other one is now deleted (it carries a finalizer, so it is deleting and still there).
	cur := &groupmembershipv1alpha1.GroupMembership{}
	if err := r.kube.Get(context.Background(), client.ObjectKeyFromObject(o), cur); err != nil {
		t.Fatal(err)
	}
	cur.Finalizers = []string{"test/hold"}
	if err := r.kube.Update(context.Background(), cur); err != nil {
		t.Fatal(err)
	}
	if err := r.kube.Delete(context.Background(), cur); err != nil {
		t.Fatal(err)
	}
	r.wrap(interceptor.Funcs{})
	if err := r.del(t); err != nil {
		t.Fatal(err)
	}
	if r.annotationAtDelete != "" || r.left() != 1 {
		t.Fatalf("annotation %q leave records %d: the person must leave", r.annotationAtDelete, r.left())
	}
}

// A restart between the annotation and the delete: the first run annotated and the delete failed; the next one
// (a new external, no memory) finds the annotation and the other one gone: the annotation comes off before the
// delete, so the last object takes the person out.
func TestARestartAfterTheAnnotationNeverKeepsAStaleOne(t *testing.T) {
	o := other("other", nil)
	r := newLeaveRun(t, true, nil, o)
	r.wrap(interceptor.Funcs{Delete: func(context.Context, client.WithWatch, client.Object, ...client.DeleteOption) error {
		return errors.New("the process died here")
	}})
	if err := r.del(t); err == nil {
		t.Fatal("want the failed delete")
	}
	if got := getKOG(t, r.kube, r.cr).GetAnnotations()[orphanAnnotation]; got != orphanValue {
		t.Fatalf("the annotation was not left by the first run: %q", got)
	}
	// The other one goes away for good.
	if err := r.kube.Delete(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	// A new process: a new external over the same API server, which reads the object again.
	fresh := &external{kube: r.auditFixture.kube, nsReader: r.auditFixture.kube, opts: testOpts(), log: r.e.log, rec: r.ev,
		audit: r.e.audit, excluded: r.e.excluded, tracer: r.e.tracer}
	r.e = fresh
	r.wrap(interceptor.Funcs{})
	r.settle(t)
	if err := r.del(t); err != nil {
		t.Fatal(err)
	}
	if r.annotationAtDelete != "" || r.left() != 1 {
		t.Fatalf("annotation %q leave records %d: the stale annotation must not survive", r.annotationAtDelete, r.left())
	}
}

// The same restart, the other one still there: the delete goes ahead with the annotation, once.
func TestARestartAfterTheAnnotationStillKeeps(t *testing.T) {
	r := newLeaveRun(t, true, nil, other("other", nil))
	r.wrap(interceptor.Funcs{Delete: func(context.Context, client.WithWatch, client.Object, ...client.DeleteOption) error {
		return errors.New("the process died here")
	}})
	_ = r.del(t)
	patchesAfterFirst := r.patches
	r.wrap(interceptor.Funcs{})
	r.patches = 0
	r.settle(t)
	if err := r.del(t); err != nil {
		t.Fatal(err)
	}
	if patchesAfterFirst != 1 || r.patches != 0 || r.annotationAtDelete != orphanValue || r.left() != 0 {
		t.Fatalf("patches %d then %d, annotation %q, leave records %d", patchesAfterFirst, r.patches, r.annotationAtDelete, r.left())
	}
}

// The object of this GroupMembership is never counted as the other one.
func TestItselfIsNotTheOther(t *testing.T) {
	r := newLeaveRun(t, true, nil)
	self := r.cr.DeepCopy()
	m := true
	self.Status = groupmembershipv1alpha1.GroupMembershipStatus{Phase: groupmembershipv1alpha1.PhaseMember, Member: &m, UserID: personID, GroupPath: testGroup}
	if err := r.kube.Create(context.Background(), self); err != nil {
		t.Fatal(err)
	}
	if err := r.del(t); err != nil {
		t.Fatal(err)
	}
	if r.annotationAtDelete != "" || r.left() != 1 {
		t.Fatalf("annotation %q leave records %d", r.annotationAtDelete, r.left())
	}
}

// Nothing else is patched: only the one annotation, with a merge patch.
func TestOnlyTheAnnotationIsPatched(t *testing.T) {
	r := newLeaveRun(t, true, nil, other("other", nil))
	var body string
	r.wrap(interceptor.Funcs{Patch: func(_ context.Context, _ client.WithWatch, obj client.Object, p client.Patch, _ ...client.PatchOption) error {
		b, err := p.Data(obj)
		body = string(b)
		return err
	}})
	if err := r.del(t); err != nil {
		t.Fatal(err)
	}
	if want := `{"metadata":{"annotations":{"krateo.io/deletion-policy":"orphan"}}}`; body != want {
		t.Fatalf("patch %s, want %s", body, want)
	}
}

// Only what is missing on one side with nothing known that tells the two apart leaves it open.
func TestWhatIsKnownOnBothSidesDecides(t *testing.T) {
	noID := func(k *unstructured.Unstructured) {
		_ = unstructured.SetNestedMap(k.Object, map[string]any{"member": true}, "status")
	}
	// (1) another group, the other one's id missing: it is not the same membership.
	r := newLeaveRun(t, true, nil, other("other", func(o *groupmembershipv1alpha1.GroupMembership) {
		o.Status.UserID, o.Status.GroupPath = "", "/org-b/dev"
	}))
	if err := r.del(t); err != nil || r.annotationAtDelete != "" || r.left() != 1 {
		t.Fatalf("other group, id missing: err %v annotation %q leave records %d", err, r.annotationAtDelete, r.left())
	}
	// (1b) this side's id and the other's group both missing is not enough either when the groups are known and differ.
	r = newLeaveRun(t, true, noID, other("other", func(o *groupmembershipv1alpha1.GroupMembership) { o.Status.GroupPath = "/org-b/dev" }))
	if err := r.del(t); err != nil || r.left() != 1 {
		t.Fatalf("other group, own id missing: err %v leave records %d", err, r.left())
	}
	// (2) the same group, another id (declared on one side, observed on the other): two people.
	r = newLeaveRun(t, true, nil, other("other", func(o *groupmembershipv1alpha1.GroupMembership) {
		o.Spec.AccountID, o.Status.UserID = "someone-else", ""
	}))
	if err := r.del(t); err != nil || r.annotationAtDelete != "" || r.left() != 1 {
		t.Fatalf("same group, another declared id: err %v annotation %q leave records %d", err, r.annotationAtDelete, r.left())
	}
	// two declared account ids that differ, nothing observed on either side: two people.
	r = newLeaveRun(t, true, func(k *unstructured.Unstructured) {
		unstructured.RemoveNestedField(k.Object, "status", "userId")
	}, other("other", func(o *groupmembershipv1alpha1.GroupMembership) { o.Spec.AccountID, o.Status.UserID = "theirs", "" }))
	r.cr.Spec.Username, r.cr.Spec.AccountID = "", "mine"
	if err := r.del(t); err != nil || r.left() != 1 {
		t.Fatalf("two declared ids: err %v leave records %d", err, r.left())
	}
	// (3) the same group, one id missing: not told apart. It waits and names the object it waits for.
	mine := other("other", func(o *groupmembershipv1alpha1.GroupMembership) {
		o.Spec.AccountID, o.Spec.Username = "", "alice"
		o.Status.UserID = ""
	})
	r = newLeaveRun(t, true, nil, mine)
	err := r.del(t)
	if err == nil || !strings.Contains(err.Error(), "cannot tell") || !strings.Contains(err.Error(), mine.Namespace+"/"+mine.Name) || r.deleted || r.patches != 0 {
		t.Fatalf("one id missing: want a wait that names %s/%s, got err %v deleted %v patches %d", mine.Namespace, mine.Name, err, r.deleted, r.patches)
	}
	// (4) it ends by itself once the id arrives: the same object now declares the same membership.
	cur := &groupmembershipv1alpha1.GroupMembership{}
	if err := r.kube.Get(context.Background(), client.ObjectKeyFromObject(mine), cur); err != nil {
		t.Fatal(err)
	}
	cur.Status.UserID = personID
	if err := r.kube.Update(context.Background(), cur); err != nil {
		t.Fatal(err)
	}
	if err := r.del(t); err != nil || r.annotationAtDelete != orphanValue || r.left() != 0 {
		t.Fatalf("after the id arrived: err %v annotation %q leave records %d", err, r.annotationAtDelete, r.left())
	}
}

// The opposite order of the replacement: the object by account id is deleted first, the one by username (no expectedUserId, so
// the person is told by status.userId alone) stays. And the same with the roles swapped in the first arm of
// TestAnotherMemberMembershipKeepsThePerson (the deleted one is by username, the other by account id).
func TestTheObjectByAccountIDGoesFirstTheOneByNameStays(t *testing.T) {
	byName := other("by-name", func(o *groupmembershipv1alpha1.GroupMembership) { o.Spec.AccountID, o.Spec.Username = "", "alice" })
	r := newLeaveRun(t, true, nil, byName)
	r.cr.Spec.Username, r.cr.Spec.AccountID = "", personID
	m := true
	r.cr.Status.Member, r.cr.Status.UserID = &m, personID
	if err := r.del(t); err != nil {
		t.Fatal(err)
	}
	if !r.deleted || r.annotationAtDelete != orphanValue || !r.koGone(t) {
		t.Fatalf("deleted %v, annotation at the delete %q, own object gone %v: it must go with %s=%s", r.deleted, r.annotationAtDelete, r.koGone(t), orphanAnnotation, orphanValue)
	}
	if n := r.left(); n != 0 || len(r.records()) != 0 {
		t.Fatalf("%d leave records (%d in all): the person did not leave", n, len(r.records()))
	}
	if r.ev.has(reasonGroupLeft) || !r.ev.has(reasonGroupKept) {
		t.Fatalf("events %v: want Kept, never Left", r.ev.reasons)
	}
	// Control: the one by username declares another id, so it does not cover: the person leaves.
	byOther := other("by-other", func(o *groupmembershipv1alpha1.GroupMembership) {
		o.Spec.AccountID, o.Spec.Username, o.Status.UserID = "", "alice", "another-id"
	})
	c := newLeaveRun(t, true, nil, byOther)
	c.cr.Spec.Username, c.cr.Spec.AccountID = "", personID
	c.cr.Status.Member, c.cr.Status.UserID = &m, personID
	if err := c.del(t); err != nil {
		t.Fatal(err)
	}
	if c.annotationAtDelete == orphanValue || c.left() != 1 {
		t.Fatalf("control: annotation %q, %d leave records: another person's object must not keep this one", c.annotationAtDelete, c.left())
	}
}
