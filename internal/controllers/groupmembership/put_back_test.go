package groupmembership

import (
	"context"
	"strings"
	"testing"

	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"

	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
)

// A membership that has no spec.accountId any more (it has neither spec.username nor spec.accountId) while the object of the provider still binds
// the account by id: it stays a member, nothing is deleted or changed there, and Ready says how to put the id back.

func noAccountIDMembership() *groupmembershipv1alpha1.GroupMembership {
	cr := byAccountID()
	cr.Spec.AccountID = ""
	cr.Status.Phase = groupmembershipv1alpha1.PhaseMember
	cr.Status.Member = boolp(true)
	cr.Status.UserID = acct
	cr.Status.Username = "alice"
	return cr
}

func boundObject(t *testing.T) *unstructured.Unstructured {
	t.Helper()
	bound := byAccountID() // the object was made while the membership still had its id
	kog := ownedKOG(bound, testGroup)
	_ = unstructured.SetNestedMap(kog.Object, map[string]any{"member": true, "userId": acct, kogStatusNamePath[1]: "alice"}, "status")
	return kog
}

func TestAMembershipWithoutItsAccountIDStaysAMemberAndSaysHowToPutItBack(t *testing.T) {
	cr := noAccountIDMembership()
	_, kube, e := newExternal(t, boundObject(t))
	obs := observe(t, e, cr)
	if !obs.ResourceExists || !obs.ResourceUpToDate {
		t.Fatalf("the observation must say it exists and is up to date (nothing is created, updated or deleted): %+v", obs)
	}
	wantReady(t, cr, metav1.ConditionFalse, groupmembershipv1alpha1.ReasonAccountIDMissing)
	msg := cr.GetCondition(commonv1.TypeReady).Message
	if !strings.Contains(msg, "spec.accountId") || !strings.Contains(msg, "status.userId") || strings.Contains(msg, acct) {
		t.Fatalf("the message must name what is missing and where the value is, and carry no id: %q", msg)
	}
	if strings.Contains(strings.ToLower(msg), "delete the") {
		t.Fatalf("the message must never tell anybody to delete the object of the provider: %q", msg)
	}
	if cr.Status.Phase != groupmembershipv1alpha1.PhaseMember || cr.Status.Member == nil || !*cr.Status.Member {
		t.Fatalf("it must stay a member: phase %q, member %v", cr.Status.Phase, cr.Status.Member)
	}
	if cr.Status.UserID != acct {
		t.Fatalf("status.userId must stay: %q", cr.Status.UserID)
	}
	// The object of the provider is untouched, and still names the account.
	kog := getKOG(t, kube, cr)
	if accountIDOf(kog) != acct || kog.GetDeletionTimestamp() != nil {
		t.Fatalf("the object of the provider changed: accountId %q", accountIDOf(kog))
	}
}

// status.userId is never emptied by a pass: a report without an id leaves it.
func TestStatusUserIDStaysWhenTheProviderReportsNoId(t *testing.T) {
	cr := noAccountIDMembership()
	kog := boundObject(t)
	_ = unstructured.SetNestedMap(kog.Object, map[string]any{"member": true}, "status")
	_, _, e := newExternal(t, kog)
	_ = observe(t, e, cr)
	if cr.Status.UserID != acct {
		t.Fatalf("status.userId after a report without an id: %q", cr.Status.UserID)
	}
}

// With the id put back the membership is what it was: Ready Available, no complaint.
func TestWithTheAccountIDPutBackTheMembershipIsReadyAgain(t *testing.T) {
	cr := noAccountIDMembership()
	cr.Spec.AccountID = acct
	_, _, e := newExternal(t, boundObject(t))
	_ = observe(t, e, cr)
	wantReady(t, cr, metav1.ConditionTrue, commonv1.ReasonAvailable)
	if strings.Contains(cr.GetCondition(commonv1.TypeReady).Message, "spec.accountId is missing") {
		t.Fatal("the complaint stays after the id is back")
	}
}

// Without the object of the provider, nothing is made for a membership that names nobody; the error says how to put the id back.
func TestNoObjectIsMadeForAMembershipThatNamesNobody(t *testing.T) {
	cr := noAccountIDMembership()
	_, kube, e := newExternal(t)
	if _, err := e.Observe(context.Background(), cr); err == nil || !strings.Contains(err.Error(), "spec.accountId") || !strings.Contains(err.Error(), "status.userId") {
		t.Fatalf("want an error that says how to put the id back, got %v", err)
	}
	u := newKOG(testOpts())
	u.SetName(cr.Name)
	u.SetNamespace(cr.Namespace)
	if err := kube.Get(context.Background(), client.ObjectKeyFromObject(u), u); err == nil {
		t.Fatal("an object was made")
	}
}

// A membership by name is never taken for one without its id.
func TestAMembershipByNameIsNotTakenForOneWithoutItsID(t *testing.T) {
	cr := newGroupMembership("http://unused")
	kog := ownedKOG(cr, testGroup)
	_ = unstructured.SetNestedField(kog.Object, acct, "spec", "accountId") // an object that carries an id that the membership does not
	_, _, e := newExternal(t, kog)
	if _, err := e.Observe(context.Background(), cr); err == nil || !strings.Contains(err.Error(), "accountId") {
		t.Fatalf("want the old error naming accountId, got %v", err)
	}
}

// A membership by name without spec.expectedUserId while the provider's object carries it: the person stays, Ready says what is missing
// and the way out, and never advises to delete the provider's object.
func TestAMembershipWithoutItsExpectedUserIDStaysAMemberAndNamesTheWayOut(t *testing.T) {
	cr := newGroupMembership("http://unused")
	cr.Spec.ExpectedUserID = acct
	kog := boundByNameWithID(t, cr)
	cr.Spec.ExpectedUserID = "" // the field is missing
	cr.Status.Phase, cr.Status.Member, cr.Status.UserID = groupmembershipv1alpha1.PhaseMember, boolp(true), acct
	_, kube, e := newExternal(t, kog)
	obs := observe(t, e, cr)
	if !obs.ResourceExists || !obs.ResourceUpToDate {
		t.Fatalf("%+v", obs)
	}
	wantReady(t, cr, metav1.ConditionFalse, groupmembershipv1alpha1.ReasonExpectedUserIDMissing)
	msg := cr.GetCondition(commonv1.TypeReady).Message
	if !strings.Contains(msg, "second GroupMembership") || !strings.Contains(msg, "Never delete the provider's object") || strings.Contains(msg, acct) {
		t.Fatalf("the way out is named, no id is in the message: %q", msg)
	}
	if cr.Status.Phase != groupmembershipv1alpha1.PhaseMember || expectedUserIDOf(getKOG(t, kube, cr)) != acct {
		t.Fatal("it stays a member and the provider's object is untouched")
	}
}

func boundByNameWithID(t *testing.T, cr *groupmembershipv1alpha1.GroupMembership) *unstructured.Unstructured {
	t.Helper()
	kog := ownedKOG(cr, testGroup)
	_ = unstructured.SetNestedMap(kog.Object, map[string]any{"member": true, "userId": acct}, "status")
	return kog
}

// RIGHTS: somebody who can write status.userId and the spec puts back an id that is not the account's. The provider's object is immutable
// and binds the account: the controller refuses the other id, changes nothing there, and never advises to delete the object.
func TestAnotherIDPutBackThroughTheStatusRebindsNobody(t *testing.T) {
	cr := noAccountIDMembership()
	const another = "99999999-8888-7777-6666-555555555555"
	cr.Status.UserID = another  // written by somebody who may write the status
	cr.Spec.AccountID = another // and accepted by the API server: it equals that status
	_, kube, e := newExternal(t, boundObject(t))
	_, err := e.Observe(context.Background(), cr)
	if err == nil || !strings.Contains(err.Error(), "binds another account") || strings.Contains(err.Error(), "delete the") {
		t.Fatalf("want the refusal that names the other account and no advice to delete, got %v", err)
	}
	kog := getKOG(t, kube, cr)
	if accountIDOf(kog) != acct || kog.GetDeletionTimestamp() != nil || len(kog.GetAnnotations()) != 0 {
		t.Fatalf("the provider's object was changed: %q %v", accountIDOf(kog), kog.GetAnnotations())
	}
}

// The way out for a missing expectedUserId is the replacement: a second membership with the id, a Member, then this one is deleted and the person
// stays (the last-one-out rule covers it, the person is told by status.userId). Without such a second one the person leaves as always.
func TestDeletingAMembershipWithoutAnIDKeepsThePersonOnlyWhileAnotherCoversIt(t *testing.T) {
	for _, missing := range []string{"expectedUserId", "accountId"} {
		t.Run(missing, func(t *testing.T) {
			replacement := other("replacement", func(o *groupmembershipv1alpha1.GroupMembership) {
				o.Spec.AccountID, o.Spec.Username, o.Spec.ExpectedUserID = "", "alice", personID
			})
			r := newLeaveRun(t, true, nil, replacement)
			r.cr.Spec.AccountID, r.cr.Spec.ExpectedUserID = "", ""
			if missing == "accountId" {
				r.cr.Spec.Username = ""
			} else {
				r.cr.Spec.Username = "alice"
			}
			m := true
			r.cr.Status.Member, r.cr.Status.UserID = &m, personID
			if err := r.del(t); err != nil {
				t.Fatal(err)
			}
			if !r.deleted || r.annotationAtDelete != orphanValue || !r.koGone(t) || r.left() != 0 {
				t.Fatalf("deleted %v, annotation %q, object gone %v, leave records %d: the person must stay", r.deleted, r.annotationAtDelete, r.koGone(t), r.left())
			}
			// control: nothing covers: the deletion is clean, the provider's object goes and the person leaves
			c := newLeaveRun(t, true, nil)
			c.cr.Spec.AccountID, c.cr.Spec.ExpectedUserID, c.cr.Spec.Username = "", "", ""
			c.cr.Status.Member, c.cr.Status.UserID = &m, personID
			if err := c.del(t); err != nil {
				t.Fatal(err)
			}
			if !c.deleted || c.annotationAtDelete == orphanValue || !c.koGone(t) || c.left() != 1 {
				t.Fatalf("control: deleted %v, annotation %q, object gone %v, leave records %d", c.deleted, c.annotationAtDelete, c.koGone(t), c.left())
			}
		})
	}
}
