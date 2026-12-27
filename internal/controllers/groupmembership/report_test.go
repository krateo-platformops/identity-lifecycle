package groupmembership

import (
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
)

// What a report of the KOG means for a delete: only a false with a "not found" (or mismatch) reason says that there is no
// membership to end.

// reports sets status.member and status.reason of the object the run deletes.
func reports(member any, reason string) func(*unstructured.Unstructured) {
	return func(u *unstructured.Unstructured) {
		s := map[string]any{"userId": personID, "reason": reason}
		if member != nil {
			s["member"] = member
		}
		_ = unstructured.SetNestedMap(u.Object, s, "status")
	}
}

var falseWithoutANotFoundReason = map[string]string{"no reason": "", "another reason": "not looked up yet"}

func TestAFalseWithoutANotFoundReasonIsALeave(t *testing.T) {
	for name, reason := range falseWithoutANotFoundReason {
		t.Run(name, func(t *testing.T) {
			r := newLeaveRun(t, true, reports(false, reason))
			if err := r.del(t); err != nil {
				t.Fatal(err)
			}
			if !r.deleted || r.annotationAtDelete != "" || !r.koGone(t) {
				t.Fatalf("deleted %v annotation %q: want a plain delete", r.deleted, r.annotationAtDelete)
			}
			if r.left() != 1 || !r.ev.has(reasonGroupLeft) {
				t.Fatalf("leave records %d, events %v: want exactly one", r.left(), r.ev.reasons)
			}
			if n := r.ExcludedCount(t, auditActionLeaveGroup, auditing.ReasonAlreadyApplied); n != 0 {
				t.Fatalf("excluded{leave,already_applied} = %d, want 0", n)
			}
		})
	}
}

func TestAFalseWithoutANotFoundReasonAsksForAnotherDeclaration(t *testing.T) {
	for name, reason := range falseWithoutANotFoundReason {
		t.Run(name, func(t *testing.T) {
			r := newLeaveRun(t, true, reports(false, reason), other("other", nil))
			if err := r.del(t); err != nil {
				t.Fatal(err)
			}
			if !r.deleted || r.annotationAtDelete != orphanValue {
				t.Fatalf("deleted %v annotation %q: the object must go and the membership stay", r.deleted, r.annotationAtDelete)
			}
			if r.left() != 0 || r.ev.has(reasonGroupLeft) || !r.ev.has(reasonGroupKept) {
				t.Fatalf("leave records %d, events %v", r.left(), r.ev.reasons)
			}
			if n := r.ExcludedCount(t, auditActionLeaveGroup, auditing.ReasonAlreadyApplied); n != 1 {
				t.Fatalf("excluded{leave,already_applied} = %d, want 1", n)
			}
		})
	}
}

// The person, or the group, is not there: nobody else is asked and nothing is recorded.
func TestANotFoundReportIsNotALeave(t *testing.T) {
	for name, reason := range map[string]string{
		"user not found":   "user not found in realm r: alice",
		"user id mismatch": "user id mismatch in realm r: alice",
		"group not found":  "group not found in realm r: /org-a/dev",
	} {
		t.Run(name, func(t *testing.T) {
			r := newLeaveRun(t, true, reports(false, reason), other("other", nil))
			r.e.nsReader = failingReader{}
			if err := r.del(t); err != nil {
				t.Fatal(err)
			}
			if !r.deleted || r.annotationAtDelete != "" || r.patches != 0 || !r.koGone(t) {
				t.Fatalf("deleted %v annotation %q patches %d: want a plain delete", r.deleted, r.annotationAtDelete, r.patches)
			}
			if len(r.records()) != 0 || r.ev.has(reasonGroupLeft) || r.ev.has(reasonGroupKept) {
				t.Fatalf("records %d, events %v: want none", len(r.records()), r.ev.reasons)
			}
			if n := r.ExcludedCount(t, auditActionLeaveGroup, auditing.ReasonAlreadyApplied); n != 1 {
				t.Fatalf("excluded{leave,already_applied} = %d, want 1", n)
			}
		})
	}
}

// A true is a membership in effect, whatever the reason says.
func TestATrueReportIsALeaveWhateverTheReason(t *testing.T) {
	r := newLeaveRun(t, true, reports(true, "user not found in realm r: alice"))
	if err := r.del(t); err != nil {
		t.Fatal(err)
	}
	if r.left() != 1 || !r.koGone(t) {
		t.Fatalf("leave records %d", r.left())
	}
}

// No report at all: the delete waits, also with a reason.
func TestWithoutAReportOfMemberNothingIsDeleted(t *testing.T) {
	for name, reason := range map[string]string{"no reason": "", "with a reason": "user not found in realm r: alice"} {
		t.Run(name, func(t *testing.T) {
			r := newLeaveRun(t, true, reports(nil, reason))
			if err := r.del(t); err == nil || !contains(err.Error(), "first report") {
				t.Fatalf("want the leave held, got %v", err)
			}
			if r.deleted || r.koGone(t) || len(r.records()) != 0 {
				t.Fatalf("deleted %v records %d: nothing may change", r.deleted, len(r.records()))
			}
		})
	}
}
