package accessrequest

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm/hubspot"
)

// Another writer changes the object while the trail is confirming a record about it: the record is asked for once and noted.

// hookSink runs a func with every record that is to be confirmed, before the sink answers.
type hookSink struct {
	*fakeSink
	during func(audit.Event)
}

func (s hookSink) Confirm(ctx context.Context, ev audit.Event) bool {
	s.during(ev)
	return s.fakeSink.Confirm(ctx, ev)
}

// dueExpiry is a harness whose one request has been shown its date and is past it at the next sweep.
func dueExpiry(t *testing.T) *retHarness {
	t.Helper()
	h := newExpiryHarness(t, 0, true, oldPending("old", 200*24*time.Hour, time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)))
	h.sweep()
	h.now = h.now.Add(25 * time.Hour)
	return h
}

func TestAWriteDuringTheExpiryRecordMakesNoSecondRecord(t *testing.T) {
	h := dueExpiry(t)
	written, noted := false, false
	h.ret.sink = hookSink{h.sink, func(ev audit.Event) {
		switch {
		case ev.Action == auditActionExpire && !written:
			written = true
			cr := h.mustExist("old")
			cr.Annotations = map[string]string{"example.com/note": "written while the record is confirmed"}
			if err := h.kube.Update(context.Background(), cr); err != nil {
				t.Fatal(err)
			}
		case ev.Action == auditActionRetentionDelete:
			// The request is still there when its deletion is announced: the expiry is noted on it by then.
			if e := h.mustExist("old").Status.Expiry; e != nil && e.RecordedAt != nil {
				noted = true
			}
		}
	}}
	for range 3 {
		_ = h.ret.sweep(context.Background()) // the records and the status are what is asserted
	}
	if !written {
		t.Fatal("no expiry record was asked for")
	}
	if expire, _ := h.expiryActions(); expire != 1 {
		t.Errorf("%d %s records, want exactly one", expire, auditActionExpire)
	}
	if !noted {
		t.Error("status.expiry.recordedAt was not set when the deletion was announced")
	}
	h.mustBeDeleted("old")
}

func TestTheExpiryRecordIsNotNotedOnARequestMadeAgain(t *testing.T) {
	h := dueExpiry(t)
	replaced := false
	h.ret.sink = hookSink{h.sink, func(ev audit.Event) {
		if ev.Action != auditActionExpire || replaced {
			return
		}
		replaced = true
		ctx := context.Background()
		if err := h.kube.Delete(ctx, h.mustExist("old")); err != nil {
			t.Fatal(err)
		}
		again := oldPending("old", time.Hour, h.now)
		again.UID = types.UID("uid-made-again")
		if err := h.kube.Create(ctx, again); err != nil {
			t.Fatal(err)
		}
	}}
	_ = h.ret.sweep(context.Background()) // it ends with the error that says the request was replaced
	if !replaced {
		t.Fatal("no expiry record was asked for")
	}
	got := &accessrequestv1alpha1.AccessRequest{}
	if err := h.kube.Get(context.Background(), client.ObjectKey{Namespace: testNamespace, Name: "old"}, got); err != nil {
		t.Fatal(err)
	}
	if got.UID != "uid-made-again" || got.Status.Expiry != nil || len(got.Status.Conditions) != 0 {
		t.Fatalf("something was noted on the new request: uid %q, expiry %+v, conditions %v", got.UID, got.Status.Expiry, got.Status.Conditions)
	}
	if _, deleted := h.expiryActions(); deleted != 0 {
		t.Errorf("%d records of a deletion", deleted)
	}
}

func timesOf(actions []string, action string) (n int) {
	for _, a := range actions {
		if a == action {
			n++
		}
	}
	return n
}

func TestAWriteDuringTheDecisionRecordMakesNoSecondRecord(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	h := newRetHarness(t, retentionWindow, true, decidedRequest("young", accessrequestv1alpha1.DecisionApproved, accessrequestv1alpha1.PhaseEmailQueued, retentionWindow-time.Hour, now))
	written := false
	h.ret.sink = hookSink{h.sink, func(ev audit.Event) {
		if ev.Action != auditActionDecision || written {
			return
		}
		written = true
		cr := h.mustExist("young")
		cr.Annotations = map[string]string{"example.com/note": "written while the record is confirmed"}
		if err := h.kube.Update(context.Background(), cr); err != nil {
			t.Fatal(err)
		}
	}}
	for range 3 {
		_ = h.ret.sweep(context.Background())
	}
	if !written || !recorded(h.mustExist("young")) {
		t.Fatalf("written %v, status %+v", written, h.mustExist("young").Status.Audit)
	}
	if n := timesOf(h.sink.actions(), auditActionDecision); n != 1 {
		t.Fatalf("%d records of one decision", n)
	}
}

// A decision that changes while its record is confirmed is another decision: it gets a record of its own, and nothing is judged by the old one.
func TestADecisionChangedDuringItsRecordIsRecordedToo(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	h := newRetHarness(t, retentionWindow, true, decidedRequest("old", accessrequestv1alpha1.DecisionRejected, accessrequestv1alpha1.PhaseRejected, retentionWindow+time.Hour, now))
	changed := false
	h.ret.sink = hookSink{h.sink, func(ev audit.Event) {
		if ev.Action != auditActionDecision || changed {
			return
		}
		changed = true
		cr := h.mustExist("old")
		cr.Status.DecidedAt = &metav1.Time{Time: now}
		if err := h.kube.Status().Update(context.Background(), cr); err != nil {
			t.Fatal(err)
		}
	}}
	for range 3 {
		_ = h.ret.sweep(context.Background())
	}
	if !changed || !recorded(h.mustExist("old")) {
		t.Fatalf("changed %v, status %+v", changed, h.mustExist("old").Status.Audit)
	}
	if n := timesOf(h.sink.actions(), auditActionDecision); n != 2 {
		t.Fatalf("%d records of two decisions", n)
	}
	if slices.Contains(h.sink.actions(), auditActionRetentionDelete) {
		t.Fatal("the request was deleted by the age of a decision that no longer stands")
	}
}

// The removal of a newsletter subscriber: any other write is read again and the intent is noted; the mute of a request's cleanup wins.
func TestAWriteDuringTheAnnouncementOfARemoval(t *testing.T) {
	for name, tc := range map[string]struct {
		write   func(*testing.T, *retHarness, *accessrequestv1alpha1.CRMSubscriber)
		erased  int
		intents int
	}{
		"another writer": {func(t *testing.T, h *retHarness, o *accessrequestv1alpha1.CRMSubscriber) {
			o.Annotations = map[string]string{"example.com/note": "x"}
			if err := h.kube.Update(context.Background(), o); err != nil {
				t.Fatal(err)
			}
		}, 1, 1},
		"the mute": {func(t *testing.T, h *retHarness, o *accessrequestv1alpha1.CRMSubscriber) {
			at := metav1.NewTime(h.now)
			o.Status.Recreate = &accessrequestv1alpha1.CRMSubscriberRecreate{Phase: accessrequestv1alpha1.CRMRecreateIntended, At: &at}
			if err := h.kube.Status().Update(context.Background(), o); err != nil {
				t.Fatal(err)
			}
		}, 0, 1},
	} {
		t.Run(name, func(t *testing.T) {
			h, sg := subscriberHarness(t, accessrequestv1alpha1.DecisionRejected, accessrequestv1alpha1.CRMContactAbsent, func(g *subGateway) { g.status = "UNSUBSCRIBED" })
			h.watch("42", hubspot.RemovalErase)
			intents, written := 0, false
			h.ret.sink = hookSink{h.sink, func(ev audit.Event) {
				if ev.RecordPhase != audit.RecordPhaseIntent {
					return
				}
				intents++
				if written {
					return
				}
				written = true
				o, ok := h.subscriber("42")
				if !ok {
					t.Fatal("no object")
				}
				tc.write(t, h, o)
			}}
			h.now = h.now.Add(DefaultSubscriberLookEvery + time.Minute)
			w := h.watcher()
			for range 3 {
				h.pass(w)
			}
			if !written || intents != tc.intents || count(sg.fakeGateway, "erase") != tc.erased {
				t.Fatalf("written %v, %d intents (want %d), %d erases (want %d)", written, intents, tc.intents, count(sg.fakeGateway, "erase"), tc.erased)
			}
			if o, ok := h.subscriber("42"); tc.erased == 0 && (!ok || o.Status.IntentAt != nil) {
				t.Fatalf("the object after the mute: found %v, %+v", ok, o)
			}
		})
	}
}
