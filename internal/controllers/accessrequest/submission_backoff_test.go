package accessrequest

import (
	"context"
	"sync"
	"testing"
	"time"

	"k8s.io/client-go/util/workqueue"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/naming"
)

// runController runs the submission reconciler the way controller-runtime does: one worker, the default
// rate-limited queue, the For() predicate on every update the reconciler's own status writes make, and the result's
// RequeueAfter. It stops when done is closed.
func (h *subHarness) runController(done <-chan struct{}) *sync.WaitGroup {
	q := workqueue.NewTypedRateLimitingQueue(workqueue.DefaultTypedControllerRateLimiter[reconcile.Request]())
	h.onSubUpdate = func(oldSub, newSub client.Object) {
		if submissionEvents.Update(event.UpdateEvent{ObjectOld: oldSub, ObjectNew: newSub}) {
			q.Add(reconcile.Request{NamespacedName: client.ObjectKeyFromObject(newSub)})
		}
	}
	list := &accessrequestv1alpha1.AccessRequestSubmissionList{}
	if err := h.kube.List(context.Background(), list); err != nil {
		h.t.Fatal(err)
	}
	for i := range list.Items {
		q.Add(reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&list.Items[i])})
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); <-done; q.ShutDown() }()
	go func() {
		defer wg.Done()
		for {
			req, shutdown := q.Get()
			if shutdown {
				return
			}
			res, err := h.r.Reconcile(context.Background(), req)
			switch {
			case err != nil:
				q.AddRateLimited(req)
			case res.RequeueAfter > 0:
				q.Forget(req)
				q.AddAfter(req, res.RequeueAfter)
			default:
				q.Forget(req)
			}
			q.Done(req)
		}
	}()
	return &wg
}

// A second submission, for another address, filed while the first is being retried.
func otherSubmission() *accessrequestv1alpha1.AccessRequestSubmission {
	o := newSubmission()
	o.Spec.Email = "grace@example.com"
	o.Name = naming.SubmissionName(o.Spec.Email)
	o.UID = "uid-other"
	return o
}

// A mail server that refuses must be tried a few times in a few seconds, not hundreds: the reconciler's own status
// writes must not queue it again, and the next attempt waits for its stored time. The second submission is still
// handled (one worker).
func TestRefusingMailServerIsNotHammered(t *testing.T) {
	h := newSubHarness(t, otherSubmission())
	h.r.now = time.Now
	h.mail.setFail(true)
	done := make(chan struct{})
	wg := h.runController(done)
	time.Sleep(2 * time.Second)
	close(done)
	wg.Wait()

	if n := h.mail.triesSoFar(); n != 2 {
		t.Fatalf("two submissions, one attempt each in 2 seconds; the server was tried %d times", n)
	}
	for _, name := range []string{h.key.Name, naming.SubmissionName("grace@example.com")} {
		sub := &accessrequestv1alpha1.AccessRequestSubmission{}
		if err := h.kube.Get(context.Background(), client.ObjectKey{Namespace: testNamespace, Name: name}, sub); err != nil {
			t.Fatal(err)
		}
		if sub.Status.EmailAttempts != 1 || sub.Status.NextEmailAttemptAt == nil || !sub.Status.NextEmailAttemptAt.After(time.Now().Add(20*time.Second)) {
			t.Fatalf("%s: one attempt stored and the next about 30 s away: %+v", name, sub.Status)
		}
	}
}

// When the server recovers, exactly one mail goes out, and no more attempts follow.
func TestRecoveringMailServerGetsExactlyOneMail(t *testing.T) {
	h := newSubHarness(t)
	h.r.now = time.Now
	h.r.opts.EmailBackoffBase, h.r.opts.EmailBackoffMax = 300*time.Millisecond, time.Second
	h.mail.setFail(true)
	done := make(chan struct{})
	wg := h.runController(done)
	time.Sleep(1200 * time.Millisecond)
	h.mail.setFail(false)
	deadline := time.Now().Add(5 * time.Second)
	for len(h.mail.all()) == 0 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	time.Sleep(1500 * time.Millisecond) // nothing more may follow
	close(done)
	wg.Wait()

	if n := len(h.mail.all()); n != 1 {
		t.Fatalf("exactly one mail in the end, got %d", n)
	}
	if n := h.mail.triesSoFar(); n > 6 {
		t.Fatalf("a few attempts with a growing delay, got %d", n)
	}
	sub, _ := h.sub()
	if sub.Status.EmailSentAt == nil || sub.Status.EmailAttempts != 0 || sub.Status.NextEmailAttemptAt != nil {
		t.Fatalf("sent: the retry state is cleared: %+v", sub.Status)
	}
}

// The next attempt is stored and honoured whatever wakes the controller, also a new process.
func TestNextEmailAttemptIsStoredAndHonoured(t *testing.T) {
	h := newSubHarness(t)
	h.mail.setFail(true)
	res, err := h.reconcile()
	if err != nil || res.RequeueAfter < 25*time.Second || res.RequeueAfter > 31*time.Second {
		t.Fatalf("a failed first send requeues at the stored time, not as an error: %v %v", res, err)
	}
	sub, _ := h.sub()
	cond := sub.GetCondition(TypeConfirmationEmail)
	if sub.Status.EmailAttempts != 1 || sub.Status.NextEmailAttemptAt == nil || cond.Message == "" {
		t.Fatalf("%+v", sub.Status)
	}
	first := cond.LastTransitionTime

	for i := 0; i < 3; i++ { // woken by anything: no send before the time
		h.mustReconcile()
	}
	restarted := NewSubmissionReconciler(h.kube, h.kube, h.mail, h.r.opts, h.r.log, h.r.rec, h.audit.Emitter)
	restarted.tracer, restarted.now = h.r.tracer, h.r.now
	if _, err := restarted.Reconcile(context.Background(), reconcile.Request{NamespacedName: h.key}); err != nil {
		t.Fatal(err)
	}
	if n := h.mail.triesSoFar(); n != 1 {
		t.Fatalf("one attempt only before the stored time, got %d", n)
	}

	h.now = h.now.Add(31 * time.Second) // the time has come: the second attempt, with a doubled delay
	res, err = h.reconcile()
	if err != nil || res.RequeueAfter < 55*time.Second || res.RequeueAfter > 61*time.Second {
		t.Fatalf("the delay doubles: %v %v", res, err)
	}
	sub, _ = h.sub()
	if n := h.mail.triesSoFar(); n != 2 || sub.Status.EmailAttempts != 2 {
		t.Fatalf("second attempt: %d %+v", n, sub.Status)
	}
	if got := sub.GetCondition(TypeConfirmationEmail).LastTransitionTime; !got.Equal(&first) {
		t.Fatalf("LastTransitionTime moves only when the status does: %v then %v", first, got)
	}
}

// The submission's own status writes do not wake it; a new object, a spec change and a delete do.
func TestSubmissionEventsIgnoreItsOwnStatusWrites(t *testing.T) {
	a := newSubmission()
	b := a.DeepCopy()
	b.Status.EmailAttempts = 3
	b.ResourceVersion = "2"
	if submissionEvents.Update(event.UpdateEvent{ObjectOld: a, ObjectNew: b}) {
		t.Fatal("a status write must not wake the controller")
	}
	c := a.DeepCopy()
	c.Generation = 2
	if !submissionEvents.Update(event.UpdateEvent{ObjectOld: a, ObjectNew: c}) {
		t.Fatal("a change of the spec wakes it")
	}
	if !submissionEvents.Create(event.CreateEvent{Object: a}) || !submissionEvents.Delete(event.DeleteEvent{Object: a}) {
		t.Fatal("create and delete wake it")
	}
}
