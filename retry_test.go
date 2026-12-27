package main

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/workqueue"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/krateo-platformops/provider-runtime/pkg/logging"
	"github.com/krateo-platformops/provider-runtime/pkg/ratelimiter"
)

// An object that changed six times in twenty seconds is deleted: the deletion is handled within a few seconds. The queue and the
// limit are the controllers' own, driven as controller-runtime drives them.
func TestADeletionAfterManyChangesIsNotDelayed(t *testing.T) {
	if testing.Short() {
		t.Skip("takes 20 seconds")
	}
	o := controllerOptions(logging.NewNopLogger(), 5, defaultGlobalReconcileRate, 3*time.Minute, time.Second, time.Minute)
	queue := workqueue.NewTypedRateLimitingQueue(o.ForControllerRuntime().RateLimiter)
	defer queue.ShutDown()

	var changes, seen atomic.Int64
	limited := ratelimiter.New("test", reconcile.Func(func(context.Context, reconcile.Request) (reconcile.Result, error) {
		seen.Store(changes.Load())
		return reconcile.Result{}, nil
	}), o.GlobalRateLimiter)
	go func() {
		for {
			req, shutdown := queue.Get()
			if shutdown {
				return
			}
			res, err := limited.Reconcile(context.Background(), req)
			queue.Done(req)
			switch {
			case err != nil:
				queue.AddRateLimited(req)
			case res.RequeueAfter > 0:
				queue.Forget(req)
				queue.AddAfter(req, res.RequeueAfter)
			default:
				queue.Forget(req)
			}
		}
	}()
	req := reconcile.Request{NamespacedName: types.NamespacedName{Name: "one"}}
	change := func() {
		changes.Add(1)
		queue.Add(req)
	}
	handled := func(within time.Duration) bool {
		for end := time.Now().Add(within); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			if seen.Load() == changes.Load() {
				return true
			}
		}
		return false
	}

	for i := 0; i < 6; i++ {
		change()
		time.Sleep(4 * time.Second)
	}
	// The last change is handled first, so that the deletion is a change of its own.
	if !handled(2 * time.Minute) {
		t.Fatal("the sixth change was never handled")
	}
	change() // the deletion
	if !handled(5 * time.Second) {
		t.Fatal("the deletion waited more than five seconds")
	}
}
