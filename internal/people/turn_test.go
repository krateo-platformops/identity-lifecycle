package people

import (
	"context"
	"testing"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func TestKubeLease(t *testing.T) {
	client := fake.NewClientset(&coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "people"}})
	held := func(identity string) *KubeLease {
		l := NewKubeLease(client.CoordinationV1(), "ns", "people", identity)
		l.duration, l.renew, l.retry = 2*time.Second, time.Second, 100*time.Millisecond
		l.lock.duration = l.duration
		return l
	}
	first, second := held("one"), held("two")
	if first.Left() != 0 {
		t.Fatal("held before it ran")
	}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	firstCtx, stopFirst := context.WithCancel(ctx)
	go func() { _ = first.Run(firstCtx) }()
	wait := func(l *KubeLease) {
		t.Helper()
		for end := time.Now().Add(10 * time.Second); l.Left() == 0; time.Sleep(20 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatal("never held")
			}
		}
	}
	wait(first)
	go func() { _ = second.Run(ctx) }()
	time.Sleep(500 * time.Millisecond)
	if second.Left() != 0 {
		t.Fatal("two hold it")
	}
	// The first ends without giving it up: the second waits it out.
	stopFirst()
	stopped := time.Now()
	wait(second)
	if waited := time.Since(stopped); waited < time.Second {
		t.Fatalf("taken after %s", waited)
	}
}
