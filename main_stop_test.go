package main

import (
	"context"
	"testing"
	"time"
)

// stop waits for the passes that are on their way out, then sends, and gives both together no more than auditShutdownTimeout.
func TestStopSendsAfterThePassesHaveEnded(t *testing.T) {
	var order []string
	begin := time.Now()
	stop(func(ctx context.Context) bool {
		order = append(order, "ended")
		if d, ok := ctx.Deadline(); !ok || d.Sub(begin) > recordsEndTimeout+time.Second {
			t.Errorf("the passes may take until %v", d)
		}
		return true
	}, func(ctx context.Context) error {
		order = append(order, "sent")
		if d, ok := ctx.Deadline(); !ok || d.Sub(begin) > auditShutdownTimeout+time.Second || d.Sub(begin) < auditShutdownTimeout-time.Second {
			t.Errorf("the queue may take until %v", d)
		}
		return nil
	})
	if len(order) != 2 || order[0] != "ended" || order[1] != "sent" {
		t.Errorf("order %v", order)
	}
}

// The pod gives the controller 60 s (helm/identity-lifecycle/templates/deployment.yaml).
func TestTheStopFitsThePodsTime(t *testing.T) {
	if sum := workEndTimeout + auditShutdownTimeout; sum > 55*time.Second {
		t.Errorf("a stop may take %s", sum)
	}
	o, err := managerOptions(nil, nil, false, time.Hour, true)
	if err != nil {
		t.Fatal(err)
	}
	if o.GracefulShutdownTimeout == nil || *o.GracefulShutdownTimeout != workEndTimeout {
		t.Errorf("GracefulShutdownTimeout %v", o.GracefulShutdownTimeout)
	}
}
