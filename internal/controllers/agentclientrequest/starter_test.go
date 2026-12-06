package agentclientrequest

import (
	"context"
	"errors"
	"testing"

	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	"github.com/krateo-platformops/provider-runtime/pkg/logging"

	v1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/agentclientrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/option"
)

// addFailsOnce is a real manager whose Add fails on the calls numbered in
// failAt (1 is the first), and records what it was given.
type addFailsOnce struct {
	ctrl.Manager
	failAt map[int]bool
	calls  int
	added  []manager.Runnable
}

func (m *addFailsOnce) Add(r manager.Runnable) error {
	m.calls++
	if m.failAt[m.calls] {
		return errors.New("manager is stopping")
	}
	m.added = append(m.added, r)
	return nil
}

func TestStartIsSafeToRetryAfterAPartialStart(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := v1alpha1.SchemeBuilder.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	// The manager is built, not started: it makes no request to the host.
	real, err := ctrl.NewManager(&rest.Config{Host: "http://127.0.0.1:1"}, ctrl.Options{
		Scheme:  scheme,
		Metrics: metricsserver.Options{BindAddress: "0"},
	})
	if err != nil {
		t.Fatal(err)
	}
	opts := option.AgentClientRequestOptions{Namespace: "ns"}
	// Add calls: 1 the controller, 2 the cache (fails), then the retry's 3 the
	// cache, 4 the filer (fails), then the last retry's 5 the filer. A real
	// manager refuses a second controller named "agentclientrequest", so a retry
	// that registered it again would fail.
	m := &addFailsOnce{Manager: real, failAt: map[int]bool{2: true, 4: true}}
	s := newStarter(m, option.SetupOptions{}, opts, logging.NewNopLogger())
	for i := 1; i <= 2; i++ {
		if err := s.start(context.Background()); err == nil {
			t.Fatalf("start %d: want the Add error, got nil", i)
		}
	}
	if err := s.start(context.Background()); err != nil {
		t.Fatalf("last retry: %v", err)
	}
	var caches, filers int
	for _, r := range m.added {
		if _, ok := r.(*Filer); ok {
			filers++
		} else if r == manager.Runnable(s.kogCache) {
			caches++
		}
	}
	if filers != 1 || caches != 1 {
		t.Fatalf("added %d filers and %d caches; want one of each", filers, caches)
	}
}
