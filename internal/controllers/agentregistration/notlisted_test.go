package agentregistration

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	v1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/agentregistration/v1alpha1"
	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/said"
)

type countEvents struct {
	plumbingevent.Recorder
	n int
}

func (c *countEvents) Event(_ runtime.Object, e plumbingevent.Event) {
	if e.Type == plumbingevent.TypeWarning && (e.Reason == "IdentityProviderAddressNotAllowed" || e.Reason == "SecretNamespaceNotAllowed") {
		c.n++
	}
}

func TestCleanupUsesOnlyListedAddresses(t *testing.T) {
	type hook = userlifecyclev1alpha1.IdentityProviderHook
	for _, c := range []struct {
		name   string
		change func(*hook)
		listed bool
	}{
		{"listed", func(*hook) {}, true},
		{"another address", func(h *hook) { h.BaseURL += "/other" }, false},
		{"another realm", func(h *hook) { h.Realm = "other" }, false},
		{"another Secret", func(h *hook) { h.ClientSecretRef.Name = "other" }, false},
		{"insecure", func(h *hook) { h.Insecure = true }, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				calls.Add(1)
				w.WriteHeader(http.StatusInternalServerError)
			}))
			defer srv.Close()

			scheme := runtime.NewScheme()
			if err := corev1.AddToScheme(scheme); err != nil {
				t.Fatal(err)
			}
			reads := 0
			secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "idp-credentials", Namespace: "example"}, Data: map[string][]byte{"clientSecret": []byte("x")}}
			kube := fake.NewClientBuilder().WithScheme(scheme).WithObjects(secret).WithInterceptorFuncs(interceptor.Funcs{
				Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
					reads++
					return cl.Get(ctx, key, obj, opts...)
				}}).Build()

			cr := &v1alpha1.AgentRegistrationCleanup{}
			cr.Spec.IdentityProvider = hook{Type: "keycloak", BaseURL: srv.URL, Realm: "demo", ClientID: "c",
				ClientSecretRef: &commonv1.SecretKeySelector{Namespace: "example", Name: "idp-credentials", Key: "clientSecret"}}
			cr.Spec.Interval.Duration, cr.Spec.After.Duration = time.Hour, time.Hour
			list := idp.AddressList{{BaseURL: srv.URL, Realm: "demo", SecretRef: idp.AllowedSecret{Namespace: "example", Name: "idp-credentials"}}}
			c.change(&cr.Spec.IdentityProvider)
			// What an earlier check left.
			count, at := int32(3), metav1.Now()
			cr.Status.CandidateCount, cr.Status.LastCheckTime = &count, &at
			cr.SetConditions(commonv1.Available())

			events := &countEvents{}
			conn := &connector{kube: kube, log: logging.NewNopLogger(), rec: events, addresses: list, saidOnce: &said.Said{}}
			pass := func() (bool, error) {
				ext, err := conn.Connect(context.Background(), cr)
				if err != nil {
					t.Fatal(err)
				}
				obs, err := ext.Observe(context.Background(), cr)
				return obs.ResourceExists && obs.ResourceUpToDate, err
			}

			if c.listed {
				// The control, and: a check held back before is made at once, within the interval of the check before it.
				cr.SetConditions(commonv1.Condition{Type: commonv1.TypeReady, Status: metav1.ConditionFalse, LastTransitionTime: metav1.Now(),
					Reason: userlifecyclev1alpha1.ReasonIdentityProviderNotListed})
				_, _ = pass()
				if reads != 1 || calls.Load() == 0 {
					t.Fatalf("Secret reads %d, calls %d", reads, calls.Load())
				}
				return
			}
			upToDate, err := pass()
			cr.Status.Conditions = nil // the next pass reads the object as it was before
			again, err2 := pass()
			if err != nil || err2 != nil || !upToDate || !again {
				t.Fatalf("want up to date and no error: %v %v", err, err2)
			}
			if reads != 0 || calls.Load() != 0 {
				t.Fatalf("Secret reads %d, calls %d", reads, calls.Load())
			}
			ready := cr.GetCondition(commonv1.TypeReady)
			if ready.Status != metav1.ConditionFalse || ready.Reason != userlifecyclev1alpha1.ReasonIdentityProviderNotListed || cr.Status.CandidateCount != nil {
				t.Fatalf("Ready %+v, candidates %v", ready, cr.Status.CandidateCount)
			}
			// The text a reader of the object's events sees names neither the Secret nor an address.
			for _, hidden := range []string{"idp-credentials", "example/", srv.URL} {
				if strings.Contains(ready.Message, hidden) {
					t.Fatalf("the message names %q: %q", hidden, ready.Message)
				}
			}
			if events.n != 1 {
				t.Fatalf("%d events", events.n)
			}
		})
	}
}

func TestDeletedCleanupIsForgottenBySaidOnce(t *testing.T) {
	cr := &v1alpha1.AgentRegistrationCleanup{}
	cr.UID = "uid-cleanup"
	now := metav1.Now()
	cr.DeletionTimestamp = &now
	told := &said.Said{}
	told.First(cr.UID, "refused")
	conn := &connector{log: logging.NewNopLogger(), rec: &countEvents{}, saidOnce: told}
	ext, err := conn.Connect(context.Background(), cr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ext.Observe(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	if !told.First(cr.UID, "refused") {
		t.Fatal("what was said about a deleted object is still kept")
	}
}

// The object is in "tenant", its Secret in "example".
func TestCleanupOwnNamespaceSecret(t *testing.T) {
	for name, only := range map[string]bool{"off": false, "on": true} {
		t.Run(name, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				calls.Add(1)
				w.WriteHeader(http.StatusInternalServerError)
			}))
			defer srv.Close()
			scheme := runtime.NewScheme()
			if err := corev1.AddToScheme(scheme); err != nil {
				t.Fatal(err)
			}
			reads := 0
			secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "idp-credentials", Namespace: "example"}, Data: map[string][]byte{"clientSecret": []byte("x")}}
			kube := fake.NewClientBuilder().WithScheme(scheme).WithObjects(secret).WithInterceptorFuncs(interceptor.Funcs{
				Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
					reads++
					return cl.Get(ctx, key, obj, opts...)
				}}).Build()
			cr := &v1alpha1.AgentRegistrationCleanup{}
			cr.Namespace = "tenant"
			cr.Spec.IdentityProvider = userlifecyclev1alpha1.IdentityProviderHook{Type: "keycloak", BaseURL: srv.URL, Realm: "demo", ClientID: "c",
				ClientSecretRef: &commonv1.SecretKeySelector{Namespace: "example", Name: "idp-credentials", Key: "clientSecret"}}
			cr.Spec.Interval.Duration, cr.Spec.After.Duration = time.Hour, time.Hour
			events := &countEvents{}
			conn := &connector{kube: kube, log: logging.NewNopLogger(), rec: events, ownSecret: only, saidOnce: &said.Said{}}
			ext, err := conn.Connect(context.Background(), cr)
			if err != nil {
				t.Fatal(err)
			}
			_, err = ext.Observe(context.Background(), cr)
			if !only {
				if reads != 1 || calls.Load() == 0 {
					t.Fatalf("Secret reads %d, calls %d", reads, calls.Load())
				}
				return
			}
			ready := cr.GetCondition(commonv1.TypeReady)
			if err != nil || reads != 0 || calls.Load() != 0 || events.n != 1 || ready.Reason != userlifecyclev1alpha1.ReasonSecretNamespaceNotAllowed {
				t.Fatalf("err %v, Secret reads %d, calls %d, events %d, Ready %+v", err, reads, calls.Load(), events.n, ready)
			}
		})
	}
}
