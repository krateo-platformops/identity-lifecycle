package groupmembership

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"
	"github.com/krateo-platformops/provider-runtime/pkg/reconciler"
	corev1 "k8s.io/api/core/v1"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/said"
)

func TestGroupMembershipUsesOnlyListedAddresses(t *testing.T) {
	type identityProvider = groupmembershipv1alpha1.GroupMembershipIdentityProvider
	for _, c := range []struct {
		name   string
		change func(*identityProvider)
		listed bool
	}{
		{"listed", func(*identityProvider) {}, true},
		{"another address", func(h *identityProvider) { h.BaseURL += "/other" }, false},
		{"another realm", func(h *identityProvider) { h.Realm = "other" }, false},
		{"another Secret", func(h *identityProvider) { h.ClientSecretRef.Name = "other" }, false},
		{"insecure", func(h *identityProvider) { h.Insecure = true }, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				calls.Add(1)
				w.WriteHeader(http.StatusInternalServerError)
			}))
			defer srv.Close()

			cr := newGroupMembership(srv.URL)
			cr.Spec.Group = bareName
			ref := cr.Spec.IdentityProvider.ClientSecretRef
			list := idp.AddressList{{BaseURL: srv.URL, Realm: cr.Spec.IdentityProvider.Realm, SecretRef: idp.AllowedSecret{Namespace: ref.Namespace, Name: ref.Name}}}
			c.change(&cr.Spec.IdentityProvider)

			reads := 0
			secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "keycloak-client", Namespace: "krateo-system"}, Data: map[string][]byte{"clientSecret": []byte("x")}}
			kube := fake.NewClientBuilder().WithScheme(testScheme(t)).WithObjects(cr, secret).WithInterceptorFuncs(interceptor.Funcs{
				Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
					if _, ok := obj.(*corev1.Secret); ok {
						reads++
					}
					return cl.Get(ctx, key, obj, opts...)
				}}).Build()
			events := &recorder{}
			conn := &connector{kube: kube, nsReader: kube, opts: testOpts(), log: logging.NewNopLogger(), rec: events, addresses: list, saidOnce: &said.Said{}}
			pass := func() (bool, error) {
				ext, err := conn.Connect(context.Background(), cr)
				if err != nil {
					t.Fatal(err)
				}
				obs, err := ext.Observe(context.Background(), cr)
				return obs.ResourceExists && obs.ResourceUpToDate, err
			}

			upToDate, err := pass()
			if c.listed {
				if reads != 1 || calls.Load() == 0 {
					t.Fatalf("the control: Secret reads %d, calls %d", reads, calls.Load())
				}
				return
			}
			cr.Status.Conditions = nil // the next pass reads the object as it was before
			again, err2 := pass()
			if err != nil || err2 != nil || !upToDate || !again {
				t.Fatalf("want up to date and no error: %v %v", err, err2)
			}
			if reads != 0 || calls.Load() != 0 {
				t.Fatalf("Secret reads %d, calls %d", reads, calls.Load())
			}
			ready := cr.GetCondition(commonv1.TypeReady)
			if ready.Status != metav1.ConditionFalse || ready.Reason != userlifecyclev1alpha1.ReasonIdentityProviderNotListed {
				t.Fatalf("Ready %+v", ready)
			}
			// The text a reader of the object's events sees names neither the Secret nor an address.
			for _, hidden := range []string{"keycloak-client", "krateo-system", srv.URL} {
				if strings.Contains(ready.Message, hidden) {
					t.Fatalf("the message names %q: %q", hidden, ready.Message)
				}
			}
			if n := len(events.withReason("IdentityProviderAddressNotAllowed")); n != 1 {
				t.Fatalf("%d events", n)
			}
		})
	}
}

func TestDeletedGroupMembershipIsForgottenBySaidOnce(t *testing.T) {
	cr := newGroupMembership("http://unused")
	now := metav1.Now()
	cr.DeletionTimestamp = &now
	told := &said.Said{}
	told.First(cr.UID, "refused")
	kube := fake.NewClientBuilder().WithScheme(testScheme(t)).Build()
	conn := &connector{kube: kube, nsReader: kube, opts: testOpts(), log: logging.NewNopLogger(), rec: &recorder{}, saidOnce: told}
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

// A membership whose address is not listed is left like any other: the membership object is deleted, without the Secret.
func TestDeletedGroupMembershipWithAnAddressNotListedLeaves(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	cr := newGroupMembership(srv.URL)
	cr.Status.Phase, cr.Status.GroupPath = groupmembershipv1alpha1.PhaseMember, testGroup
	now := metav1.Now()
	cr.DeletionTimestamp = &now

	reads := 0
	kube := fake.NewClientBuilder().WithScheme(testScheme(t)).WithInterceptorFuncs(interceptor.Funcs{
		Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if _, ok := obj.(*corev1.Secret); ok {
				reads++
			}
			return cl.Get(ctx, key, obj, opts...)
		}}).Build()
	kog := buildKOG(cr, testOpts(), testGroup)
	if err := unstructured.SetNestedField(kog.Object, true, "status", "member"); err != nil {
		t.Fatal(err)
	}
	if err := kube.Create(context.Background(), kog); err != nil {
		t.Fatal(err)
	}
	conn := &connector{kube: kube, nsReader: kube, opts: testOpts(), log: logging.NewNopLogger(), rec: &recorder{}, saidOnce: &said.Said{},
		addresses: idp.AddressList{{BaseURL: "https://other.example.com", SecretRef: idp.AllowedSecret{Namespace: "example", Name: "other"}}}}
	pass := func() (bool, reconciler.ExternalClient) {
		ext, err := conn.Connect(context.Background(), cr)
		if err != nil {
			t.Fatal(err)
		}
		obs, err := ext.Observe(context.Background(), cr)
		if err != nil {
			t.Fatal(err)
		}
		return obs.ResourceExists, ext
	}
	exists, ext := pass()
	if !exists {
		t.Fatal("the membership object is not seen")
	}
	if err := ext.Delete(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	left := newKOG(testOpts())
	if err := kube.Get(context.Background(), client.ObjectKey{Namespace: cr.Namespace, Name: cr.Name}, left); !kerrors.IsNotFound(err) {
		t.Fatalf("the membership object is still there: %v", err)
	}
	// Without the membership object the runtime takes the finalizer off.
	if exists, _ := pass(); exists {
		t.Fatal("the GroupMembership is held")
	}
	if reads != 0 || calls.Load() != 0 {
		t.Fatalf("Secret reads %d, calls %d", reads, calls.Load())
	}
}

// The object is in another namespace than its Secret (krateo-system).
func TestGroupMembershipOwnNamespaceSecret(t *testing.T) {
	for name, only := range map[string]bool{"off": false, "on": true} {
		t.Run(name, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				calls.Add(1)
				w.WriteHeader(http.StatusInternalServerError)
			}))
			defer srv.Close()
			cr := newGroupMembership(srv.URL)
			cr.Spec.Group = bareName
			if cr.Namespace == cr.Spec.IdentityProvider.ClientSecretRef.Namespace {
				t.Fatal("the fixture's Secret is in the object's namespace")
			}
			reads := 0
			secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "keycloak-client", Namespace: "krateo-system"}, Data: map[string][]byte{"clientSecret": []byte("x")}}
			kube := fake.NewClientBuilder().WithScheme(testScheme(t)).WithObjects(cr, secret).WithInterceptorFuncs(interceptor.Funcs{
				Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
					if _, ok := obj.(*corev1.Secret); ok {
						reads++
					}
					return cl.Get(ctx, key, obj, opts...)
				}}).Build()
			events := &recorder{}
			conn := &connector{kube: kube, nsReader: kube, opts: testOpts(), log: logging.NewNopLogger(), rec: events, ownSecret: only, saidOnce: &said.Said{}}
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
			n := len(events.withReason("SecretNamespaceNotAllowed"))
			if err != nil || reads != 0 || calls.Load() != 0 || n != 1 || ready.Reason != userlifecyclev1alpha1.ReasonSecretNamespaceNotAllowed {
				t.Fatalf("err %v, Secret reads %d, calls %d, events %d, Ready %+v", err, reads, calls.Load(), n, ready)
			}
		})
	}
}
