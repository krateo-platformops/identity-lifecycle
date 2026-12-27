package userlifecycle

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
	"go.opentelemetry.io/otel"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynfake "k8s.io/client-go/dynamic/fake"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/option"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/said"
)

type listRig struct {
	c           *connector
	kube        client.Client
	events      *eventLog
	secretReads int
	calls       atomic.Int32
	url         string
}

func newListRig(t *testing.T) *listRig {
	t.Helper()
	r := &listRig{events: &eventLog{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		r.calls.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)
	r.url = srv.URL

	scheme := runtime.NewScheme()
	if err := rbacv1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	r.kube = fake.NewClientBuilder().WithScheme(withUL(scheme)).WithObjects(
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "idp-credentials", Namespace: "example"}, Data: map[string][]byte{"clientSecret": []byte("x")}},
		&rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "grant", Namespace: "tenant-a"},
			Subjects: []rbacv1.Subject{{Kind: rbacv1.UserKind, Name: testUser}}, RoleRef: rbacv1.RoleRef{Kind: "ClusterRole", Name: "viewer"}},
	).WithInterceptorFuncs(interceptor.Funcs{Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
		if _, ok := obj.(*corev1.Secret); ok {
			r.secretReads++
		}
		return c.Get(ctx, key, obj, opts...)
	}}).Build()
	r.c = &connector{
		kube: r.kube,
		dyn: dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
			map[schema.GroupVersionResource]string{identityGVR: "IdentityMappingList", gmGVR: "GroupMembershipList"}),
		log: logging.NewNopLogger(), rec: r.events, tracer: otel.Tracer("test"),
		answers: newNameAnswers(), saidOnce: &said.Said{}, warned: &onceSet{}, deletions: &deletionClock{}, back: &passCounter{},
		addresses: idp.AddressList{{BaseURL: srv.URL, Realm: "demo", SecretRef: idp.AllowedSecret{Namespace: "example", Name: "idp-credentials"}}},
	}
	return r
}

func (r *listRig) object(state string) *userlifecyclev1alpha1.UserLifecycle {
	cr := newUserLifecycle(state)
	cr.UID = "uid-ul"
	cr.Spec.IdentityResources = nil
	cr.Spec.IdentityProvider = &userlifecyclev1alpha1.IdentityProviderHook{Type: "keycloak", BaseURL: r.url, Realm: "demo", ClientID: "c",
		ClientSecretRef: &commonv1.SecretKeySelector{Namespace: "example", Name: "idp-credentials", Key: "clientSecret"}}
	return cr
}

func (r *listRig) pass(t *testing.T, cr *userlifecyclev1alpha1.UserLifecycle) (reconciler.ExternalObservation, error) {
	t.Helper()
	ext, err := r.c.Connect(context.Background(), cr)
	if err != nil {
		t.Fatal(err)
	}
	return ext.Observe(context.Background(), cr)
}

func TestUserLifecycleUsesOnlyListedAddresses(t *testing.T) {
	for _, state := range []string{userlifecyclev1alpha1.StateDeactivated, "Active"} {
		for _, c := range []struct {
			name   string
			change func(*userlifecyclev1alpha1.IdentityProviderHook)
			listed bool
		}{
			{"listed", func(*userlifecyclev1alpha1.IdentityProviderHook) {}, true},
			{"another address", func(h *userlifecyclev1alpha1.IdentityProviderHook) { h.BaseURL += "/other" }, false},
			{"another realm", func(h *userlifecyclev1alpha1.IdentityProviderHook) { h.Realm = "other" }, false},
			{"another Secret", func(h *userlifecyclev1alpha1.IdentityProviderHook) { h.ClientSecretRef.Name = "other" }, false},
			{"insecure", func(h *userlifecyclev1alpha1.IdentityProviderHook) { h.Insecure = true }, false},
		} {
			t.Run(state+", "+c.name, func(t *testing.T) {
				r := newListRig(t)
				cr := r.object(state)
				c.change(cr.Spec.IdentityProvider)
				obs, err := r.pass(t, cr)
				if c.listed {
					// The control: the Secret is read, and a Deactivated person's account is asked for.
					if r.secretReads != 1 || (state == userlifecyclev1alpha1.StateDeactivated && r.calls.Load() == 0) {
						t.Fatalf("Secret reads %d, calls %d", r.secretReads, r.calls.Load())
					}
					if cr.GetCondition(commonv1.TypeReady).Reason == userlifecyclev1alpha1.ReasonIdentityProviderNotListed {
						t.Fatal("a listed address is reported as not listed")
					}
					return
				}
				cr.Status.Conditions = nil // the next pass reads the object as it was before
				again, err2 := r.pass(t, cr)
				if err != nil || err2 != nil || !obs.ResourceExists || !obs.ResourceUpToDate || !again.ResourceUpToDate {
					t.Fatalf("want up to date and no error: %+v %v %+v %v", obs, err, again, err2)
				}
				if r.secretReads != 0 || r.calls.Load() != 0 {
					t.Fatalf("Secret reads %d, calls %d", r.secretReads, r.calls.Load())
				}
				ready := cr.GetCondition(commonv1.TypeReady)
				if ready.Status != metav1.ConditionFalse || ready.Reason != userlifecyclev1alpha1.ReasonIdentityProviderNotListed {
					t.Fatalf("Ready %+v", ready)
				}
				// The text a reader of the object's events sees names neither the Secret nor an address.
				for _, hidden := range []string{"idp-credentials", "example/", r.url} {
					if strings.Contains(ready.Message, hidden) {
						t.Fatalf("the message names %q: %q", hidden, ready.Message)
					}
				}
				if n := r.events.count(reasonProviderNotListed); n != 1 {
					t.Fatalf("%d events", n)
				}
			})
		}
	}
}

// A person who was done before the list was set must not read as done.
func TestDeactivatedObjectWithAnAddressNotListedDoesNotReadAsDone(t *testing.T) {
	r := newListRig(t)
	r.c.ul = &option.UserLifecycleOptions{}
	cr := r.object(userlifecyclev1alpha1.StateDeactivated)
	cr.Spec.IdentityProvider.BaseURL = "https://other.example.com"
	now := metav1.Now()
	zero, yes := 0, true
	cr.Status.Phase = userlifecyclev1alpha1.PhaseDeprovisioned
	cr.Status.DeprovisionedAt, cr.Status.AccessEndsBy = &now, &now
	cr.Status.RemainingGrants, cr.Status.RemainingClientGrants, cr.Status.SessionsRevoked = &zero, &zero, &yes
	cr.Status.SessionsRevocation = userlifecyclev1alpha1.SessionsRevocationRevoked
	for _, ct := range []commonv1.ConditionType{userlifecyclev1alpha1.TypeGrantsRemoved, userlifecyclev1alpha1.TypeProviderGroupsRemoved} {
		cr.SetConditions(commonv1.Condition{Type: ct, Status: metav1.ConditionTrue, Reason: userlifecyclev1alpha1.ReasonNothingLeft, LastTransitionTime: now})
	}

	if _, err := r.pass(t, cr); err != nil {
		t.Fatal(err)
	}
	for _, ct := range []commonv1.ConditionType{commonv1.TypeReady, userlifecyclev1alpha1.TypeGrantsRemoved, userlifecyclev1alpha1.TypeProviderGroupsRemoved} {
		c := cr.GetCondition(ct)
		if c.Status != metav1.ConditionFalse || c.Reason != userlifecyclev1alpha1.ReasonIdentityProviderNotListed || !strings.Contains(c.Message, "NOT being carried out") {
			t.Fatalf("%s %+v", ct, c)
		}
	}
	s := cr.Status
	if s.Phase != userlifecyclev1alpha1.PhaseDeprovisioning || s.DeprovisionedAt != nil || s.AccessEndsBy != nil || s.RemainingGrants != nil ||
		s.RemainingClientGrants != nil || *s.SessionsRevoked || s.SessionsRevocation != userlifecyclev1alpha1.SessionsRevocationPending {
		t.Fatalf("the status reads as done: %+v", s)
	}
	if err := r.kube.Get(context.Background(), clientKey("tenant-a", "grant"), &rbacv1.RoleBinding{}); err != nil {
		t.Fatalf("nothing is written: %v", err)
	}
}

func TestDeletedObjectWithAnAddressNotListedIsReleased(t *testing.T) {
	r := newListRig(t)
	cr := r.object(userlifecyclev1alpha1.StateDeactivated)
	cr.Spec.IdentityProvider.BaseURL = "https://other.example.com"
	now := metav1.Now()
	cr.DeletionTimestamp = &now
	obs, err := r.pass(t, cr)
	if err != nil || obs.ResourceExists || r.secretReads != 0 || r.events.count(reasonProviderNotListed) != 0 {
		t.Fatalf("%+v %v, Secret reads %d", obs, err, r.secretReads)
	}
}
