package userlifecycle

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
	at "github.com/krateo-platformops/identity-lifecycle/internal/auditing/auditingtest"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/krateo-platformops/provider-runtime/pkg/reconciler"
	"github.com/krateo-platformops/provider-runtime/pkg/resource"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

// These tests drive the REAL provider-runtime Reconciler (v1.8.2, the version
// this module builds with) over the fake apiserver: the order of Observe,
// Update and Delete, the finalizer, and the status the runtime writes back
// between passes are the runtime's own.

type stubMgr struct {
	manager.Manager
	c client.Client
	s *runtime.Scheme
}

func (m stubMgr) GetClient() client.Client   { return m.c }
func (m stubMgr) GetScheme() *runtime.Scheme { return m.s }

// freshConnector hands the runtime a fresh external per reconcile, as
// Connect does in the controller.
type freshConnector struct{ e *external }

func (c freshConnector) Connect(context.Context, resource.Managed) (reconciler.ExternalClient, error) {
	e := *c.e
	e.previews = nil
	return &e, nil
}

type reconcileFixture struct {
	*auditFixture
	r   *reconciler.Reconciler
	key types.NamespacedName
}

func newReconcileFixture(t *testing.T, gw idp.Gateway, funcs *interceptor.Funcs, cr *userlifecyclev1alpha1.UserLifecycle) *reconcileFixture {
	t.Helper()
	f := newAuditFixture(t, nil, gw, funcs)
	cr.Generation = 1 // the apiserver's first generation; the fake keeps the uid set
	if err := f.e.kube.Create(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	r := reconciler.NewReconciler(stubMgr{c: f.e.kube, s: f.e.kube.Scheme()},
		resource.ManagedKind(userlifecyclev1alpha1.UserLifecycleGroupVersionKind),
		reconciler.WithExternalConnecter(freshConnector{f.e}))
	return &reconcileFixture{auditFixture: f, r: r, key: types.NamespacedName{Name: cr.Name}}
}

func (f *reconcileFixture) pass(t *testing.T) {
	t.Helper()
	_, _ = f.r.Reconcile(context.Background(), reconcile.Request{NamespacedName: f.key})
}

func (f *reconcileFixture) get(t *testing.T) (*userlifecyclev1alpha1.UserLifecycle, error) {
	t.Helper()
	cr := &userlifecyclev1alpha1.UserLifecycle{}
	err := f.e.kube.Get(context.Background(), f.key, cr)
	return cr, err
}

// UL-delete: deleting a UserLifecycle, whichever state it is in, ends: the
// finalizer comes off within a few passes, and nothing is written.
func TestReconcileDeletionEnds(t *testing.T) {
	for _, state := range []string{userlifecyclev1alpha1.StateActive, userlifecyclev1alpha1.StateDeactivated} {
		t.Run(state, func(t *testing.T) {
			cr := deactivated()
			cr.Spec.State = state
			f := newReconcileFixture(t, sent(), nil, cr)
			for i := 0; i < 3; i++ {
				f.pass(t)
			}
			got, err := f.get(t)
			if err != nil {
				t.Fatal(err)
			}
			if err := f.e.kube.Delete(context.Background(), got); err != nil {
				t.Fatal(err)
			}
			f.Rec.Reset()
			for i := 0; i < 5; i++ {
				f.pass(t)
			}
			if _, err := f.get(t); !apierrors.IsNotFound(err) {
				got, _ := f.get(t)
				t.Fatalf("UserLifecycle still present after 5 passes (err %v, finalizers %v)", err, got.Finalizers)
			}
			if n := len(f.records()); n != 0 {
				t.Fatalf("the deletion wrote %d records", n)
			}
		})
	}
}

// flakyLogout disables fine, and fails the first logout (the IdP answers 502).
type flakyLogout struct {
	idp.NopGateway
	disabled    bool
	logoutCalls int
}

func (f *flakyLogout) IsDisabled(context.Context, string) (bool, error) { return f.disabled, nil }
func (f *flakyLogout) Disable(context.Context, string) (idp.Write, error) {
	f.disabled = true
	return idp.Write{Method: "PUT", Status: 204}, nil
}

func (f *flakyLogout) AccountState(ctx context.Context, u string, _ bool) (idp.State, error) {
	return stateOf(f, ctx, u)
}
func (f *flakyLogout) Logout(context.Context, string) (idp.Write, error) {
	f.logoutCalls++
	if f.logoutCalls == 1 {
		return idp.Write{Method: "POST", Status: 502}, errors.New("bad gateway")
	}
	return idp.Write{Method: "POST", Status: 204}, nil
}

// IL1: the account disabled, then the logout failed. Sessions are still
// open, so the status must not say Revoked, and the logout must be retried on
// a later pass although the account is already disabled. Driven through the
// real Reconciler, so the status that carries the logout across passes is the
// one the runtime writes back.
func TestReconcileRetriesAFailedLogoutAndReportsRevokedOnlyAfter(t *testing.T) {
	gw := &flakyLogout{}
	f := newReconcileFixture(t, gw, nil, deactivated())

	f.pass(t) // disable OK, logout 502
	cr, _ := f.get(t)
	if gw.logoutCalls != 1 {
		t.Fatalf("logout calls after the first pass = %d, want 1", gw.logoutCalls)
	}
	f.pass(t) // observes: disabled, but sessions not revoked
	cr, _ = f.get(t)
	if cr.Status.SessionsRevocation == userlifecyclev1alpha1.SessionsRevocationRevoked || (cr.Status.SessionsRevoked != nil && *cr.Status.SessionsRevoked) ||
		cr.Status.Phase == userlifecyclev1alpha1.PhaseDeprovisioned {
		t.Fatalf("after a failed logout: revocation %q, sessionsRevoked %v, phase %q; sessions are still open",
			cr.Status.SessionsRevocation, cr.Status.SessionsRevoked != nil && *cr.Status.SessionsRevoked, cr.Status.Phase)
	}
	for i := 0; i < 3; i++ {
		f.pass(t)
	}
	cr, _ = f.get(t)
	if gw.logoutCalls != 2 {
		t.Fatalf("logout calls = %d, want 2 (retried once, then recorded done)", gw.logoutCalls)
	}
	if cr.Status.SessionsRevocation != userlifecyclev1alpha1.SessionsRevocationRevoked || cr.Status.SessionsLoggedOutAt == nil ||
		cr.Status.Phase != userlifecyclev1alpha1.PhaseDeprovisioned {
		t.Fatalf("after the retried logout: revocation %q, loggedOutAt set %v, phase %q",
			cr.Status.SessionsRevocation, cr.Status.SessionsLoggedOutAt != nil, cr.Status.Phase)
	}
	f.AssertRecords(t, at.Pick(f.records(), auditActionLogout, "post", audit.OutcomeFailure), 1, allBodies)
	f.AssertRecords(t, at.Pick(f.records(), auditActionLogout, "post", audit.OutcomeSuccess), 1, allBodies)
	f.AssertRecords(t, at.Pick(f.records(), auditActionDeactivateUser, "put", audit.OutcomeSuccess), 1, allBodies)
}

// An account someone disabled by hand still gets its sessions logged out.
func TestReconcileLogsOutAnAccountDisabledElsewhere(t *testing.T) {
	gw := &flakyLogout{disabled: true, logoutCalls: 1} // the next logout succeeds
	f := newReconcileFixture(t, gw, nil, deactivated())
	for i := 0; i < 3; i++ {
		f.pass(t)
	}
	if gw.logoutCalls != 2 {
		t.Fatalf("an account already disabled was not logged out (logout calls %d)", gw.logoutCalls-1)
	}
	cr, _ := f.get(t)
	if cr.Status.SessionsRevocation != userlifecyclev1alpha1.SessionsRevocationRevoked {
		t.Fatalf("revocation = %q", cr.Status.SessionsRevocation)
	}
}

// Re-activating clears the logout, so a later deactivation logs out anew.
func TestReactivationClearsTheLogout(t *testing.T) {
	f := newAuditFixture(t, nil, sent(), nil)
	cr := deactivated()
	cr.Spec.State = userlifecyclev1alpha1.StateActive
	now := metav1.Now()
	cr.Status.SessionsLoggedOutAt = &now
	if _, err := f.e.Observe(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	if cr.Status.SessionsLoggedOutAt != nil {
		t.Fatal("an active user keeps a recorded logout")
	}
}

// IL6: one Namespace read per namespace per reconcile.
func TestPreviewIsReadOncePerNamespacePerReconcile(t *testing.T) {
	var nsGets atomic.Int32
	f := newAuditFixture(t, nil, sent(), &interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if _, ok := obj.(*corev1.Namespace); ok {
				nsGets.Add(1)
			}
			return c.Get(ctx, key, obj, opts...)
		},
	})
	cr := deactivated()
	cr.Spec.TargetNamespaces = []string{at.SandboxNamespace}
	// two bindings in the sandbox, so one namespace serves several records
	if err := f.e.kube.Create(context.Background(), &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "grant-sandbox-2", Namespace: at.SandboxNamespace},
		Subjects:   []rbacv1.Subject{{Kind: rbacv1.UserKind, Name: at.Affected}},
		RoleRef:    rbacv1.RoleRef{Kind: "ClusterRole", Name: "viewer"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := f.e.Update(context.Background(), stored(t, f.e.kube, cr)); err != nil {
		t.Fatal(err)
	}
	inSandbox := 0
	for _, r := range f.records() {
		if at.Attrs(r)[audit.KeyNamespace] == at.SandboxNamespace {
			inSandbox++
		}
	}
	if inSandbox < 2 {
		t.Fatalf("%d records in the sandbox, want several", inSandbox)
	}
	if n := nsGets.Load(); n != 1 {
		t.Fatalf("%d Namespace reads in one reconcile, want 1 (the sandbox; cluster-scoped targets read none)", n)
	}
}

// IL8: a write that never reached the IdP carries no http.request.method.
func TestMethodOnlyOnIdPWritesThatWereSent(t *testing.T) {
	gw := sent()
	gw.disable, gw.disableErr = idp.Write{}, errors.New(upstreamText()) // e.g. no token
	f := newAuditFixture(t, nil, gw, nil)
	_ = f.e.Update(context.Background(), stored(t, f.e.kube, deactivated()))
	recs := at.Pick(f.records(), auditActionDeactivateUser, "put", audit.OutcomeFailure)
	f.AssertRecords(t, recs, 1, allBodies)
	if _, ok := at.Attrs(recs[0])[audit.KeyHTTPMethod]; ok {
		t.Fatal("a write that never reached the IdP carries http.request.method")
	}
}

// logoutGateway: the account is disabled; Logout answers what the arm sets.
type logoutGateway struct {
	idp.NopGateway
	w   idp.Write
	err error
}

func (g *logoutGateway) IsDisabled(context.Context, string) (bool, error)   { return true, nil }
func (g *logoutGateway) Disable(context.Context, string) (idp.Write, error) { return idp.Write{}, nil }
func (g *logoutGateway) Logout(context.Context, string) (idp.Write, error)  { return g.w, g.err }

// IL1, strict: the logout counts as done without a request only on a
// definitive "no such account" (the lookup succeeded and found nobody, which
// the gateway reports as nothing sent and no error). A lookup that failed
// (an error, a timeout, a non-2xx) keeps it pending, is recorded as the
// failure it is, and is retried.
func TestReconcileLogoutDoneWithoutRequestOnlyOnNoAccount(t *testing.T) {
	t.Run("lookup error keeps it pending", func(t *testing.T) {
		gw := &logoutGateway{err: errors.New("keycloak: lookup user: unexpected status 500 " + at.Token)}
		f := newReconcileFixture(t, gw, nil, deactivated())
		for i := 0; i < 3; i++ {
			f.pass(t)
		}
		cr, _ := f.get(t)
		if cr.Status.SessionsLoggedOutAt != nil || cr.Status.SessionsRevocation == userlifecyclev1alpha1.SessionsRevocationRevoked {
			t.Fatalf("a failed lookup counted the logout done (loggedOutAt set %v, revocation %q)", cr.Status.SessionsLoggedOutAt != nil, cr.Status.SessionsRevocation)
		}
		recs := at.Pick(f.records(), auditActionLogout, "post", audit.OutcomeFailure)
		if len(recs) == 0 {
			t.Fatal("the failed logout was not recorded")
		}
		f.AssertRecords(t, recs[:1], 1, allBodies)
		if a := at.Attrs(recs[0]); a[audit.KeyHTTPMethod] != "" || a[audit.KeyHTTPStatusCode] != "" {
			t.Error("a logout that never reached the wire carries a method or a status code")
		}
		if n := f.ExcludedCount(t, auditActionLogout, auditing.ReasonAlreadyApplied); n != 0 {
			t.Fatalf("excluded{session.logout,already_applied} = %d for a failed lookup", n)
		}
	})
	t.Run("no such account: done, not recorded, counted", func(t *testing.T) {
		gw := &logoutGateway{} // nothing sent, no error: the lookup found nobody
		f := newReconcileFixture(t, gw, nil, deactivated())
		for i := 0; i < 3; i++ {
			f.pass(t)
		}
		cr, _ := f.get(t)
		if cr.Status.SessionsLoggedOutAt == nil || cr.Status.SessionsRevocation != userlifecyclev1alpha1.SessionsRevocationRevoked {
			t.Fatalf("no account: loggedOutAt set %v, revocation %q; want done", cr.Status.SessionsLoggedOutAt != nil, cr.Status.SessionsRevocation)
		}
		for _, r := range f.records() {
			if at.Attrs(r)[audit.KeyAction] == auditActionLogout {
				t.Fatal("a logout with no account to log out was recorded")
			}
		}
		if n := f.ExcludedCount(t, auditActionLogout, auditing.ReasonAlreadyApplied); n != 1 {
			t.Fatalf("excluded{session.logout,already_applied} = %d, want 1", n)
		}
	})
}

func (g *logoutGateway) AccountState(ctx context.Context, u string, _ bool) (idp.State, error) {
	return stateOf(g, ctx, u)
}

// stored makes the object exist in the fake apiserver, with the resourceVersion it has there, as it is for an object that was read: what
// Update records about the disabling is written to the stored object.
func stored(t *testing.T, k client.Client, cr *userlifecyclev1alpha1.UserLifecycle) *userlifecyclev1alpha1.UserLifecycle {
	t.Helper()
	if err := k.Get(context.Background(), client.ObjectKeyFromObject(cr), &userlifecyclev1alpha1.UserLifecycle{}); err != nil {
		if !apierrors.IsNotFound(err) {
			t.Fatal(err)
		}
		cp := cr.DeepCopy()
		cp.ResourceVersion = ""
		if err := k.Create(context.Background(), cp); err != nil {
			t.Fatal(err)
		}
	}
	cur := &userlifecyclev1alpha1.UserLifecycle{}
	if err := k.Get(context.Background(), client.ObjectKeyFromObject(cr), cur); err != nil {
		t.Fatal(err)
	}
	cr.SetResourceVersion(cur.GetResourceVersion())
	return cr
}

// withUL adds the UserLifecycle to a scheme, so that the fake apiserver can store the object an Update records the disabling on.
func withUL(s *runtime.Scheme) *runtime.Scheme {
	if err := userlifecyclev1alpha1.SchemeBuilder.AddToScheme(s); err != nil {
		panic(err)
	}
	return s
}
