package userlifecycle

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/krateo-platformops/audit"
	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	accountinvitationv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accountinvitation/v1alpha1"
	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
	at "github.com/krateo-platformops/identity-lifecycle/internal/auditing/auditingtest"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"
	prtest "github.com/krateo-platformops/provider-runtime/pkg/test"
	otellog "go.opentelemetry.io/otel/log"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	dynfake "k8s.io/client-go/dynamic/fake"
	k8stesting "k8s.io/client-go/testing"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

// The write sites of the UserLifecycle controller, tested through the real
// OTel Logs SDK against audit schema v1 (writer class controller), AUDIT-4
// (krateo-platformops/installer#410, identity-lifecycle#24). The user being
// de-provisioned is the Affected sentinel; every error the IdP or the
// apiserver answers carries the Identity and Token sentinels.

const testIdPURL = "https://sso.example.test:8443/auth"

func upstreamText() string { return "refused for " + at.Identity + " bearing " + at.Token }

var allBodies = map[string]bool{}

func init() {
	for _, b := range bodies {
		allBodies[b[0]], allBodies[b[1]] = true, true
	}
}

// scriptGateway answers what the arm scripts.
type scriptGateway struct {
	idp.NopGateway
	disabled              bool
	disable, logout       idp.Write
	disableErr, logoutErr error
}

func (g *scriptGateway) IsDisabled(context.Context, string) (bool, error) { return g.disabled, nil }
func (g *scriptGateway) Disable(context.Context, string) (idp.Write, error) {
	return g.disable, g.disableErr
}

func (g *scriptGateway) AccountState(ctx context.Context, u string, _ bool) (idp.State, error) {
	return stateOf(g, ctx, u)
}
func (g *scriptGateway) Logout(context.Context, string) (idp.Write, error) {
	return g.logout, g.logoutErr
}

// stateOf is what a fake's IsDisabled says, and no session.
func stateOf(g interface {
	IsDisabled(context.Context, string) (bool, error)
}, ctx context.Context, u string) (idp.State, error) {
	d, err := g.IsDisabled(ctx, u)
	return idp.State{Disabled: d}, err
}

// sent is a gateway whose disable and logout both reach the IdP and succeed.
func sent() *scriptGateway {
	return &scriptGateway{
		disable: idp.Write{Method: http.MethodPut, Status: http.StatusNoContent},
		logout:  idp.Write{Method: http.MethodPost, Status: http.StatusNoContent},
	}
}

var auditIdentityGVR = schema.GroupVersionResource{Group: "keystone.ogen.krateo.io", Version: "v1alpha1", Resource: "identitymappings"}

type auditFixture struct {
	*at.Harness
	e   *external
	dyn *dynfake.FakeDynamicClient
}

// newAuditFixture seeds the affected user's grants: a RoleBinding in the
// preview sandbox, one in a plain namespace, a ClusterRoleBinding and a
// downstream identity CR in the sandbox, each labelled with the user.
func newAuditFixture(t *testing.T, logger otellog.Logger, gw idp.Gateway, funcs *interceptor.Funcs) *auditFixture {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{rbacv1.AddToScheme, corev1.AddToScheme, userlifecyclev1alpha1.SchemeBuilder.AddToScheme,
		accessrequestv1alpha1.SchemeBuilder.AddToScheme, accountinvitationv1alpha1.SchemeBuilder.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	label := map[string]string{userlifecyclev1alpha1.UserLabel: at.Affected}
	rb := func(ns, name string) *rbacv1.RoleBinding {
		return &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns, Labels: label, UID: types.UID("uid-" + name)},
			Subjects:   []rbacv1.Subject{{Kind: rbacv1.UserKind, Name: at.Affected}},
			RoleRef:    rbacv1.RoleRef{Kind: "ClusterRole", Name: "viewer"},
		}
	}
	b := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(&userlifecyclev1alpha1.UserLifecycle{}).WithObjects(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: at.SandboxNamespace,
			Labels: map[string]string{auditing.PreviewLabel: auditing.PreviewLabelValue}}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant-b"}},
		rb(at.SandboxNamespace, "grant-sandbox"),
		rb("tenant-b", "grant-b"),
		&rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "cluster-grant", Labels: label},
			Subjects:   []rbacv1.Subject{{Kind: rbacv1.UserKind, Name: at.Affected}},
			RoleRef:    rbacv1.RoleRef{Kind: "ClusterRole", Name: "org-admin"},
		},
	)
	if funcs != nil {
		b = b.WithInterceptorFuncs(*funcs)
	}
	kube := prtest.TypedStatusWrites(b.Build())

	identity := &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": auditIdentityGVR.Group + "/" + auditIdentityGVR.Version,
		"kind":       "IdentityMapping",
		"metadata": map[string]interface{}{
			"name": "native-identity", "namespace": at.SandboxNamespace, "uid": "uid-identity",
			"labels": map[string]interface{}{userlifecyclev1alpha1.UserLabel: at.Affected},
		},
	}}
	dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
		map[schema.GroupVersionResource]string{auditIdentityGVR: "IdentityMappingList", gmGVR: "GroupMembershipList"}, identity)

	h := at.New(t, logger)
	return &auditFixture{Harness: h, dyn: dyn, e: &external{
		kube: kube, dyn: dyn, gw: gw, idpAddress: testIdPURL, apiReader: kube,
		log: logging.NewNopLogger(), rec: plumbingevent.NewNopRecorder(),
		audit: h.Emitter, excluded: h.Excluded, tracer: h.Tracer,
	}}
}

func deactivated() *userlifecyclev1alpha1.UserLifecycle {
	return &userlifecyclev1alpha1.UserLifecycle{
		ObjectMeta: metav1.ObjectMeta{Name: "offboarding-1", UID: "uid-lifecycle", Generation: 3},
		Spec: userlifecyclev1alpha1.UserLifecycleSpec{
			Username:          at.Affected,
			State:             userlifecyclev1alpha1.StateDeactivated,
			IdentityProvider:  &userlifecyclev1alpha1.IdentityProviderHook{Type: "keycloak", BaseURL: testIdPURL},
			IdentityResources: []userlifecyclev1alpha1.IdentityResourceRef{{Group: auditIdentityGVR.Group, Version: auditIdentityGVR.Version, Resource: auditIdentityGVR.Resource}},
		},
	}
}

func (f *auditFixture) records() []sdklog.Record { return f.Rec.Records() }

// --- deactivate.user / session.logout: writes to the IdP --------------------

func TestAuditIdPWritesSuccess(t *testing.T) {
	f := newAuditFixture(t, nil, sent(), nil)
	if err := f.e.Update(context.Background(), stored(t, f.e.kube, deactivated())); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ action, verb, method string }{
		{auditActionDeactivateUser, "put", "PUT"},
		{auditActionLogout, "post", "POST"},
	} {
		recs := at.Pick(f.records(), c.action, c.verb, audit.OutcomeSuccess)
		f.AssertRecords(t, recs, 1, allBodies)
		a := at.Attrs(recs[0])
		if a[audit.KeyServerAddress] != "sso.example.test:8443" || a[audit.KeyHTTPMethod] != c.method || a[audit.KeyHTTPStatusCode] != "204" {
			t.Errorf("%s: server.address %q method %q status %q", c.action, a[audit.KeyServerAddress], a[audit.KeyHTTPMethod], a[audit.KeyHTTPStatusCode])
		}
		// An external write: cause_ref is the UserLifecycle at its generation,
		// and no Kubernetes object was written (no object_ref, no preview).
		if a[audit.KeyCauseResource] != "userlifecycles" || a[audit.KeyCauseUID] != "uid-lifecycle" || a[audit.KeyCauseGeneration] != "3" {
			t.Errorf("%s: cause_ref %q uid %q generation %q", c.action, a[audit.KeyCauseResource], a[audit.KeyCauseUID], a[audit.KeyCauseGeneration])
		}
		for _, k := range []string{audit.KeyObjectResource, audit.KeyObjectName, audit.KeyNamespace, audit.KeyPreview} {
			if _, ok := a[k]; ok {
				t.Errorf("%s: an IdP write carries %s", c.action, k)
			}
		}
	}
}

func TestAuditDeactivateFailure(t *testing.T) {
	for name, w := range map[string]idp.Write{
		"answered":        {Method: http.MethodPut, Status: http.StatusConflict},
		"before the wire": {},
		"transport error": {Method: http.MethodPut},
	} {
		t.Run(name, func(t *testing.T) {
			gw := sent()
			gw.disable, gw.disableErr = w, errors.New(upstreamText())
			f := newAuditFixture(t, nil, gw, nil)
			if err := f.e.Update(context.Background(), stored(t, f.e.kube, deactivated())); err == nil {
				t.Fatal("Update succeeded, want the IdP failure")
			}
			recs := at.Pick(f.records(), auditActionDeactivateUser, "put", audit.OutcomeFailure)
			f.AssertRecords(t, recs, 1, allBodies)
			if got, want := at.Attrs(recs[0])[audit.KeyHTTPStatusCode], map[bool]string{true: "409", false: ""}[w.Status != 0]; got != want {
				t.Errorf("status = %q, want %q", got, want)
			}
			if n := len(f.records()); n != 1 {
				t.Errorf("%d records, want only the failure (the pass stops there)", n)
			}
		})
	}
}

func TestAuditLogoutFailure(t *testing.T) {
	gw := sent()
	gw.logout, gw.logoutErr = idp.Write{Method: http.MethodPost, Status: http.StatusBadGateway}, errors.New(upstreamText())
	f := newAuditFixture(t, nil, gw, nil)
	if err := f.e.Update(context.Background(), stored(t, f.e.kube, deactivated())); err == nil {
		t.Fatal("Update succeeded, want the logout failure")
	}
	f.AssertRecords(t, at.Pick(f.records(), auditActionLogout, "post", audit.OutcomeFailure), 1, allBodies)
}

// An account the IdP already reports disabled: Disable sends nothing, so
// nothing is recorded, and the exclusion is counted.
func TestAuditDeactivateAlreadyAppliedCounts(t *testing.T) {
	gw := sent()
	gw.disable, gw.logout = idp.Write{}, idp.Write{}
	f := newAuditFixture(t, nil, gw, nil)
	if err := f.e.Update(context.Background(), stored(t, f.e.kube, deactivated())); err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{auditActionDeactivateUser, auditActionLogout} {
		for _, r := range f.records() {
			if at.Attrs(r)[audit.KeyAction] == action {
				t.Fatalf("%s recorded with nothing sent", action)
			}
		}
		if n := f.ExcludedCount(t, action, auditing.ReasonAlreadyApplied); n != 1 {
			t.Fatalf("excluded{%s,already_applied} = %d, want 1", action, n)
		}
	}
}

// --- revoke.binding / revoke.identity: deletes on the apiserver -------------

func TestAuditRevokeSuccess(t *testing.T) {
	f := newAuditFixture(t, nil, sent(), nil)
	if err := f.e.Update(context.Background(), stored(t, f.e.kube, deactivated())); err != nil {
		t.Fatal(err)
	}
	bindings := at.Pick(f.records(), auditActionRevokeBinding, "delete", audit.OutcomeSuccess)
	f.AssertRecords(t, bindings, 3, allBodies)
	preview := map[string]string{}
	for _, r := range bindings {
		a := at.Attrs(r)
		preview[a[audit.KeyObjectName]] = a[audit.KeyPreview]
		// The role a binding granted and who it was granted to are on the record (audit v0.33.0), read from the binding before the delete.
		if a[audit.KeyAccessRoleKind] == "" || a[audit.KeyAccessRoleName] == "" || a[audit.KeyAccessBasis] != "cached" {
			t.Errorf("binding %s: role kind %q name %q basis %q", a[audit.KeyObjectName], a[audit.KeyAccessRoleKind], a[audit.KeyAccessRoleName], a[audit.KeyAccessBasis])
		}
		if _, ok := a[audit.KeyAccessRecipients]; !ok {
			t.Errorf("binding %s: no recipients", a[audit.KeyObjectName])
		}
		if _, ok := a[audit.KeyIncomplete]; ok {
			t.Errorf("binding %s: gap marked %q", a[audit.KeyObjectName], a[audit.KeyIncomplete])
		}
	}
	if preview["grant-sandbox"] != "true" || preview["grant-b"] != "false" || preview["cluster-grant"] != "false" {
		t.Errorf("preview by binding = %v, want sandbox true, the others false", preview)
	}
	ids := at.Pick(f.records(), auditActionRevokeIdentity, "delete", audit.OutcomeSuccess)
	f.AssertRecords(t, ids, 1, allBodies)
	if a := at.Attrs(ids[0]); a[audit.KeyObjectAPIGroup] != auditIdentityGVR.Group || a[audit.KeyObjectKind] != "IdentityMapping" || a[audit.KeyObjectUID] != "uid-identity" || a[audit.KeyPreview] != "true" {
		t.Errorf("identity record: group %q kind %q uid %q preview %q", a[audit.KeyObjectAPIGroup], a[audit.KeyObjectKind], a[audit.KeyObjectUID], a[audit.KeyPreview])
	}
	// deprovision.user is retired: each delete is its own record.
	for _, r := range f.records() {
		if at.Attrs(r)[audit.KeyAction] == "deprovision.user" {
			t.Fatal("a deprovision.user summary record is still written")
		}
	}
}

func TestAuditRevokeBindingFailure(t *testing.T) {
	f := newAuditFixture(t, nil, sent(), &interceptor.Funcs{
		Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			return apierrors.NewForbidden(schema.GroupResource{Group: rbacv1.GroupName, Resource: "rolebindings"}, obj.GetName(), errors.New(upstreamText()))
		},
	})
	if err := f.e.Update(context.Background(), stored(t, f.e.kube, deactivated())); err == nil {
		t.Fatal("Update succeeded, want the delete failure")
	}
	recs := at.Pick(f.records(), auditActionRevokeBinding, "delete", audit.OutcomeFailure)
	// Every grant is tried: one failure record each (two RoleBindings and a ClusterRoleBinding).
	f.AssertRecords(t, recs, 3, allBodies)
	for _, r := range recs {
		if s := at.Attrs(r)[audit.KeyHTTPStatusCode]; s != "403" {
			t.Errorf("status = %q, want the apiserver's 403", s)
		}
	}
}

// Every revoke.binding record carries the role the binding granted (kind and name), whether the delete worked or was refused: a refused
// delete is the record that most needs to say what was left in place. The schema check does not demand these keys.
func TestEveryRevokeBindingRecordCarriesTheRoleKindAndName(t *testing.T) {
	refuse := &interceptor.Funcs{
		Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			return apierrors.NewForbidden(schema.GroupResource{Group: rbacv1.GroupName, Resource: "rolebindings"}, obj.GetName(), errors.New(upstreamText()))
		},
	}
	for name, c := range map[string]struct {
		funcs   *interceptor.Funcs
		outcome string
	}{"deleted": {nil, audit.OutcomeSuccess}, "refused": {refuse, audit.OutcomeFailure}} {
		t.Run(name, func(t *testing.T) {
			f := newAuditFixture(t, nil, sent(), c.funcs)
			_ = f.e.Update(context.Background(), stored(t, f.e.kube, deactivated()))
			recs := at.Pick(f.records(), auditActionRevokeBinding, "delete", c.outcome)
			if len(recs) != 3 {
				t.Fatalf("%d revoke.binding records with the outcome %s, want 3", len(recs), c.outcome)
			}
			for _, r := range recs {
				a := at.Attrs(r)
				if a[audit.KeyAccessRoleKind] == "" {
					t.Errorf("binding %s (%s): no role_kind", a[audit.KeyObjectName], c.outcome)
				}
				if a[audit.KeyAccessRoleName] == "" {
					t.Errorf("binding %s (%s): no role_name", a[audit.KeyObjectName], c.outcome)
				}
			}
		})
	}
}

func TestAuditRevokeIdentityFailure(t *testing.T) {
	f := newAuditFixture(t, nil, sent(), nil)
	f.dyn.PrependReactor("delete", auditIdentityGVR.Resource, func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewInternalError(errors.New(upstreamText()))
	})
	if err := f.e.Update(context.Background(), stored(t, f.e.kube, deactivated())); err == nil {
		t.Fatal("Update succeeded, want the identity delete failure")
	}
	recs := at.Pick(f.records(), auditActionRevokeIdentity, "delete", audit.OutcomeFailure)
	f.AssertRecords(t, recs, 1, allBodies)
	if s := at.Attrs(recs[0])[audit.KeyHTTPStatusCode]; s != "500" {
		t.Errorf("status = %q, want 500", s)
	}
}

// A grant already gone when the delete reaches the apiserver changed nothing:
// counted, not recorded.
func TestAuditRevokeAlreadyGoneCounts(t *testing.T) {
	f := newAuditFixture(t, nil, sent(), &interceptor.Funcs{
		Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			return apierrors.NewNotFound(schema.GroupResource{Group: rbacv1.GroupName, Resource: "rolebindings"}, obj.GetName())
		},
	})
	if err := f.e.Update(context.Background(), stored(t, f.e.kube, deactivated())); err != nil {
		t.Fatal(err)
	}
	if n := len(at.Pick(f.records(), auditActionRevokeBinding, "delete", audit.OutcomeSuccess)); n != 0 {
		t.Fatalf("%d revoke.binding records for grants already gone", n)
	}
	if n := f.ExcludedCount(t, auditActionRevokeBinding, auditing.ReasonAlreadyApplied); n != 3 {
		t.Fatalf("excluded{revoke.binding,already_applied} = %d, want 3", n)
	}
}

// --- the AUDIT-7 predicate: an unchanged reconcile --------------------------

func TestAuditUnchangedReconcileWritesNothingAndCounts(t *testing.T) {
	f := newAuditFixture(t, nil, sent(), nil)
	cr := deactivated()
	cr.Spec.State = userlifecyclev1alpha1.StateActive
	obs, err := f.e.Observe(context.Background(), cr)
	if err != nil || !obs.ResourceUpToDate {
		t.Fatalf("observe: %+v, %v", obs, err)
	}
	if n := len(f.records()); n != 0 {
		t.Fatalf("an unchanged reconcile wrote %d records", n)
	}
	if n := f.ExcludedCount(t, auditing.ActionReconcile, auditing.ReasonUnchanged); n != 1 {
		t.Fatalf("excluded{reconcile,unchanged} = %d, want 1", n)
	}
}

// Removing the UserLifecycle writes nothing downstream, so it records nothing
// (lifecycle.remove is retired).
func TestAuditRemoveRecordsNothing(t *testing.T) {
	f := newAuditFixture(t, nil, sent(), nil)
	if err := f.e.Delete(context.Background(), deactivated()); err != nil {
		t.Fatal(err)
	}
	if n := len(f.records()); n != 0 {
		t.Fatalf("Delete wrote %d records", n)
	}
}

// --- auditschema: every shape over the wire ---------------------------------

func TestRecordsPassAuditschema(t *testing.T) {
	col, logger := at.NewCollector(t)
	ctx := context.Background()
	failDelete := &interceptor.Funcs{Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
		return apierrors.NewForbidden(schema.GroupResource{Resource: "rolebindings"}, obj.GetName(), errors.New(upstreamText()))
	}}
	failDisable := sent()
	failDisable.disable, failDisable.disableErr = idp.Write{Method: http.MethodPut, Status: http.StatusConflict}, errors.New(upstreamText())
	failLogout := sent()
	failLogout.logout, failLogout.logoutErr = idp.Write{Method: http.MethodPost}, errors.New(upstreamText())
	scenarios := []struct {
		name  string
		gw    idp.Gateway
		funcs *interceptor.Funcs
		want  int
	}{
		{"full de-provisioning", sent(), nil, 2 + 3 + 1},
		{"disable refused", failDisable, nil, 1},
		{"logout transport error", failLogout, nil, 2},
		{"binding delete refused", sent(), failDelete, 2 + 3 + 1}, // the three refused, and the identity resource behind them is tried too
	}
	want := 0
	for _, s := range scenarios {
		before := col.Count()
		f := newAuditFixture(t, logger, s.gw, s.funcs)
		_ = f.e.Update(ctx, stored(t, f.e.kube, deactivated()))
		if got := col.Count() - before; got != s.want {
			t.Fatalf("%s: %d record(s) reached the collector, want %d", s.name, got, s.want)
		}
		f.AssertAllAllowed(t)
		want += s.want
	}
	col.CheckAuditschema(t, want)
}
