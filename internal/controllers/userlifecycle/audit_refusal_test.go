package userlifecycle

import (
	"context"
	"errors"
	"testing"

	"github.com/krateo-platformops/audit"
	at "github.com/krateo-platformops/identity-lifecycle/internal/auditing/auditingtest"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

func forbidden(name string) error {
	return apierrors.NewForbidden(schema.GroupResource{Group: rbacv1.GroupName, Resource: "rolebindings"}, name, errors.New("denied: "+name))
}

func failures(f *auditFixture, action string) int {
	return len(at.Pick(f.records(), action, "delete", audit.OutcomeFailure))
}

// An unchanged refusal is recorded once, not on every try: the same grants refused over three passes give one failure record each.
func TestARefusalThatDoesNotChangeIsRecordedOnce(t *testing.T) {
	f := newAuditFixture(t, nil, sent(), &interceptor.Funcs{
		Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			return forbidden(obj.GetName())
		},
	})
	f.e.back = &passCounter{}
	for i := 0; i < 3; i++ {
		if err := f.e.Update(context.Background(), stored(t, f.e.kube, deactivated())); err == nil {
			t.Fatal("Update succeeded, want the delete failure")
		}
	}
	// Two RoleBindings and a ClusterRoleBinding, each refused three times: one record each.
	if n := failures(f, auditActionRevokeBinding); n != 3 {
		t.Fatalf("%d failure records for 3 grants refused 3 times, want 3", n)
	}
}

// Without the memory of a pass counter every try is recorded, as before.
func TestWithoutTheMemoryEveryRefusalIsRecorded(t *testing.T) {
	f := newAuditFixture(t, nil, sent(), &interceptor.Funcs{
		Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			return forbidden(obj.GetName())
		},
	})
	for i := 0; i < 2; i++ {
		_ = f.e.Update(context.Background(), stored(t, f.e.kube, deactivated()))
	}
	if n := failures(f, auditActionRevokeBinding); n != 6 {
		t.Fatalf("%d failure records, want 6", n)
	}
}

// A refusal of another kind is recorded; the text of the error does not decide.
func TestARefusalOfAnotherKindIsRecordedAgain(t *testing.T) {
	cr := deactivated()
	f := newAuditFixture(t, nil, sent(), nil)
	f.e.back = &passCounter{}
	ctx := context.Background()
	ref := objectRef{group: rbacv1.GroupName, version: "v1", resource: "rolebindings", kind: "RoleBinding", namespace: "tenant-b", name: "grant-b", uid: "uid-grant-b"}
	f.e.emitDelete(ctx, cr, auditActionRevokeBinding, ref, forbidden("first text"))
	f.e.emitDelete(ctx, cr, auditActionRevokeBinding, ref, forbidden("a text that is different at every try"))
	if n := failures(f, auditActionRevokeBinding); n != 1 {
		t.Fatalf("%d records after the same refusal with another text, want 1", n)
	}
	f.e.emitDelete(ctx, cr, auditActionRevokeBinding, ref, apierrors.NewInternalError(errors.New("boom")))
	if n := failures(f, auditActionRevokeBinding); n != 2 {
		t.Fatalf("%d records after a refusal of another kind, want 2", n)
	}
}

// Two different objects refused at once give one record each; success, or the object gone and there again, records the next refusal.
func TestTwoObjectsOneRecordEachAndSuccessOrDisappearingClears(t *testing.T) {
	cr := deactivated()
	f := newAuditFixture(t, nil, sent(), nil)
	f.e.back = &passCounter{}
	ctx := context.Background()
	a := objectRef{group: rbacv1.GroupName, version: "v1", resource: "rolebindings", kind: "RoleBinding", namespace: "tenant-b", name: "a", uid: "uid-a"}
	b := objectRef{group: rbacv1.GroupName, version: "v1", resource: "rolebindings", kind: "RoleBinding", namespace: "tenant-b", name: "b", uid: "uid-b"}
	for i := 0; i < 3; i++ {
		f.e.emitDelete(ctx, cr, auditActionRevokeBinding, a, forbidden("a"))
		f.e.emitDelete(ctx, cr, auditActionRevokeBinding, b, forbidden("b"))
	}
	if n := failures(f, auditActionRevokeBinding); n != 2 {
		t.Fatalf("%d records for two objects refused three times each, want 2", n)
	}
	f.e.emitDelete(ctx, cr, auditActionRevokeBinding, a, nil) // it worked
	f.e.emitDelete(ctx, cr, auditActionRevokeBinding, a, forbidden("a"))
	if n := failures(f, auditActionRevokeBinding); n != 3 {
		t.Fatalf("%d records after a success and a new refusal of a, want 3", n)
	}
	f.e.forgetFailure(cr, auditActionRevokeBinding, objectKey(b)) // gone (NotFound) and there again
	f.e.emitDelete(ctx, cr, auditActionRevokeBinding, b, forbidden("b"))
	if n := failures(f, auditActionRevokeBinding); n != 4 {
		t.Fatalf("%d records after b was gone and there again, want 4", n)
	}
}

// Revoking a client works the same way, by the status the provider answered.
func TestARefusedClientRevocationIsRecordedOnce(t *testing.T) {
	cr := deactivated()
	f := newAuditFixture(t, nil, sent(), nil)
	f.e.back = &passCounter{}
	ctx := context.Background()
	refused := idp.Write{Method: "DELETE", Status: 403}
	for i := 0; i < 3; i++ {
		f.e.emitIdPOnce(ctx, cr, auditActionRevokeClient, "delete", "agent", refused, errors.New("forbidden"))
	}
	f.e.emitIdPOnce(ctx, cr, auditActionRevokeClient, "delete", "ide", refused, errors.New("forbidden"))
	if n := failures(f, auditActionRevokeClient); n != 2 {
		t.Fatalf("%d records for two clients, want 2", n)
	}
	f.e.emitIdPOnce(ctx, cr, auditActionRevokeClient, "delete", "agent", idp.Write{Method: "DELETE", Status: 502}, errors.New("bad gateway"))
	if n := failures(f, auditActionRevokeClient); n != 3 {
		t.Fatalf("%d records after another status, want 3", n)
	}
}
