package groupmembership

import (
	"context"
	"errors"
	"testing"

	"github.com/krateo-platformops/audit"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	at "github.com/krateo-platformops/identity-lifecycle/internal/auditing/auditingtest"
)

// A join and a leave the API server refuses, and ones it fails to do, checked with the schema's own check and for what the audit library
// counts as not allowed.
func TestMembershipCellsPassTheAuditSchema(t *testing.T) {
	ctx := context.Background()
	for name, err := range map[string]error{
		"refused": kerrors.NewForbidden(schema.GroupResource{Resource: "objects"}, "o", errors.New("refused")),
		"failed":  kerrors.NewInternalError(errors.New("connection reset")),
	} {
		breakWrites := func(f *auditFixture) {
			f.e.kube = interceptor.NewClient(f.e.kube.(client.WithWatch), interceptor.Funcs{
				Create: func(context.Context, client.WithWatch, client.Object, ...client.CreateOption) error { return err },
				Delete: func(context.Context, client.WithWatch, client.Object, ...client.DeleteOption) error { return err },
			})
		}
		t.Run("join "+name, func(t *testing.T) {
			f := newAuditFixture(t, nil, nil)
			f.settle(t)
			breakWrites(f)
			_ = f.e.Create(ctx, f.cr)
			f.CheckRecorded(t, at.Cell(auditActionJoinGroup, audit.OutcomeFailure))
		})
		t.Run("leave "+name, func(t *testing.T) {
			f := newAuditFixture(t, nil, nil, memberKOG(newAuditFixture(t, nil, nil), true))
			f.settle(t)
			breakWrites(f)
			_ = f.e.Delete(ctx, f.cr)
			f.CheckRecorded(t, at.Cell(auditActionLeaveGroup, audit.OutcomeFailure))
		})
	}
}
