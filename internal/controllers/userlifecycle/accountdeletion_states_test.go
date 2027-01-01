package userlifecycle

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	accountinvitationv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accountinvitation/v1alpha1"
	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	at "github.com/krateo-platformops/identity-lifecycle/internal/auditing/auditingtest"
)

// The states of the deletion that are stored, one after the other: those a pass stores while it works, and the one it ends with.

const (
	deletingNow  = userlifecyclev1alpha1.AccountDeletionDeleting + "/"
	requestEnds  = userlifecyclev1alpha1.AccountDeletionBlocked + "/" + userlifecyclev1alpha1.ReasonDeletionRequestEnding
	notConfirmed = userlifecyclev1alpha1.AccountDeletionBlocked + "/" + userlifecyclev1alpha1.ReasonDeletionAuditUnconfirmed
)

// stateFx is delFx past the date of the deletion. refuse is an error for the store of a state, nil to take it.
type stateFx struct {
	*delFx
	states []string
	refuse func(body string) error
}

func newStateFx(t *testing.T, objs ...client.Object) *stateFx {
	t.Helper()
	f := &stateFx{delFx: newDelFx(t, delPeriod)}
	f.e.requests = "ns1"
	for _, o := range objs {
		if err := f.e.kube.Create(context.Background(), o); err != nil {
			t.Fatal(err)
		}
	}
	f.ended(t)
	f.passes(t, 2)
	f.clk.Advance(delPeriod + 2*time.Hour)
	f.e.kube = interceptor.NewClient(f.e.kube.(client.WithWatch), interceptor.Funcs{
		SubResourcePatch: func(ctx context.Context, c client.Client, sub string, o client.Object, p client.Patch, opts ...client.SubResourcePatchOption) error {
			if _, ok := o.(*userlifecyclev1alpha1.UserLifecycle); !ok {
				return c.SubResource(sub).Patch(ctx, o, p, opts...)
			}
			body, err := p.Data(o)
			if err != nil {
				return err
			}
			if f.refuse != nil {
				if err := f.refuse(string(body)); err != nil {
					return err
				}
			}
			if err := c.SubResource(sub).Patch(ctx, o, p, opts...); err != nil {
				return err
			}
			f.note(t)
			return nil
		},
	})
	return f
}

func (f *stateFx) note(t *testing.T) {
	t.Helper()
	if d := f.del(t); d != nil {
		f.states = append(f.states, d.State+"/"+d.Reason)
	}
}

// stored makes one pass and returns what it stored.
func (f *stateFx) stored(t *testing.T) string {
	t.Helper()
	f.states = nil
	f.pass(t)
	f.note(t)
	return strings.Join(f.states, " ")
}

// first is stored for the pass that announces the deletion.
func (f *stateFx) first(t *testing.T) string {
	t.Helper()
	for range 3 {
		got := f.stored(t)
		if d := f.del(t); d != nil && d.IntentRecordedAt != nil {
			return got
		}
	}
	t.Fatalf("the deletion is not announced: %+v", f.del(t))
	return ""
}

func (f *stateFx) want(t *testing.T, got, want string) {
	t.Helper()
	if got != want {
		t.Fatalf("stored %q, want %q", got, want)
	}
}

func unusedInvitation() *accountinvitationv1alpha1.AccountInvitation {
	inv := &accountinvitationv1alpha1.AccountInvitation{ObjectMeta: metav1.ObjectMeta{Name: "mine", Namespace: "ns1", UID: "u-mine"}}
	inv.Spec.Username, inv.Status.Phase, inv.Status.KeycloakUserID = at.Affected, accountinvitationv1alpha1.PhaseMailSent, accountID
	return inv
}

// While the request is waited for, every pass stores that and nothing else. Deleting is stored when the request is gone, right before the call.
func TestAccountDeletionStoresOneStateWhileItWaits(t *testing.T) {
	r := unusedRequest()
	f := newStateFx(t, r)
	f.want(t, f.first(t), requestEnds+" "+requestEnds) // with the intent, and at the end of the pass
	f.want(t, f.stored(t), requestEnds)
	f.want(t, f.stored(t), requestEnds)
	f.wantNoDelete(t, "the request is there")
	ctx := context.Background()
	if err := f.e.kube.Get(ctx, client.ObjectKeyFromObject(r), r); err != nil {
		t.Fatal(err)
	}
	r.Finalizers = nil
	if err := f.e.kube.Update(ctx, r); err != nil {
		t.Fatal(err)
	}
	if err := f.e.kube.Delete(ctx, r); err != nil {
		t.Fatal(err)
	}
	f.gw.during = func() {
		if d := f.del(t); d.State != userlifecyclev1alpha1.AccountDeletionDeleting || d.Reason != "" || strings.Contains(d.Message, "AccessRequest") {
			t.Errorf("status during the call %+v", d)
		}
	}
	f.want(t, f.stored(t), deletingNow+" "+userlifecyclev1alpha1.AccountDeletionDeleted+"/")
	if len(f.gw.deleted) != 1 {
		t.Fatalf("deleted %v", f.gw.deleted)
	}
}

// The record of the invitation is not taken: no pass says Deleting.
func TestAccountDeletionDoesNotSayDeletingBeforeTheInvitationIsGone(t *testing.T) {
	f := newStateFx(t, unusedInvitation())
	f.sink.during = func() { f.sink.ok = f.sink.events[len(f.sink.events)-1].Action != auditActionRemoveInvitation }
	waiting := userlifecyclev1alpha1.AccountDeletionWaiting + "/"
	f.want(t, f.first(t), waiting+" "+waiting+" "+notConfirmed)
	f.want(t, f.stored(t), notConfirmed+" "+notConfirmed)
	f.want(t, f.stored(t), notConfirmed+" "+notConfirmed)
	f.wantNoDelete(t, "the invitation is there")
}

// The account is gone already: nothing is sent, and Deleting is not said.
func TestAccountDeletionDoesNotSayDeletingWithoutACall(t *testing.T) {
	f := newStateFx(t)
	f.gw.accountGone = true
	if got := f.first(t); strings.Contains(got, deletingNow) || !strings.HasSuffix(got, userlifecyclev1alpha1.AccountDeletionDeleted+"/") {
		t.Fatalf("stored %q", got)
	}
	f.wantNoDelete(t, "it is gone")
}

// Deleting could not be stored: nothing is sent, and the end of the pass does not store it either.
func TestAccountDeletionWithoutTheStoredStateSendsNothing(t *testing.T) {
	f := newStateFx(t)
	f.refuse = func(body string) error {
		if strings.Contains(body, `"state":"Deleting"`) {
			return errors.New("not stored")
		}
		return nil
	}
	for range 2 {
		if got := f.stored(t); strings.Contains(got, deletingNow) || got == "" {
			t.Fatalf("stored %q", got)
		}
	}
	f.wantNoDelete(t, "the state is not stored")
	f.refuse = nil
	f.passes(t, 2)
	if len(f.gw.deleted) != 1 || len(f.sink.events) != 1 || f.sink.events[0].RecordPhase != audit.RecordPhaseIntent {
		t.Fatalf("deleted %v, %d intents", f.gw.deleted, len(f.sink.events))
	}
}

// A pause that comes in the pass, after the object was read: neither the invitation nor the account goes.
func TestAccountDeletionPausedInThePassKeepsTheInvitation(t *testing.T) {
	inv := unusedInvitation()
	f := newStateFx(t, inv)
	f.sink.during = func() { f.sink.ok = f.sink.events[len(f.sink.events)-1].Action != auditActionRemoveInvitation }
	f.first(t)
	f.sink.during, f.sink.ok = nil, true
	ctx, paused := context.Background(), false
	f.gw.reading = func() {
		if paused {
			return
		}
		paused = true
		cr, err := f.get(t)
		if err != nil {
			t.Fatal(err)
		}
		cr.Spec.AccountDeletionPaused = true
		if err := f.e.kube.Update(ctx, cr); err != nil {
			t.Fatal(err)
		}
	}
	f.passes(t, 3)
	if err := f.e.kube.Get(ctx, client.ObjectKeyFromObject(inv), inv); !paused || err != nil {
		t.Fatalf("paused %v, the invitation: %v", paused, err)
	}
	f.wantNoDelete(t, "paused")
}
