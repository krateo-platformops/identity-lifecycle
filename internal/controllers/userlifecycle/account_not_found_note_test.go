package userlifecycle

import (
	"context"
	"errors"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
)

// status.accountNotFound: written at the first answer that there is no account, unchanged by later passes, removed when the person is Active.
func TestTheNoteThatThereIsNoAccount(t *testing.T) {
	f := namesFixture(t, idp.Account{Issuer: testIssuer}, newcomersNames(), nil)
	f.pass(t)
	cr, _ := f.get(t)
	n := cr.Status.AccountNotFound
	if n == nil || n.Username != atProvider || n.At.IsZero() {
		t.Fatalf("the note is %+v", n)
	}
	first := n.At
	f.e.now = func() time.Time { return first.Add(48 * time.Hour) }
	f.passes(t, 3)
	cr, _ = f.get(t)
	if n = cr.Status.AccountNotFound; n == nil || !n.At.Equal(&first) {
		t.Fatalf("the note is %+v, want the time %v kept", n, first)
	}
	f.setState(t, userlifecyclev1alpha1.StateActive)
	f.passes(t, 2)
	if cr, _ = f.get(t); cr.Status.AccountNotFound != nil {
		t.Fatalf("the note %+v is there for an active person", cr.Status.AccountNotFound)
	}
}

// An account that was found is noted by its id, and nothing is noted beside it when it is renamed or gone later.
func TestNoNoteBesideAnAccountThatWasFound(t *testing.T) {
	for name, renamed := range map[string]*renamedAccount{"renamed": {id: "id-1", username: "alice.jones", disabled: true}, "gone": nil} {
		t.Run(name, func(t *testing.T) {
			f := namesFixture(t, idp.Account{Found: true, ID: "id-1", Issuer: testIssuer}, newcomersNames(), nil)
			f.passes(t, 3)
			gw := f.e.gw.(*accountGateway)
			gw.acc, gw.renamed = idp.Account{Issuer: testIssuer}, renamed
			f.e.answers.forget("uid-lifecycle")
			f.passes(t, 3)
			cr, _ := f.get(t)
			if cr.Status.AccountNotFound != nil || cr.Status.AccountID != "id-1" {
				t.Fatalf("note %+v, id %q", cr.Status.AccountNotFound, cr.Status.AccountID)
			}
		})
	}
}

// silentGateway cannot be read.
type silentGateway struct{ idp.NopGateway }

func (silentGateway) AccountState(context.Context, string, bool) (idp.State, error) {
	return idp.State{}, errors.New("502")
}

// With the note, a provider that cannot be read is an error of the pass, and never "disabled".
func TestTheNoteDoesNotHideAProviderThatCannotBeRead(t *testing.T) {
	cr := deactivated()
	cr.Status.AccountNotFound = &userlifecyclev1alpha1.AccountNotFoundStatus{Username: cr.Spec.Username, Realm: cr.Spec.IdentityProvider.Realm, At: metav1.Now()}
	e := &external{gw: silentGateway{}}
	if s, err := e.account(cr).AccountState(t.Context(), cr.Spec.Username, true); err == nil {
		t.Fatalf("no error, and the state %+v", s)
	}
	e.gw = sent()
	if s, err := e.account(cr).AccountState(t.Context(), cr.Spec.Username, true); err != nil || !s.Disabled {
		t.Fatalf("state %+v, error %v, want what a provider says without an account", s, err)
	}
}

// Once an account is found (here under a corrected username) its id is noted and the note goes.
func TestTheNoteGoesWithTheIDOfAnAccount(t *testing.T) {
	f := namesFixture(t, idp.Account{Issuer: testIssuer}, newcomersNames(), nil)
	f.passes(t, 2)
	appear(t, f)
	cr, _ := f.get(t)
	cr.Spec.Username = "Alice.Smith.2"
	if err := f.e.kube.Update(t.Context(), cr); err != nil {
		t.Fatal(err)
	}
	f.passes(t, 3)
	if cr, _ = f.get(t); cr.Status.AccountNotFound != nil || cr.Status.AccountID != "id-2" {
		t.Fatalf("note %+v, id %q", cr.Status.AccountNotFound, cr.Status.AccountID)
	}
}
