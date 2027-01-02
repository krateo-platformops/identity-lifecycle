package userlifecycle

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/authn"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
)

// A deactivation that found no account of the username is about no account: one that has the username later is somebody else's until an
// administrator says otherwise.

// laterAccount is an account that has the username; authn confirms its name on the platform when it is asked about this account.
func laterAccount() idp.Account { return idp.Account{Found: true, ID: "id-2", Issuer: testIssuer} }

func newcomersNames() *fakeNames {
	return &fakeNames{answers: map[string]authn.Verdict{onPlatform: claimedBy(authn.ClaimedByYou)}}
}

// appear gives the username to an enabled account that has a client and a grant.
func appear(t *testing.T, f *reconcileFixture) *accountGateway {
	t.Helper()
	gw := f.e.gw.(*accountGateway)
	gw.acc, gw.disabled, gw.client, gw.writes = laterAccount(), false, "agent", 0
	if !f.has(t, onPlatform) {
		if err := f.e.kube.Create(context.Background(), userBinding("of-"+onPlatform, onPlatform)); err != nil {
			t.Fatal(err)
		}
	}
	return gw
}

func wantLeftAlone(t *testing.T, f *reconcileFixture, gw *accountGateway) {
	t.Helper()
	cr, err := f.get(t)
	if err != nil {
		t.Fatal(err)
	}
	if gw.writes != 0 || !f.has(t, onPlatform) || cr.Status.AccountID != "" {
		t.Fatalf("%d writes to the new account, its grant there: %v, noted id %q", gw.writes, f.has(t, onPlatform), cr.Status.AccountID)
	}
	c := cr.GetCondition(userlifecyclev1alpha1.TypeNamesChecked)
	if c.Status != metav1.ConditionFalse || c.Reason != userlifecyclev1alpha1.ReasonAccountChanged || !strings.Contains(c.Message, "UsernameOfAnotherAccount") {
		t.Fatalf("NamesChecked %s/%s: %s", c.Status, c.Reason, c.Message)
	}
	if r := cr.GetCondition(commonv1.TypeReady); r.Status != metav1.ConditionFalse || r.Reason != userlifecyclev1alpha1.ReasonAccountChanged {
		t.Fatalf("Ready %s/%s: %s", r.Status, r.Reason, r.Message)
	}
}

func wantTakenOver(t *testing.T, f *reconcileFixture, gw *accountGateway) {
	t.Helper()
	cr, err := f.get(t)
	if err != nil {
		t.Fatal(err)
	}
	if gw.writes == 0 || f.has(t, onPlatform) || cr.Status.AccountID != "id-2" {
		t.Fatalf("%d writes to the account, its grant there: %v, noted id %q: %+v", gw.writes, f.has(t, onPlatform), cr.Status.AccountID, cr.GetCondition(userlifecyclev1alpha1.TypeNamesChecked))
	}
}

func TestAnAccountThatAppearsAfterTheFirstLookIsLeftAlone(t *testing.T) {
	for name, before := range map[string]func(*testing.T, *reconcileFixture){
		"after one pass":       func(t *testing.T, f *reconcileFixture) { f.pass(t) },
		"after several passes": func(t *testing.T, f *reconcileFixture) { f.passes(t, 5) },
		"after a restart": func(t *testing.T, f *reconcileFixture) {
			f.passes(t, 2)
			f.e.answers, f.e.deletions, f.e.back, f.e.warned = &nameAnswers{}, nil, nil, nil
		},
		"after the provider was silent": func(t *testing.T, f *reconcileFixture) {
			f.passes(t, 2)
			gw := f.e.gw.(*accountGateway)
			gw.accErr = errors.New("502")
			f.passes(t, 2)
			gw.accErr = nil
		},
		"after authn was silent": func(t *testing.T, f *reconcileFixture) {
			names := f.e.names.(*fakeNames)
			names.err = errors.New("503")
			f.passes(t, 3)
			names.err = nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := namesFixture(t, idp.Account{Issuer: testIssuer}, newcomersNames(), nil, atProvider)
			before(t, f)
			gw := appear(t, f)
			f.passes(t, 5)
			wantLeftAlone(t, f, gw)
		})
	}
}

// arriving is a provider whose account comes into being right after the first look.
type arriving struct {
	*accountGateway
	looks int
}

func (g *arriving) Account(ctx context.Context, username string) (idp.Account, error) {
	if g.looks++; g.looks == 2 {
		g.acc, g.disabled = laterAccount(), false
	}
	return g.accountGateway.Account(ctx, username)
}

// The first pass of an object writes its finalizer between Observe and Update: what Observe found holds for Update.
func TestAnAccountThatAppearsWithinTheFirstPassIsLeftAlone(t *testing.T) {
	f := namesFixture(t, idp.Account{Issuer: testIssuer}, newcomersNames(), nil, onPlatform)
	gw := f.e.gw.(*accountGateway)
	g := &arriving{accountGateway: gw}
	f.e.gw = g
	f.passes(t, 4)
	if g.looks < 3 {
		t.Fatalf("the control: %d looks", g.looks)
	}
	wantLeftAlone(t, f, gw)
}

// A look that failed says nothing: the account found by the first one that works is this person's, also when it was made in between.
func TestAFailedLookIsNotTheAnswerThatThereIsNoAccount(t *testing.T) {
	f := namesFixture(t, idp.Account{Issuer: testIssuer}, newcomersNames(), nil, onPlatform)
	gw := f.e.gw.(*accountGateway)
	gw.accErr = errors.New("502")
	f.passes(t, 4)
	if gw.writes != 0 || !f.has(t, onPlatform) {
		t.Fatalf("the control: %d writes, grant there %v, with the provider silent", gw.writes, f.has(t, onPlatform))
	}
	gw = appear(t, f)
	gw.accErr = nil
	f.passes(t, 5)
	wantTakenOver(t, f, gw)
}

// The two ways to say that the new account is meant.
func TestTheNewAccountCanBeMeant(t *testing.T) {
	start := func(t *testing.T) (*reconcileFixture, *accountGateway) {
		f := namesFixture(t, idp.Account{Issuer: testIssuer}, newcomersNames(), nil, onPlatform)
		f.passes(t, 3)
		return f, appear(t, f)
	}
	t.Run("a new UserLifecycle", func(t *testing.T) {
		f, gw := start(t)
		f.passes(t, 2)
		second := deactivated()
		second.Name, second.UID, second.Generation = "offboarding-2", "uid-second", 1
		second.Spec.Username, second.Spec.TargetNamespaces, second.Spec.IdentityResources = atProvider, []string{"tenant-a"}, nil
		if err := f.e.kube.Create(t.Context(), second); err != nil {
			t.Fatal(err)
		}
		f.key = types.NamespacedName{Name: second.Name}
		if _, err := f.r.Reconcile(t.Context(), reconcile.Request{NamespacedName: f.key}); err != nil {
			t.Fatal(err)
		}
		f.passes(t, 5)
		wantTakenOver(t, f, gw)
	})
	t.Run("Active, and Deactivated again", func(t *testing.T) {
		f, gw := start(t)
		f.setState(t, userlifecyclev1alpha1.StateActive)
		f.passes(t, 2)
		if gw.writes != 0 {
			t.Fatalf("%d writes to the new account for an active person", gw.writes)
		}
		f.setState(t, userlifecyclev1alpha1.StateDeactivated)
		f.passes(t, 5)
		wantTakenOver(t, f, gw)
	})
}

// What was looked for is the username in its realm: another one in the spec is another question. Any other change of the spec is not.
func TestACorrectedSpecIsLookedUpAnew(t *testing.T) {
	for name, c := range map[string]struct {
		change func(*userlifecyclev1alpha1.UserLifecycleSpec)
		taken  bool
	}{
		"the username":     {func(s *userlifecyclev1alpha1.UserLifecycleSpec) { s.Username = "Alice.Smith.2" }, true},
		"the realm":        {func(s *userlifecyclev1alpha1.UserLifecycleSpec) { s.IdentityProvider.Realm = "other" }, true},
		"something beside": {func(s *userlifecyclev1alpha1.UserLifecycleSpec) { s.AccountDeletionPaused = true }, false},
	} {
		t.Run(name, func(t *testing.T) {
			names := newcomersNames()
			names.answers["alicesmith2"] = authn.Verdict{Reason: authn.ReasonNameProvisioned}
			names.answers["Alice.Smith.2"] = claimedBy(authn.ClaimedByYou)
			f := namesFixture(t, idp.Account{Issuer: testIssuer}, names, nil, onPlatform)
			f.passes(t, 3)
			gw := appear(t, f)
			cr, err := f.get(t)
			if err != nil {
				t.Fatal(err)
			}
			c.change(&cr.Spec)
			cr.Generation++
			if err := f.e.kube.Update(t.Context(), cr); err != nil {
				t.Fatal(err)
			}
			f.passes(t, 5)
			if !c.taken {
				wantLeftAlone(t, f, gw)
				return
			}
			if cr, _ = f.get(t); gw.writes == 0 || cr.Status.AccountID != "id-2" {
				t.Fatalf("%d writes to the account the spec names now, noted id %q", gw.writes, cr.Status.AccountID)
			}
		})
	}
}

// A status that carries no note says it with its conditions, where they are about the account. Everything else is looked up as at a first
// pass.
func TestAStatusWithoutTheNote(t *testing.T) {
	for name, c := range map[string]struct {
		reason    commonv1.ConditionReason
		signedOut bool
		ended     bool // no deactivation is in progress
		taken     bool
	}{
		"there was no account":                             {reason: userlifecyclev1alpha1.ReasonAccountNotFound},
		"another account was seen, and no id is noted":     {reason: userlifecyclev1alpha1.ReasonAccountChanged},
		"finished without an account":                      {reason: userlifecyclev1alpha1.ReasonNamesNotAsked, signedOut: true},
		"grants left to decide, without an account":        {reason: userlifecyclev1alpha1.ReasonOwnerUnknown, signedOut: true},
		"without an identity provider until now":           {reason: userlifecyclev1alpha1.ReasonNamesNotAsked, taken: true},
		"the provider or authn did not answer":             {reason: userlifecyclev1alpha1.ReasonIdentityNotChecked, signedOut: true, taken: true},
		"no word of the names at all":                      {signedOut: true, taken: true},
		"a condition left over from an ended deactivation": {reason: userlifecyclev1alpha1.ReasonAccountNotFound, ended: true, taken: true},
	} {
		t.Run(name, func(t *testing.T) {
			f := namesFixture(t, idp.Account{Issuer: testIssuer}, newcomersNames(), func(cr *userlifecyclev1alpha1.UserLifecycle) {
				at := metav1.NewTime(time.Now().Add(-48 * time.Hour))
				cr.Status.Phase = userlifecyclev1alpha1.PhaseDeprovisioning
				if !c.ended {
					cr.Status.DeactivatedAt = &at
				}
				if c.signedOut {
					cr.Status.SessionsLoggedOutAt = &at
				}
				if c.reason != "" {
					cr.SetConditions(commonv1.Condition{Type: userlifecyclev1alpha1.TypeNamesChecked, Status: metav1.ConditionFalse, Reason: c.reason, LastTransitionTime: at})
				}
			}, onPlatform)
			gw := appear(t, f)
			f.passes(t, 5)
			if c.taken {
				wantTakenOver(t, f, gw)
			} else {
				wantLeftAlone(t, f, gw)
			}
		})
	}
}

// A disabling is on record, its account is gone and no id was noted: a return to Active does not enable the account that has the username
// now, and says that there is nothing to enable. The next deactivation starts anew.
func TestAReturnToActiveDoesNotEnableTheNewAccount(t *testing.T) {
	for name, c := range map[string]struct {
		change func(*userlifecyclev1alpha1.UserLifecycle)
		passes int
	}{
		"deactivated again right after it": {hasFinalizer, 1},
		"deactivated again later":          {hasFinalizer, 4},
		"at the first pass of the object":  {func(*userlifecyclev1alpha1.UserLifecycle) {}, 4},
	} {
		t.Run(name, func(t *testing.T) {
			f := namesFixture(t, idp.Account{Issuer: testIssuer}, newcomersNames(), func(cr *userlifecyclev1alpha1.UserLifecycle) {
				at := metav1.NewTime(time.Now().Add(-48 * time.Hour))
				cr.Status.Phase = userlifecyclev1alpha1.PhaseDeprovisioned
				cr.Status.DeactivatedAt, cr.Status.AccountDisabledAt, cr.Status.SessionsLoggedOutAt, cr.Status.DeprovisionedAt = &at, &at, &at, &at
				cr.SetConditions(commonv1.Condition{Type: userlifecyclev1alpha1.TypeNamesChecked, Status: metav1.ConditionFalse, Reason: userlifecyclev1alpha1.ReasonNamesNotAsked, LastTransitionTime: at})
				c.change(cr)
			}, onPlatform)
			gw := appear(t, f)
			f.setState(t, userlifecyclev1alpha1.StateActive)
			f.passes(t, c.passes)
			cr, err := f.get(t)
			if err != nil {
				t.Fatal(err)
			}
			if c := cr.GetCondition(userlifecyclev1alpha1.TypeAccountEnabled); gw.writes != 0 || c.Reason != userlifecyclev1alpha1.ReasonAccountNotFound || cr.Status.AccountDisabledAt != nil {
				t.Fatalf("%d writes to the new account, AccountEnabled %s/%s, disabledAt %v", gw.writes, c.Status, c.Reason, cr.Status.AccountDisabledAt)
			}
			f.setState(t, userlifecyclev1alpha1.StateDeactivated)
			f.passes(t, 5)
			wantTakenOver(t, f, gw)
		})
	}
}
