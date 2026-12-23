package userlifecycle

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/authn"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
)

const (
	atProvider = "Alice.Smith" // the username at the identity provider
	onPlatform = "alicesmith"  // what authn makes of it
	testIssuer = "https://sso.example.com/realms/r"
)

type accountGateway struct {
	*scriptGateway
	acc    idp.Account
	accErr error
	writes int // disables, enables and logouts
}

func (g *accountGateway) Disable(ctx context.Context, u string) (idp.Write, error) {
	g.writes++
	return g.scriptGateway.Disable(ctx, u)
}

func (g *accountGateway) Enable(context.Context, string) (idp.Write, error) {
	g.writes++
	return idp.Write{Method: "PUT", Status: 204}, nil
}

func (g *accountGateway) Logout(ctx context.Context, u string) (idp.Write, error) {
	g.writes++
	return g.scriptGateway.Logout(ctx, u)
}

func (g *accountGateway) Account(context.Context, string) (idp.Account, error) {
	return g.acc, g.accErr
}

// fakeNames answers per username; a username that is not listed is available.
type fakeNames struct {
	answers map[string]authn.Verdict
	err     error
	asked   []string
	claims  []authn.Claimant
}

func (f *fakeNames) Check(_ context.Context, name string, c *authn.Claimant) (authn.Verdict, authn.Write, error) {
	f.asked, f.claims = append(f.asked, name), append(f.claims, *c)
	if f.err != nil {
		return authn.Verdict{}, authn.Write{}, f.err
	}
	if v, ok := f.answers[name]; ok {
		return v, authn.Write{}, nil
	}
	return authn.Verdict{Available: true}, authn.Write{}, nil
}

func claimedBy(who string) authn.Verdict {
	return authn.Verdict{Reason: authn.ReasonNameClaimed, ClaimedBy: who}
}

func userBinding(name, user string) *rbacv1.RoleBinding {
	return &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Namespace: "tenant-a", Name: name},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "view"},
		Subjects:   []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: user}},
	}
}

func namesFixture(t *testing.T, acc idp.Account, names nameChecker, change func(*userlifecyclev1alpha1.UserLifecycle), bindings ...string) *reconcileFixture {
	t.Helper()
	gw := &accountGateway{scriptGateway: sent(), acc: acc}
	gw.disabled = true
	cr := deactivated()
	cr.Spec.Username, cr.Spec.TargetNamespaces, cr.Spec.IdentityResources = atProvider, []string{"tenant-a"}, nil
	if change != nil {
		change(cr)
	}
	f := newReconcileFixture(t, gw, nil, cr)
	f.e.names, f.e.answers = names, &nameAnswers{}
	for _, user := range append(bindings, "someone-else") {
		if err := f.e.kube.Create(context.Background(), userBinding("of-"+user, user)); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func (f *reconcileFixture) has(t *testing.T, user string) bool {
	t.Helper()
	err := f.e.kube.Get(context.Background(), client.ObjectKey{Namespace: "tenant-a", Name: "of-" + user}, &rbacv1.RoleBinding{})
	if err != nil && !apierrors.IsNotFound(err) {
		t.Fatal(err)
	}
	return err == nil
}

// The grants under the platform's username go only when authn says the name is this account's; whatever cannot be told apart stays,
// and is never reported as done.
func TestGrantsUnderThePlatformsUsername(t *testing.T) {
	found := idp.Account{Found: true, ID: "id-1", Issuer: testIssuer}
	for name, c := range map[string]struct {
		acc     idp.Account
		names   nameChecker
		change  func(*userlifecyclev1alpha1.UserLifecycle)
		without bool // no binding under the platform's username
		deleted bool
		done    bool
		reason  string
		list    []string
		known   bool // platformUsernamesDeterminedAt is set
	}{
		"confirmed": {acc: found, names: &fakeNames{answers: map[string]authn.Verdict{onPlatform: claimedBy(authn.ClaimedByYou)}},
			deleted: true, done: true, reason: "Confirmed", list: []string{onPlatform}, known: true},
		"another identity's": {acc: found, names: &fakeNames{answers: map[string]authn.Verdict{onPlatform: claimedBy(authn.ClaimedByAnother)}},
			reason: "NameHeldByAnother"},
		"nobody has signed in, a grant is there": {acc: found, names: &fakeNames{}, reason: "OwnerUnknown", known: true},
		"nobody has signed in, no grant":         {acc: found, names: &fakeNames{}, without: true, done: true, reason: "Confirmed", known: true},
		"a local account's": {acc: found, names: &fakeNames{answers: map[string]authn.Verdict{onPlatform: {Reason: authn.ReasonNameProvisioned}}},
			done: true, reason: "Confirmed", known: true},
		"held since before identities were recorded": {acc: found, names: &fakeNames{answers: map[string]authn.Verdict{onPlatform: {Reason: authn.ReasonNameHeldLegacy}}},
			reason: "IdentityNotChecked"},
		"authn does not answer":     {acc: found, names: &fakeNames{err: errors.New("503")}, reason: "IdentityNotChecked"},
		"the issuer is not certain": {acc: idp.Account{Found: true, ID: "id-1"}, names: &fakeNames{}, reason: "IdentityNotChecked"},
		"no such account":           {acc: idp.Account{}, names: &fakeNames{}, reason: "UserNotFound"},
		"no such account any more": {acc: idp.Account{}, names: &fakeNames{}, done: true, reason: "NotAsked",
			change: func(cr *userlifecyclev1alpha1.UserLifecycle) {
				at := metav1.NewTime(time.Now().Add(-time.Hour))
				cr.Status.DeprovisionedAt = &at
			}},
		"authn is not asked": {acc: found, done: true, reason: "NotAsked"},
	} {
		t.Run(name, func(t *testing.T) {
			bindings := []string{atProvider, onPlatform}
			if c.without {
				bindings = bindings[:1]
			}
			f := namesFixture(t, c.acc, c.names, c.change, bindings...)
			f.passes(t, 6)
			cr, err := f.get(t)
			if err != nil {
				t.Fatal(err)
			}
			if gone := !c.without && !f.has(t, onPlatform); gone != c.deleted {
				t.Fatalf("grant of %q deleted: %v, want %v", onPlatform, gone, c.deleted)
			}
			if !f.has(t, "someone-else") {
				t.Fatal("somebody else's grant is gone (the control)")
			}
			if done := cr.Status.Phase == userlifecyclev1alpha1.PhaseDeprovisioned; done != c.done {
				t.Fatalf("phase %q, want done %v: %+v", cr.Status.Phase, c.done, cr.Status.Conditions)
			}
			if got := string(cr.GetCondition(userlifecyclev1alpha1.TypeNamesChecked).Reason); got != c.reason {
				t.Fatalf("NamesChecked reason %q, want %q (%s)", got, c.reason, cr.GetCondition(userlifecyclev1alpha1.TypeNamesChecked).Message)
			}
			if !slices.Equal(cr.Status.PlatformUsernames, c.list) || (cr.Status.PlatformUsernamesDeterminedAt != nil) != c.known {
				t.Fatalf("platformUsernames %v determined %v, want %v and %v", cr.Status.PlatformUsernames, cr.Status.PlatformUsernamesDeterminedAt, c.list, c.known)
			}
			if fn, ok := c.names.(*fakeNames); ok {
				for _, cl := range fn.claims {
					if cl != (authn.Claimant{Strategy: "oidc", Issuer: testIssuer, Subject: "id-1"}) {
						t.Fatalf("asked with the claimant %+v", cl)
					}
				}
			}
		})
	}
}

// The username was given to another account in the meantime: that account and its grants are left alone, in both directions.
func TestAnotherAccountUnderTheUsernameIsLeftAlone(t *testing.T) {
	for name, state := range map[string]string{"deactivated": userlifecyclev1alpha1.StateDeactivated, "back to active": userlifecyclev1alpha1.StateActive} {
		t.Run(name, func(t *testing.T) {
			names := &fakeNames{answers: map[string]authn.Verdict{onPlatform: claimedBy(authn.ClaimedByYou)}}
			f := namesFixture(t, idp.Account{Found: true, ID: "id-1", Issuer: testIssuer}, names, nil, onPlatform)
			gw := f.e.gw.(*accountGateway)
			gw.disabled = false
			f.passes(t, 2)
			cr, _ := f.get(t)
			if cr.Status.AccountID != "id-1" || cr.Status.AccountDisabledAt == nil || f.has(t, onPlatform) {
				t.Fatalf("the control: account %q disabled at %v, grant there %v", cr.Status.AccountID, cr.Status.AccountDisabledAt, f.has(t, onPlatform))
			}
			gw.acc.ID, gw.writes = "id-2", 0
			if err := f.e.kube.Create(context.Background(), userBinding("of-"+onPlatform, onPlatform)); err != nil {
				t.Fatal(err)
			}
			f.setState(t, state)
			f.passes(t, 5)
			if gw.writes != 0 || !f.has(t, onPlatform) {
				t.Fatalf("%d writes to the other account, its grant there: %v", gw.writes, f.has(t, onPlatform))
			}
			cr, _ = f.get(t)
			cond := userlifecyclev1alpha1.TypeNamesChecked
			if state == userlifecyclev1alpha1.StateActive {
				cond = userlifecyclev1alpha1.TypeAccountEnabled
			}
			if got := cr.GetCondition(cond).Reason; got != userlifecyclev1alpha1.ReasonAccountChanged {
				t.Fatalf("%s reason %q: %+v", cond, got, cr.Status.Conditions)
			}
		})
	}
}

// A person who is settled is not asked about at every poll, but a grant that comes back is: it is deleted after a new question.
func TestSettledNamesAreAskedAgainOnlyForANewGrant(t *testing.T) {
	names := &fakeNames{answers: map[string]authn.Verdict{onPlatform: claimedBy(authn.ClaimedByYou)}}
	f := namesFixture(t, idp.Account{Found: true, ID: "id-1", Issuer: testIssuer}, names, nil, onPlatform)
	f.passes(t, 6)
	before := len(names.asked)
	f.passes(t, 5)
	if n := len(names.asked); n != before {
		t.Fatalf("%d more questions while nothing changed", n-before)
	}
	if err := f.e.kube.Create(context.Background(), userBinding("of-"+onPlatform, onPlatform)); err != nil {
		t.Fatal(err)
	}
	f.passes(t, 4)
	if f.has(t, onPlatform) || len(names.asked) == before {
		t.Fatalf("the grant that came back is there: %v, new questions %d", f.has(t, onPlatform), len(names.asked)-before)
	}
	// The same with a name that has meanwhile become another identity's: nothing is deleted.
	names.answers[onPlatform] = claimedBy(authn.ClaimedByAnother)
	if err := f.e.kube.Create(context.Background(), userBinding("of-"+onPlatform, onPlatform)); err != nil {
		t.Fatal(err)
	}
	f.passes(t, 4)
	if !f.has(t, onPlatform) {
		t.Fatal("another identity's grant was deleted")
	}
}

// Every question leaves a record at authn: while a deactivation cannot be finished, the same question is asked once an hour, not at
// every pass. An error is no answer, and another generation of the object is another question.
func TestAuthnIsNotAskedAtEveryPass(t *testing.T) {
	const round = 2 // the username as it is at the provider, and as it is on the platform
	account := idp.Account{Found: true, ID: "id-1", Issuer: testIssuer}
	taken := func() *fakeNames {
		return &fakeNames{answers: map[string]authn.Verdict{onPlatform: claimedBy(authn.ClaimedByAnother)}}
	}
	asked := func(t *testing.T, names *fakeNames, want int, when string) {
		t.Helper()
		if n := len(names.asked); n != want {
			t.Fatalf("%s: %d questions, want %d: %v", when, n, want, names.asked)
		}
	}

	t.Run("another identity's name", func(t *testing.T) {
		names := taken()
		f := namesFixture(t, account, names, nil, onPlatform)
		now := time.Now()
		f.e.now = func() time.Time { return now }
		f.passes(t, 6)
		asked(t, names, round, "six passes")
		now = now.Add(answersKept - time.Second)
		f.passes(t, 3)
		asked(t, names, round, "just before the hour is over")
		now = now.Add(time.Second)
		f.passes(t, 3)
		asked(t, names, 2*round, "after the hour")
		cr, err := f.get(t)
		if err != nil {
			t.Fatal(err)
		}
		cr.Generation++
		if err := f.e.kube.Update(t.Context(), cr); err != nil {
			t.Fatal(err)
		}
		f.passes(t, 3)
		asked(t, names, 3*round, "the object was changed")
		if !f.has(t, onPlatform) {
			t.Fatal("another identity's grant was deleted")
		}
	})

	t.Run("asked again once the account is disabled", func(t *testing.T) {
		names := taken()
		f := namesFixture(t, account, names, nil, onPlatform)
		gw := f.e.gw.(*accountGateway)
		gw.disabled = false
		for i := 0; i < 4 && gw.writes == 0; i++ {
			f.pass(t)
		}
		if gw.writes == 0 {
			t.Fatal("the control: the account was not disabled")
		}
		gw.disabled = true // the gateway of this test does not remember it by itself
		asked(t, names, round, "up to the disabling")
		f.passes(t, 5)
		asked(t, names, 2*round, "five passes after it")
	})

	t.Run("an error is asked again", func(t *testing.T) {
		names := taken()
		names.err = errors.New("503")
		f := namesFixture(t, account, names, nil, onPlatform)
		f.passes(t, 6)
		before := len(names.asked)
		f.passes(t, 1)
		if len(names.asked) == before {
			t.Fatal("authn was not asked again after an error")
		}
	})
}

// The answer may have changed since: right before a grant is deleted authn is asked, however recent its last answer is.
func TestAuthnIsAskedRightBeforeADeletion(t *testing.T) {
	names := &fakeNames{answers: map[string]authn.Verdict{onPlatform: claimedBy(authn.ClaimedByYou)}}
	f := namesFixture(t, idp.Account{Found: true, ID: "id-1", Issuer: testIssuer}, names, nil, onPlatform)
	cr, err := f.get(t)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.e.Observe(t.Context(), cr); err != nil {
		t.Fatal(err)
	}
	if len(names.asked) == 0 {
		t.Fatal("the control: the observation asked nothing")
	}
	names.answers[onPlatform] = claimedBy(authn.ClaimedByAnother)
	if err := f.e.Update(t.Context(), cr); err != nil {
		t.Fatal(err)
	}
	if !f.has(t, onPlatform) {
		t.Fatal("the grant was deleted on an answer that no longer holds")
	}
}

// The names belong to the deactivation: a reader must not take them for those of somebody who is active.
func TestNamesAreRemovedWhenActiveAgain(t *testing.T) {
	names := &fakeNames{answers: map[string]authn.Verdict{onPlatform: claimedBy(authn.ClaimedByYou)}}
	f := namesFixture(t, idp.Account{Found: true, ID: "id-1", Issuer: testIssuer}, names, nil, onPlatform)
	f.e.gw.(*accountGateway).disabled = false
	f.passes(t, 6)
	cr, err := f.get(t)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(cr.Status.PlatformUsernames, []string{onPlatform}) || cr.Status.PlatformUsernamesDeterminedAt == nil {
		t.Fatalf("the control: %v determined %v", cr.Status.PlatformUsernames, cr.Status.PlatformUsernamesDeterminedAt)
	}
	f.setState(t, userlifecyclev1alpha1.StateActive)
	f.passes(t, 3)
	if cr, err = f.get(t); err != nil {
		t.Fatal(err)
	}
	if cr.Status.PlatformUsernames != nil || cr.Status.PlatformUsernamesDeterminedAt != nil || cr.Status.PlatformUsernamesComplete != nil {
		t.Fatalf("still there: %v determined %v complete %v", cr.Status.PlatformUsernames, cr.Status.PlatformUsernamesDeterminedAt, cr.Status.PlatformUsernamesComplete)
	}
}

// A settled person is asked about once a day for thirty days; after that only a grant that is there again is a reason to ask.
func TestASettledPersonIsAskedAboutForThirtyDays(t *testing.T) {
	names := &fakeNames{answers: map[string]authn.Verdict{onPlatform: claimedBy(authn.ClaimedByYou)}}
	f := namesFixture(t, idp.Account{Found: true, ID: "id-1", Issuer: testIssuer}, names, nil, onPlatform)
	start := time.Now()
	now := start
	f.e.now = func() time.Time { return now }
	f.passes(t, 6)
	for _, c := range []struct {
		after time.Duration
		asks  bool
	}{{23 * time.Hour, false}, {25 * time.Hour, true}, {29 * 24 * time.Hour, true}, {31 * 24 * time.Hour, false}, {400 * 24 * time.Hour, false}} {
		now = start.Add(c.after)
		before := len(names.asked)
		f.passes(t, 3)
		if asked := len(names.asked) > before; asked != c.asks {
			t.Fatalf("after %s: asked %v, want %v", c.after, asked, c.asks)
		}
	}
	if err := f.e.kube.Create(t.Context(), userBinding("of-"+onPlatform, onPlatform)); err != nil {
		t.Fatal(err)
	}
	before := len(names.asked)
	f.passes(t, 4)
	if f.has(t, onPlatform) || len(names.asked) == before {
		t.Fatalf("a grant that came back after a year: there %v, new questions %d", f.has(t, onPlatform), len(names.asked)-before)
	}
}
