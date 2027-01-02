package userlifecycle

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynfake "k8s.io/client-go/dynamic/fake"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/authn"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/krateo-platformops/plumbing/usernames"
	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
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
	fails  int    // so many calls of Account fail before the next one works
	writes int    // disables, enables, logouts and revoked clients
	client string // a client that holds the account's consent
	// renamed: an account the username does not lead to any more
	renamed *renamedAccount
}

// renamedAccount is an account that has another username by now: found by its id only.
type renamedAccount struct {
	id, username string
	disabled     bool
	logouts      int
}

// Pinned is what idp.Keycloak does: the account is found by its id, under whatever username.
func (g *accountGateway) Pinned(id string) idp.Gateway {
	if g.acc.Found && g.acc.ID == id {
		return g
	}
	return &pinnedAccount{g: g, id: id}
}

// pinnedAccount is an account the username does not lead to: renamed, or gone.
type pinnedAccount struct {
	idp.NopGateway
	g  *accountGateway
	id string
}

func (p *pinnedAccount) it() *renamedAccount {
	if r := p.g.renamed; r != nil && r.id == p.id {
		return r
	}
	return nil
}

func (p *pinnedAccount) Account(ctx context.Context, u string) (idp.Account, error) {
	if _, err := p.g.Account(ctx, u); err != nil {
		return idp.Account{}, err
	}
	acc := idp.Account{Issuer: p.g.acc.Issuer}
	if r := p.it(); r != nil {
		acc.Found, acc.ID, acc.Username = true, r.id, r.username
	}
	return acc, nil
}

func (p *pinnedAccount) IsDisabled(context.Context, string) (bool, error) {
	r := p.it()
	return r == nil || r.disabled, nil
}

func (p *pinnedAccount) AccountState(ctx context.Context, u string, _ bool) (idp.State, error) {
	st, err := stateOf(p, ctx, u)
	if r := p.it(); r != nil {
		st.Username = r.username
	} else {
		st.Gone = true
	}
	return st, err
}

func (p *pinnedAccount) Disable(context.Context, string) (idp.Write, error) {
	r := p.it()
	switch {
	case r == nil:
		return idp.Write{}, nil
	case p.g.disableErr != nil:
		return idp.Write{Method: "PUT", Status: 403}, p.g.disableErr
	}
	r.disabled = true
	return idp.Write{Method: "PUT", Status: 204}, nil
}

func (p *pinnedAccount) Enable(context.Context, string) (idp.Write, error) {
	r := p.it()
	if r == nil {
		return idp.Write{}, idp.ErrUserNotFound
	}
	r.disabled = false
	return idp.Write{Method: "PUT", Status: 204}, nil
}

func (p *pinnedAccount) Logout(context.Context, string) (idp.Write, error) {
	r := p.it()
	if r == nil {
		return idp.Write{}, nil
	}
	r.logouts++
	return idp.Write{Method: "POST", Status: 204}, nil
}

func (g *accountGateway) ClientGrants(context.Context, string) ([]string, error) {
	if g.client == "" {
		return nil, nil
	}
	return []string{g.client}, nil
}

func (g *accountGateway) RevokeClientGrant(context.Context, string, string) (idp.Write, error) {
	g.writes++
	g.client = ""
	return idp.Write{Method: "DELETE", Status: 204}, nil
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
	if g.fails > 0 {
		g.fails--
		return idp.Account{}, errors.New("502")
	}
	acc := g.acc
	acc.Enabled = acc.Found && !g.disabled
	return acc, g.accErr
}

// fakeNames answers per username; a username that is not listed is available.
type fakeNames struct {
	answers map[string]authn.Verdict
	err     error
	asked   []string
	claims  []authn.Claimant
}

func (f *fakeNames) Check(_ context.Context, name string, c *authn.Claimant) (authn.Verdict, authn.Write, error) {
	f.asked = append(f.asked, name)
	if c != nil {
		f.claims = append(f.claims, *c)
	}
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
	// The API server refuses a write that the admission policy must refuse, as the policy does: the proof that it is in force.
	funcs := &interceptor.Funcs{Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, p client.Patch, opts ...client.PatchOption) error {
		if _, ok := obj.(*corev1.Namespace); ok {
			if po := (&client.PatchOptions{}); func() bool { po.ApplyOptions(opts); return len(po.DryRun) > 0 }() {
				return apierrors.NewForbidden(corev1.Resource("namespaces"), obj.GetName(), errors.New("ValidatingAdmissionPolicy '"+testPolicy+"' with binding 'b' denied request"))
			}
		}
		return c.Patch(ctx, obj, p, opts...)
	}}
	f := newReconcileFixture(t, gw, funcs, cr)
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
	deleted := idp.Account{Issuer: testIssuer}
	disabledBefore := func(cr *userlifecyclev1alpha1.UserLifecycle) {
		at := metav1.NewTime(time.Now().Add(-time.Hour))
		cr.Status.AccountDisabledAt, cr.Status.AccountID = &at, "id-1"
	}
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
		"deleted since, confirmed": {acc: deleted, change: disabledBefore, names: &fakeNames{answers: map[string]authn.Verdict{onPlatform: claimedBy(authn.ClaimedByYou)}},
			deleted: true, done: true, reason: "Confirmed", list: []string{onPlatform}, known: true},
		"deleted since, another identity's": {acc: deleted, change: disabledBefore, names: &fakeNames{answers: map[string]authn.Verdict{onPlatform: claimedBy(authn.ClaimedByAnother)}},
			reason: "NameHeldByAnother"},
		"deleted since, authn does not answer": {acc: deleted, change: disabledBefore, names: &fakeNames{err: errors.New("503")}, reason: "IdentityNotChecked"},
		"deleted since, its id was never noted": {acc: deleted, names: &fakeNames{}, reason: "OwnerUnknown",
			change: func(cr *userlifecyclev1alpha1.UserLifecycle) { disabledBefore(cr); cr.Status.AccountID = "" }},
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
			cond, want := userlifecyclev1alpha1.TypeNamesChecked, userlifecyclev1alpha1.ReasonAccountChanged
			if state == userlifecyclev1alpha1.StateActive {
				cond, want = userlifecyclev1alpha1.TypeAccountEnabled, userlifecyclev1alpha1.ReasonAccountNotFound // the one it disabled is gone
			}
			if got := cr.GetCondition(cond).Reason; got != want {
				t.Fatalf("%s reason %q: %+v", cond, got, cr.Status.Conditions)
			}
		})
	}
}

// The provider fails once, at any of the lookups of a pass, while the username belongs to another account: that one is never written to.
func TestOneFailedLookupNeverTouchesAnotherAccount(t *testing.T) {
	for fails := 1; fails <= 4; fails++ {
		names := &fakeNames{answers: map[string]authn.Verdict{onPlatform: claimedBy(authn.ClaimedByYou)}}
		f := namesFixture(t, idp.Account{Found: true, ID: "id-2", Issuer: testIssuer}, names, func(cr *userlifecyclev1alpha1.UserLifecycle) {
			cr.Status.AccountID = "id-1"
		}, onPlatform)
		gw := f.e.gw.(*accountGateway)
		gw.disabled, gw.client, gw.fails = false, "agent", fails
		// The update alone too: its own lookup is the one that fails.
		cr, err := f.get(t)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.e.Update(t.Context(), stored(t, f.e.kube, cr)); err == nil {
			t.Fatal("the control: the failed lookup is not reported")
		}
		f.passes(t, 6)
		if gw.fails != 0 {
			t.Fatalf("the control: %d failures left", gw.fails)
		}
		if gw.writes != 0 || !f.has(t, onPlatform) {
			t.Fatalf("%d failed lookups: %d writes to the other account, its grant there: %v", fails, gw.writes, f.has(t, onPlatform))
		}
	}
}

// An account that was renamed is not gone: it is the one this deactivation is about, and it is disabled whatever it is called.
func TestARenamedAccountIsDisabledAllTheSame(t *testing.T) {
	start := func(t *testing.T, disableErr error) (*reconcileFixture, *accountGateway) {
		names := &fakeNames{answers: map[string]authn.Verdict{onPlatform: claimedBy(authn.ClaimedByYou)}}
		f := namesFixture(t, idp.Account{Found: true, ID: "id-1", Issuer: testIssuer}, names, nil, onPlatform)
		gw := f.e.gw.(*accountGateway)
		gw.disabled, gw.disableErr = false, disableErr
		return f, gw
	}
	done := func(t *testing.T, f *reconcileFixture) bool {
		cr, err := f.get(t)
		if err != nil {
			t.Fatal(err)
		}
		return cr.Status.Phase == userlifecyclev1alpha1.PhaseDeprovisioned
	}

	t.Run("before it could be disabled", func(t *testing.T) {
		f, gw := start(t, errors.New("403"))
		f.passes(t, 3)
		gw.acc = idp.Account{Issuer: testIssuer}
		gw.renamed = &renamedAccount{id: "id-1", username: "alice.jones"}
		gw.fails = 1 // and one lookup fails on the way
		f.passes(t, 5)
		if done(t, f) || !f.has(t, onPlatform) {
			t.Fatalf("done %v, grant there %v, while the account cannot be disabled", done(t, f), f.has(t, onPlatform))
		}
		gw.disableErr = nil
		f.passes(t, 6)
		if !gw.renamed.disabled || gw.renamed.logouts == 0 || !done(t, f) || f.has(t, onPlatform) {
			t.Fatalf("%+v, done %v, grant there %v", gw.renamed, done(t, f), f.has(t, onPlatform))
		}
	})

	t.Run("finished, renamed and enabled again", func(t *testing.T) {
		f, gw := start(t, nil)
		gw.disabled = true
		f.passes(t, 6)
		if !done(t, f) {
			t.Fatal("the control: not done")
		}
		gw.acc = idp.Account{Issuer: testIssuer}
		gw.renamed = &renamedAccount{id: "id-1", username: "alice.jones"}
		f.passes(t, 4)
		if !gw.renamed.disabled || gw.renamed.logouts != 1 || !done(t, f) {
			t.Fatalf("%+v (want disabled and signed out once more), done %v", gw.renamed, done(t, f))
		}
	})

	t.Run("renamed, and the username is another account's", func(t *testing.T) {
		f, gw := start(t, errors.New("403"))
		f.passes(t, 3)
		gw.acc.ID, gw.writes, gw.disableErr = "id-2", 0, nil
		gw.renamed = &renamedAccount{id: "id-1", username: "alice.jones"}
		f.passes(t, 5)
		if !gw.renamed.disabled || gw.writes != 0 || !f.has(t, onPlatform) || done(t, f) {
			t.Fatalf("%+v, %d writes to the other account, its grant there %v, done %v", gw.renamed, gw.writes, f.has(t, onPlatform), done(t, f))
		}
		f.setState(t, userlifecyclev1alpha1.StateActive)
		f.passes(t, 3)
		if gw.renamed.disabled || gw.writes != 0 {
			t.Fatalf("back to Active: %+v, %d writes to the other account", gw.renamed, gw.writes)
		}
	})
}

// The account is gone and its id was never noted: a grant under spec.username goes only if nobody ever signed in with that name.
func TestWithoutAnIdAHeldNameIsNotDeleted(t *testing.T) {
	for name, held := range map[string]bool{"held by somebody": true, "nobody's": false} {
		t.Run(name, func(t *testing.T) {
			// A grant that names the user is a reason for authn not to give the name away, and nothing more.
			names := &fakeNames{answers: map[string]authn.Verdict{"johndoe": {Reason: authn.ReasonNameBound}}}
			if held {
				names.answers["johndoe"] = authn.Verdict{Reason: authn.ReasonNameClaimed}
			}
			f := namesFixture(t, idp.Account{Issuer: testIssuer}, names, func(cr *userlifecyclev1alpha1.UserLifecycle) {
				cr.Spec.Username = "johndoe"
				cr.Status.AccountDisabledAt = &metav1.Time{Time: time.Now().Add(-time.Hour)}
			}, "johndoe")
			f.passes(t, 6)
			cr, err := f.get(t)
			if err != nil {
				t.Fatal(err)
			}
			if done := cr.Status.Phase == userlifecyclev1alpha1.PhaseDeprovisioned; f.has(t, "johndoe") != held || done == held {
				t.Fatalf("grant there %v, done %v: %+v", f.has(t, "johndoe"), done, cr.Status.Conditions)
			}
		})
	}
}

// A binding that was changed after it was found may be somebody else's by now: it is deleted only as it was seen.
func TestABindingChangedMeanwhileIsNotDeleted(t *testing.T) {
	names := &fakeNames{answers: map[string]authn.Verdict{onPlatform: claimedBy(authn.ClaimedByYou)}}
	f := namesFixture(t, idp.Account{Found: true, ID: "id-1", Issuer: testIssuer}, names, nil, onPlatform)
	rb := &rbacv1.RoleBinding{}
	if err := f.e.kube.Get(t.Context(), client.ObjectKey{Namespace: "tenant-a", Name: "of-" + onPlatform}, rb); err != nil {
		t.Fatal(err)
	}
	seen := rb.DeepCopy()
	rb.Subjects[0].Name = "someone-else"
	if err := f.e.kube.Update(t.Context(), rb); err != nil {
		t.Fatal(err)
	}
	if p := asSeen(seen); p.UID == nil || *p.UID != seen.UID {
		t.Fatalf("the uid is not part of it: %+v", p)
	}
	if err := f.e.kube.Delete(t.Context(), seen, asSeen(seen)); !apierrors.IsConflict(err) {
		t.Fatalf("err = %v, want a conflict", err)
	}
	if !f.has(t, onPlatform) {
		t.Fatal("the changed binding was deleted")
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
	if err := f.e.Update(t.Context(), stored(t, f.e.kube, cr)); err != nil {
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

// With exact names on, "held" for a username that authn shortens says that the shortened form is held, and nothing about the name as
// it is spelled. If the shortened form is this person's, bindings under the spelled name are not theirs (never deleted, never a reason
// to hold the end back), and identity resources under it are, as the name at the identity provider.
func TestAShortenedUsernameIsNotAPlatformNameButStaysAnIdentityName(t *testing.T) {
	gmGVR := groupmembershipv1alpha1.GroupMembershipGroupVersionResource // real GroupMembership objects: the case the second list is for
	found := idp.Account{Found: true, ID: "id-1", Issuer: testIssuer}
	legacy := authn.Verdict{Reason: authn.ReasonNameHeldLegacy}
	mk := func(name, user string) *unstructured.Unstructured {
		return &unstructured.Unstructured{Object: map[string]interface{}{
			"apiVersion": gmGVR.Group + "/" + gmGVR.Version, "kind": "GroupMembership",
			"metadata": map[string]interface{}{"name": name, "namespace": "tenant-a", "uid": "uid-" + name,
				"labels": map[string]interface{}{userlifecyclev1alpha1.UserLabel: user}},
			// a GroupMembership always names its realm (the CRD requires it): the realm of the UserLifecycle's hook
			"spec": map[string]interface{}{"identityProvider": map[string]interface{}{"realm": "krateo"}}}}
	}
	spelled := userBinding("of-spelled", atProvider)
	f := namesFixture(t, found, &fakeNames{answers: map[string]authn.Verdict{atProvider: legacy, onPlatform: claimedBy(authn.ClaimedByYou)}},
		func(cr *userlifecyclev1alpha1.UserLifecycle) {
			cr.Spec.IdentityResources = []userlifecyclev1alpha1.IdentityResourceRef{{Group: gmGVR.Group, Version: gmGVR.Version, Resource: gmGVR.Resource}}
			cr.Spec.IdentityProvider.Realm = "krateo" // the realm is required on the hook; the GroupMemberships below name the same one
		}, onPlatform)
	f.e.dyn = dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
		map[schema.GroupVersionResource]string{gmGVR: "GroupMembershipList"}, mk("spelled-membership", atProvider), mk("platform-membership", onPlatform))
	if err := f.e.kube.Create(context.Background(), spelled); err != nil {
		t.Fatal(err)
	}
	labelled := userBinding("labelled-platform", onPlatform) // labelled with the spelled name, the subject is the platform name
	labelled.Labels = map[string]string{userlifecyclev1alpha1.UserLabel: atProvider}
	if err := f.e.kube.Create(context.Background(), labelled); err != nil {
		t.Fatal(err)
	}
	cr, _ := f.get(t)
	n := f.e.platformNames(context.Background(), cr)
	if n.reason != userlifecyclev1alpha1.ReasonNamesConfirmed || !slices.Equal(n.platform, []string{onPlatform}) ||
		!slices.Equal(n.identity, []string{atProvider}) || slices.Contains(n.search, atProvider) {
		t.Fatalf("reason %q platform %v identity %v search %v (%s)", n.reason, n.platform, n.identity, n.search, n.message)
	}
	found2, err := f.e.listGrantsOfPerson(context.Background(), cr, n)
	if err != nil {
		t.Fatal(err)
	}
	var rbs []string
	for _, rb := range found2.roleBindings {
		rbs = append(rbs, rb.Name)
	}
	slices.Sort(rbs)
	var ids []string
	for _, it := range found2.identities {
		ids = append(ids, it.name)
	}
	slices.Sort(ids)
	if !slices.Equal(rbs, []string{"labelled-platform", "of-" + onPlatform}) || !slices.Equal(ids, []string{"platform-membership", "spelled-membership"}) {
		t.Fatalf("found bindings %v, identity resources %v", rbs, ids)
	}
	f.passes(t, 4)
	if !f.has(t, "spelled") {
		t.Fatal("a binding to the spelled name was deleted")
	}
	if f.has(t, onPlatform) {
		t.Fatal("the binding to the platform name is left")
	}
	if _, err := f.e.dyn.Resource(gmGVR).Namespace("tenant-a").Get(context.Background(), "spelled-membership", metav1.GetOptions{}); err == nil {
		t.Fatal("the identity resource under the spelled name is left")
	}
}

// Any other answer for the shortened form leaves it unclear, as it always was; a renamed account's new name is treated the same way.
func TestAShortenedUsernameWhoseShortFormIsNotThePersonsStaysUnclear(t *testing.T) {
	found := idp.Account{Found: true, ID: "id-1", Issuer: testIssuer}
	legacy := authn.Verdict{Reason: authn.ReasonNameHeldLegacy}
	for name, short := range map[string]*fakeNames{
		"another's":     {answers: map[string]authn.Verdict{atProvider: legacy, onPlatform: claimedBy(authn.ClaimedByAnother)}},
		"a local one":   {answers: map[string]authn.Verdict{atProvider: legacy, onPlatform: {Reason: authn.ReasonNameProvisioned}}},
		"held that way": {answers: map[string]authn.Verdict{atProvider: legacy, onPlatform: legacy}},
		"free":          {answers: map[string]authn.Verdict{atProvider: legacy}},
		"an error":      {answers: map[string]authn.Verdict{atProvider: legacy}, err: errors.New("503")},
	} {
		t.Run(name, func(t *testing.T) {
			f := namesFixture(t, found, short, nil)
			cr, _ := f.get(t)
			if n := f.e.platformNames(context.Background(), cr); n.reason != userlifecyclev1alpha1.ReasonIdentityNotChecked || len(n.identity) > 0 {
				t.Fatalf("reason %q identity %v", n.reason, n.identity)
			}
		})
	}
	t.Run("a name already in the shortened form held that way", func(t *testing.T) {
		f := namesFixture(t, found, &fakeNames{answers: map[string]authn.Verdict{onPlatform: legacy}},
			func(cr *userlifecyclev1alpha1.UserLifecycle) { cr.Spec.Username = onPlatform })
		cr, _ := f.get(t)
		if n := f.e.platformNames(context.Background(), cr); n.reason != userlifecyclev1alpha1.ReasonIdentityNotChecked {
			t.Fatalf("reason %q", n.reason)
		}
	})
}

// A renamed account: the new name is held under its shortened form too, and is an identity name as well.
func TestARenamedAccountsShortenedNameIsAnIdentityName(t *testing.T) {
	legacy := authn.Verdict{Reason: authn.ReasonNameHeldLegacy}
	acc := idp.Account{Found: true, ID: "id-1", Issuer: testIssuer, Username: "Bob.Jones"}
	f := namesFixture(t, acc, &fakeNames{answers: map[string]authn.Verdict{
		atProvider: legacy, "Bob.Jones": legacy, onPlatform: claimedBy(authn.ClaimedByYou), "bobjones": claimedBy(authn.ClaimedByYou)}}, nil)
	cr, _ := f.get(t)
	n := f.e.platformNames(context.Background(), cr)
	if n.reason != userlifecyclev1alpha1.ReasonNamesConfirmed || !slices.Equal(n.identity, []string{atProvider, "Bob.Jones"}) ||
		!slices.Equal(n.platform, []string{onPlatform, "bobjones"}) {
		t.Fatalf("reason %q platform %v identity %v (%s)", n.reason, n.platform, n.identity, n.message)
	}
}

// The settled answer keeps the two lists: the spelled name is not looked for among the bindings afterwards either.
func TestSettledNamesKeepTheIdentityNames(t *testing.T) {
	at := metav1.NewTime(time.Now())
	cr := &userlifecyclev1alpha1.UserLifecycle{Spec: userlifecyclev1alpha1.UserLifecycleSpec{Username: atProvider}}
	cr.Status.PlatformUsernames, cr.Status.IdentityResourceUsernames = []string{onPlatform}, []string{atProvider}
	cr.Status.PlatformUsernamesDeterminedAt, cr.Status.DeprovisionedAt = &at, &at
	cr.SetConditions(commonv1.Condition{Type: userlifecyclev1alpha1.TypeNamesChecked, Status: metav1.ConditionTrue})
	n, ok := settledNames(cr, at.Time)
	if !ok || slices.Contains(n.search, atProvider) || !slices.Equal(n.identity, []string{atProvider}) || !slices.Contains(n.search, onPlatform) {
		t.Fatalf("settled %v: search %v identity %v", ok, n.search, n.identity)
	}
}

// A person settled while the shortened username answered "invalid" (exact names off) has no identity-resource names, and the spelled
// name is in the search. When exact names are on later and a binding to the spelled name appears, authn is asked anew before anything
// is deleted: "held" with the shortened form being this person's leaves the binding alone, and the end is reported.
func TestASettledStatusMeetsExactNamesLater(t *testing.T) {
	invalid := authn.Verdict{Reason: authn.ReasonInvalid}
	names := &fakeNames{answers: map[string]authn.Verdict{atProvider: invalid, onPlatform: claimedBy(authn.ClaimedByYou)}}
	f := namesFixture(t, idp.Account{Found: true, ID: "id-1", Issuer: testIssuer}, names, nil)
	now := time.Now()
	f.e.now = func() time.Time { return now }
	f.passes(t, 6)
	cr, _ := f.get(t)
	if len(cr.Status.IdentityResourceUsernames) != 0 || cr.Status.PlatformUsernamesDeterminedAt == nil {
		t.Fatalf("before: identity %v determined %v", cr.Status.IdentityResourceUsernames, cr.Status.PlatformUsernamesDeterminedAt)
	}
	asked := len(names.asked)
	now = now.Add(2 * time.Hour) // the answers of the first hour are not used any more
	names.answers[atProvider] = authn.Verdict{Reason: authn.ReasonNameHeldLegacy}
	if err := f.e.kube.Create(context.Background(), userBinding("of-spelled", atProvider)); err != nil {
		t.Fatal(err)
	}
	f.passes(t, 6)
	if len(names.asked) == asked {
		t.Fatal("a binding under the spelled name appeared and authn was not asked")
	}
	if !f.has(t, "spelled") {
		t.Fatal("a binding under the spelled name was deleted")
	}
	cr, _ = f.get(t)
	if !slices.Equal(cr.Status.IdentityResourceUsernames, []string{atProvider}) || cr.Status.GetCondition(userlifecyclev1alpha1.TypeNamesChecked).Status != metav1.ConditionTrue {
		t.Fatalf("identity %v, NamesChecked %v", cr.Status.IdentityResourceUsernames, cr.Status.GetCondition(userlifecyclev1alpha1.TypeNamesChecked))
	}
}

// A settled person whose username has an @ in it is asked about once a day for thirty days, as a person with a plain name is.
func TestASettledPersonWithAnAtSignIsAskedOnceADay(t *testing.T) {
	account := idp.Account{Found: true, ID: "id-1", Issuer: testIssuer}
	events := func(username string, answers map[string]authn.Verdict) int {
		names := &fakeNames{answers: answers}
		f := namesFixture(t, account, names, func(cr *userlifecyclev1alpha1.UserLifecycle) { cr.Spec.Username = username })
		start := time.Now()
		now := start
		f.e.now = func() time.Time { return now }
		f.passes(t, 6)
		n := 1
		for h := 6; h <= 40*24; h += 6 {
			now = start.Add(time.Duration(h) * time.Hour)
			before := len(names.asked)
			f.passes(t, 2)
			if len(names.asked) > before {
				n++
			}
		}
		return n
	}
	const raw = "alice@example.com"
	invalid := authn.Verdict{Reason: authn.ReasonInvalid}
	withAt := events(raw, map[string]authn.Verdict{raw: invalid, usernames.Normalize(raw): invalid})
	plain := events(atProvider, map[string]authn.Verdict{onPlatform: claimedBy(authn.ClaimedByYou)})
	if withAt != plain || withAt < 29 || withAt > 31 {
		t.Fatalf("days with questions in 40 days: %d with an @, %d with a plain name; want the same, about 30", withAt, plain)
	}
}

// The time written with the names is the time at which authn answered: a remembered answer is written the same at every pass, so the
// controller's own status write does not start the next pass.
func TestTheTimeOfTheNamesIsTheTimeOfTheAnswer(t *testing.T) {
	names := &fakeNames{answers: map[string]authn.Verdict{onPlatform: claimedBy(authn.ClaimedByYou)}}
	f := namesFixture(t, idp.Account{Found: true, ID: "id-1", Issuer: testIssuer}, names, nil, onPlatform)
	now := time.Now().Truncate(time.Second)
	f.e.now = func() time.Time { return now }
	cr, _ := f.get(t)
	written := func() time.Time {
		t.Helper()
		n := f.e.platformNames(context.Background(), cr)
		if !n.determined {
			t.Fatalf("names not determined: %s", n.message)
		}
		setNames(cr, n, metav1.NewTime(now))
		return cr.Status.PlatformUsernamesDeterminedAt.Time
	}
	first := written()
	if !first.Equal(now) {
		t.Fatalf("the first time %v, want the time of the answer %v", first, now)
	}
	asked := len(names.asked)
	now = now.Add(20 * time.Minute)
	if again := written(); !again.Equal(first) || len(names.asked) != asked {
		t.Fatalf("a remembered answer: time %v (was %v), %d new questions", again, first, len(names.asked)-asked)
	}
	now = now.Add(2 * time.Hour)
	if later := written(); !later.Equal(now) || len(names.asked) == asked {
		t.Fatalf("an answer asked again: time %v, want %v, questions %d", later, now, len(names.asked)-asked)
	}
}
