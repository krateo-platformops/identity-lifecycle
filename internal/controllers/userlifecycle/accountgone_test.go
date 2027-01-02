package userlifecycle

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/plumbing/usernames"
	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	at "github.com/krateo-platformops/identity-lifecycle/internal/auditing/auditingtest"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/authn"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
)

// A UserLifecycle for an account that the identity provider does not have any more (spec.deletedAccountID).

// goneGateway is a provider that has just these accounts: username, in lower case as it keeps it, to id. A username is compared as it is spelled.
type goneGateway struct {
	*deleteGateway
	accounts map[string]string
	readErr  error // the account cannot be read by its id
	nameErr  error // the account cannot be read by its username
	disables int
}

func (g *goneGateway) AccountEnabled(_ context.Context, id string) (bool, bool, error) {
	if g.readErr != nil {
		return false, false, g.readErr
	}
	for _, have := range g.accounts {
		if have == id {
			return true, !g.disabled, nil
		}
	}
	return false, false, nil
}

func (g *goneGateway) Account(_ context.Context, username string) (idp.Account, error) {
	if g.nameErr != nil {
		return idp.Account{}, g.nameErr
	}
	id, ok := g.accounts[username]
	if !ok {
		return idp.Account{Issuer: testIssuer}, nil
	}
	return idp.Account{Found: true, ID: id, Username: username, Issuer: testIssuer}, nil
}

func (g *goneGateway) Disable(context.Context, string) (idp.Write, error) {
	g.disables++
	g.disabled = true
	return idp.Write{Method: http.MethodPut, Status: http.StatusNoContent}, nil
}

type goneFx struct {
	*nameFx
	gone *goneGateway
	list *fakeList
}

// newGoneFx: the account is gone, authn holds the username for its id, and a binding, an access request, an invitation and a membership are left.
func newGoneFx(t *testing.T, change ...func(*userlifecyclev1alpha1.UserLifecycle)) *goneFx {
	t.Helper()
	f := &goneFx{nameFx: newNameFx(t, true, append([]func(*userlifecyclev1alpha1.UserLifecycle){func(cr *userlifecyclev1alpha1.UserLifecycle) {
		cr.Status = userlifecyclev1alpha1.UserLifecycleStatus{}
		cr.Spec.DeletedAccountID = accountID
	}}, change...)...)}
	f.gone = &goneGateway{deleteGateway: f.gw, accounts: map[string]string{similarName: similarID}}
	f.list = &fakeList{t: t, f: f.delFx, up: true}
	f.e.gw, f.e.list = f.gone, f.list
	f.e.ul.PlatformUsername.RetireNamed = true
	f.bind(t, userBinding("left", at.Affected), "tenant-b")
	f.objects(t, "mine", accountID)
	f.objects(t, "theirs", similarID)
	return f
}

func (f *goneFx) bound(t *testing.T) bool {
	t.Helper()
	err := f.e.kube.Get(context.Background(), client.ObjectKey{Namespace: "tenant-b", Name: "left"}, &rbacv1.RoleBinding{})
	if err != nil && !apierrors.IsNotFound(err) {
		t.Fatal(err)
	}
	return err == nil
}

// until passes, a minute apart, until the condition holds.
func (f *goneFx) until(t *testing.T, what string, holds func() bool) {
	t.Helper()
	for i := 0; i < 200; i++ {
		if holds() {
			return
		}
		f.pass(t)
		f.clk.Advance(time.Minute)
	}
	if f.nameFx.gone(t) {
		t.Fatalf("%s did not come: the UserLifecycle is gone", what)
	}
	cr := f.ul(t)
	t.Fatalf("%s did not come: deletion %+v, retirement %+v, GrantsRemoved %+v, block %+v", what, cr.Status.AccountDeletion, cr.Status.UsernameRetirement,
		cr.GetCondition(userlifecyclev1alpha1.TypeGrantsRemoved), cr.Status.UsernameBlock)
}

func (f *goneFx) recorded(t *testing.T) func() bool {
	return func() bool { return !f.nameFx.gone(t) && deletionFinished(f.ul(t)) }
}

// finished: the username is retired, and everything that names the account is gone, the UserLifecycle last.
func (f *goneFx) finished(t *testing.T) {
	t.Helper()
	f.until(t, "the end", func() bool { return f.nameFx.gone(t) })
	if p := f.authn.people[at.Affected]; p == nil || !p.retired {
		t.Fatalf("not retired: %+v", p)
	}
	f.wantObjects(t, "mine", false, "at the end")
	f.othersKeepAll(t)
	if f.bound(t) {
		t.Fatal("the binding is still there")
	}
	if len(f.gw.deleted) != 0 || recordsOf(f.reconcileFixture, auditActionUserDelete, audit.OutcomeSuccess) != 0 {
		t.Fatalf("no account was there to delete: %v", f.gw.deleted)
	}
}

// leftForRetirement: the end of access has deleted the membership, as for everybody, and not the request and the invitation. One that is made
// after that is the retirement's to delete.
func (f *goneFx) leftForRetirement(t *testing.T) {
	t.Helper()
	if f.has(t, "mine-membership") {
		t.Fatal("the end of access left the membership")
	}
	f.membership(t, "mine-membership", accountID, nil)
	f.wantObjects(t, "mine", true, "before the retirement")
}

func (f *goneFx) othersKeepAll(t *testing.T) {
	t.Helper()
	f.wantObjects(t, "theirs", true, "the other person's")
	if p := f.authn.people[similarName]; p.blocked || p.retired {
		t.Fatalf("the similar username was touched: %+v", p)
	}
}

// untouched: nothing was asked of authn or the provider that changes anything, and nothing of the cluster is changed.
func (f *goneFx) untouched(t *testing.T) {
	t.Helper()
	if n := f.authn.count(authn.SessionEndPath) + f.authn.count(authn.RetirePath) + f.authn.count(authn.SessionUnblockPath); n != 0 || f.gone.disables != 0 || len(f.gw.deleted) != 0 {
		t.Fatalf("%v, %d disabled, %v deleted", f.authn.calls, f.gone.disables, f.gw.deleted)
	}
	f.wantObjects(t, "mine", true, "nothing is done")
	f.othersKeepAll(t)
	if !f.bound(t) || f.marked(t, "owned") {
		t.Fatal("a binding is deleted, or a namespace marked")
	}
	if len(f.list.sent) != 0 {
		t.Fatalf("listed: %s", f.list.kinds())
	}
}

func TestAnAccountThatIsGoneIsRetired(t *testing.T) {
	capitals := strings.ToUpper(at.Affected[:1]) + at.Affected[1:]
	for name, c := range map[string]struct {
		change func(*userlifecyclev1alpha1.UserLifecycle)
		set    func(*goneFx)
	}{
		"as authn has it":                    {},
		"with a capital letter":              {change: func(cr *userlifecyclev1alpha1.UserLifecycle) { cr.Spec.Username = capitals }},
		"reserved, nobody has signed in":     {set: func(f *goneFx) { f.authn.people[at.Affected].reserved = true }},
		"blocked at authn already":           {set: func(f *goneFx) { p := f.authn.people[at.Affected]; p.blocked, p.blockedAt = true, f.clk.Now() }},
		"without any period of the deletion": {set: func(f *goneFx) { f.e.ul.AccountDeletion.AfterAccessEnded = 0 }},
	} {
		t.Run(name, func(t *testing.T) {
			f := newGoneFx(t, func(cr *userlifecyclev1alpha1.UserLifecycle) {
				if c.change != nil {
					c.change(cr)
				}
			})
			if c.set != nil {
				c.set(f)
			}
			var notedAt time.Time
			f.authn.before = func(path, _ string) {
				if path != authn.RetirePath {
					return
				}
				// What is stored before authn retires anything.
				cr := f.ul(t)
				if d := cr.Status.AccountDeletion; d == nil || d.State != userlifecyclev1alpha1.AccountDeletionDeleted || d.DeletedAt == nil || d.IntentRecordedAt != nil ||
					cr.GetCondition(userlifecyclev1alpha1.TypeGrantsRemoved).Status != metav1.ConditionTrue {
					t.Errorf("retired before it is noted that the account is gone and its access ended: %+v", d)
				} else {
					notedAt = d.DeletedAt.Time
				}
				if f.bound(t) {
					t.Error("retired before the access ended")
				}
			}
			f.finished(t)
			if f.gone.disables != 0 {
				t.Errorf("%d account(s) disabled", f.gone.disables)
			}
			if _, spelled := f.authn.people[capitals]; spelled {
				t.Error("a username that nobody has signed in with was blocked")
			}
			if f.list.kinds() != "[blocked deleted]" || !f.list.sent[1].At.Equal(notedAt) || f.list.sent[1].AccountID != accountID {
				t.Errorf("listed %+v, noted at %s", f.list.sent, notedAt)
			}
			if found := f.NotAllowed(t); len(found) != 0 {
				t.Errorf("records that the audit library does not allow: %v", found)
			}
		})
	}
}

// Every reason for which nothing is done, and that it goes on once the reason is gone.
func TestNothingIsDoneForANamedAccount(t *testing.T) {
	const elsewhere = "somebody-else"
	// Three spellings of one name: as it is written, in lower case, and as authn gives it. The provider of these tests tells them apart.
	const written, lower, given = "Jo_Smith", "jo_smith", "josmith"
	if strings.ToLower(written) != lower || usernames.Normalize(written) != given {
		t.Fatalf("the three spellings are not what the cases need: %q, %q", strings.ToLower(written), usernames.Normalize(written))
	}
	fails := errors.New("502")
	for name, c := range map[string]struct {
		change func(*userlifecyclev1alpha1.UserLifecycle)
		hold   func(*goneFx)
		reason string
		says   string
		lift   func(*goneFx) // nil: it does not go away
	}{
		"the account exists": {
			hold:   func(f *goneFx) { f.gone.accounts[at.Affected] = accountID },
			reason: userlifecyclev1alpha1.ReasonNamedAccountExists, says: "exists at the identity provider",
			lift: func(f *goneFx) { delete(f.gone.accounts, at.Affected) },
		},
		"the account exists, enabled and under another name": {
			hold:   func(f *goneFx) { f.gone.accounts[elsewhere], f.gone.disabled = accountID, false },
			reason: userlifecyclev1alpha1.ReasonNamedAccountExists,
			lift:   func(f *goneFx) { delete(f.gone.accounts, elsewhere); f.gone.disabled = true },
		},
		"another account has the username": {
			hold:   func(f *goneFx) { f.gone.accounts[at.Affected] = otherAccount },
			reason: userlifecyclev1alpha1.ReasonUsernameTaken, says: "another id",
			lift: func(f *goneFx) { delete(f.gone.accounts, at.Affected) },
		},
		"another account has the username, written here with capitals": {
			change: func(cr *userlifecyclev1alpha1.UserLifecycle) { cr.Spec.Username = strings.ToUpper(at.Affected) },
			hold:   func(f *goneFx) { f.gone.accounts[at.Affected] = otherAccount },
			reason: userlifecyclev1alpha1.ReasonUsernameTaken,
			lift:   func(f *goneFx) { delete(f.gone.accounts, at.Affected) },
		},
		"another account has the username in lower case, and authn knows nobody of the name": {
			change: func(cr *userlifecyclev1alpha1.UserLifecycle) { cr.Spec.Username = written },
			hold:   func(f *goneFx) { f.gone.accounts[lower] = otherAccount },
			reason: userlifecyclev1alpha1.ReasonUsernameTaken, says: lower,
		},
		"another account has the username as authn gives it, and authn knows nobody of the name": {
			change: func(cr *userlifecyclev1alpha1.UserLifecycle) { cr.Spec.Username = written },
			hold:   func(f *goneFx) { f.gone.accounts[given] = otherAccount },
			reason: userlifecyclev1alpha1.ReasonUsernameTaken, says: given,
		},
		"another account has a further username of the id": {
			hold: func(f *goneFx) {
				f.authn.people[elsewhere] = &standInPerson{subject: accountID}
				f.gone.accounts[elsewhere] = otherAccount
			},
			reason: userlifecyclev1alpha1.ReasonUsernameTaken, says: elsewhere,
			lift: func(f *goneFx) { delete(f.gone.accounts, elsewhere) },
		},
		"authn has the username for another identity": {
			hold:   func(f *goneFx) { f.authn.people[at.Affected].subject = otherAccount },
			reason: userlifecyclev1alpha1.ReasonUsernameOfAnother,
			lift:   func(f *goneFx) { f.authn.people[at.Affected].subject = accountID },
		},
		"authn has it blocked and does not keep whose it was": {
			hold:   func(f *goneFx) { *f.authn.people[at.Affected] = standInPerson{blocked: true, blockedAt: f.clk.Now()} },
			reason: userlifecyclev1alpha1.ReasonUsernameOfAnother, says: "does not keep whose it was",
			lift: func(f *goneFx) { f.authn.people[at.Affected].subject = accountID },
		},
		"authn holds no proof": {
			hold:   func(f *goneFx) { delete(f.authn.people, at.Affected) },
			reason: userlifecyclev1alpha1.ReasonUsernameNotProven, says: "holds no proof",
			lift: func(f *goneFx) { f.authn.people[at.Affected] = &standInPerson{subject: accountID} },
		},
		"authn knows the id under another username": {
			hold: func(f *goneFx) {
				delete(f.authn.people, at.Affected)
				f.authn.people[elsewhere] = &standInPerson{subject: accountID}
			},
			reason: userlifecyclev1alpha1.ReasonUsernameNotProven, says: elsewhere,
		},
		"authn cannot say whose it is": {
			hold: func(f *goneFx) {
				delete(f.authn.people, at.Affected)
				f.authn.unassigned = []string{at.Affected}
			},
			reason: userlifecyclev1alpha1.ReasonUsernameNamesUnclear,
			lift: func(f *goneFx) {
				f.authn.people[at.Affected], f.authn.unassigned = &standInPerson{subject: accountID}, nil
			},
		},
		"the account cannot be read by its id": {
			hold:   func(f *goneFx) { f.gone.readErr = fails },
			reason: userlifecyclev1alpha1.ReasonUsernameNotRetired, says: "did not say whether the account exists",
			lift: func(f *goneFx) { f.gone.readErr = nil },
		},
		"the username cannot be read": {
			hold:   func(f *goneFx) { f.gone.nameErr = fails },
			reason: userlifecyclev1alpha1.ReasonUsernameNotRetired, says: "did not say who has the username",
			lift: func(f *goneFx) { f.gone.nameErr = nil },
		},
		"authn does not answer the question for the id": {
			hold:   func(f *goneFx) { f.authn.fail[authn.LookupPath] = "503 Unavailable" },
			reason: userlifecyclev1alpha1.ReasonUsernameNotRetired, says: "did not say which usernames",
			lift: func(f *goneFx) { delete(f.authn.fail, authn.LookupPath) },
		},
		"authn does not know the issuer": {
			hold:   func(f *goneFx) { f.authn.fail[authn.LookupPath] = "400 IssuerUnknown" },
			reason: userlifecyclev1alpha1.ReasonUsernameNotRetired,
			lift:   func(f *goneFx) { delete(f.authn.fail, authn.LookupPath) },
		},
		"authn does not answer the question for the username": {
			hold: func(f *goneFx) {
				delete(f.authn.people, at.Affected)
				f.authn.fail[authn.Path] = "503 Unavailable"
			},
			reason: userlifecyclev1alpha1.ReasonUsernameNotRetired, says: "did not say whose the username is",
			lift: func(f *goneFx) {
				f.authn.people[at.Affected] = &standInPerson{subject: accountID}
				delete(f.authn.fail, authn.Path)
			},
		},
		"retiring is off": {
			hold:   func(f *goneFx) { f.e.ul.PlatformUsername.Retire = false },
			reason: userlifecyclev1alpha1.ReasonRetirementNotAvailable,
			lift:   func(f *goneFx) { f.e.ul.PlatformUsername.Retire = true },
		},
		"the field is not limited to those who may write it": {
			hold:   func(f *goneFx) { f.e.ul.PlatformUsername.RetireNamed = false },
			reason: userlifecyclev1alpha1.ReasonRetirementNotAvailable, says: "userLifecycle.accountDeletion.requestPolicy.enabled",
			lift: func(f *goneFx) { f.e.ul.PlatformUsername.RetireNamed = true },
		},
		"no identity provider is named": {
			change: func(cr *userlifecyclev1alpha1.UserLifecycle) { cr.Spec.IdentityProvider = nil },
			reason: userlifecyclev1alpha1.ReasonRetirementNotAvailable,
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newGoneFx(t, func(cr *userlifecyclev1alpha1.UserLifecycle) {
				if c.change != nil {
					c.change(cr)
				}
			})
			if c.hold != nil {
				c.hold(f)
			}
			for i := 0; i < 20; i++ {
				f.pass(t)
				f.clk.Advance(5 * time.Minute)
			}
			cr := f.ul(t)
			if r := f.retirement(t); r.Reason != c.reason || r.State != userlifecyclev1alpha1.RetirementBlocked || !strings.Contains(r.Message, c.says) || r.Message == "" {
				t.Fatalf("status %+v", r)
			}
			if cr.Status.AccountID != "" || cr.Status.AccountDeletion != nil || cr.Status.UsernameBlock != nil {
				t.Fatalf("status %+v", cr.Status)
			}
			// Where somebody did not answer the pass ends with the error, as for every other question: Ready is NotObserved then, and the
			// reason is in the status all the same.
			ready, synced := cr.GetCondition(commonv1.TypeReady), cr.GetCondition(commonv1.TypeSynced).Status
			if c.reason == userlifecyclev1alpha1.ReasonUsernameNotRetired {
				if ready.Reason != commonv1.ReasonNotObserved || synced != metav1.ConditionFalse {
					t.Fatalf("no answer: Ready %+v, Synced %s", ready, synced)
				}
			} else if ready.Status != metav1.ConditionFalse || synced != metav1.ConditionTrue || !strings.Contains(ready.Message, f.retirement(t).Message) {
				t.Fatalf("Ready %+v, Synced %s", ready, synced)
			}
			f.untouched(t)
			if c.lift != nil {
				c.lift(f)
				f.finished(t)
			}
		})
	}
}

// Without the field it is as ever: an account that is not there is noted, and nothing is retired.
func TestWithoutTheFieldAnAccountThatIsGoneIsNotRetired(t *testing.T) {
	f := newGoneFx(t, func(cr *userlifecyclev1alpha1.UserLifecycle) { cr.Spec.DeletedAccountID = "" })
	for i := 0; i < 40; i++ {
		f.pass(t)
		f.clk.Advance(5 * time.Minute)
	}
	cr := f.ul(t)
	if cr.Status.AccountNotFound == nil || cr.Status.AccountID != "" || cr.Status.UsernameRetirement != nil || cr.Status.AccountDeletion != nil || len(f.authn.calls) != 0 {
		t.Fatalf("status %+v, calls %v", cr.Status, f.authn.calls)
	}
	// Written later, it is acted on.
	cr.Spec.DeletedAccountID = accountID
	if err := f.e.kube.Update(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	f.finished(t)
}

// A UserLifecycle that is about another account ends that one's access, and the field changes nothing of it.
func TestTheNamedAccountIsNotTheOneTheLifecycleIsAbout(t *testing.T) {
	f := newGoneFx(t, func(cr *userlifecyclev1alpha1.UserLifecycle) { cr.Spec.DeletedAccountID = "" })
	f.gone.accounts[at.Affected], f.gone.disabled = otherAccount, false
	f.authn.people[at.Affected].subject = otherAccount
	f.until(t, "the disabling", func() bool { return f.ul(t).Status.AccountDisabledAt != nil })
	f.pass(t) // one that begins with the account noted
	cr := f.ul(t)
	if cr.Status.AccountID != otherAccount || cr.Status.UsernameRetirement != nil {
		t.Fatalf("without the field: about %q, retirement %+v", cr.Status.AccountID, cr.Status.UsernameRetirement)
	}
	cr.Spec.DeletedAccountID = accountID
	if err := f.e.kube.Update(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	f.until(t, "the end of access", func() bool {
		return f.ul(t).GetCondition(userlifecyclev1alpha1.TypeGrantsRemoved).Status == metav1.ConditionTrue
	})
	cr = f.ul(t)
	if r := f.retirement(t); r.Reason != userlifecyclev1alpha1.ReasonNamedOtherAccount || cr.Status.AccountID != otherAccount || deletionFinished(cr) || f.authn.count(authn.RetirePath) != 0 {
		t.Fatalf("retirement %+v, about %q, calls %v", r, cr.Status.AccountID, f.authn.calls)
	}
	f.wantObjects(t, "mine", true, "of the named account")
}

// This lifecycle disabled the account, and somebody deleted it at the provider: with the field the date of the deletion is not waited for.
func TestAnAccountThatSomebodyDeletedAfterTheDisabling(t *testing.T) {
	f := newGoneFx(t, func(cr *userlifecyclev1alpha1.UserLifecycle) { cr.Spec.DeletedAccountID = "" })
	f.gone.accounts[at.Affected], f.gone.disabled = accountID, false
	f.until(t, "the disabling", func() bool { return f.ul(t).Status.AccountDisabledAt != nil })
	cr, from := f.ul(t), f.clk.Now()
	cr.Spec.DeletedAccountID = accountID
	if err := f.e.kube.Update(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	// While it is there its access ends as for everybody, and it is neither deleted nor retired before its date.
	f.until(t, "the end of access", func() bool {
		return f.ul(t).GetCondition(userlifecyclev1alpha1.TypeGrantsRemoved).Status == metav1.ConditionTrue
	})
	if r := f.retirement(t); r.Reason != userlifecyclev1alpha1.ReasonNamedAccountExists || f.del(t) == nil || f.del(t).State != userlifecyclev1alpha1.AccountDeletionWaiting || f.authn.count(authn.RetirePath) != 0 {
		t.Fatalf("retirement %+v, deletion %+v", r, f.del(t))
	}
	delete(f.gone.accounts, at.Affected)
	f.finished(t)
	if f.clk.Now().Sub(from) >= delPeriod {
		t.Fatal("the period of a deletion was waited for")
	}
}

// The account is there again: nothing of it is retired, and it is kept disabled, whether or not it was noted as gone.
func TestTheNamedAccountComesBack(t *testing.T) {
	for name, noted := range map[string]bool{"before it is noted as gone": false, "after": true} {
		t.Run(name, func(t *testing.T) {
			f := newGoneFx(t)
			reason := userlifecyclev1alpha1.ReasonNamedAccountExists
			if f.passes(t, 2); noted {
				f.until(t, "the note", f.recorded(t))
				f.leftForRetirement(t)
				reason = userlifecyclev1alpha1.ReasonRetirementAccountExists
			}
			f.gone.accounts["again"], f.gone.disabled = accountID, false
			for i := 0; i < 30; i++ {
				f.pass(t)
				f.clk.Advance(5 * time.Minute)
			}
			if r := f.retirement(t); r.Reason != reason || f.authn.count(authn.RetirePath) != 0 || f.gone.disables != 1 || deletionFinished(f.ul(t)) != noted {
				t.Fatalf("retirement %+v, %d disabled, calls %v", r, f.gone.disables, f.authn.calls)
			}
			if !noted { // the retirement has not begun: what the end of access deletes is gone, and nothing else
				f.leftForRetirement(t)
			}
			f.wantObjects(t, "mine", true, "the account is there")
		})
	}
}

// What was true when the account was noted as gone is asked again right before the username is retired.
func TestTheUsernameIsLookedAtAgainBeforeItIsRetired(t *testing.T) {
	for name, c := range map[string]struct {
		hold   func(*goneFx)
		reason string
		lift   func(*goneFx)
	}{
		"another account took it": {func(f *goneFx) { f.gone.accounts[at.Affected] = otherAccount }, userlifecyclev1alpha1.ReasonUsernameTaken,
			func(f *goneFx) { delete(f.gone.accounts, at.Affected) }},
		"another identity has it at authn": {func(f *goneFx) { f.authn.people[at.Affected].subject = otherAccount }, userlifecyclev1alpha1.ReasonUsernameOfAnother,
			func(f *goneFx) { f.authn.people[at.Affected].subject = accountID }},
		"authn does not keep whose it is any more": {func(f *goneFx) { f.authn.people[at.Affected].subject = "" }, userlifecyclev1alpha1.ReasonUsernameOfAnother,
			func(f *goneFx) { f.authn.people[at.Affected].subject = accountID }},
		"authn knows nobody of the name": {func(f *goneFx) { delete(f.authn.people, at.Affected) }, userlifecyclev1alpha1.ReasonUsernameNotProven,
			func(f *goneFx) { f.authn.people[at.Affected] = &standInPerson{subject: accountID} }},
		"the field is not limited any more": {func(f *goneFx) { f.e.ul.PlatformUsername.RetireNamed = false }, userlifecyclev1alpha1.ReasonRetirementNotAvailable,
			func(f *goneFx) { f.e.ul.PlatformUsername.RetireNamed = true }},
		"the provider does not answer": {func(f *goneFx) { f.gone.nameErr = errors.New("502") }, userlifecyclev1alpha1.ReasonUsernameNotRetired,
			func(f *goneFx) { f.gone.nameErr = nil }},
	} {
		t.Run(name, func(t *testing.T) {
			f := newGoneFx(t)
			f.until(t, "the note", f.recorded(t))
			f.leftForRetirement(t)
			c.hold(f)
			for i := 0; i < 30; i++ {
				f.pass(t)
				f.clk.Advance(5 * time.Minute)
			}
			if r := f.retirement(t); r.Reason != c.reason || r.RetiredAt != nil || f.authn.count(authn.RetirePath) != 0 {
				t.Fatalf("retirement %+v, calls %v", r, f.authn.calls)
			}
			f.wantObjects(t, "mine", true, name)
			held := heldAccounts([]userlifecyclev1alpha1.UserLifecycle{*f.ul(t)}, f.clk.Now())
			if len(held) != 1 || held[0].Reason != c.reason || !slices.Contains(retirementReasons, c.reason) {
				t.Fatalf("counted as held: %+v", held)
			}
			c.lift(f)
			f.finished(t)
		})
	}
}

// The note waits for what would make the account again, and for a pause.
func TestAGoneAccountThatWouldBeMadeAgain(t *testing.T) {
	f := newGoneFx(t, func(cr *userlifecyclev1alpha1.UserLifecycle) { cr.Spec.AccountDeletionPaused = true })
	open := &accessrequestv1alpha1.AccessRequest{ObjectMeta: metav1.ObjectMeta{Namespace: "ns1", Name: "open"}}
	open.Spec.Username, open.Spec.Decision = at.Affected, accessrequestv1alpha1.DecisionApproved
	if err := f.e.kube.Create(context.Background(), open); err != nil {
		t.Fatal(err)
	}
	f.until(t, "the pause", func() bool { d := f.del(t); return d != nil && d.State == userlifecyclev1alpha1.AccountDeletionPaused })
	cr := f.ul(t)
	cr.Spec.AccountDeletionPaused = false
	if err := f.e.kube.Update(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	f.until(t, "the open request", func() bool { d := f.del(t); return d != nil && d.Reason == userlifecyclev1alpha1.ReasonDeletionRequest })
	for i := 0; i < 20; i++ {
		f.pass(t)
		f.clk.Advance(5 * time.Minute)
	}
	if deletionFinished(f.ul(t)) || f.authn.count(authn.RetirePath) != 0 {
		t.Fatalf("calls %v", f.authn.calls)
	}
	if err := f.e.kube.Delete(context.Background(), open); err != nil {
		t.Fatal(err)
	}
	f.finished(t)
}
