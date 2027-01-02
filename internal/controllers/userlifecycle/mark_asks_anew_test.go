package userlifecycle

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	at "github.com/krateo-platformops/identity-lifecycle/internal/auditing/auditingtest"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/authn"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
)

func addNamespace(t *testing.T, f *reconcileFixture, name, owner string) {
	t.Helper()
	if err := f.e.kube.Create(context.Background(), tenantNS(name, owner)); err != nil {
		t.Fatal(err)
	}
}

// settledPerson is a person whose end is finished, after the window, with one namespace that is marked.
func settledPerson(t *testing.T, check nameChecker) (*reconcileFixture, *testClock) {
	t.Helper()
	f, clk := notedFixture(t, check, idp.Account{Found: true, ID: "id-1", Issuer: testIssuer}, map[string]string{"ns-first": onPlatform})
	f.passes(t, 3)
	clk.Advance(11 * time.Minute)
	f.passes(t, 2)
	clk.Advance(time.Minute)
	f.passes(t, 2)
	if got := markedNamespaces(t, f); !slices.Equal(got, []string{"ns-first"}) {
		t.Fatalf("the starting point: marked %v", got)
	}
	cr, err := f.get(t)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := settledNames(cr, clk.Now()); !ok {
		t.Fatalf("the starting point: the person is not settled: %+v", cr.Status.Conditions)
	}
	clk.Advance(20 * time.Minute) // authn's answer is remembered, and is not of this moment
	return f, clk
}

// The name has another holder since authn's last answer: its namespace is not marked, and authn is not asked at every pass for it.
func TestAuthnIsAskedRightBeforeAMark(t *testing.T) {
	names := newcomersNames()
	f, _ := settledPerson(t, names)
	names.answers[onPlatform] = claimedBy(authn.ClaimedByAnother)
	addNamespace(t, f, "ns-late", onPlatform)
	before := len(names.asked)
	f.passes(t, 2)
	if got := markedNamespaces(t, f); !slices.Equal(got, []string{"ns-first"}) {
		t.Fatalf("marked %v on an answer that does not hold any more", got)
	}
	if len(names.asked) == before {
		t.Fatal("authn was not asked")
	}
	cr, _ := f.get(t)
	if c := cr.GetCondition(userlifecyclev1alpha1.TypeNamesChecked); c.Reason != userlifecyclev1alpha1.ReasonNameHeldByAnother {
		t.Fatalf("NamesChecked %s/%s: %s", c.Status, c.Reason, c.Message)
	}
	before = len(names.asked)
	f.passes(t, 5)
	if n := len(names.asked) - before; n != 0 {
		t.Fatalf("%d more questions while nothing changed", n)
	}
}

// The name is still the person's: the mark is set after a new question. With every namespace marked nothing is asked.
func TestAMarkIsSetAfterANewAnswer(t *testing.T) {
	names := newcomersNames()
	f, _ := settledPerson(t, names)
	addNamespace(t, f, "ns-late", onPlatform)
	before := len(names.asked)
	f.passes(t, 2)
	if got := markedNamespaces(t, f); !slices.Equal(got, []string{"ns-first", "ns-late"}) {
		t.Fatalf("marked %v", got)
	}
	if len(names.asked) == before {
		t.Fatal("authn was not asked")
	}
	before = len(names.asked)
	f.passes(t, 5)
	if n := len(names.asked) - before; n != 0 {
		t.Fatalf("%d questions with nothing to mark", n)
	}
}

// The username belongs to another account by the time of the mark: nothing under it is marked.
func TestNothingIsMarkedOnceTheAccountChanged(t *testing.T) {
	names := newcomersNames()
	f, _ := settledPerson(t, names)
	addNamespace(t, f, "ns-late", onPlatform)
	gw := f.e.gw.(*accountGateway)
	f.e.gw = &replacedAt{accountGateway: gw, look: 2} // the first look of Update still finds the account, the one before the mark does not
	f.passes(t, 3)
	if got := markedNamespaces(t, f); !slices.Equal(got, []string{"ns-first"}) {
		t.Fatalf("marked %v", got)
	}
}

// Another account has the username of a finished deactivation, enabled or not. A namespace that carries the name after that is not marked
// and the mark that is there stays. Where the account is disabled the namespace is named, and authn is not asked at every pass.
func TestNoNewMarkWhileAnotherAccountHasTheUsername(t *testing.T) {
	for _, disabled := range []bool{true, false} {
		t.Run(fmt.Sprintf("disabled=%v", disabled), func(t *testing.T) {
			names := newcomersNames()
			f, _ := settledPerson(t, names)
			gw := f.e.gw.(*accountGateway)
			gw.acc.ID, gw.disabled = "id-2", disabled
			addNamespace(t, f, "ns-late", onPlatform)
			f.passes(t, 4)
			if got := markedNamespaces(t, f); !slices.Equal(got, []string{"ns-first"}) {
				t.Fatalf("marked %v while another account has the username", got)
			}
			if !disabled {
				return
			}
			cr, _ := f.get(t)
			c := cr.GetCondition(userlifecyclev1alpha1.TypeGrantsRemoved)
			if c.Status != metav1.ConditionFalse || c.Reason != userlifecyclev1alpha1.ReasonNamespaceOwnerUnproven || !strings.Contains(c.Message, "ns-late") {
				t.Fatalf("GrantsRemoved %s/%s: %s", c.Status, c.Reason, c.Message)
			}
			before := len(names.asked)
			f.passes(t, 5)
			if n := len(names.asked) - before; n != 0 {
				t.Fatalf("%d more questions while nothing changed", n)
			}
		})
	}
}

// The same in a pass that has something else to do: here the sign-out is not recorded. It is done, and the namespace is named and not marked,
// whether authn answers or not.
func TestNoNewMarkInAPassThatDoesSomethingElse(t *testing.T) {
	for _, silent := range []bool{false, true} {
		t.Run(fmt.Sprintf("authn silent=%v", silent), func(t *testing.T) {
			names := newcomersNames()
			f, clk := settledPerson(t, names)
			ev := &eventLog{}
			f.e.rec = ev
			gw := f.e.gw.(*accountGateway)
			gw.acc.ID, gw.disabled = "id-2", true
			addNamespace(t, f, "ns-late", onPlatform)
			cr, _ := f.get(t)
			cr.Status.SessionsLoggedOutAt = nil
			if err := f.e.kube.Status().Update(context.Background(), cr); err != nil {
				t.Fatal(err)
			}
			if silent {
				names.err = errors.New("503")
			}
			f.pass(t)
			if cr, _ = f.get(t); cr.Status.SessionsLoggedOutAt == nil {
				t.Fatal("the pass did nothing: the sign-out is not recorded")
			}
			if got := markedNamespaces(t, f); !slices.Equal(got, []string{"ns-first"}) {
				t.Fatalf("marked %v while another account has the username", got)
			}
			if n := ev.count(reasonOwnerUnproven); n != 1 {
				t.Fatalf("the namespace was named %d time(s) in that pass, want once", n)
			}
			names.err = nil
			f.passes(t, 2)
			clk.Advance(signInWindow + time.Minute)
			f.passes(t, 3)
			if got := markedNamespaces(t, f); !slices.Equal(got, []string{"ns-first"}) {
				t.Fatalf("marked %v after the window", got)
			}
			cr, _ = f.get(t)
			if c := cr.GetCondition(userlifecyclev1alpha1.TypeGrantsRemoved); c.Reason != userlifecyclev1alpha1.ReasonNamespaceOwnerUnproven || !strings.Contains(c.Message, "ns-late") {
				t.Fatalf("GrantsRemoved %s/%s: %s", c.Status, c.Reason, c.Message)
			}
		})
	}
}

// A renamed person's leave is done: a namespace of the account that has the username now is neither marked nor named.
func TestNoNewMarkForARenamedPerson(t *testing.T) {
	f, _ := settledPerson(t, newcomersNames())
	gw := f.e.gw.(*accountGateway)
	gw.renamed = &renamedAccount{id: "id-1", username: "elsewhere", disabled: true}
	gw.acc.ID, gw.disabled = "id-2", false
	addNamespace(t, f, "ns-late", onPlatform)
	f.passes(t, 4)
	if got := markedNamespaces(t, f); !slices.Equal(got, []string{"ns-first"}) {
		t.Fatalf("marked %v", got)
	}
	cr, _ := f.get(t)
	if c := cr.GetCondition(userlifecyclev1alpha1.TypeGrantsRemoved); c.Status != metav1.ConditionTrue {
		t.Fatalf("GrantsRemoved %s/%s: %s", c.Status, c.Reason, c.Message)
	}
}

// replacedAt is a provider at which the username leads to another account from the given look on.
type replacedAt struct {
	*accountGateway
	look, looks int
}

func (g *replacedAt) Account(ctx context.Context, username string) (idp.Account, error) {
	if g.looks++; g.looks == g.look {
		g.acc.ID = "id-2"
	}
	return g.accountGateway.Account(ctx, username)
}

// authn is silent at the moment of the mark: the names it confirmed within the hour are marked all the same.
func TestASilentAuthnDoesNotHoldBackTheMarkOfAProvenName(t *testing.T) {
	names := newcomersNames()
	f, clk := settledPerson(t, names)
	names.err = errors.New("503")
	addNamespace(t, f, "ns-late", onPlatform)
	f.pass(t)
	if got := markedNamespaces(t, f); !slices.Equal(got, []string{"ns-first", "ns-late"}) {
		t.Fatalf("marked %v", got)
	}
	// The answer is older than an hour: nothing proves the name any more, and nothing is reported as done.
	clk.Advance(2 * time.Hour)
	addNamespace(t, f, "ns-later", onPlatform)
	f.passes(t, 2)
	if got := markedNamespaces(t, f); !slices.Equal(got, []string{"ns-first", "ns-late"}) {
		t.Fatalf("marked %v with no answer of the last hour", got)
	}
	cr, _ := f.get(t)
	if c := cr.GetCondition(userlifecyclev1alpha1.TypeGrantsRemoved); c.Status == metav1.ConditionTrue {
		t.Fatalf("GrantsRemoved is True: %s", c.Message)
	}
	names.err = nil
	f.passes(t, 2)
	if got := markedNamespaces(t, f); !slices.Equal(got, []string{"ns-first", "ns-late", "ns-later"}) {
		t.Fatalf("marked %v once authn answers", got)
	}
}

// authn answers for one name and is silent for the other: the one that has another holder by now is not marked, the other one is.
func TestWhatAuthnSaidBeforeItWentSilentCounts(t *testing.T) {
	check := &failingFor{fakeNames: newcomersNames(), fails: map[string]error{}}
	check.answers[atProvider] = claimedBy(authn.ClaimedByYou)
	f, _ := settledPerson(t, check)
	check.answers[atProvider], check.fails[onPlatform] = claimedBy(authn.ClaimedByAnother), errors.New("503")
	addNamespace(t, f, "ns-spelled", atProvider)
	addNamespace(t, f, "ns-platform", onPlatform)
	f.pass(t)
	if got := markedNamespaces(t, f); !slices.Equal(got, []string{"ns-first", "ns-platform"}) {
		t.Fatalf("marked %v", got)
	}
}

// No mark can be set without the policy that limits the controller: authn is not asked for one.
func TestAuthnIsNotAskedForAMarkThatCannotBeSet(t *testing.T) {
	names := &fakeNames{answers: map[string]authn.Verdict{at.Affected: claimedBy(authn.ClaimedByYou)}}
	x := namesFx(t, names)
	x.noPolicy = true
	x.passes(t, 3)
	x.wantCond(t, "False", "MarkMissing")
	before := len(names.asked)
	x.passes(t, 5)
	if n := len(names.asked) - before; n != 0 {
		t.Fatalf("%d questions for a mark that cannot be set", n)
	}
	x.noPolicy = false
	x.pass(t)
	if !x.marked(t, "owned") {
		t.Fatal("the mark is not set once the policy is in force")
	}
}

// The de-provisioning is complete and the provider has no account: no id says whose the username is on the platform, so a namespace is
// marked only when authn says that nobody holds the name.
func TestANameWithoutAnAccountIsMarkedOnlyWhenNobodyHoldsIt(t *testing.T) {
	for name, c := range map[string]struct {
		verdict authn.Verdict
		err     error
		marked  bool
	}{
		"nobody":           {verdict: authn.Verdict{Available: true}, marked: true},
		"somebody":         {verdict: claimedBy(authn.ClaimedByAnother)},
		"a local account":  {verdict: authn.Verdict{Reason: authn.ReasonNameProvisioned}},
		"authn is silent":  {err: errors.New("503")},
		"authn is unclear": {verdict: authn.Verdict{Reason: authn.ReasonUnknown}},
	} {
		t.Run(name, func(t *testing.T) {
			names := &fakeNames{answers: map[string]authn.Verdict{onPlatform: c.verdict}, err: c.err}
			clk := &testClock{t: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)}
			f := namesFixture(t, idp.Account{Issuer: testIssuer}, names, func(cr *userlifecyclev1alpha1.UserLifecycle) {
				over := metav1.NewTime(clk.Now().Add(-2 * time.Hour))
				cr.Spec.Username = onPlatform
				cr.Status.DeactivatedAt, cr.Status.AccountDisabledSeenAt, cr.Status.SessionsLoggedOutAt, cr.Status.DeprovisionedAt = &over, &over, &over, &over
			})
			f.e.ul, f.e.deletions, f.e.back, f.e.now = fullEnd(), &deletionClock{}, &passCounter{}, clk.Now
			addNamespace(t, f, "ns-carries", onPlatform)
			f.passes(t, 3)
			if got := len(markedNamespaces(t, f)) == 1; got != c.marked {
				t.Fatalf("marked %v, want %v", got, c.marked)
			}
			cr, _ := f.get(t)
			g := cr.GetCondition(userlifecyclev1alpha1.TypeGrantsRemoved)
			if silent := c.err != nil || c.verdict.Reason == authn.ReasonUnknown; silent {
				if g.Status == metav1.ConditionTrue {
					t.Fatalf("GrantsRemoved %s/%s: %s", g.Status, g.Reason, g.Message)
				}
				return // no answer is asked for again
			}
			before := len(names.asked)
			f.passes(t, 5)
			if n := len(names.asked) - before; n != 0 {
				t.Fatalf("%d more questions while nothing changed", n)
			}
		})
	}
}
