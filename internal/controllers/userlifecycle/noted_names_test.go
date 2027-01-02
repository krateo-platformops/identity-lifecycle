package userlifecycle

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/authn"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
)

// the name the account has at the provider by now, and what authn makes of it: not derived from spec.username
const (
	renamedAtProvider = "robert.smith"
	renamedOnPlatform = "robertsmith"
)

func markedNamespaces(t *testing.T, f *reconcileFixture) []string {
	t.Helper()
	nss := &corev1.NamespaceList{}
	if err := f.e.kube.List(context.Background(), nss, client.HasLabels{markLabel}); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, ns := range nss.Items {
		out = append(out, ns.Name)
	}
	slices.Sort(out)
	return out
}

// The usernames noted at an earlier pass stay in status.notedUsernames until the person is active again, also across a pass that could not
// determine them; status.platformUsernames is then empty, as before. Nothing is marked or deleted under a noted name by such a pass.
func TestNotedUsernamesAreKeptUntilThePersonIsActive(t *testing.T) {
	found := idp.Account{Found: true, ID: "id-1", Issuer: testIssuer, Username: renamedAtProvider}
	both := map[string]authn.Verdict{onPlatform: claimedBy(authn.ClaimedByYou), renamedOnPlatform: claimedBy(authn.ClaimedByYou)}
	for name, c := range map[string]struct {
		complete bool // the flag in the status before the pass that cannot determine the names
		other    bool // the name noted belongs to another person by then (a lifecycle of that person is Deactivated and notes it)
	}{
		"a list that is complete":                {complete: true},
		"an open list":                           {complete: false},
		"the name is another person's meanwhile": {other: true},
	} {
		t.Run(name, func(t *testing.T) {
			f := namesFixture(t, found, &fakeNames{answers: both}, nil, atProvider, onPlatform, renamedOnPlatform)
			for ns, owner := range map[string]string{"ns-renamed": renamedOnPlatform, "ns-platform": onPlatform, "ns-other": "somebody"} {
				if err := f.e.kube.Create(context.Background(), tenantNS(ns, owner)); err != nil {
					t.Fatal(err)
				}
			}
			clk := &testClock{t: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)}
			f.e.ul, f.e.deletions, f.e.back, f.e.now = fullEnd(), &deletionClock{}, &passCounter{}, clk.Now
			f.passes(t, 3)
			if got := markedNamespaces(t, f); !slices.Equal(got, []string{"ns-platform", "ns-renamed"}) {
				t.Fatalf("the starting point: marked %v", got)
			}
			cr, err := f.get(t)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Contains(cr.Status.PlatformUsernames, renamedOnPlatform) || !slices.Contains(cr.Status.NotedUsernames, renamedOnPlatform) {
				t.Fatalf("the starting point: names %v, noted %v", cr.Status.PlatformUsernames, cr.Status.NotedUsernames)
			}
			noted := slices.Clone(cr.Status.NotedUsernames)
			if c.complete {
				yes := true
				cr.Status.PlatformUsernamesComplete = &yes
				if err := f.e.kube.Status().Update(context.Background(), cr); err != nil {
					t.Fatal(err)
				}
			}
			if c.other {
				sibling := deactivated()
				sibling.Name, sibling.UID = "offboarding-2", "uid-sibling"
				sibling.Spec.Username, sibling.Spec.IdentityProvider = "someone.else", nil
				if err := f.e.kube.Create(context.Background(), sibling); err != nil {
					t.Fatal(err)
				}
				sibling.Status.NotedUsernames = []string{renamedOnPlatform}
				if err := f.e.kube.Status().Update(context.Background(), sibling); err != nil {
					t.Fatal(err)
				}
			}

			// A pass that cannot determine the names: authn does not answer.
			f.e.names = &fakeNames{err: errors.New("503")}
			f.e.answers.forget(cr.UID)
			clk.Advance(25 * time.Hour)
			f.pass(t)
			cr, _ = f.get(t)
			if cr.Status.PlatformUsernamesDeterminedAt != nil || cr.Status.PlatformUsernamesComplete != nil {
				t.Fatalf("a list that was not determined carries the time %v or the flag %v", cr.Status.PlatformUsernamesDeterminedAt, cr.Status.PlatformUsernamesComplete)
			}
			if got := cr.GetCondition(userlifecyclev1alpha1.TypeNamesChecked); got.Status == "True" {
				t.Fatalf("the names are said to be checked: %s", got.Message)
			}
			if !slices.Equal(cr.Status.NotedUsernames, noted) || cr.Status.PlatformUsernames != nil {
				t.Fatalf("the noted usernames are %v, want %v kept; confirmed %v", cr.Status.NotedUsernames, noted, cr.Status.PlatformUsernames)
			}
			if got := markedNamespaces(t, f); !slices.Equal(got, []string{"ns-platform", "ns-renamed"}) {
				t.Fatalf("marked %v after the pass that could not determine the names", got)
			}

			// The person is active again, in the very next pass.
			f.setState(t, userlifecyclev1alpha1.StateActive)
			f.passes(t, 2)
			want := []string(nil)
			if c.other {
				want = []string{"ns-renamed"} // the name is another person's: that person's mark stays
			}
			if got := markedNamespaces(t, f); !slices.Equal(got, want) {
				t.Fatalf("marked %v after the person is active, want %v", got, want)
			}
			cr, _ = f.get(t)
			if cr.Status.PlatformUsernames != nil || cr.Status.NotedUsernames != nil {
				t.Fatalf("the usernames %v / %v are still there for an active person", cr.Status.PlatformUsernames, cr.Status.NotedUsernames)
			}
		})
	}
}

// Another person who is Deactivated keeps the mark of their username in the platform's form and of their account id while their names
// are not settled (no list confirmed), whatever names are noted for them.
func TestNamesOfADeactivatedPersonThatAreNotDeterminedStayProtected(t *testing.T) {
	for name, c := range map[string]struct {
		owner   string // the owner annotation of the marked namespace
		active  []string
		account string
	}{
		"the username in the platform's form": {owner: "janes"},
		"the account id":                      {owner: otherAccount, active: []string{otherAccount}, account: otherAccount},
	} {
		t.Run(name, func(t *testing.T) {
			x := activeFx(t, fullEnd())
			me, err := x.get(t)
			if err != nil {
				t.Fatal(err)
			}
			me.Status.PlatformUsernames = c.active
			if err := x.e.kube.Status().Update(context.Background(), me); err != nil {
				t.Fatal(err)
			}
			if c.owner != "janes" {
				ns := tenantNS("other-ns", c.owner)
				ns.Labels[markLabel] = markValue
				if err := x.e.kube.Create(context.Background(), ns); err != nil {
					t.Fatal(err)
				}
			}
			other := deactivated()
			other.Name, other.UID = "offboarding-2", "uid-other"
			other.Spec.Username, other.Spec.IdentityProvider = "jane", nil
			if err := x.e.kube.Create(context.Background(), other); err != nil {
				t.Fatal(err)
			}
			other.Status.NotedUsernames, other.Status.AccountID = []string{"noted-earlier"}, c.account // nothing confirmed at the last pass
			if err := x.e.kube.Status().Update(context.Background(), other); err != nil {
				t.Fatal(err)
			}
			x.passes(t, 3)
			target := "janes"
			if c.owner != "janes" {
				target = "other-ns"
			}
			if !x.marked(t, target) {
				t.Fatalf("the mark of %q was taken off while its owner's names are not settled", c.owner)
			}
		})
	}
}

// A name noted for the person whose answer turns to "available" (nobody holds it any more) during the deactivation: its mark is still
// taken off when the person is active again.
func TestANotedNameThatTurnsAvailableKeepsItsMarkFindable(t *testing.T) {
	found := idp.Account{Found: true, ID: "id-1", Issuer: testIssuer}
	mine := claimedBy(authn.ClaimedByYou)
	check := &fakeNames{answers: map[string]authn.Verdict{onPlatform: mine}}
	f := namesFixture(t, found, check, nil, atProvider, onPlatform)
	if err := f.e.kube.Create(context.Background(), tenantNS("ns-platform", onPlatform)); err != nil {
		t.Fatal(err)
	}
	clk := &testClock{t: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)}
	f.e.ul, f.e.deletions, f.e.back, f.e.now = fullEnd(), &deletionClock{}, &passCounter{}, clk.Now
	f.passes(t, 3)
	if got := markedNamespaces(t, f); !slices.Equal(got, []string{"ns-platform"}) {
		t.Fatalf("the starting point: marked %v", got)
	}
	// Nobody holds the name any more (a reservation released, a credential removed).
	delete(check.answers, onPlatform)
	f.e.answers.forget("uid-lifecycle")
	clk.Advance(25 * time.Hour)
	f.passes(t, 3)
	f.setState(t, userlifecyclev1alpha1.StateActive)
	f.passes(t, 2)
	if got := markedNamespaces(t, f); len(got) != 0 {
		t.Fatalf("marks left after the person is active again: %v", got)
	}
}

func notedFixture(t *testing.T, check nameChecker, acc idp.Account, owners map[string]string) (*reconcileFixture, *testClock) {
	t.Helper()
	f := namesFixture(t, acc, check, nil, atProvider, onPlatform)
	for ns, owner := range owners {
		if err := f.e.kube.Create(context.Background(), tenantNS(ns, owner)); err != nil {
			t.Fatal(err)
		}
	}
	clk := &testClock{t: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)}
	f.e.ul, f.e.deletions, f.e.back, f.e.now = fullEnd(), &deletionClock{}, &passCounter{}, clk.Now
	return f, clk
}

// A status of an older release holds the names in platformUsernames only: the first pass of this one takes them over before it overwrites
// the list, also when authn does not answer at that pass.
func TestTheNamesOfAnOlderStatusAreTakenOver(t *testing.T) {
	found := idp.Account{Found: true, ID: "id-1", Issuer: testIssuer}
	check := &fakeNames{err: errors.New("503")}
	f, _ := notedFixture(t, check, found, map[string]string{"ns-old": "oldname"})
	f.pass(t)
	cr, err := f.get(t)
	if err != nil {
		t.Fatal(err)
	}
	at := metav1.NewTime(time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC))
	cr.Status.AccountID, cr.Status.PlatformUsernames, cr.Status.PlatformUsernamesDeterminedAt = "id-1", []string{"oldname", onPlatform}, &at
	if err := f.e.kube.Status().Update(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	f.passes(t, 2)
	cr, _ = f.get(t)
	if !slices.Equal(cr.Status.NotedUsernames, []string{onPlatform, "oldname"}) {
		t.Fatalf("noted %v, confirmed %v", cr.Status.NotedUsernames, cr.Status.PlatformUsernames)
	}
	f.setState(t, userlifecyclev1alpha1.StateActive)
	f.e.names = &fakeNames{err: errors.New("503")}
	f.passes(t, 2)
	cr, _ = f.get(t)
	if cr.Status.NotedUsernames != nil {
		t.Fatalf("noted %v for an active person", cr.Status.NotedUsernames)
	}
}

// A name confirmed before a pass ended without determining the names is noted all the same.
func TestANameConfirmedBeforeTheErrorIsNoted(t *testing.T) {
	found := idp.Account{Found: true, ID: "id-1", Issuer: testIssuer, Username: renamedAtProvider}
	check := &failingFor{fakeNames: &fakeNames{answers: map[string]authn.Verdict{onPlatform: claimedBy(authn.ClaimedByYou)}}, fails: map[string]error{renamedAtProvider: errors.New("503")}}
	f, _ := notedFixture(t, check, found, nil)
	cr, _ := f.get(t)
	cr.Status.AccountID = "id-1"
	n := f.e.platformNames(t.Context(), cr)
	if n.determined {
		t.Fatal("the pass was meant to end without determining the names")
	}
	setNames(cr, n, metav1.NewTime(time.Now()))
	if !slices.Equal(cr.Status.NotedUsernames, []string{onPlatform}) || cr.Status.PlatformUsernames != nil || cr.Status.PlatformUsernamesDeterminedAt != nil {
		t.Fatalf("noted %v, confirmed %v, time %v", cr.Status.NotedUsernames, cr.Status.PlatformUsernames, cr.Status.PlatformUsernamesDeterminedAt)
	}
}

// The names are stored before the first mark of a pass is set: when the process ends between the mark and the write of the status, the
// name is not lost.
func TestTheNamesAreStoredBeforeTheMarkIsSet(t *testing.T) {
	found := idp.Account{Found: true, ID: "id-1", Issuer: testIssuer}
	f, _ := notedFixture(t, &fakeNames{answers: map[string]authn.Verdict{onPlatform: claimedBy(authn.ClaimedByYou)}}, found, map[string]string{"ns-platform": onPlatform})
	// Only Observe and Update, never the write of the status after them: the process ends before it.
	for i := 0; i < 10 && len(markedNamespaces(t, f)) == 0; i++ {
		cr, err := f.get(t)
		if err != nil {
			t.Fatal(err)
		}
		e := *f.e
		e.previews = nil
		obs, err := e.Observe(t.Context(), cr)
		if err != nil {
			t.Fatal(err)
		}
		if !obs.ResourceUpToDate {
			_ = e.Update(t.Context(), cr) // and the status of the pass is never written: the process ends here
		}
	}
	if got := markedNamespaces(t, f); !slices.Equal(got, []string{"ns-platform"}) {
		t.Fatalf("SETUP: marked %v", got)
	}
	cr, _ := f.get(t)
	if !slices.Contains(cr.Status.NotedUsernames, onPlatform) {
		t.Fatalf("the stored status holds the noted names %v after the mark was set", cr.Status.NotedUsernames)
	}
}

// The list is full: a name that is noted is never dropped for a new one, the new one is said, and nothing is reported as done.
func TestAFullListOfNotedUsernamesSaysSo(t *testing.T) {
	found := idp.Account{Found: true, ID: "id-1", Issuer: testIssuer}
	f, _ := notedFixture(t, &fakeNames{answers: map[string]authn.Verdict{onPlatform: claimedBy(authn.ClaimedByYou)}}, found, nil)
	cr, _ := f.get(t)
	cr.Status.AccountID = "id-1"
	for i := 0; i < maxNotedUsernames; i++ {
		cr.Status.NotedUsernames = append(cr.Status.NotedUsernames, fmt.Sprintf("zname%02d", i))
	}
	n := f.e.platformNames(t.Context(), cr)
	setNames(cr, n, metav1.NewTime(time.Now()))
	if n.ok || !strings.Contains(n.message, "could not be noted") || !strings.Contains(n.message, onPlatform) || len(cr.Status.NotedUsernames) != maxNotedUsernames ||
		slices.Contains(cr.Status.NotedUsernames, onPlatform) || !slices.Contains(cr.Status.NotedUsernames, "zname63") {
		t.Fatalf("ok %v, %d noted, message %q", n.ok, len(cr.Status.NotedUsernames), n.message)
	}
}

// A name that was the person's and is another person's by now: the mark of the name stays while that person is Deactivated and notes it
// (the other one takes it off when they are active), and it comes off when that person is not Deactivated.
func TestAMarkOfANameNotedForAnotherDeactivatedPersonStays(t *testing.T) {
	for name, c := range map[string]struct {
		state string // the state of the other person
		stays bool   // the mark is there at the end
	}{
		"the other person is Deactivated":         {state: userlifecyclev1alpha1.StateDeactivated, stays: true},
		"the other person is active all the time": {state: userlifecyclev1alpha1.StateActive},
	} {
		t.Run(name, func(t *testing.T) {
			x := activeFx(t, fullEnd())
			me, _ := x.get(t)
			me.Status.NotedUsernames = []string{"nn"}
			if err := x.e.kube.Status().Update(context.Background(), me); err != nil {
				t.Fatal(err)
			}
			ns := tenantNS("ns-n", "nn")
			ns.Labels[markLabel] = markValue
			if err := x.e.kube.Create(context.Background(), ns); err != nil {
				t.Fatal(err)
			}
			other := deactivated()
			other.Name, other.UID = "offboarding-2", "uid-other"
			other.Spec.Username, other.Spec.IdentityProvider, other.Spec.State = "bob", nil, c.state
			if err := x.e.kube.Create(context.Background(), other); err != nil {
				t.Fatal(err)
			}
			other.Status.NotedUsernames, other.Status.PlatformUsernames = []string{"nn"}, []string{"nn"}
			if err := x.e.kube.Status().Update(context.Background(), other); err != nil {
				t.Fatal(err)
			}
			x.passes(t, 3)
			if got := x.marked(t, "ns-n"); got != c.stays {
				t.Fatalf("marked %v, want %v", got, c.stays)
			}
		})
	}
}

// failingFor is a check that fails for some names and answers as fakeNames for the others.
type failingFor struct {
	*fakeNames
	fails map[string]error
}

func (f *failingFor) Check(ctx context.Context, name string, c *authn.Claimant) (authn.Verdict, authn.Write, error) {
	if err, ok := f.fails[name]; ok {
		return authn.Verdict{}, authn.Write{}, err
	}
	return f.fakeNames.Check(ctx, name, c)
}

// Every name goes through one place that takes it only if it fits in number and in length: a name that does not fit is said, is not marked,
// and an item of the stored list never exceeds what the CRD accepts (the API server refuses the whole status otherwise).
func TestNamesThatDoNotFitAreNotNotedAndNotMarked(t *testing.T) {
	found := idp.Account{Found: true, ID: "id-1", Issuer: testIssuer}
	long := strings.Repeat("a", maxNotedUsernameLength+1)
	fit := strings.Repeat("b", maxNotedUsernameLength)
	many := func(n int) []string {
		var out []string
		for i := 0; i < n; i++ {
			out = append(out, fmt.Sprintf("zname%03d", i))
		}
		return out
	}
	for name, c := range map[string]struct {
		noted, seed []string
		raw         string // the account's name at the provider, a candidate
		over        []string
		count       int
	}{
		"a candidate that is too long":               {raw: long, over: []string{long}, count: 1},
		"a candidate of the longest allowed length":  {raw: fit, count: 2},
		"a seed that is too long":                    {seed: []string{long}, over: []string{long}, count: 1},
		"a seed of more than the limit":              {seed: many(maxNotedUsernames + 1), over: []string{"zname064"}, count: maxNotedUsernames},
		"noted names are never dropped for the seed": {noted: many(maxNotedUsernames), seed: []string{"aseed"}, over: []string{"aseed", onPlatform}, count: maxNotedUsernames},
	} {
		t.Run(name, func(t *testing.T) {
			acc := found
			acc.Username = c.raw
			answers := map[string]authn.Verdict{onPlatform: claimedBy(authn.ClaimedByYou)}
			if c.raw != "" {
				answers[c.raw] = claimedBy(authn.ClaimedByYou)
			}
			f := namesFixture(t, acc, &fakeNames{answers: answers}, nil, atProvider)
			cr, _ := f.get(t)
			cr.Status.AccountID, cr.Status.NotedUsernames, cr.Status.PlatformUsernames = "id-1", c.noted, c.seed
			n := f.e.platformNames(t.Context(), cr)
			if len(n.noted) != c.count || len(n.noted) > maxNotedUsernames {
				t.Fatalf("%d names noted, want %d", len(n.noted), c.count)
			}
			for _, x := range n.noted {
				if len(x) > maxNotedUsernameLength {
					t.Fatalf("a name of %d characters is noted", len(x))
				}
			}
			if len(c.over) == 0 {
				if n.over != nil || !n.ok {
					t.Fatalf("over %v, ok %v: %s", n.over, n.ok, n.message)
				}
				return
			}
			for _, x := range c.over {
				if !slices.Contains(n.over, x) || slices.Contains(n.noted, x) || slices.Contains(n.markNames(), x) {
					t.Fatalf("%.20q: over %d, noted %v, marked %v", x, len(n.over), slices.Contains(n.noted, x), slices.Contains(n.markNames(), x))
				}
			}
			if n.ok || !strings.Contains(n.message, "could not be noted") {
				t.Fatalf("ok %v: %s", n.ok, n.message)
			}
		})
	}
}

// A name that could not be noted does not stop a deletion: the grants under it are deleted all the same, the namespace of that name is
// not marked, nothing is reported as done, and the reason is readable.
func TestANameThatCouldNotBeNotedDoesNotStopTheDeletions(t *testing.T) {
	found := idp.Account{Found: true, ID: "id-1", Issuer: testIssuer}
	f, _ := notedFixture(t, &fakeNames{answers: map[string]authn.Verdict{onPlatform: claimedBy(authn.ClaimedByYou)}}, found, map[string]string{"ns-platform": onPlatform})
	cr, _ := f.get(t)
	for i := 0; i < maxNotedUsernames; i++ {
		cr.Status.NotedUsernames = append(cr.Status.NotedUsernames, fmt.Sprintf("zname%02d", i))
	}
	if err := f.e.kube.Status().Update(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	f.passes(t, 6)
	if f.has(t, onPlatform) {
		t.Fatal("the grants under the name that could not be noted are still there")
	}
	if got := markedNamespaces(t, f); len(got) != 0 {
		t.Fatalf("marked %v under a name that could not be noted", got)
	}
	cr, _ = f.get(t)
	if cr.Status.Phase == userlifecyclev1alpha1.PhaseDeprovisioned {
		t.Fatal("reported as done")
	}
	if msg := cr.GetCondition(userlifecyclev1alpha1.TypeNamesChecked).Message; !strings.Contains(msg, "could not be noted") {
		t.Fatalf("the reason is not readable: %q", msg)
	}
	if len(cr.Status.NotedUsernames) != maxNotedUsernames || slices.Contains(cr.Status.NotedUsernames, onPlatform) {
		t.Fatalf("the noted names changed: %d", len(cr.Status.NotedUsernames))
	}
}

// The account is renamed twice during one deactivation: the mark of the first intermediate name comes off when the person is active again.
func TestAMarkOfAnIntermediateNameComesOffAfterTwoRenames(t *testing.T) {
	found := idp.Account{Found: true, ID: "id-1", Issuer: testIssuer, Username: "first.name"}
	mine := claimedBy(authn.ClaimedByYou)
	f, clk := notedFixture(t, &fakeNames{answers: map[string]authn.Verdict{onPlatform: mine, "firstname": mine, renamedOnPlatform: mine}}, found,
		map[string]string{"ns-first": "firstname", "ns-second": renamedOnPlatform})
	f.passes(t, 3)
	if got := markedNamespaces(t, f); !slices.Equal(got, []string{"ns-first"}) {
		t.Fatalf("the first name: marked %v", got)
	}
	f.e.gw.(*accountGateway).acc.Username = renamedAtProvider
	f.e.answers.forget("uid-lifecycle")
	clk.Advance(25 * time.Hour)
	f.passes(t, 3)
	if got := markedNamespaces(t, f); !slices.Equal(got, []string{"ns-first", "ns-second"}) {
		t.Fatalf("after the second rename: marked %v", got)
	}
	cr, _ := f.get(t)
	if !slices.Contains(cr.Status.NotedUsernames, "firstname") || slices.Contains(cr.Status.PlatformUsernames, "firstname") {
		t.Fatalf("noted %v, confirmed %v", cr.Status.NotedUsernames, cr.Status.PlatformUsernames)
	}
	f.setState(t, userlifecyclev1alpha1.StateActive)
	f.passes(t, 2)
	if got := markedNamespaces(t, f); len(got) != 0 {
		t.Fatalf("marks left after the person is active again: %v", got)
	}
}

// The limits in the code are the limits of both copies of the CRD.
func TestTheLimitsOfNotedUsernamesAreThoseOfTheCRDs(t *testing.T) {
	for _, path := range []string{
		"../../../crds/identity.krateo.io_userlifecycles.yaml",
		"../../../helm/identity-lifecycle-crds/templates/identity.krateo.io_userlifecycles.yaml",
	} {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var crd struct {
			Spec struct {
				Versions []struct {
					Schema struct {
						OpenAPIV3Schema struct {
							Properties struct {
								Status struct {
									Properties struct {
										Noted struct {
											MaxItems int `json:"maxItems"`
											Items    struct {
												MaxLength int `json:"maxLength"`
											} `json:"items"`
										} `json:"notedUsernames"`
									} `json:"properties"`
								} `json:"status"`
							} `json:"properties"`
						} `json:"openAPIV3Schema"`
					} `json:"schema"`
				} `json:"versions"`
			} `json:"spec"`
		}
		if err := yaml.Unmarshal(raw, &crd); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		got := crd.Spec.Versions[0].Schema.OpenAPIV3Schema.Properties.Status.Properties.Noted
		if got.MaxItems != maxNotedUsernames || got.Items.MaxLength != maxNotedUsernameLength {
			t.Fatalf("%s: maxItems %d, maxLength %d; the code says %d and %d", path, got.MaxItems, got.Items.MaxLength, maxNotedUsernames, maxNotedUsernameLength)
		}
	}
}

// The message that names the names that could not be noted stays far below the limit of a condition's message, whatever their number and length.
func TestTheMessageOfNamesThatCouldNotBeNotedIsShort(t *testing.T) {
	found := idp.Account{Found: true, ID: "id-1", Issuer: testIssuer}
	f := namesFixture(t, found, &fakeNames{}, nil, atProvider)
	cr, _ := f.get(t)
	cr.Status.AccountID = "id-1"
	for i := 0; i < 500; i++ {
		cr.Status.PlatformUsernames = append(cr.Status.PlatformUsernames, fmt.Sprintf("%04d", i)+strings.Repeat("x", 300))
	}
	n := f.e.platformNames(t.Context(), cr)
	if len(n.over) < 400 || len(n.message) > 2000 || !strings.Contains(n.message, "more") {
		t.Fatalf("%d names over, message of %d characters", len(n.over), len(n.message))
	}
}
