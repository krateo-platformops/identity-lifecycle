package userlifecycle

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/authn"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/option"
)

// A namespace that carries a name which is not proven to be the person's on the platform: named, not marked.

type unprovenFx struct {
	*reconcileFixture
	clk *testClock
	ev  *eventLog
}

// newUnprovenFx: a Deactivated person of the identity provider under whose name nobody has signed in; a namespace carries it, another
// carries somebody else's.
func newUnprovenFx(t *testing.T, ul *option.UserLifecycleOptions) *unprovenFx {
	t.Helper()
	x := &unprovenFx{clk: &testClock{t: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)}, ev: &eventLog{}}
	x.reconcileFixture = namesFixture(t, idp.Account{Found: true, ID: "id-1", Issuer: testIssuer}, &fakeNames{},
		func(cr *userlifecyclev1alpha1.UserLifecycle) {
			cr.Spec.Username = onPlatform
			over := metav1.NewTime(x.clk.Now().Add(-2 * time.Hour))
			cr.Status.DeactivatedAt, cr.Status.AccountDisabledAt, cr.Status.AccountDisabledSeenAt, cr.Status.SessionsLoggedOutAt = &over, &over, &over, &over
		})
	x.e.ul, x.e.deletions, x.e.back, x.e.warned, x.e.now, x.e.rec = ul, &deletionClock{}, &passCounter{}, &onceSet{}, x.clk.Now, x.ev
	for ns, owner := range map[string]string{"ns-person": onPlatform, "ns-other": "somebody"} {
		if err := x.e.kube.Create(context.Background(), tenantNS(ns, owner)); err != nil {
			t.Fatal(err)
		}
	}
	return x
}

func (x *unprovenFx) run(t *testing.T) userlifecyclev1alpha1.UserLifecycle {
	t.Helper()
	for range 5 {
		x.clk.Advance(time.Minute)
		x.pass(t)
	}
	cr, err := x.get(t)
	if err != nil {
		t.Fatal(err)
	}
	return *cr
}

func (x *unprovenFx) want(t *testing.T, status metav1.ConditionStatus, reason string) string {
	t.Helper()
	cr := x.run(t)
	c := cr.GetCondition(userlifecyclev1alpha1.TypeGrantsRemoved)
	if c.Status != status || string(c.Reason) != reason {
		t.Fatalf("GrantsRemoved = %s/%s (%s), want %s/%s", c.Status, c.Reason, c.Message, status, reason)
	}
	return c.Message
}

func (x *unprovenFx) namespace(t *testing.T, name string, change func(*corev1.Namespace)) *corev1.Namespace {
	t.Helper()
	ns := &corev1.Namespace{}
	if err := x.e.kube.Get(context.Background(), client.ObjectKey{Name: name}, ns); err != nil {
		t.Fatal(err)
	}
	if change != nil {
		change(ns)
		if err := x.e.kube.Update(context.Background(), ns); err != nil {
			t.Fatal(err)
		}
	}
	return ns
}

const unproven = "NamespaceOwnerUnproven"

func TestUnprovenNamespaceIsNamedAndNotMarked(t *testing.T) {
	x := newUnprovenFx(t, fullEnd())
	msg := x.want(t, metav1.ConditionFalse, unproven)
	if !strings.Contains(msg, "ns-person") || strings.Contains(msg, "ns-other") || strings.Contains(msg, "no namespace of this person") {
		t.Fatalf("message: %s", msg)
	}
	for _, ns := range []string{"ns-person", "ns-other"} {
		if _, marked := x.namespace(t, ns, nil).Labels[markLabel]; marked {
			t.Fatalf("%s is marked", ns)
		}
	}
	x.run(t)
	if n := x.ev.count(reasonOwnerUnproven); n != 1 {
		t.Fatalf("%d events, want one", n)
	}
}

func TestUnprovenNamespaceMarkedByHand(t *testing.T) {
	x := newUnprovenFx(t, fullEnd())
	x.want(t, metav1.ConditionFalse, unproven)
	x.namespace(t, "ns-person", func(ns *corev1.Namespace) { ns.Labels[markLabel] = markValue })
	x.want(t, metav1.ConditionTrue, "NothingLeft")
	x.setState(t, userlifecyclev1alpha1.StateActive)
	x.run(t)
	if _, marked := x.namespace(t, "ns-person", nil).Labels[markLabel]; marked {
		t.Fatal("the mark stays at Active")
	}
}

func TestUnprovenNamespaceAnnotationCorrected(t *testing.T) {
	for name, change := range map[string]func(*corev1.Namespace){
		"removed": func(ns *corev1.Namespace) { delete(ns.Annotations, ownerAnn) },
		"changed": func(ns *corev1.Namespace) { ns.Annotations[ownerAnn] = "somebody" },
	} {
		t.Run(name, func(t *testing.T) {
			x := newUnprovenFx(t, fullEnd())
			x.want(t, metav1.ConditionFalse, unproven)
			x.namespace(t, "ns-person", change)
			x.want(t, metav1.ConditionTrue, "NothingLeft")
			// Back again: it is said again.
			x.namespace(t, "ns-person", func(ns *corev1.Namespace) { ns.Annotations = map[string]string{ownerAnn: onPlatform} })
			x.want(t, metav1.ConditionFalse, unproven)
			if n := x.ev.count(reasonOwnerUnproven); n != 2 {
				t.Fatalf("%d events, want two", n)
			}
		})
	}
}

// With a deletion period the account is not deleted meanwhile, and the held-deletion gauge counts the person once the date has passed.
func TestUnprovenNamespaceHoldsTheAccountDeletion(t *testing.T) {
	ul := fullEnd()
	ul.AccountDeletion.AfterAccessEnded = time.Hour
	x := newUnprovenFx(t, ul)
	x.want(t, metav1.ConditionFalse, unproven)
	cr := x.run(t)
	if d := cr.Status.AccountDeletion; d == nil || d.State != userlifecyclev1alpha1.AccountDeletionBlocked || d.Reason != userlifecyclev1alpha1.ReasonDeletionAccessNotEnded {
		t.Fatalf("accountDeletion: %+v", d)
	}
	held := heldAccounts([]userlifecyclev1alpha1.UserLifecycle{cr}, x.clk.Now())
	if len(held) != 1 || held[0].Reason != userlifecyclev1alpha1.ReasonDeletionAccessNotEnded {
		t.Fatalf("the gauge counts %+v", held)
	}
}

// A namespace whose name authn says is somebody's is never named: not at the pass that determines the names, and not at a settled one.
func TestNamespaceOfSomebodyElseIsNeverNamed(t *testing.T) {
	local := authn.Verdict{Reason: authn.ReasonNameProvisioned}
	for name, c := range map[string]struct {
		username string
		answers  map[string]authn.Verdict
		owner    string // what the namespace of the other one carries
		status   metav1.ConditionStatus
		reason   string
	}{
		"a local user has the name":               {onPlatform, map[string]authn.Verdict{onPlatform: local}, onPlatform, metav1.ConditionTrue, "NothingLeft"},
		"a local user has both forms of the name": {atProvider, map[string]authn.Verdict{atProvider: local, onPlatform: local}, onPlatform, metav1.ConditionTrue, "NothingLeft"},
		"the name is reserved":                    {onPlatform, map[string]authn.Verdict{onPlatform: {Reason: authn.ReasonReserved}}, onPlatform, metav1.ConditionTrue, "NothingLeft"},
		"another identity has the name as it is spelled": {atProvider, map[string]authn.Verdict{atProvider: claimedBy(authn.ClaimedByAnother),
			onPlatform: claimedBy(authn.ClaimedByYou)}, atProvider, metav1.ConditionTrue, "NothingLeft"},
		"the shortened form is this person's": {atProvider, map[string]authn.Verdict{atProvider: {Reason: authn.ReasonNameHeldLegacy},
			onPlatform: claimedBy(authn.ClaimedByYou)}, atProvider, metav1.ConditionTrue, "NothingLeft"},
	} {
		t.Run(name, func(t *testing.T) {
			x := newUnprovenFx(t, fullEnd())
			x.e.names.(*fakeNames).answers = c.answers
			cr, err := x.get(t)
			if err != nil {
				t.Fatal(err)
			}
			cr.Spec.Username = c.username
			if err := x.e.kube.Update(context.Background(), cr); err != nil {
				t.Fatal(err)
			}
			x.namespace(t, "ns-person", func(ns *corev1.Namespace) { ns.Annotations[ownerAnn] = c.owner })
			check := func(when string) {
				msg := x.want(t, c.status, c.reason)
				if strings.Contains(msg, "ns-person") {
					t.Fatalf("%s: the namespace is named: %s", when, msg)
				}
				if n := x.ev.count(reasonOwnerUnproven); n != 0 {
					t.Fatalf("%s: %d events", when, n)
				}
				if _, marked := x.namespace(t, "ns-person", nil).Labels[markLabel]; marked {
					t.Fatalf("%s: the namespace is marked", when)
				}
			}
			check("at the determination")
			x.clk.Advance(2 * time.Hour)
			check("at a settled pass")
			settled := x.run(t)
			if _, ok := settledNames(&settled, x.clk.Now()); !ok {
				t.Fatalf("the control: the person is not settled: %+v", settled.Status)
			}
		})
	}
}

// A settled person whose name a namespace carries stays named, and authn is not asked at each pass.
func TestSettledUnprovenNamespaceAsksOnceInAnHour(t *testing.T) {
	x := newUnprovenFx(t, fullEnd())
	x.want(t, metav1.ConditionFalse, unproven)
	x.clk.Advance(2 * time.Hour)
	x.want(t, metav1.ConditionFalse, unproven)
	cr := x.run(t)
	if _, ok := settledNames(&cr, x.clk.Now()); !ok {
		t.Fatalf("the control: the person is not settled: %+v", cr.Status)
	}
	names := x.e.names.(*fakeNames)
	before := len(names.asked)
	x.run(t)
	x.run(t)
	if n := len(names.asked) - before; n != 0 {
		t.Fatalf("%d questions in ten minutes of a settled person", n)
	}
	x.clk.Advance(2 * time.Hour)
	before = len(names.asked)
	x.run(t)
	if n := len(names.asked) - before; n != 1 {
		t.Fatalf("%d questions after the hour, want the one about the carried name", n)
	}
}

// A grant under a name that a local user holds, made after the person is settled: authn is asked before anything is deleted, and it stays.
func TestASettledPersonsNameHeldByALocalUserIsNotDeleted(t *testing.T) {
	names := &fakeNames{answers: map[string]authn.Verdict{onPlatform: {Reason: authn.ReasonNameProvisioned}}}
	f := namesFixture(t, idp.Account{Found: true, ID: "id-1", Issuer: testIssuer}, names,
		func(cr *userlifecyclev1alpha1.UserLifecycle) { cr.Spec.Username = onPlatform })
	now := time.Now()
	f.e.now = func() time.Time { return now }
	f.passes(t, 6)
	now = now.Add(2 * time.Hour)
	f.passes(t, 3)
	cr, err := f.get(t)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := settledNames(cr, now); !ok {
		t.Fatalf("the control: the person is not settled: %+v", cr.Status)
	}
	if err := f.e.kube.Create(t.Context(), userBinding("of-the-local-user", onPlatform)); err != nil {
		t.Fatal(err)
	}
	before := len(names.asked)
	f.passes(t, 4)
	if !f.has(t, "the-local-user") {
		t.Fatal("the binding of the local user is deleted")
	}
	if len(names.asked) == before {
		t.Fatal("the control: the binding was there and authn was not asked")
	}
}

// claimantless fails the question that is asked without a claimant, the one about a name that a namespace carries, and counts it.
type claimantless struct {
	*fakeNames
	fail  bool
	asked int
}

func (c *claimantless) Check(ctx context.Context, name string, who *authn.Claimant) (authn.Verdict, authn.Write, error) {
	if who == nil {
		c.asked++
		if c.fail {
			return authn.Verdict{}, authn.Write{}, errors.New("authn is silent")
		}
	}
	return c.fakeNames.Check(ctx, name, who)
}

// settledWithCarriedName is a settled person: authn confirms the platform form of the name, and a namespace carries the name as it is
// spelled at the identity provider, which nobody holds.
func settledWithCarriedName(t *testing.T) (*unprovenFx, *claimantless) {
	t.Helper()
	x := newUnprovenFx(t, fullEnd())
	names := &claimantless{fakeNames: &fakeNames{answers: map[string]authn.Verdict{onPlatform: claimedBy(authn.ClaimedByYou)}}}
	x.e.names = names
	cr, err := x.get(t)
	if err != nil {
		t.Fatal(err)
	}
	cr.Spec.Username = atProvider
	if err := x.e.kube.Update(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	x.namespace(t, "ns-person", func(ns *corev1.Namespace) { ns.Annotations[ownerAnn] = atProvider })
	x.want(t, metav1.ConditionFalse, unproven)
	x.clk.Advance(2 * time.Hour)
	x.want(t, metav1.ConditionFalse, unproven)
	settled := x.run(t)
	if _, ok := settledNames(&settled, x.clk.Now()); !ok {
		t.Fatalf("the control: the person is not settled: %+v", settled.Status)
	}
	return x, names
}

// Without an answer about a carried name the pass goes on: what must be marked is marked, nothing is reported as done, the namespace is
// not named, and there is no further event.
func TestNoAnswerAboutACarriedNameDoesNotStopThePass(t *testing.T) {
	x, names := settledWithCarriedName(t)
	events := x.ev.count(reasonOwnerUnproven)
	if err := x.e.kube.Create(context.Background(), tenantNS("ns-new", onPlatform)); err != nil {
		t.Fatal(err)
	}
	names.fail = true
	x.clk.Advance(2 * time.Hour) // the answer there was is not used any more
	before := names.asked
	x.pass(t)
	x.pass(t)
	if names.asked == before {
		t.Fatal("the control: the question was not asked")
	}
	if _, marked := x.namespace(t, "ns-new", nil).Labels[markLabel]; !marked {
		t.Fatal("the person's namespace is not marked")
	}
	msg := x.want(t, metav1.ConditionFalse, "IdentityNotChecked")
	if strings.Contains(msg, "ns-person") {
		t.Fatalf("the namespace is named: %s", msg)
	}
	names.fail = false
	x.clk.Advance(2 * time.Hour)
	x.want(t, metav1.ConditionFalse, unproven)
	if n := x.ev.count(reasonOwnerUnproven); n != events {
		t.Fatalf("%d events, %d before there was no answer", n, events)
	}
}

// One name, two namespaces: one question in a pass, also when there is no answer.
func TestOneQuestionForANameThatTwoNamespacesCarry(t *testing.T) {
	x, names := settledWithCarriedName(t)
	if err := x.e.kube.Create(context.Background(), tenantNS("ns-second", atProvider)); err != nil {
		t.Fatal(err)
	}
	names.fail = true
	x.clk.Advance(2 * time.Hour)
	for i := range 3 {
		before := names.asked
		x.clk.Advance(time.Minute)
		x.pass(t)
		if n := names.asked - before; n != 1 {
			t.Fatalf("pass %d: %d questions, want one", i, n)
		}
	}
}

// A person who is still enabled: the account is disabled and the binding deleted whatever authn says to a question without a claimant,
// and nothing is reported as done.
func TestAnEnabledLeaverWithACarriedNameLosesAccess(t *testing.T) {
	x := newUnprovenFx(t, fullEnd())
	names := &claimantless{fakeNames: &fakeNames{}, fail: true}
	x.e.names = names
	gw := x.e.gw.(*accountGateway)
	gw.disabled = false
	cr, err := x.get(t)
	if err != nil {
		t.Fatal(err)
	}
	cr.Status = userlifecyclev1alpha1.UserLifecycleStatus{}
	if err := x.e.kube.Status().Update(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	if err := x.e.kube.Create(context.Background(), userBinding("of-"+onPlatform, onPlatform)); err != nil {
		t.Fatal(err)
	}
	x.clk.Advance(time.Minute)
	x.pass(t)
	x.pass(t)
	if gw.writes < 2 {
		t.Fatalf("%d writes at the identity provider, want the disabling and the sign-out", gw.writes)
	}
	if x.has(t, onPlatform) {
		t.Fatal("the binding is still there")
	}
	after, err := x.get(t)
	if err != nil {
		t.Fatal(err)
	}
	if c := after.GetCondition(userlifecyclev1alpha1.TypeGrantsRemoved); c.Status == metav1.ConditionTrue {
		t.Fatalf("GrantsRemoved is True: %+v", c)
	}
}
