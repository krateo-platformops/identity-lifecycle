package accountinvitation

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"

	"github.com/krateo-platformops/identity-lifecycle/apis/accountinvitation/v1alpha1"
	provisioningv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/provisioning/v1alpha1"
	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
	at "github.com/krateo-platformops/identity-lifecycle/internal/auditing/auditingtest"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/overdue"
)

const (
	period   = 30 * 24 * time.Hour
	lifespan = 72 * time.Hour
)

// trail is the audit trail: it takes every record, and accepts the intents while it answers.
type trail struct {
	down     bool
	records  []audit.Event
	onIntent func()
}

func (s *trail) Confirm(_ context.Context, ev audit.Event) bool {
	if s.down {
		return false
	}
	s.records = append(s.records, ev)
	if f := s.onIntent; f != nil {
		s.onIntent = nil
		f()
	}
	return true
}

func (s *trail) Record(_ context.Context, ev audit.Event) { s.records = append(s.records, ev) }

// said are the phases and outcomes of the records, in order.
func (s *trail) said() string {
	var out []string
	for _, ev := range s.records {
		out = append(out, strings.TrimSpace(ev.RecordPhase+" "+ev.Outcome))
	}
	return strings.Join(out, ", ")
}

// withPeriod switches the period on and answers the trail and one pass of the retention. Every pass is made by a new process: nothing but what
// is stored is remembered.
func (w *world) withPeriod() (*trail, func() error) {
	w.opts.Retention, w.opts.Mail.Lifespan = period, lifespan
	s := &trail{}
	return s, func() error { return w.retention(s, nil).sweep(context.Background()) }
}

func (w *world) retention(s *trail, mp *sdkmetric.MeterProvider) *retention {
	w.t.Helper()
	if mp == nil {
		mp = sdkmetric.NewMeterProvider()
		w.t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })
	}
	rt, err := newRetention(w.opts.Retention, ns, func() (*Reconciler, error) { return w.reconciler(), nil }, s, mp, logging.NewNopLogger(), func() time.Time { return w.now })
	if err != nil {
		w.t.Fatal(err)
	}
	if rt == nil {
		w.t.Fatal("no retention although the period is set")
	}
	return rt
}

func must(t *testing.T, sweep func() error) {
	t.Helper()
	if err := sweep(); err != nil {
		t.Fatal(err)
	}
}

// past shows the date and moves the clock behind it.
func (w *world) past(sweep func() error) {
	w.t.Helper()
	must(w.t, sweep)
	inv := w.get()
	if inv == nil || inv.Status.Retention == nil || inv.Status.Retention.DueAt == nil {
		w.t.Fatalf("no date is shown: %+v", inv)
	}
	w.now = inv.Status.Retention.DueAt.Add(time.Second)
}

// kept asserts that the invitation is there, held back for reason, and that its account is as it was.
func (w *world) kept(reason commonv1.ConditionReason) *v1alpha1.AccountInvitation {
	w.t.Helper()
	inv := w.get()
	if inv == nil || !inv.DeletionTimestamp.IsZero() {
		w.t.Fatalf("the invitation was deleted, want it held back for %s", reason)
	}
	c := inv.GetCondition(v1alpha1.TypeRetentionBlocked)
	if c.Status != metav1.ConditionTrue || c.Reason != reason {
		w.t.Fatalf("RetentionBlocked is %s/%s (%s), want %s", c.Status, c.Reason, c.Message, reason)
	}
	if w.count("delete user")+w.count("disable") != 0 {
		w.t.Fatalf("the account was touched: %v", w.calls)
	}
	return inv
}

func mailed(t *testing.T) *world {
	w := newWorld(t, nil)
	w.until("mailed", phase(v1alpha1.PhaseMailSent))
	return w
}

func signedIn(t *testing.T) *world {
	w := mailed(t)
	w.signedIn = true
	w.until("signed in", phase(v1alpha1.PhaseSignedIn))
	return w
}

// same compares two states of an account; joined only counts the passes over its memberships, which left looks at.
func same(a, b account) bool {
	a.joined, b.joined = nil, nil
	return reflect.DeepEqual(a, b)
}

// A second person whose name and address are close to the first one's.
func (w *world) second() (pass func()) {
	w.t.Helper()
	inv := &v1alpha1.AccountInvitation{
		ObjectMeta: metav1.ObjectMeta{Name: "ada-b", Namespace: ns, UID: "uid-second", Generation: 1, CreationTimestamp: metav1.NewTime(w.now), Annotations: map[string]string{v1alpha1.AnnotationInvitedBy: "grace"}},
		Spec:       v1alpha1.AccountInvitationSpec{Username: "ada-b", Email: "ada.b@example.com", FirstName: "Ada", LastName: "Example", Groups: []string{"/team-a", "/team-b"}},
	}
	if err := w.kube.Create(context.Background(), inv); err != nil {
		w.t.Fatal(err)
	}
	return func() {
		if _, err := w.reconciler().Reconcile(context.Background(), reconcile.Request{NamespacedName: types.NamespacedName{Namespace: ns, Name: "ada-b"}}); err != nil {
			w.t.Fatal(err)
		}
		w.memberships()
	}
}

func (w *world) invitation(name string) *v1alpha1.AccountInvitation {
	inv := &v1alpha1.AccountInvitation{}
	if err := w.kube.Get(context.Background(), types.NamespacedName{Namespace: ns, Name: name}, inv); err != nil {
		return nil
	}
	return inv
}

func TestNoPeriodNoRetention(t *testing.T) {
	rt, err := newRetention(0, ns, nil, nil, nil, logging.NewNopLogger(), nil)
	if rt != nil || err != nil {
		t.Fatalf("got %v, %v: want none while the period is off", rt, err)
	}
	w := signedIn(t)
	before := w.get()
	w.now = w.now.Add(10 * 365 * 24 * time.Hour)
	if _, err := w.pass(); err != nil {
		t.Fatal(err)
	}
	if after := w.get(); !reflect.DeepEqual(before, after) {
		t.Fatalf("the invitation changed: %+v, before %+v", after, before)
	}
}

// Of a person who signed in only the invitation goes.
func TestUsedInvitationIsDeletedAndTheAccountStays(t *testing.T) {
	w := signedIn(t)
	s, sweep := w.withPeriod()
	made := w.get().CreationTimestamp.Time
	must(t, sweep)
	if st := w.get().Status.Retention; !st.DueAt.Time.Equal(made.Add(period)) || st.LinkValidUntil != nil {
		t.Fatalf("got %+v, want the creation (%s) plus the period, and no link", st, made)
	}
	w.now = made.Add(period - time.Second)
	must(t, sweep)
	if w.get() == nil || len(s.records) != 0 {
		t.Fatalf("deleted or recorded before its time: %q", s.said())
	}
	account, groups, calls := *w.named("ada"), len(w.gms()), len(w.calls)
	w.now = made.Add(period)
	must(t, sweep)
	if w.get() != nil {
		t.Fatalf("still there: %+v", w.get().Status)
	}
	if got := w.named("ada"); got == nil || !reflect.DeepEqual(*got, account) || len(w.gms()) != groups || groups != 2 {
		t.Fatalf("the account or its groups changed: %+v, %d memberships", got, len(w.gms()))
	}
	for _, c := range w.calls[calls:] {
		if !strings.HasPrefix(c, "k8s ") {
			t.Errorf("the identity provider or authn got %q", c)
		}
	}
	if s.said() != "intent, result success" || s.records[0].Message != bodyRetentionAlone {
		t.Fatalf("recorded %q (%s)", s.said(), s.records[0].Message)
	}
}

// Of a person who never signed in the account goes too, and a second person with a similar name and address keeps everything.
func TestUnusedInvitationIsWithdrawnAndNobodyElses(t *testing.T) {
	for _, reserved := range []bool{false, true} {
		t.Run(fmt.Sprintf("names reserved %v", reserved), func(t *testing.T) {
			w := newWorld(t, nil)
			w.opts.NamesReserved = reserved
			w.until("mailed", phase(v1alpha1.PhaseMailSent))
			w.reservedFor = ""
			w.opts.NamesReserved = false // the second person's name is not followed by this world
			w.now = w.now.Add(5 * 24 * time.Hour)
			other := w.second()
			for range 4 {
				other()
			}
			second := w.invitation("ada-b")
			if second.Status.Phase != v1alpha1.PhaseMailSent {
				t.Fatalf("the second person is not mailed: %+v", second.Status)
			}
			w.opts.NamesReserved = reserved
			account := *w.accounts[second.Status.KeycloakUserID]
			s, sweep := w.withPeriod()
			made := w.get().CreationTimestamp.Time
			w.past(sweep)
			if due := w.get().Status.Retention.DueAt.Time; !due.Equal(made.Add(period)) {
				t.Fatalf("due %s, want the creation (%s) plus the period", due, made)
			}
			must(t, sweep)
			if inv := w.get(); inv == nil || inv.DeletionTimestamp.IsZero() || !endedByRetention(inv) {
				t.Fatalf("want it on its way out: %+v", inv)
			}
			w.now = w.get().DeletionTimestamp.Time
			w.until("gone", gone)
			if w.named("ada") != nil {
				t.Fatalf("the account nobody used is still there: %+v", w.named("ada"))
			}
			if s.said() != "intent, result success" || s.records[0].Message != bodyRetentionAccount {
				t.Fatalf("recorded %q", s.said())
			}
			got := w.invitation("ada-b")
			if got == nil || !got.DeletionTimestamp.IsZero() || !reflect.DeepEqual(got.Spec, second.Spec) || got.Status.Phase != v1alpha1.PhaseMailSent {
				t.Fatalf("the second person's invitation: %+v", got)
			}
			if a := w.accounts[account.id]; a == nil || !same(*a, account) || w.left(a) != 2 {
				t.Fatalf("the second person's account or groups: %+v", a)
			}
		})
	}
}

// The label that only says that the invitation was created through the platform holds nothing back.
func TestAnInvitationThroughThePlatformIsDeleted(t *testing.T) {
	w := signedIn(t)
	_, sweep := w.withPeriod()
	w.past(sweep)
	inv := w.get()
	inv.Labels = map[string]string{"app.kubernetes.io/managed-by": "krateo"}
	if err := w.kube.Update(context.Background(), inv); err != nil {
		t.Fatal(err)
	}
	must(t, sweep)
	must(t, sweep)
	if inv := w.get(); inv != nil {
		t.Fatalf("the invitation is still there: %+v", inv.Status)
	}
}

// What cannot be read holds the deletion back, and so does whatever else is not settled.
func TestWhatHoldsTheDeletionBack(t *testing.T) {
	stored := func(w *world, change func(*v1alpha1.AccountInvitation)) {
		inv := w.get()
		change(inv)
		if err := w.kube.Update(context.Background(), inv); err != nil {
			w.t.Fatal(err)
		}
	}
	label := func(k, v string) func(*world) {
		return func(w *world) {
			stored(w, func(inv *v1alpha1.AccountInvitation) { inv.Labels = map[string]string{k: v} })
		}
	}
	for name, tc := range map[string]struct {
		used   bool
		change func(*world)
		want   commonv1.ConditionReason
	}{
		"authn silent":            {false, func(w *world) { w.down["check"] = true }, v1alpha1.ReasonSignInNotKnown},
		"credentials unreadable":  {false, func(w *world) { w.down["credentials"] = true }, v1alpha1.ReasonAccountUnreadable},
		"account unreadable":      {false, func(w *world) { w.down["read"] = true }, v1alpha1.ReasonAccountUnreadable},
		"links unreadable":        {false, func(w *world) { w.down["links"] = true }, v1alpha1.ReasonAccountUnreadable},
		"another mail asked for":  {false, func(w *world) { w.annotate(v1alpha1.AnnotationResend, "1") }, v1alpha1.ReasonProvisioningInProgress},
		"applied by Helm":         {false, label("app.kubernetes.io/managed-by", "Helm"), v1alpha1.ReasonDeclaredElsewhere},
		"applied by Argo CD":      {false, func(w *world) { w.annotate("argocd.argoproj.io/tracking-id", "x") }, v1alpha1.ReasonDeclaredElsewhere},
		"applied by Flux":         {false, label("kustomize.toolkit.fluxcd.io/name", "x"), v1alpha1.ReasonDeclaredElsewhere},
		"applied by another tool": {false, label("app.kubernetes.io/managed-by", "example"), v1alpha1.ReasonDeclaredElsewhere},
		"through the platform, applied by a Helm release": {false, func(w *world) {
			stored(w, func(inv *v1alpha1.AccountInvitation) {
				inv.Labels = map[string]string{"app.kubernetes.io/managed-by": "krateo"}
				inv.Annotations = map[string]string{"meta.helm.sh/release-name": "x"}
			})
		}, v1alpha1.ReasonDeclaredElsewhere},
		"controlled by another object": {false, func(w *world) {
			stored(w, func(inv *v1alpha1.AccountInvitation) {
				yes := true
				inv.OwnerReferences = []metav1.OwnerReference{{APIVersion: "example.com/v1", Kind: "Onboarding", Name: "first", UID: "u-first", Controller: &yes}}
			})
		}, v1alpha1.ReasonDeclaredElsewhere},
		"signed in, applied by a Helm release": {true, func(w *world) { w.annotate("meta.helm.sh/release-name", "x") }, v1alpha1.ReasonDeclaredElsewhere},
		"signed in, account left disabled": {true, func(w *world) {
			inv := w.get()
			inv.Status.AccountDisabled = true
			inv.Status.SetConditions(commonv1.Condition{Type: commonv1.TypeReady, Status: metav1.ConditionFalse, Reason: v1alpha1.ReasonSignedInDuringReplacement, LastTransitionTime: metav1.NewTime(w.now)})
			if err := w.kube.Status().Update(context.Background(), inv); err != nil {
				w.t.Fatal(err)
			}
		}, v1alpha1.ReasonAccountLeftDisabled},
	} {
		t.Run(name, func(t *testing.T) {
			w := mailed(t)
			if tc.used {
				w = signedIn(t)
			}
			s, sweep := w.withPeriod()
			w.past(sweep)
			tc.change(w)
			must(t, sweep)
			must(t, sweep)
			inv := w.kept(tc.want)
			if len(s.records) != 0 {
				t.Errorf("recorded %q for a deletion that is held back", s.said())
			}
			n := 0
			for _, e := range w.events {
				if strings.Contains(e, string(reasonRetentionBlocked)) {
					n++
				}
			}
			if n != 1 {
				t.Errorf("%d events for two passes, want 1", n)
			}
			msg := inv.GetCondition(v1alpha1.TypeRetentionBlocked).Message
			for _, secret := range []string{address, "id-1", "Example", "ada"} {
				if strings.Contains(msg, secret) {
					t.Errorf("the condition says %q: %s", secret, msg)
				}
			}
		})
	}
}

// An invitation whose account a replacement left disabled waits for a person, and says what they can do. Each way does what the sentence says.
func TestAnAccountLeftDisabledWaitsForAPerson(t *testing.T) {
	waiting := func(t *testing.T) (*world, *account, *trail, func() error) {
		w, _ := sentAgain(t, false)
		w.onDisable = func() { w.signedIn = true }
		w.until("signed in", phase(v1alpha1.PhaseSignedIn))
		w.memberships()
		w.calls = nil // the replacement's
		s, sweep := w.withPeriod()
		w.past(sweep)
		must(t, sweep)
		if _, err := w.pass(); err != nil {
			t.Fatal(err)
		}
		must(t, sweep)
		msg := w.kept(v1alpha1.ReasonAccountLeftDisabled).GetCondition(v1alpha1.TypeRetentionBlocked).Message
		for _, want := range []string{"the person's name and address", "until somebody decides", "Enable the account at the identity provider", "or withdraw the invitation"} {
			if !strings.Contains(msg, want) {
				t.Errorf("does not say %q: %s", want, msg)
			}
		}
		a := w.named("ada")
		if a == nil || a.enabled || len(s.records) != 0 {
			t.Fatalf("account %+v, recorded %q", a, s.said())
		}
		return w, a, s, sweep
	}
	t.Run("the account is enabled", func(t *testing.T) {
		w, a, s, sweep := waiting(t)
		a.enabled = true
		before := *a
		if _, err := w.pass(); err != nil {
			t.Fatal(err)
		}
		must(t, sweep)
		if w.get() != nil || s.said() != "intent, result success" || s.records[0].Message != bodyRetentionAlone {
			t.Fatalf("invitation %+v, recorded %q", w.get(), s.said())
		}
		if got := w.named("ada"); got == nil || !same(*got, before) || w.left(got) != 2 {
			t.Fatalf("account %+v, before %+v", got, before)
		}
	})
	t.Run("the invitation is withdrawn", func(t *testing.T) {
		w, a, _, _ := waiting(t)
		before := *a
		w.delete()
		w.until("gone", gone)
		if got := w.named("ada"); got == nil || !same(*got, before) || w.left(got) != 2 {
			t.Fatalf("account %+v, before %+v", got, before)
		}
	})
}

// An account with any sign of use, or that is not the invitation's to end, stays as it is, with its groups and its reserved username. Only the
// invitation goes.
func TestAnAccountInUseStays(t *testing.T) {
	for name, change := range map[string]func(*world){
		"a password":             func(w *world) { w.named("ada").creds = []string{"password"} },
		"a passkey":              func(w *world) { w.named("ada").creds = []string{"webauthn-passwordless"} },
		"signed in, not noted":   func(w *world) { w.signedIn = true },
		"linked":                 func(w *world) { w.named("ada").links = []string{"corp"} },
		"renamed":                func(w *world) { w.named("ada").username = "ada.new" },
		"not marked":             func(w *world) { w.named("ada").uids = nil },
		"renamed and not marked": func(w *world) { a := w.named("ada"); a.username, a.uids = "ada.new", nil },
		"a UserLifecycle": func(w *world) {
			ul := &userlifecyclev1alpha1.UserLifecycle{ObjectMeta: metav1.ObjectMeta{Name: "one"}, Spec: userlifecyclev1alpha1.UserLifecycleSpec{Username: "Ada"}}
			if err := w.kube.Create(context.Background(), ul); err != nil {
				w.t.Fatal(err)
			}
		},
	} {
		for _, reserved := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, names reserved %v", name, reserved), func(t *testing.T) {
				w := newWorld(t, nil)
				w.opts.NamesReserved = reserved
				w.until("mailed", phase(v1alpha1.PhaseMailSent))
				s, sweep := w.withPeriod()
				w.past(sweep)
				a, holder := w.named("ada"), w.reservedFor
				if reserved && holder != a.id {
					t.Fatalf("the name is reserved for %q", holder)
				}
				change(w)
				before := *a
				w.calls = nil
				must(t, sweep)
				if inv := w.get(); inv == nil || inv.DeletionTimestamp.IsZero() || inv.Status.Retention.Deletes != v1alpha1.RetentionDeletesInvitation {
					t.Fatalf("want it on its way out, alone: %+v", inv)
				}
				w.now = w.get().DeletionTimestamp.Time
				w.calls = nil
				w.until("gone", gone)
				for _, c := range w.calls {
					if !strings.HasPrefix(c, "k8s ") {
						t.Errorf("the deletion of the invitation alone made the call %q", c)
					}
				}
				if got := w.accounts[a.id]; got == nil || !same(*got, before) || !got.enabled || w.left(got) != 2 || w.reservedFor != holder {
					t.Fatalf("account %+v, before %+v, name reserved for %q", got, before, w.reservedFor)
				}
				if s.said() != "intent, result success" || s.records[0].Message != bodyRetentionAlone || s.records[1].Message != bodyRetentionAlone {
					t.Fatalf("recorded %q (%s)", s.said(), s.records[0].Message)
				}
			})
		}
	}
}

// The username of an account that stays is taken: an invitation for it makes no account and sends no mail.
func TestTheNameOfAnAccountThatStaysIsTaken(t *testing.T) {
	w := mailed(t)
	_, sweep := w.withPeriod()
	w.past(sweep)
	a := w.named("ada")
	a.creds = []string{"password"}
	must(t, sweep)
	w.now = w.get().DeletionTimestamp.Time
	w.until("gone", gone)
	next := &v1alpha1.AccountInvitation{
		ObjectMeta: metav1.ObjectMeta{Name: "ada", Namespace: ns, UID: "uid-next", Generation: 1, CreationTimestamp: metav1.NewTime(w.now), Annotations: map[string]string{v1alpha1.AnnotationInvitedBy: "grace"}},
		Spec:       v1alpha1.AccountInvitationSpec{Username: "ada", Email: "someone@example.com", FirstName: "Ada", LastName: "Other", Groups: []string{"/team-a"}},
	}
	if err := w.kube.Create(context.Background(), next); err != nil {
		t.Fatal(err)
	}
	before := *a
	w.until("failed", phase(v1alpha1.PhaseFailed))
	if r := w.get().GetCondition(commonv1.TypeReady).Reason; r != v1alpha1.ReasonUsernameTaken || len(w.accounts) != 1 || !same(*a, before) {
		t.Fatalf("%s, %d accounts, %+v", r, len(w.accounts), a)
	}
}

// A hold ends by itself: the account read again, the deletion goes on.
func TestAHoldEnds(t *testing.T) {
	w := mailed(t)
	_, sweep := w.withPeriod()
	w.past(sweep)
	w.down["credentials"] = true
	must(t, sweep)
	w.kept(v1alpha1.ReasonAccountUnreadable)
	w.down["credentials"] = false
	must(t, sweep)
	if inv := w.get(); inv.DeletionTimestamp.IsZero() {
		t.Fatalf("still held: %+v", inv.Status)
	}
}

// A failed invitation: its account is disabled and goes with it, unless somebody enabled it again. One that never had an account just goes.
func TestFailedInvitations(t *testing.T) {
	failed := func(t *testing.T) *world {
		w := mailed(t)
		w.opts.Rules = GroupRules{Allowed: []string{"/team-a"}}
		w.until("failed", phase(v1alpha1.PhaseFailed))
		w.calls = nil
		return w
	}
	t.Run("disabled", func(t *testing.T) {
		w := failed(t)
		_, sweep := w.withPeriod()
		w.past(sweep)
		must(t, sweep)
		w.now = w.get().DeletionTimestamp.Time
		w.until("gone", gone)
		if w.named("ada") != nil {
			t.Fatal("the account is still there")
		}
	})
	t.Run("enabled again", func(t *testing.T) {
		w := failed(t)
		_, sweep := w.withPeriod()
		w.past(sweep)
		w.named("ada").enabled = true
		must(t, sweep)
		w.now = w.get().DeletionTimestamp.Time
		w.until("gone", gone)
		if a := w.named("ada"); a == nil || !a.enabled {
			t.Fatalf("the account was ended: %+v", a)
		}
	})
	t.Run("the name was taken", func(t *testing.T) {
		w := newWorld(t, nil)
		theirs := w.add("ada", "someone@example.com")
		w.until("failed", phase(v1alpha1.PhaseFailed))
		before := *theirs
		_, sweep := w.withPeriod()
		w.past(sweep)
		must(t, sweep)
		if w.get() != nil {
			t.Fatalf("still there: %+v", w.get())
		}
		if !reflect.DeepEqual(*w.named("ada"), before) {
			t.Fatalf("somebody else's account changed: %+v", w.named("ada"))
		}
	})
}

// Nothing is deleted while the audit trail does not answer; once it does, the deletion has one intent and one result under one id.
func TestNothingIsDeletedWithoutItsRecord(t *testing.T) {
	w := signedIn(t)
	s, sweep := w.withPeriod()
	w.past(sweep)
	s.down = true
	for range 3 {
		must(t, sweep)
	}
	inv := w.kept(v1alpha1.ReasonAuditRecordNotConfirmed)
	if inv.Status.Retention.StartedAt != nil || inv.Status.Retention.RequestID == "" {
		t.Fatalf("stored %+v: want the id for the next try and no start", inv.Status.Retention)
	}
	s.down = false
	must(t, sweep)
	if w.get() != nil || s.said() != "intent, result success" || s.records[0].RequestID != inv.Status.Retention.RequestID || s.records[1].RequestID != s.records[0].RequestID {
		t.Fatalf("recorded %q with ids %q", s.said(), ids(s))
	}
}

func ids(s *trail) (all []string) {
	for _, ev := range s.records {
		all = append(all, ev.RequestID)
	}
	return all
}

// crash runs f, which the process does not survive.
func crash(t *testing.T, f func() error) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Fatal("the process did not stop where it should")
		}
	}()
	_ = f()
}

// The process stops between the record and the deletion: the next one goes on under the same id, and looks at everything again first.
func TestACrashBetweenTheRecordAndTheDeletion(t *testing.T) {
	stop := func() { panic("stopped") }
	t.Run("before the deletion", func(t *testing.T) {
		w := signedIn(t)
		s, sweep := w.withPeriod()
		w.past(sweep)
		w.before = map[string]func(){"k8s delete": stop}
		crash(t, sweep)
		if w.get() == nil || s.said() != "intent" {
			t.Fatalf("recorded %q", s.said())
		}
		must(t, sweep)
		if all := ids(s); w.get() != nil || s.said() != "intent, result success" || all[0] != all[1] {
			t.Fatalf("recorded %q with ids %q", s.said(), all)
		}
	})
	t.Run("before the acceptance is stored", func(t *testing.T) {
		w := signedIn(t)
		s, sweep := w.withPeriod()
		w.past(sweep)
		s.onIntent = stop
		crash(t, sweep)
		must(t, sweep)
		all := ids(s)
		if w.get() != nil || s.said() != "intent, intent, result success" || all[0] != all[1] || all[1] != all[2] {
			t.Fatalf("recorded %q with ids %q", s.said(), all)
		}
	})
	t.Run("and the next one cannot read the account", func(t *testing.T) {
		w := mailed(t)
		s, sweep := w.withPeriod()
		w.past(sweep)
		w.before = map[string]func(){"k8s delete": stop}
		crash(t, sweep)
		w.down["credentials"] = true
		must(t, sweep)
		inv := w.kept(v1alpha1.ReasonAccountUnreadable)
		if all := ids(s); s.said() != "intent, result failure" || all[0] != all[1] || inv.Status.Retention.RequestID != "" || endedByRetention(inv) {
			t.Fatalf("recorded %q with ids %q, stored %+v", s.said(), all, inv.Status.Retention)
		}
	})
}

// What a stopped pass recorded no longer holds when the next one looks: that deletion gets its result, and the one that is made says what goes.
func TestTheRecordSaysWhatGoes(t *testing.T) {
	w := mailed(t)
	s, sweep := w.withPeriod()
	w.past(sweep)
	w.before = map[string]func(){"k8s delete": func() { panic("stopped") }}
	crash(t, sweep)
	w.named("ada").creds = []string{"password"}
	must(t, sweep)
	all := ids(s)
	if s.said() != "intent, result failure, intent, result success" || all[0] != all[1] || all[1] == all[2] || all[2] != all[3] {
		t.Fatalf("recorded %q with ids %q", s.said(), all)
	}
	for i, want := range []string{bodyRetentionAccount, bodyRetentionAccount, bodyRetentionAlone, bodyRetentionAlone} {
		if s.records[i].Message != want {
			t.Errorf("record %d says %q, want %q", i, s.records[i].Message, want)
		}
	}
	// What was recorded as staying stays, also when the sign of use is gone again.
	w.named("ada").creds = nil
	w.now = w.get().DeletionTimestamp.Time
	w.until("gone", gone)
	if a := w.named("ada"); a == nil || !a.enabled || w.left(a) != 2 {
		t.Fatalf("account %+v", a)
	}
}

// An invitation that changes between the look and the deletion is not deleted: the first sign-in is the change that matters.
func TestAChangeMeanwhileStopsTheDeletion(t *testing.T) {
	for _, when := range []string{"while the record is made", "right before the deletion"} {
		t.Run(when, func(t *testing.T) {
			w := mailed(t)
			s, sweep := w.withPeriod()
			w.past(sweep)
			change := func() {
				w.signedIn = true
				if _, err := w.reconciler().Reconcile(context.Background(), reconcile.Request{NamespacedName: types.NamespacedName{Namespace: ns, Name: "ada"}}); err != nil {
					t.Fatal(err)
				}
			}
			if when == "right before the deletion" {
				w.before = map[string]func(){"k8s delete": change}
			} else {
				s.onIntent = change
			}
			if err := sweep(); err == nil {
				t.Fatal("no error for a deletion that did not happen")
			}
			inv := w.get()
			if inv == nil || !inv.DeletionTimestamp.IsZero() || inv.Status.Phase != v1alpha1.PhaseSignedIn || endedByRetention(inv) || inv.Status.Retention.RequestID != "" {
				t.Fatalf("want it there, signed in: %+v", inv)
			}
			if s.said() != "intent, result failure" {
				t.Fatalf("recorded %q", s.said())
			}
			must(t, sweep)
			if a := w.named("ada"); w.get() != nil || a == nil || !a.enabled || w.left(a) != 2 || s.records[len(s.records)-1].Message != bodyRetentionAlone {
				t.Fatalf("want the invitation gone and the account as it was: %+v, recorded %q", a, s.said())
			}
		})
	}
}

// A deletion the API server refuses is a failure in the trail, and the next one has records of its own.
func TestARefusedDeletion(t *testing.T) {
	w := signedIn(t)
	s, sweep := w.withPeriod()
	w.past(sweep)
	w.down["k8s delete"] = true
	if err := sweep(); err == nil || !errors.Is(err, errDown) {
		t.Fatalf("got %v", err)
	}
	w.down["k8s delete"] = false
	must(t, sweep)
	all := ids(s)
	if w.get() != nil || s.said() != "intent, result failure, intent, result success" || all[0] != all[1] || all[1] == all[2] || all[2] != all[3] {
		t.Fatalf("recorded %q with ids %q", s.said(), all)
	}
}

// Somebody comes to use the account after the retention's last look. The withdrawal it started looks again: before the account is disabled,
// and before it is deleted.
func TestUsedDuringTheWithdrawal(t *testing.T) {
	use := map[string]func(*account){
		"a password": func(a *account) { a.creds = []string{"password"} },
		"a link":     func(a *account) { a.links = []string{"corp"} },
	}
	for name, set := range use {
		for _, late := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, late %v", name, late), func(t *testing.T) {
				w := newWorld(t, nil)
				w.opts.NamesReserved = true
				w.until("mailed", phase(v1alpha1.PhaseMailSent))
				_, sweep := w.withPeriod()
				w.past(sweep)
				must(t, sweep)
				w.now = w.get().DeletionTimestamp.Time
				if late {
					w.onDisable = func() { set(w.named("ada")) }
				} else {
					set(w.named("ada"))
				}
				w.until("gone", gone)
				a := w.named("ada")
				if a == nil || a.enabled == late || w.count("delete user") != 0 {
					t.Fatalf("account %+v, calls %v: want it kept, and enabled unless it was disabled already", a, w.calls)
				}
				if w.reservedFor != a.id || w.count("release") != 0 {
					t.Fatalf("the name of an account that stays is not reserved for it any more: %q", w.reservedFor)
				}
				if !late && w.left(a) != 2 {
					t.Fatalf("%d memberships left of an account in use", w.left(a))
				}
			})
		}
	}
}

// While that look gets no answer, the account is not ended.
func TestTheWithdrawalWaitsForTheLook(t *testing.T) {
	w := mailed(t)
	_, sweep := w.withPeriod()
	w.past(sweep)
	must(t, sweep)
	w.now = w.get().DeletionTimestamp.Time
	w.down["credentials"] = true
	for range 3 {
		if _, err := w.pass(); err == nil {
			t.Fatal("no error although the credentials could not be read")
		}
	}
	if w.get() == nil || w.count("disable")+w.count("delete user") != 0 {
		t.Fatalf("calls %v", w.calls)
	}
	w.down["credentials"] = false
	w.until("gone", gone)
	if w.named("ada") != nil {
		t.Fatal("the account is still there")
	}
}

// An administrator's own withdrawal is as it was: a password does not stop it, and the credentials are not asked for.
func TestAWithdrawalByHandIsUnchanged(t *testing.T) {
	w := mailed(t)
	_, sweep := w.withPeriod()
	must(t, sweep)
	w.named("ada").creds = []string{"password"}
	w.delete()
	w.until("gone", gone)
	if w.named("ada") != nil || w.count("credentials") != 0 {
		t.Fatalf("account %+v, calls %v", w.named("ada"), w.calls)
	}
}

// The period switched on over old invitations deletes nothing within 24 hours.
func TestADateIsShownForADay(t *testing.T) {
	w := signedIn(t)
	w.now = w.now.Add(365 * 24 * time.Hour)
	_, sweep := w.withPeriod()
	shown := w.now
	must(t, sweep)
	if st := w.get().Status.Retention; !st.ShownAt.Time.Equal(shown) || !st.DueAt.Time.Equal(shown.Add(24*time.Hour)) {
		t.Fatalf("got %+v", st)
	}
	w.now = shown.Add(24*time.Hour - time.Second)
	must(t, sweep)
	if w.get() == nil {
		t.Fatal("deleted before the day was over")
	}
	w.now = w.now.Add(time.Second)
	must(t, sweep)
	if w.get() != nil {
		t.Fatal("not deleted after it")
	}
}

// resent asks for another mail and waits until it went out.
func (w *world) resent(value string) {
	w.t.Helper()
	w.annotate(v1alpha1.AnnotationResendConfirmed, value)
	w.annotate(v1alpha1.AnnotationResend, value)
	w.until("mailed again", func(inv *v1alpha1.AccountInvitation) bool {
		return inv.Status.LastResend == value && inv.Status.Phase == v1alpha1.PhaseMailSent && inv.Status.Replacement == nil
	})
	w.calls = nil // the replacement of the account is not the retention's
}

// linked is a world past the period, in which the person can still use the link of a second mail.
func linked(t *testing.T) (*world, *trail, func() error) {
	w := mailed(t)
	s, sweep := w.withPeriod()
	must(t, sweep)
	due := w.get().Status.Retention.DueAt.Time
	w.now = due.Add(-24 * time.Hour)
	w.resent("1")
	must(t, sweep)
	w.now = due.Add(time.Second)
	must(t, sweep)
	inv := w.kept(v1alpha1.ReasonLinkStillValid)
	if st := inv.Status.Retention; !st.DueAt.Time.Equal(due) || !st.LinkValidUntil.Time.Equal(inv.Status.MailSentAt.Add(lifespan)) {
		t.Fatalf("got %+v, want the date as it was (%s) and the end of the new link", st, due)
	}
	if len(s.records) != 0 {
		t.Fatalf("recorded %q", s.said())
	}
	return w, s, sweep
}

// Past the period an invitation goes as soon as its link has expired, and not before.
func TestALinkStillValidUntilItExpires(t *testing.T) {
	w, s, sweep := linked(t)
	until := w.get().Status.Retention.LinkValidUntil.Time
	w.now = until.Add(-time.Second)
	must(t, sweep)
	w.kept(v1alpha1.ReasonLinkStillValid)
	w.now = until
	must(t, sweep)
	if inv := w.get(); inv == nil || inv.DeletionTimestamp.IsZero() {
		t.Fatalf("still held: %+v", inv)
	}
	w.now = w.get().DeletionTimestamp.Time
	w.until("gone", gone)
	if w.named("ada") != nil || s.said() != "intent, result success" {
		t.Fatalf("account %+v, recorded %q", w.named("ada"), s.said())
	}
}

// Past the period an invitation goes as soon as its link was used.
func TestALinkStillValidUntilItIsUsed(t *testing.T) {
	w, s, sweep := linked(t)
	w.signedIn = true
	w.until("signed in", phase(v1alpha1.PhaseSignedIn))
	must(t, sweep)
	if a := w.named("ada"); w.get() != nil || a == nil || !a.enabled || w.left(a) != 2 || s.said() != "intent, result success" {
		t.Fatalf("invitation %+v, account %+v, recorded %q", w.get(), a, s.said())
	}
}

// A link with which the person set a password is used, also before they sign in.
func TestALinkIsUsedOnceAPasswordIsSet(t *testing.T) {
	w, _, sweep := linked(t)
	w.named("ada").creds = []string{"password"}
	must(t, sweep)
	w.now = w.get().DeletionTimestamp.Time
	w.until("gone", gone)
	if a := w.named("ada"); a == nil || !a.enabled || w.left(a) != 2 {
		t.Fatalf("account %+v", a)
	}
}

// Every new mail keeps the invitation for its link only: the date does not move, and the condition stays until the last link is over.
func TestRepeatedMailsAreSeen(t *testing.T) {
	w, _, sweep := linked(t)
	due := w.get().Status.Retention.DueAt.Time
	for i := range 5 {
		w.now = w.now.Add(48 * time.Hour)
		w.resent(fmt.Sprint("again-", i))
		must(t, sweep)
		inv := w.kept(v1alpha1.ReasonLinkStillValid)
		if st := inv.Status.Retention; !st.DueAt.Time.Equal(due) || !st.LinkValidUntil.Time.Equal(inv.Status.MailSentAt.Add(lifespan)) {
			t.Fatalf("mail %d: got %+v, due was %s", i, st, due)
		}
	}
	w.now = w.get().Status.Retention.LinkValidUntil.Time
	must(t, sweep)
	if inv := w.get(); inv.DeletionTimestamp.IsZero() {
		t.Fatalf("still held: %+v", inv.Status)
	}
}

// A shorter lifetime in the settings does not shorten a link that was mailed before.
func TestAMailedLinkKeepsItsTime(t *testing.T) {
	w, _, sweep := linked(t)
	until := w.get().Status.Retention.LinkValidUntil.Time
	w.opts.Mail.Lifespan = time.Hour
	w.now = until.Add(-time.Second)
	must(t, sweep)
	if got := w.kept(v1alpha1.ReasonLinkStillValid).Status.Retention.LinkValidUntil.Time; !got.Equal(until) {
		t.Fatalf("valid until %s, was %s", got, until)
	}
}

// With the period switched off the date and the condition go.
func TestThePeriodSwitchedOff(t *testing.T) {
	w := signedIn(t)
	_, sweep := w.withPeriod()
	w.past(sweep)
	w.annotate("meta.helm.sh/release-name", "x")
	must(t, sweep)
	w.opts.Retention = 0
	if _, err := w.pass(); err != nil {
		t.Fatal(err)
	}
	inv := w.get()
	if inv.Status.Retention != nil || inv.GetCondition(v1alpha1.TypeRetentionBlocked).Status == metav1.ConditionTrue {
		t.Fatalf("got %+v", inv.Status)
	}
}

// Another invitation that got the same name while this one was looked at is not written to and not deleted.
func TestTheNextInvitationOfTheName(t *testing.T) {
	w := signedIn(t)
	s, sweep := w.withPeriod()
	w.past(sweep)
	s.onIntent = func() {
		if err := w.kube.Delete(context.Background(), w.get()); err != nil {
			t.Fatal(err)
		}
		next := &v1alpha1.AccountInvitation{ObjectMeta: metav1.ObjectMeta{Name: "ada", Namespace: ns, UID: "uid-next"}}
		if err := w.kube.Create(context.Background(), next); err != nil {
			t.Fatal(err)
		}
	}
	if err := sweep(); err == nil {
		t.Fatal("no error")
	}
	if inv := w.get(); inv == nil || inv.UID != "uid-next" || !inv.DeletionTimestamp.IsZero() || inv.Status.Retention != nil {
		t.Fatalf("the next invitation: %+v", inv)
	}
}

// The records pass the schema's own check and name nobody.
func TestTheRecordsOfADeletion(t *testing.T) {
	h := at.New(t, nil)
	for _, start := range []func(*testing.T) *world{signedIn, mailed} {
		w := start(t)
		s, sweep := w.withPeriod()
		w.past(sweep)
		w.down["k8s delete"] = true
		_ = sweep()
		w.down["k8s delete"] = false
		must(t, sweep)
		for _, ev := range s.records {
			if err := h.Emitter.EmitChecked(context.Background(), ev); err != nil {
				t.Errorf("not written: %v", err)
			}
			if ev.ObjectUID != uid || ev.Cause.UID != uid {
				t.Errorf("the record names %q / %q", ev.ObjectUID, ev.Cause.UID)
			}
		}
	}
	action := auditing.ActionInvitationRetentionDelete
	h.CheckRecorded(t, at.Cell(action, ""), at.Cell(action, audit.OutcomeSuccess), at.Cell(action, audit.OutcomeFailure))
	for _, r := range h.Rec.Records() {
		for k, v := range at.Attrs(r) {
			for _, secret := range []string{"ada", "Ada", "Example", address, "example.com", "id-1"} {
				if strings.Contains(v, secret) && k != audit.KeyServerAddress {
					t.Errorf("%s says %q: %s", k, secret, v)
				}
			}
		}
	}
}

// The gauge: what is held back, by reason, and every reason has its class in the one table.
func TestHeldBackIsReported(t *testing.T) {
	for _, r := range heldReasons {
		if c, ok := overdue.Classes[r]; !ok || c != overdue.ClassFault && c != overdue.ClassExpected {
			t.Errorf("reason %q has no class in overdue.Classes", r)
		}
	}
	w := mailed(t)
	_, sweep := w.withPeriod()
	w.past(sweep)
	w.down["credentials"] = true
	rd := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(rd))
	defer func() { _ = mp.Shutdown(context.Background()) }()
	must(t, func() error { return w.retention(&trail{}, mp).sweep(context.Background()) })
	var rm metricdata.ResourceMetrics
	if err := rd.Collect(context.Background(), &rm); err != nil {
		t.Fatal(err)
	}
	var held []string
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if g, ok := m.Data.(metricdata.Gauge[int64]); ok && m.Name == overdue.MetricHeld {
				for _, dp := range g.DataPoints {
					kind, _ := dp.Attributes.Value("kind")
					reason, _ := dp.Attributes.Value("reason")
					if dp.Value != 0 {
						held = append(held, fmt.Sprintf("%s %s %d", kind.AsString(), reason.AsString(), dp.Value))
					}
				}
			}
		}
	}
	if !slices.Equal(held, []string{"account_invitation AccountUnreadable 1"}) {
		t.Fatalf("got %q", held)
	}
}

// Which mail the link is of, and when there is none.
func TestLinkValidUntil(t *testing.T) {
	day := func(d int) *metav1.Time { return &metav1.Time{Time: time.Date(2026, 12, d, 0, 0, 0, 0, time.UTC)} }
	attempt := func(id, outcome string) *provisioningv1alpha1.MailAttempt {
		return &provisioningv1alpha1.MailAttempt{AccountID: id, At: *day(3), Outcome: outcome}
	}
	for name, tc := range map[string]struct {
		st    v1alpha1.AccountInvitationStatus
		shown *metav1.Time
		want  *metav1.Time
	}{
		"no mail":                     {v1alpha1.AccountInvitationStatus{Phase: v1alpha1.PhaseCreating}, nil, nil},
		"mailed":                      {v1alpha1.AccountInvitationStatus{Phase: v1alpha1.PhaseMailSent, MailSentAt: day(2)}, nil, day(5)},
		"perhaps mailed":              {v1alpha1.AccountInvitationStatus{Phase: v1alpha1.PhaseCreating, KeycloakUserID: "a", MailAttempt: attempt("a", "")}, nil, day(6)},
		"a server error":              {v1alpha1.AccountInvitationStatus{Phase: v1alpha1.PhaseCreating, KeycloakUserID: "a", MailAttempt: attempt("a", provisioningv1alpha1.MailServerError)}, nil, day(6)},
		"not mailed":                  {v1alpha1.AccountInvitationStatus{Phase: v1alpha1.PhaseCreating, KeycloakUserID: "a", MailAttempt: attempt("a", provisioningv1alpha1.MailNotSent)}, nil, nil},
		"mailed to an account before": {v1alpha1.AccountInvitationStatus{Phase: v1alpha1.PhaseCreating, KeycloakUserID: "b", MailAttempt: attempt("a", "")}, nil, nil},
		"shown later":                 {v1alpha1.AccountInvitationStatus{Phase: v1alpha1.PhaseMailSent, MailSentAt: day(2)}, day(9), day(9)},
		"shown earlier":               {v1alpha1.AccountInvitationStatus{Phase: v1alpha1.PhaseMailSent, MailSentAt: day(4)}, day(5), day(7)},
		"signed in":                   {v1alpha1.AccountInvitationStatus{Phase: v1alpha1.PhaseSignedIn, MailSentAt: day(2), SignedInAt: day(3)}, day(5), nil},
		"failed":                      {v1alpha1.AccountInvitationStatus{Phase: v1alpha1.PhaseFailed, MailSentAt: day(2)}, day(5), nil},
	} {
		t.Run(name, func(t *testing.T) {
			var shown *time.Time
			if tc.shown != nil {
				shown = &tc.shown.Time
			}
			got := linkValidUntil(&v1alpha1.AccountInvitation{Status: tc.st}, lifespan, shown)
			if (got == nil) != (tc.want == nil) || got != nil && !got.Equal(tc.want.Time) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

// The API server took the deletion and its answer was lost: the withdrawal still knows that nobody asked for it, and keeps an account in use.
func TestADeletionWhoseAnswerIsLost(t *testing.T) {
	w := mailed(t)
	s, sweep := w.withPeriod()
	w.past(sweep)
	w.before = map[string]func(){"k8s delete": func() { w.trip, w.after = len(w.calls), true }}
	if err := sweep(); err == nil {
		t.Fatal("no error for a lost answer")
	}
	inv := w.get()
	if inv == nil || inv.DeletionTimestamp.IsZero() || !endedByRetention(inv) || s.said() != "intent, result failure" {
		t.Fatalf("recorded %q, stored %+v", s.said(), inv)
	}
	w.now = inv.DeletionTimestamp.Time
	w.named("ada").creds = []string{"password"}
	w.until("gone", gone)
	if a := w.named("ada"); a == nil || !a.enabled {
		t.Fatalf("the account of somebody who uses it: %+v", a)
	}
}
