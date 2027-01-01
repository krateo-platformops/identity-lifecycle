package people

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/krateo-platformops/plumbing/usernames"
	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/krateo-platformops/identity-lifecycle/apis"
	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/authn"
	"github.com/krateo-platformops/identity-lifecycle/internal/people/provider"
	"github.com/krateo-platformops/identity-lifecycle/internal/people/provider/providertest"
	"github.com/krateo-platformops/identity-lifecycle/internal/people/record"
)

var hook = userlifecyclev1alpha1.IdentityProviderHook{BaseURL: "https://idp.example.com", Realm: "people"}

type lease time.Duration

func (l lease) Left() time.Duration { return time.Duration(l) }

// fakeAuthn answers for every account the platform form of its username, unless told otherwise.
type fakeAuthn struct {
	p       *providertest.Fake
	answers map[string]authn.Lookup
	fail    map[string]error
}

func (f fakeAuthn) Lookup(ctx context.Context, who authn.Claimant) (authn.Lookup, error) {
	if who.Strategy != "oidc" || who.Issuer != f.p.IssuerURL {
		return authn.Lookup{}, errors.New("not this provider's identity")
	}
	if err := f.fail[who.Subject]; err != nil {
		return authn.Lookup{}, err
	}
	if l, ok := f.answers[who.Subject]; ok {
		return l, nil
	}
	a, err := f.p.Account(ctx, who.Subject)
	if err != nil {
		return authn.Lookup{}, err
	}
	return named(usernames.Normalize(a.Username)), nil
}

func named(names ...string) authn.Lookup {
	l := authn.Lookup{Complete: true}
	for _, n := range names {
		l.Names = append(l.Names, authn.LookupName{Username: n, SignedIn: true})
	}
	return l
}

type world struct {
	p      *providertest.Fake
	a      fakeAuthn
	client client.Client
	g      *Guard
}

func account(id, username string) provider.Account {
	return provider.Account{ID: id, Username: username, Enabled: true}
}

// newWorld: two administrators (ada, bo), an emergency group with a subgroup, a person (jo.example) and a client's account.
func newWorld(t *testing.T, objects ...client.Object) *world {
	t.Helper()
	s := runtime.NewScheme()
	if err := apis.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	password := provider.SignIn{Password: true}
	p := &providertest.Fake{
		IssuerURL: "https://idp.example.com/realms/people",
		Accounts: []provider.Account{account("a1", "ada"), account("a2", "bo"), account("j1", "jo.example"),
			account("e1", "sam.example"), account("e2", "kim.example"), account("s1", "service-account-tool"), account("s2", "renamed-tool")},
		ServiceAccounts: map[string]bool{"s2": true},
		Groups: []provider.Group{{ID: "g1", Path: "/admins"}, {ID: "g2", Path: "/admins/sub"},
			{ID: "g3", Path: "/emergency"}, {ID: "g4", Path: "/emergency/night"}},
		DirectMembers: map[string][]string{"g1": {"a1", "a2"}, "g4": {"e2"}},
		SignIns:       map[string]provider.SignIn{"a1": password, "a2": password},
		Fail:          map[string]error{},
	}
	w := &world{p: p, a: fakeAuthn{p: p, answers: map[string]authn.Lookup{}, fail: map[string]error{}},
		client: fake.NewClientBuilder().WithScheme(s).WithObjects(objects...).WithReturnManagedFields().Build()}
	w.g = &Guard{
		Config:   Config{AdminGroup: "/admins", Keep: 1, ProtectedUsernames: []string{"Sam.Example"}, ProtectedGroups: []string{"/emergency"}},
		Provider: p, Records: record.Kube{Client: w.client, IdentityProvider: hook.DeepCopy()}, Authn: w.a, Turn: NewTurn(lease(time.Minute)),
	}
	return w
}

func object(name, username, state string) *userlifecyclev1alpha1.UserLifecycle {
	return &userlifecyclev1alpha1.UserLifecycle{
		ObjectMeta: metav1.ObjectMeta{Name: name, UID: "uid-1", Generation: 1},
		Spec:       userlifecyclev1alpha1.UserLifecycleSpec{Username: username, State: state, IdentityProvider: hook.DeepCopy()},
	}
}

// finished is a deactivation the controller is done with.
func finished(username string) *userlifecyclev1alpha1.UserLifecycle {
	o := object("done", username, userlifecyclev1alpha1.StateDeactivated)
	past := metav1.NewTime(time.Now().Add(-time.Hour))
	o.Status.GrantsRemovedObservedGeneration, o.Status.AccessEndsBy = 1, &past
	o.Status.Conditions = []commonv1.Condition{{Type: userlifecyclev1alpha1.TypeGrantsRemoved, Status: metav1.ConditionTrue,
		Reason: "NothingLeft", LastTransitionTime: past}}
	return o
}

// returningObject is a return the controller has not finished.
func returningObject() *userlifecyclev1alpha1.UserLifecycle {
	o := object("x", "jo.example", userlifecyclev1alpha1.StateActive)
	o.Status.Phase = userlifecyclev1alpha1.PhaseDeprovisioned
	return o
}

// removedObject is a running end of access whose record is being deleted.
func removedObject() *userlifecyclev1alpha1.UserLifecycle {
	o := object("x", "jo.example", userlifecyclev1alpha1.StateDeactivated)
	now := metav1.Now()
	o.DeletionTimestamp, o.Finalizers = &now, []string{"example.com/hold"}
	return o
}

// Somebody whose access is being ended can be brought back at once.
func TestBringingBackWhileEnding(t *testing.T) {
	w := newWorld(t, object("x", "jo.example", userlifecyclev1alpha1.StateDeactivated))
	out, intents, err := w.change(reactivate("j1", "jo.example"))
	if err != nil || !out.Written || intents != 1 {
		t.Fatal(out, intents, err)
	}
	if got := w.objects(t); len(got) != 1 || got[0].Spec.State != userlifecyclev1alpha1.StateActive {
		t.Fatalf("%+v", got)
	}
}

// The record says create for a new object and patch for one that is there: what the guard tells is what the store does.
func TestNewOnlyWithoutARecord(t *testing.T) {
	req := deactivate("j1", "jo.example")
	out, _, err := newWorld(t).change(req)
	if err != nil || !out.Written || !out.Subject.New || out.Subject.Record == "" {
		t.Fatal(out, err)
	}
	req.UID, req.Generation = "uid-1", 1
	out, _, err = newWorld(t, object("x", "jo.example", userlifecyclev1alpha1.StateActive)).change(req)
	if err != nil || !out.Written || out.Subject.New || out.Subject.Record != "x" {
		t.Fatal(out, err)
	}
}

// Ending access waits for nothing: also somebody whose return is running is ended at once.
func TestEndingWhileReturning(t *testing.T) {
	w := newWorld(t, returningObject())
	req := deactivate("j1", "jo.example")
	req.UID, req.Generation = "uid-1", 1
	out, intents, err := w.change(req)
	if err != nil || !out.Written || intents != 1 {
		t.Fatal(out, intents, err)
	}
	if got := w.objects(t); len(got) != 1 || got[0].Spec.State != userlifecyclev1alpha1.StateDeactivated {
		t.Fatalf("%+v", got)
	}
}

func deactivate(id, username string) Request {
	return Request{Action: record.ActionDeactivate, Caller: "ada", ID: id, Username: username}
}

func reactivate(id, username string) Request {
	return Request{Action: record.ActionReactivate, Caller: "ada", ID: id, Username: username, UID: "uid-1", Generation: 1}
}

func (w *world) objects(t *testing.T) []userlifecyclev1alpha1.UserLifecycle {
	t.Helper()
	l := &userlifecyclev1alpha1.UserLifecycleList{}
	if err := w.client.List(context.Background(), l); err != nil {
		t.Fatal(err)
	}
	return l.Items
}

// change carries the request out and says how often the intent was recorded.
func (w *world) change(req Request) (Outcome, int, error) {
	intents := 0
	out, err := w.g.Change(context.Background(), req, func(context.Context, Subject) error { intents++; return nil })
	return out, intents, err
}

func code(err error) string {
	var r *Refusal
	if errors.As(err, &r) {
		return r.Code
	}
	if err != nil {
		return "not a refusal: " + err.Error()
	}
	return ""
}

func TestDeactivate(t *testing.T) {
	w := newWorld(t)
	var seen Subject
	out, err := w.g.Change(context.Background(), deactivate("j1", "jo.example"), func(_ context.Context, s Subject) error {
		if len(w.objects(t)) != 0 {
			t.Error("written before the intent")
		}
		seen = s
		return nil
	})
	if err != nil || !out.Written {
		t.Fatal(out, err)
	}
	want := Subject{ID: "j1", PlatformName: "joexample", Record: record.Name("jo.example"), New: true}
	if seen != want || out.Subject != want {
		t.Errorf("subject %+v %+v", seen, out.Subject)
	}
	if o := w.objects(t); len(o) != 1 || o[0].Spec.State != userlifecyclev1alpha1.StateDeactivated || o[0].Name != want.Record {
		t.Errorf("written %+v", o)
	}
}

func TestIntentNotAccepted(t *testing.T) {
	w := newWorld(t)
	no := errors.New("no audit")
	out, err := w.g.Change(context.Background(), deactivate("j1", "jo.example"), func(context.Context, Subject) error { return no })
	if !errors.Is(err, no) || out.Written || len(w.objects(t)) != 0 {
		t.Fatal(out, err)
	}
}

func TestReactivateAFinishedOne(t *testing.T) {
	w := newWorld(t, finished("jo.example"))
	w.p.Accounts[2].Enabled = false
	out, intents, err := w.change(reactivate("j1", "jo.example"))
	if err != nil || !out.Written || intents != 1 {
		t.Fatal(out, intents, err)
	}
	if o := w.objects(t); o[0].Spec.State != userlifecyclev1alpha1.StateActive {
		t.Errorf("written %+v", o[0].Spec)
	}
}

func TestAlreadyAsAsked(t *testing.T) {
	w := newWorld(t, finished("jo.example"))
	w.p.Accounts[2].Enabled = false
	req := deactivate("j1", "jo.example")
	req.UID, req.Generation = "uid-1", 1
	out, intents, err := w.change(req)
	if err != nil || out.Written || intents != 0 {
		t.Fatal(out, intents, err)
	}
}

func TestRefused(t *testing.T) {
	broken := errors.New("broken")
	silent := &provider.Unanswered{Err: errors.New("no answer")}
	gone := &authn.Error{Class: authn.ClassUnavailable, Cause: "Transport"}
	jo := deactivate("j1", "jo.example")
	bo := deactivate("a2", "bo")
	with := func(r Request, f func(*Request)) Request { f(&r); return r }
	sharing := func() []client.Object {
		return []client.Object{object("x", "jo.example", userlifecyclev1alpha1.StateActive), object("y", "Jo.Example", userlifecyclev1alpha1.StateActive)}
	}
	noProvider := object("x", "jo.example", userlifecyclev1alpha1.StateActive)
	noProvider.Spec.IdentityProvider = nil
	shown := func(r *Request) { r.UID, r.Generation = "uid-1", 1 }

	for _, c := range []struct {
		name    string
		objects []client.Object
		arrange func(*world)
		req     Request
		code    string
	}{
		// who asks
		{"not an administrator", nil, nil, with(jo, func(r *Request) { r.Caller = "joexample" }), CodeNotAdministrator},
		{"member of a subgroup only", nil, func(w *world) { w.p.DirectMembers = map[string][]string{"g1": {"a2"}, "g2": {"a1"}} }, jo, CodeNotAdministrator},
		{"caller disabled", nil, func(w *world) { w.p.Accounts[0].Enabled = false }, jo, CodeNotAdministrator},
		{"caller being ended", []client.Object{object("c", "ada", userlifecyclev1alpha1.StateDeactivated)}, nil, jo, CodeNotAdministrator},
		{"caller not looked up: no answer", nil, func(w *world) { w.a.fail["a1"] = gone }, jo, CodeProviderDown},
		{"caller not looked up: an answer that settles nothing", nil, func(w *world) { w.a.fail["a1"] = broken }, jo, CodeProtectionUnknown},
		{"caller not confirmed", nil, func(w *world) { w.a.answers["a1"] = named("somebody-else") }, jo, CodeProtectionUnknown},
		{"two confirmed as the caller", nil, func(w *world) {
			w.p.Accounts[0].Username, w.p.Accounts[1].Username = "a.da", "ada"
		}, jo, CodeProtectionUnknown},
		{"administrators not read: no answer", nil, func(w *world) { w.p.Fail["Members"] = silent }, jo, CodeProviderDown},
		{"administrators not read: an answer that settles nothing", nil, func(w *world) { w.p.Fail["Members"] = broken }, jo, CodeProtectionUnknown},
		// whom
		{"own account by id", nil, nil, deactivate("a1", "ada"), CodeOwnAccess},
		{"own second account", nil, func(w *world) { w.a.answers["j1"] = named("joexample", "ada") }, jo, CodeOwnAccess},
		{"may be the caller's", nil, func(w *world) {
			w.a.answers["j1"] = authn.Lookup{Complete: true, Unassigned: []string{"ada"}}
		}, jo, CodeProtectionUnknown},
		{"answer not complete", nil, func(w *world) { w.a.answers["j1"] = authn.Lookup{} }, jo, CodeProtectionUnknown},
		{"protected name, written with capitals", nil, nil, deactivate("e1", "sam.example"), CodeAccountProtected},
		{"protected through a subgroup", nil, nil, deactivate("e2", "kim.example"), CodeAccountProtected},
		{"a listed account that is not there", nil, func(w *world) { w.g.Config.ProtectedUsernames = []string{"gone"} }, jo, CodeProtectionUnknown},
		{"a listed group that is not there", nil, func(w *world) { w.g.Config.ProtectedGroups = []string{"/gone"} }, jo, CodeProtectionUnknown},
		{"service accounts not read: no answer", nil, func(w *world) { w.p.Fail["ServiceAccountIDs"] = silent }, jo, CodeProviderDown},
		{"service accounts not read: an answer that settles nothing", nil, func(w *world) { w.p.Fail["ServiceAccountIDs"] = broken }, jo, CodeProtectionUnknown},
		{"client secrets are shown", nil, func(w *world) { w.p.Fail["ServiceAccountIDs"] = provider.ErrClientSecrets }, jo, CodeProtectionUnknown},
		{"service account by name", nil, nil, deactivate("s1", "service-account-tool"), CodeNotAPerson},
		{"service account by id", nil, nil, deactivate("s2", "renamed-tool"), CodeNotAPerson},
		// the count
		{"the last administrator", nil, func(w *world) { delete(w.p.SignIns, "a1") }, bo, CodeLastAdministrator},
		{"the others are disabled or ended", []client.Object{object("o", "cy", userlifecyclev1alpha1.StateDeactivated)}, func(w *world) {
			w.p.Accounts = append(w.p.Accounts, account("a3", "cy"), provider.Account{ID: "a4", Username: "di"})
			w.p.DirectMembers["g1"] = []string{"a1", "a2", "a3", "a4"}
			w.p.SignIns["a3"], w.p.SignIns["a4"] = provider.SignIn{Password: true}, provider.SignIn{Password: true}
			delete(w.p.SignIns, "a1")
		}, bo, CodeLastAdministrator},
		{"two must remain", nil, func(w *world) { w.g.Config.Keep = 2 }, bo, CodeLastAdministrator},
		{"how they sign in not read: no answer", nil, func(w *world) { w.p.Fail["SignIn"] = silent }, bo, CodeProviderDown},
		{"how they sign in not read: an answer that settles nothing", nil, func(w *world) { w.p.Fail["SignIn"] = broken }, bo, CodeProtectionUnknown},
		// what is there
		{"no such person", nil, nil, deactivate("none", "nobody"), CodePersonNotFound},
		{"account gone", []client.Object{object("x", "old", userlifecyclev1alpha1.StateDeactivated)}, nil, deactivate("none", "old"), CodeAccountGone},
		{"account not read", nil, func(w *world) { w.p.Fail["Issuer"] = broken }, jo, CodeProviderDown},
		{"renamed since", nil, nil, deactivate("j1", "old.name"), "changed_meanwhile"},
		{"a record appeared", []client.Object{object("x", "jo.example", userlifecyclev1alpha1.StateActive)}, nil, jo, "changed_meanwhile"},
		{"another generation", []client.Object{object("x", "jo.example", userlifecyclev1alpha1.StateActive)}, nil,
			with(jo, func(r *Request) { r.UID, r.Generation = "uid-1", 7 }), "changed_meanwhile"},
		{"the record went", nil, nil, with(jo, shown), "changed_meanwhile"},
		{"two records", sharing(), nil, jo, "several_objects"},
		{"nothing to bring back", nil, nil, with(jo, func(r *Request) { r.Action = record.ActionReactivate }), CodeNothingToBring},
		{"record without a provider", []client.Object{noProvider}, nil, with(jo, shown), CodeRecordIncomplete},
		{"being removed: no way back", []client.Object{removedObject()}, nil, reactivate("j1", "jo.example"), "changed_meanwhile"},
		{"being removed: no new end", []client.Object{removedObject()}, nil, with(jo, shown), "changed_meanwhile"},
		{"the lease is about to run out", nil, func(w *world) { w.g.Turn = NewTurn(lease(WriteDeadline)) }, jo, CodeProtectionUnknown},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t, c.objects...)
			if c.arrange != nil {
				c.arrange(w)
			}
			before := w.objects(t)
			out, intents, err := w.change(c.req)
			if got := code(err); got != c.code {
				t.Fatalf("got %q (%v), want %q", got, errors.Unwrap(err), c.code)
			}
			var r *Refusal
			if errors.As(err, &r); r.Sentence == "" {
				t.Error("no sentence")
			}
			after := w.objects(t)
			same := slices.EqualFunc(before, after, func(a, b userlifecyclev1alpha1.UserLifecycle) bool { return a.ResourceVersion == b.ResourceVersion })
			if out.Written || intents != 0 || !same {
				t.Errorf("something was written or announced: %v %d %v", out.Written, intents, same)
			}
		})
	}
}

// The other direction of the refusals: what looks near to them and is allowed.
func TestAllowed(t *testing.T) {
	for _, c := range []struct {
		name    string
		arrange func(*world)
		req     Request
	}{
		{"an administrator, another remains", nil, deactivate("a2", "bo")},
		{"an account that cannot sign in is not counted", func(w *world) {
			delete(w.p.SignIns, "a1")
			delete(w.p.SignIns, "a2")
		}, deactivate("a2", "bo")},
		{"one of two names with one form is confirmed", func(w *world) {
			w.p.Accounts[0].Username, w.p.Accounts[1].Username = "a.da", "ada"
			w.a.answers["a2"] = named("bo")
		}, deactivate("j1", "jo.example")},
		{"no protected accounts", func(w *world) {
			w.g.Config.ProtectedUsernames, w.g.Config.ProtectedGroups, w.g.Config.ProtectedNone = nil, nil, true
		}, deactivate("e1", "sam.example")},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t)
			if c.arrange != nil {
				c.arrange(w)
			}
			if out, _, err := w.change(c.req); err != nil || !out.Written {
				t.Fatal(out, err, errors.Unwrap(err))
			}
		})
	}
}

func TestRetryAfter(t *testing.T) {
	w := newWorld(t)
	w.a.fail["j1"] = &authn.Error{Class: authn.ClassUnavailable, RetryAfter: 7 * time.Second}
	_, _, err := w.change(deactivate("j1", "jo.example"))
	var r *Refusal
	if !errors.As(err, &r) || r.Code != CodeProviderDown || r.RetryAfter != 7*time.Second || r.Status() != 503 {
		t.Fatal(err)
	}
}

type shrinking struct{ left time.Duration }

func (s *shrinking) Left() time.Duration { return s.left }

// The reads took long: the lease was long enough at the start and is not at the write.
func TestLeaseRunsOutOnTheWay(t *testing.T) {
	w := newWorld(t)
	l := &shrinking{time.Minute}
	w.g.Turn = NewTurn(l)
	_, err := w.g.Change(context.Background(), deactivate("j1", "jo.example"), func(context.Context, Subject) error {
		l.left = time.Second
		return nil
	})
	if code(err) != CodeProtectionUnknown || len(w.objects(t)) != 0 {
		t.Fatal(err)
	}
}

// Two administrators end each other's access at the same moment: one of them remains.
func TestTwoAdministratorsAtOnce(t *testing.T) {
	for range 10 {
		w := newWorld(t)
		var wg sync.WaitGroup
		errs := make([]error, 2)
		for i, req := range []Request{
			{Action: record.ActionDeactivate, Caller: "ada", ID: "a2", Username: "bo"},
			{Action: record.ActionDeactivate, Caller: "bo", ID: "a1", Username: "ada"},
		} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, errs[i] = w.g.Change(context.Background(), req, func(context.Context, Subject) error {
					time.Sleep(20 * time.Millisecond)
					return nil
				})
			}()
		}
		wg.Wait()
		if n := len(w.objects(t)); n != 1 || (errs[0] == nil) == (errs[1] == nil) {
			t.Fatalf("%d records, %v / %v", n, errs[0], errs[1])
		}
	}
}

func TestConfig(t *testing.T) {
	good := Config{AdminGroup: "/admins", Keep: 1, ProtectedGroups: []string{"/emergency", "/admins/break-glass"}}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, f := range map[string]func(*Config){
		"no group":                func(c *Config) { c.AdminGroup = "" },
		"not a path":              func(c *Config) { c.AdminGroup = "admins" },
		"keep none":               func(c *Config) { c.Keep = 0 },
		"nothing protected":       func(c *Config) { c.ProtectedGroups = nil },
		"none and entries":        func(c *Config) { c.ProtectedNone = true },
		"covers the group":        func(c *Config) { c.ProtectedGroups = []string{"/admins"} },
		"covers from above":       func(c *Config) { c.AdminGroup = "/org/admins"; c.ProtectedGroups = []string{"/org"} },
		"empty name":              func(c *Config) { c.ProtectedUsernames = []string{" "} },
		"protected is not a path": func(c *Config) { c.ProtectedGroups = []string{"emergency"} },
	} {
		c := good
		f(&c)
		if c.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
