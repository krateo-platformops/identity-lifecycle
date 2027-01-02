package userlifecycle

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/krateo-platformops/audit"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	at "github.com/krateo-platformops/identity-lifecycle/internal/auditing/auditingtest"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/authn"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/option"
)

// An account that is made again under the username of a deactivated person (userLifecycle.accountMadeAgain), against a provider that keeps
// several accounts and finds each by its id or by its username, and the stand-in for authn.

const (
	thirdAccount = "0b2c6c1e-7777-4888-8999-aaaabbbbccd0"
	elsewhere    = at.Affected + "-moved"
)

type heldAccount struct {
	username string
	disabled bool
	service  bool
	clients  []string
	groups   []idp.AccountGroup
	logouts  int
	disables int
	enables  int
}

// accountStore is the provider: its accounts by id, and what was asked.
type accountStore struct {
	accounts map[string]*heldAccount
	calls    []string               // "<call> <id or username>"
	fail     map[string]error       // the same key: the answer is this error
	before   func(call, who string) // runs before the answer
	deleted  []string               // ids
}

func (s *accountStore) asked(call, who string) error {
	s.calls = append(s.calls, call+" "+who)
	if s.before != nil {
		s.before(call, who)
	}
	return s.fail[call+" "+who]
}

func (s *accountStore) count(prefix string) (n int) {
	for _, c := range s.calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

// accountsGateway is a look at the store: of one account when id is set.
type accountsGateway struct {
	idp.NopGateway
	*accountStore
	id string
}

func (g *accountsGateway) Pinned(id string) idp.Gateway {
	return &accountsGateway{accountStore: g.accountStore, id: id}
}

func (g *accountsGateway) find(call, username string) (string, *heldAccount, error) {
	if g.id != "" {
		err := g.asked(call, g.id)
		return g.id, g.accounts[g.id], err
	}
	if err := g.asked(call, username); err != nil {
		return "", nil, err
	}
	for id, a := range g.accounts {
		if strings.EqualFold(a.username, username) {
			return id, a, nil
		}
	}
	return "", nil, nil
}

func (g *accountsGateway) AccountState(_ context.Context, u string, _ bool) (idp.State, error) {
	_, a, err := g.find("state", u)
	if err != nil {
		return idp.State{}, err
	}
	if a == nil {
		return idp.State{Disabled: true, Gone: true}, nil
	}
	return idp.State{Disabled: a.disabled, Username: a.username}, nil
}

func (g *accountsGateway) IsDisabled(_ context.Context, u string) (bool, error) {
	_, a, err := g.find("disabled?", u)
	return a == nil || a.disabled, err
}

func (g *accountsGateway) Account(_ context.Context, u string) (idp.Account, error) {
	id, a, err := g.find("account", u)
	if err != nil {
		return idp.Account{}, err
	}
	if a == nil {
		return idp.Account{Issuer: testIssuer}, nil
	}
	return idp.Account{Found: true, ID: id, Username: a.username, Enabled: !a.disabled, Service: a.service, Issuer: testIssuer}, nil
}

func (g *accountsGateway) write(call, u, method string, do func(*heldAccount)) (idp.Write, error) {
	_, a, err := g.find(call, u)
	switch {
	case err != nil:
		return idp.Write{Method: method, Status: http.StatusForbidden}, err
	case a == nil:
		return idp.Write{}, nil
	}
	do(a)
	return idp.Write{Method: method, Status: http.StatusNoContent}, nil
}

func (g *accountsGateway) Disable(_ context.Context, u string) (idp.Write, error) {
	return g.write("disable", u, http.MethodPut, func(a *heldAccount) { a.disabled = true; a.disables++ })
}

func (g *accountsGateway) Enable(_ context.Context, u string) (idp.Write, error) {
	return g.write("enable", u, http.MethodPut, func(a *heldAccount) { a.disabled = false; a.enables++ })
}

func (g *accountsGateway) Logout(_ context.Context, u string) (idp.Write, error) {
	return g.write("logout", u, http.MethodPost, func(a *heldAccount) { a.logouts++ })
}

func (g *accountsGateway) ClientGrants(_ context.Context, u string) ([]string, error) {
	_, a, err := g.find("clients", u)
	if a == nil {
		return nil, err
	}
	return slices.Clone(a.clients), err
}

func (g *accountsGateway) RevokeClientGrant(_ context.Context, u, c string) (idp.Write, error) {
	return g.write("revoke", u, http.MethodDelete, func(a *heldAccount) {
		a.clients = slices.DeleteFunc(a.clients, func(x string) bool { return x == c })
	})
}

func (g *accountsGateway) AccountEnabled(_ context.Context, id string) (bool, bool, error) {
	a := g.accounts[id]
	return a != nil, a != nil && !a.disabled, g.asked("enabled?", id)
}

func (g *accountsGateway) FederatedProviders(context.Context, string) ([]string, error) {
	return nil, nil
}

func (g *accountsGateway) DeleteUser(_ context.Context, id string) (idp.Write, error) {
	if err := g.asked("delete", id); err != nil {
		return idp.Write{Method: http.MethodDelete}, err
	}
	g.deleted = append(g.deleted, id)
	delete(g.accounts, id)
	return idp.Write{Method: http.MethodDelete, Status: http.StatusNoContent}, nil
}

func (g *accountsGateway) AccountGroups(_ context.Context, id string) ([]idp.AccountGroup, error) {
	if a := g.accounts[id]; a != nil {
		return slices.Clone(a.groups), g.asked("groups", id)
	}
	return nil, g.asked("groups", id)
}

func (g *accountsGateway) LeaveGroup(_ context.Context, id, group string) (idp.Write, error) {
	if a := g.accounts[id]; a != nil {
		a.groups = slices.DeleteFunc(a.groups, func(x idp.AccountGroup) bool { return x.ID == group })
	}
	return idp.Write{Method: http.MethodDelete, Status: http.StatusNoContent}, g.asked("leave", id)
}

type againFx struct {
	*nameFx
	store *accountStore
}

// newAgainFx is a person whose account is disabled and noted, with everything of the end of access on.
func newAgainFx(t *testing.T, mode string, retire bool, change ...func(*userlifecyclev1alpha1.UserLifecycle)) *againFx {
	t.Helper()
	f := &againFx{nameFx: newNameFx(t, retire, change...)}
	f.store = &accountStore{fail: map[string]error{}, accounts: map[string]*heldAccount{
		accountID: {username: at.Affected, disabled: true},
		similarID: {username: similarName},
	}}
	f.e.gw = &accountsGateway{accountStore: f.store}
	f.e.ul.AccountMadeAgain = mode
	return f
}

// finished passes until nothing is left to do: longer than the window after a disabling.
func (f *againFx) finished(t *testing.T) *userlifecyclev1alpha1.UserLifecycle {
	t.Helper()
	for i := 0; i < 60; i++ {
		f.pass(t)
		cr := f.ul(t)
		if st, _ := f.cond(t); st == "True" && cr.Status.Phase == userlifecyclev1alpha1.PhaseDeprovisioned && cr.GetCondition(commonv1.TypeReady).Status == metav1.ConditionTrue {
			return cr
		}
		f.clk.Advance(15 * time.Second)
	}
	t.Fatalf("not finished: %+v", f.ul(t).Status.Conditions)
	return nil
}

// madeAgain: the account id does not exist any more, and another one has the username, enabled, with a client and a grant.
func (f *againFx) madeAgain(t *testing.T, was, is string) *heldAccount {
	t.Helper()
	delete(f.store.accounts, was)
	a := &heldAccount{username: at.Affected, clients: []string{"agent"}}
	f.store.accounts[is] = a
	f.makeBinding(t, "owned")
	f.store.calls = nil
	return a
}

func (f *againFx) untouched(t *testing.T, a *heldAccount, why string) {
	t.Helper()
	if a.disabled || a.disables+a.logouts+a.enables != 0 || len(a.clients) != 1 {
		t.Fatalf("%s: the account was touched: %+v", why, a)
	}
}

func (f *againFx) bindings(t *testing.T) (n int) {
	t.Helper()
	g, err := f.e.listGrants(context.Background(), f.ul(t), []string{at.Affected})
	if err != nil {
		t.Fatal(err)
	}
	return g.count()
}

func earlierIDs(cr *userlifecyclev1alpha1.UserLifecycle) (ids []string) {
	for _, a := range cr.Status.EarlierAccounts {
		ids = append(ids, a.AccountID)
	}
	return ids
}

// Every state of the noted account against who has the username, with both settings.
func TestWhoHasTheUsernameOfAFinishedDeactivation(t *testing.T) {
	gone := func(t *testing.T, f *againFx) *heldAccount { return f.madeAgain(t, accountID, otherAccount) }
	for name, c := range map[string]struct {
		change func(*testing.T, *againFx) *heldAccount
		// reported: Ready False, AccountChanged, one event. taken: with "deactivate" the account is deactivated. fails: the pass fails.
		reported, taken, fails bool
		says                   string // with "deactivate"
	}{
		"the account is there": {change: func(*testing.T, *againFx) *heldAccount { return nil }},
		"gone, nobody has the username": {change: func(_ *testing.T, f *againFx) *heldAccount {
			delete(f.store.accounts, accountID)
			return nil
		}},
		"gone, another account has it": {change: gone, reported: true, taken: true},
		"gone, the account of a client has it": {change: func(t *testing.T, f *againFx) *heldAccount {
			a := gone(t, f)
			a.service = true
			return a
		}, reported: true, says: "account of a client"},
		"gone, it cannot be read who has it": {change: func(t *testing.T, f *againFx) *heldAccount {
			a := gone(t, f)
			f.store.fail["account "+at.Affected] = errors.New("502")
			return a
		}, fails: true},
		"renamed, nobody has the username": {change: func(_ *testing.T, f *againFx) *heldAccount {
			f.store.accounts[accountID].username = elsewhere
			return nil
		}},
		"renamed, then gone, another account has it": {change: func(t *testing.T, f *againFx) *heldAccount {
			f.store.accounts[accountID].username = elsewhere
			f.passes(t, 2)
			return gone(t, f)
		}, reported: true, says: "somebody else's"},
		"cannot be read, another account has it": {change: func(t *testing.T, f *againFx) *heldAccount {
			a := gone(t, f)
			f.store.fail["state "+accountID] = errors.New("502")
			return a
		}, fails: true},
	} {
		for _, mode := range []string{option.AccountMadeAgainReport, option.AccountMadeAgainDeactivate} {
			t.Run(name+"/"+mode, func(t *testing.T) {
				f := newAgainFx(t, mode, false)
				f.finished(t)
				a := c.change(t, f)
				f.ev.events = nil
				for i := 0; i < 8; i++ {
					f.pass(t)
					f.clk.Advance(15 * time.Second)
				}
				cr := f.ul(t)
				ready := cr.GetCondition(commonv1.TypeReady)
				st, reason := f.cond(t)
				switch {
				case c.taken && mode == option.AccountMadeAgainDeactivate:
					f.says(t, "", "")
					cr = f.finished(t)
					st, reason = f.cond(t)
					if !a.disabled || a.logouts == 0 || len(a.clients) != 0 || cr.Status.AccountID != otherAccount || f.bindings(t) != 0 || st != "True" {
						t.Fatalf("not deactivated: %+v, noted %q, %d grant(s), GrantsRemoved %s/%s", a, cr.Status.AccountID, f.bindings(t), st, reason)
					}
					return
				case c.reported:
					if ready.Status != metav1.ConditionFalse || ready.Reason != userlifecyclev1alpha1.ReasonAccountChanged || st != "False" || reason != "AccountChanged" || cr.Status.Phase == userlifecyclev1alpha1.PhaseDeprovisioned {
						t.Fatalf("not reported: Ready %s/%s, GrantsRemoved %s/%s, phase %s", ready.Status, ready.Reason, st, reason, cr.Status.Phase)
					}
					if !strings.Contains(ready.Message, "UsernameOfAnotherAccount") {
						t.Errorf("the message does not name the condition: %s", ready.Message)
					}
					f.says(t, userlifecyclev1alpha1.ReasonOtherAccountEnabled, otherEnabled+releaseGone)
					if mode == option.AccountMadeAgainDeactivate && !strings.Contains(ready.Message, c.says) {
						t.Errorf("the message does not say why, %q: %s", c.says, ready.Message)
					}
					if n := f.ev.count(reasonAccountMadeAgain); n != 1 {
						t.Errorf("%d events, want 1", n)
					}
				case c.fails:
					if f.ev.count(reasonAccountMadeAgain) != 0 || st != "False" {
						t.Fatalf("a failed read: %d events, GrantsRemoved %s/%s", f.ev.count(reasonAccountMadeAgain), st, reason)
					}
				default:
					f.says(t, "", "")
					if ready.Status != metav1.ConditionTrue || st != "True" || cr.Status.Phase != userlifecyclev1alpha1.PhaseDeprovisioned {
						t.Fatalf("not finished any more: Ready %s/%s, GrantsRemoved %s/%s", ready.Status, ready.Reason, st, reason)
					}
				}
				if cr.Status.AccountID != accountID || len(cr.Status.EarlierAccounts) != 0 {
					t.Fatalf("noted %q, earlier %v", cr.Status.AccountID, earlierIDs(cr))
				}
				if a != nil {
					f.untouched(t, a, name)
					if f.bindings(t) != 1 {
						t.Fatalf("%d grant(s), want the one of the account", f.bindings(t))
					}
				}
			})
		}
	}
}

// says checks UsernameOfAnotherAccount: its reason and its whole message, or that it is absent.
func (f *againFx) says(t *testing.T, reason commonv1.ConditionReason, msg string) {
	t.Helper()
	cr := f.ul(t)
	i := slices.IndexFunc(cr.Status.Conditions, func(c commonv1.Condition) bool { return c.Type == userlifecyclev1alpha1.TypeUsernameOfAnotherAccount })
	switch {
	case reason == "" && i >= 0:
		t.Fatalf("UsernameOfAnotherAccount is there: %+v", cr.Status.Conditions[i])
	case reason == "":
	case i < 0:
		t.Fatalf("UsernameOfAnotherAccount is absent, want %s", reason)
	default:
		if c := cr.Status.Conditions[i]; c.Status != metav1.ConditionTrue || c.Reason != reason || c.Message != msg {
			t.Fatalf("UsernameOfAnotherAccount %+v, want %s %q", c, reason, msg)
		}
	}
}

// Nothing is reported as done while the other account is enabled. One that is disabled already, by somebody else, is said only, and so is any
// that has the username of an account that was renamed: the access of that one has ended.
func TestAnotherAccountThatIsEnabledOrNot(t *testing.T) {
	for _, mode := range []string{option.AccountMadeAgainReport, option.AccountMadeAgainDeactivate} {
		for _, renamed := range []bool{false, true} {
			if !renamed && mode == option.AccountMadeAgainDeactivate {
				continue // it is taken
			}
			t.Run(fmt.Sprintf("%s/renamed=%v", mode, renamed), func(t *testing.T) {
				f := newAgainFx(t, mode, false)
				f.finished(t)
				release, open, events := releaseGone, metav1.ConditionFalse, 1
				if renamed {
					open, events = metav1.ConditionTrue, 0
					f.store.accounts[accountID].username = elsewhere
					release = releaseRenamed
				} else {
					delete(f.store.accounts, accountID)
				}
				a := &heldAccount{username: at.Affected, disabled: true}
				f.store.accounts[otherAccount] = a
				look := func(wantReady metav1.ConditionStatus, grants string, events int) {
					t.Helper()
					f.settle(t)
					cr := f.ul(t)
					ready, done := cr.GetCondition(commonv1.TypeReady), cr.Status.Phase == userlifecyclev1alpha1.PhaseDeprovisioned
					st, _ := f.cond(t)
					if ready.Status != wantReady || done != (wantReady == metav1.ConditionTrue) || st != grants {
						t.Fatalf("Ready %s/%s, phase %s, GrantsRemoved %s", ready.Status, ready.Reason, cr.Status.Phase, st)
					}
					if wantReady == metav1.ConditionFalse && ready.Reason != userlifecyclev1alpha1.ReasonAccountChanged {
						t.Fatalf("the reason of Ready is %s", ready.Reason)
					}
					if n := f.ev.count(reasonAccountMadeAgain); n != events {
						t.Fatalf("%d events, want %d", n, events)
					}
					if a.disables+a.enables+a.logouts != 0 || cr.Status.AccountID != accountID || len(cr.Status.EarlierAccounts) != 0 {
						t.Fatalf("touched: %+v, noted %q, earlier %v", a, cr.Status.AccountID, earlierIDs(cr))
					}
				}
				look(metav1.ConditionTrue, "True", 0)
				f.says(t, userlifecyclev1alpha1.ReasonOtherAccountDisabled, otherDisabled+release)
				a.disabled = false
				look(open, string(open), events)
				f.says(t, userlifecyclev1alpha1.ReasonOtherAccountEnabled, otherEnabled+release)
				a.disabled = true // somebody else ended it: it becomes quiet again by itself
				look(metav1.ConditionTrue, "True", events)
				f.says(t, userlifecyclev1alpha1.ReasonOtherAccountDisabled, otherDisabled+release)
				a.disabled = false
				look(open, string(open), events)
				// A look that fails changes nothing.
				f.store.fail["account "+at.Affected] = errors.New("502")
				f.passes(t, 2)
				f.says(t, userlifecyclev1alpha1.ReasonOtherAccountEnabled, otherEnabled+release)
				delete(f.store.fail, "account "+at.Affected)
				if a.username = elsewhere + "-2"; renamed {
					look(metav1.ConditionTrue, "True", events)
				} else {
					f.passes(t, 2)
				}
				f.says(t, "", "")
			})
		}
	}
}

// The leave of a renamed person stays done: when the names are asked again, when the account that has the username gets a grant, and after
// both. What authn holds for the person stays blocked.
func TestTheLeaveOfARenamedPersonStaysDone(t *testing.T) {
	for _, grantFirst := range []bool{true, false} {
		t.Run(fmt.Sprintf("grant first=%v", grantFirst), func(t *testing.T) {
			f := newAgainFx(t, option.AccountMadeAgainDeactivate, false)
			f.finished(t)
			f.store.accounts[accountID].username = elsewhere
			a := &heldAccount{username: at.Affected, clients: []string{"agent"}}
			f.store.accounts[otherAccount] = a
			done := func(when string) {
				t.Helper()
				f.settle(t)
				cr := f.ul(t)
				r := cr.GetCondition(commonv1.TypeReady)
				if st, _ := f.cond(t); r.Status != metav1.ConditionTrue || cr.Status.Phase != userlifecyclev1alpha1.PhaseDeprovisioned || st != "True" {
					t.Fatalf("%s: Ready %+v, phase %s, GrantsRemoved %s", when, r, cr.Status.Phase, st)
				}
				if n := f.ev.count(reasonAccountMadeAgain); n != 0 || cr.Status.AccountID != accountID || !f.blocked(at.Affected) {
					t.Fatalf("%s: %d event(s), noted %q, blocked %v", when, n, cr.Status.AccountID, f.blocked(at.Affected))
				}
				if !slices.Contains(cr.Status.PlatformUsernames, at.Affected) {
					t.Fatalf("%s: authn holds the username for this person, and the status has %q", when, cr.Status.PlatformUsernames)
				}
				f.untouched(t, a, when)
				f.says(t, userlifecyclev1alpha1.ReasonOtherAccountEnabled, otherEnabled+releaseRenamed)
			}
			done("renamed")
			grant := func() {
				f.e.answers.forget(f.ul(t).UID)
				asked := f.questions()
				f.makeBinding(t, "owned")
				done("the other account has a grant")
				if n := asked(); n != 0 {
					t.Fatalf("authn was asked %d time(s) about a grant that is not this person's", n)
				}
			}
			if grantFirst {
				grant()
			}
			f.clk.Advance(namesAskAgain + time.Minute)
			done("the names were asked again")
			if !grantFirst {
				grant()
			}
			if n := f.bindings(t); n != 1 {
				t.Fatalf("%d grant(s), want the one of the other account", n)
			}
		})
	}
}

// A pass that ends something of the renamed person, a client that is there again, does not mark a namespace of the other account.
func TestAClientOfARenamedPersonIsRevokedWithoutANewMark(t *testing.T) {
	f := newAgainFx(t, option.AccountMadeAgainReport, false)
	f.finished(t)
	person := f.store.accounts[accountID]
	person.username, person.clients = elsewhere, []string{"agent"}
	f.store.accounts[otherAccount] = &heldAccount{username: at.Affected}
	addNamespace(t, f.reconcileFixture, "late", at.Affected)
	f.pass(t)
	if len(person.clients) != 0 {
		t.Fatal("the pass did nothing: the client is still there")
	}
	if !f.marked(t, "owned") || f.marked(t, "late") {
		t.Fatalf("marked: owned %v, late %v", f.marked(t, "owned"), f.marked(t, "late"))
	}
	f.settle(t)
	if st, reason := f.cond(t); st != "True" || f.marked(t, "late") {
		t.Fatalf("GrantsRemoved %s/%s, late marked %v", st, reason, f.marked(t, "late"))
	}
}

// The same where authn is not asked.
func TestTheLeaveOfARenamedPersonStaysDoneWithoutAuthn(t *testing.T) {
	f := newAgainFx(t, option.AccountMadeAgainReport, false)
	f.e.names, f.e.ul.PlatformUsername = nil, option.PlatformUsernameOptions{}
	for _, when := range []string{"before", "renamed, and the other account has a grant"} {
		f.settle(t)
		if r := f.ul(t).GetCondition(commonv1.TypeReady); r.Status != metav1.ConditionTrue {
			t.Fatalf("%s: Ready %+v", when, r)
		}
		if when == "before" {
			f.store.accounts[accountID].username = elsewhere
			f.store.accounts[otherAccount] = &heldAccount{username: at.Affected}
			f.makeBinding(t, "owned")
		}
	}
	if n := f.bindings(t); n != 1 {
		t.Fatalf("%d grant(s), want the one of the other account", n)
	}
}

// The names were open when another account was seen with the username: a grant under it is named and left, and the leave is done once none is there.
func TestTheLeaveOfARenamedPersonThatWasOpen(t *testing.T) {
	f := newAgainFx(t, option.AccountMadeAgainReport, false)
	cr := f.finished(t)
	c := cr.GetCondition(userlifecyclev1alpha1.TypeNamesChecked)
	c.Status, c.Reason = metav1.ConditionFalse, userlifecyclev1alpha1.ReasonAccountChanged
	cr.SetConditions(c)
	dropDetermined(cr)
	if err := f.e.kube.Status().Update(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	f.store.accounts[accountID].username = elsewhere
	f.store.accounts[otherAccount] = &heldAccount{username: at.Affected}
	f.makeBinding(t, "owned")
	f.settle(t)
	if r := f.ul(t).GetCondition(commonv1.TypeReady); f.bindings(t) != 1 || r.Status != metav1.ConditionFalse || r.Reason != userlifecyclev1alpha1.ReasonOwnerUnknown {
		t.Fatalf("%d grant(s), Ready %+v", f.bindings(t), r)
	}
	g, err := f.e.listGrants(context.Background(), f.ul(t), []string{at.Affected})
	if err != nil || len(g.roleBindings) != 1 {
		t.Fatalf("%v, %+v", err, g)
	}
	if err := f.e.kube.Delete(context.Background(), &g.roleBindings[0]); err != nil {
		t.Fatal(err)
	}
	f.settle(t)
	if r := f.ul(t).GetCondition(commonv1.TypeReady); r.Status != metav1.ConditionTrue {
		t.Fatalf("no grant is left: Ready %+v", r)
	}
}

// The name a renamed account has on the platform stays its own, also when it is the username of another account now.
func TestTheNamesARenamedAccountGaveUp(t *testing.T) {
	for _, c := range []struct {
		was, is string
		want    []string
	}{
		{"ada.may", "ada.moved", []string{"ada.may", "adamay"}},
		{"adamay", "ada.moved", []string{"adamay"}},
		{"adamay", "ada.may", nil},
		{"ada.may", "adamay", []string{"ada.may"}},
	} {
		cr := &userlifecyclev1alpha1.UserLifecycle{}
		cr.Spec.Username, cr.Status.AccountUsername = c.was, c.is
		if got := namesGivenUp(cr); !slices.Equal(got, c.want) {
			t.Errorf("%s, now %s: %q, want %q", c.was, c.is, got, c.want)
		}
	}
}

// settle passes until an end that can be reported is reported.
func (f *againFx) settle(t *testing.T) {
	t.Helper()
	for i := 0; i < 8; i++ {
		f.pass(t)
		f.clk.Advance(15 * time.Second)
	}
}

// Another UserLifecycle is made for the account that has the username. Once it has disabled it, the first one is quiet by itself and names it;
// also one that never found an account.
func TestTheFirstObjectIsQuietOnceAnotherEndedTheAccount(t *testing.T) {
	for _, noted := range []bool{true, false} {
		t.Run(fmt.Sprintf("noted=%v", noted), func(t *testing.T) {
			f := newAgainFx(t, option.AccountMadeAgainReport, false, func(cr *userlifecyclev1alpha1.UserLifecycle) {
				if !noted {
					cr.Status.AccountID, cr.Status.AccountDisabledAt, cr.Status.SessionsLoggedOutAt = "", nil, nil
				}
			})
			if noted {
				f.finished(t)
			} else {
				delete(f.store.accounts, accountID)
				delete(f.authn.people, at.Affected)
				f.settle(t)
			}
			a := f.madeAgain(t, accountID, otherAccount)
			f.settle(t)
			if r := f.ul(t).GetCondition(commonv1.TypeReady); r.Status != metav1.ConditionFalse || r.Reason != userlifecyclev1alpha1.ReasonAccountChanged {
				t.Fatalf("before: Ready %+v", r)
			}
			first := f.key
			second := deactivatedSecond()
			second.Spec.IdentityResources, second.Spec.IdentityProvider.Realm = nil, realmOfTests
			if err := f.e.kube.Create(context.Background(), second); err != nil {
				t.Fatal(err)
			}
			if !noted {
				a.disabled = true
				f.settle(t)
				if r := f.ul(t).GetCondition(commonv1.TypeReady); r.Status != metav1.ConditionFalse {
					t.Fatalf("no UserLifecycle is about it yet, and it ended nobody's access: Ready %+v", r)
				}
				a.disabled = false
			}
			for i := 0; i < 12; i++ {
				for _, k := range []types.NamespacedName{{Name: second.Name}, first} {
					f.key = k
					f.pass(t)
				}
				f.clk.Advance(15 * time.Second)
			}
			cr := f.ul(t)
			if r := cr.GetCondition(commonv1.TypeReady); !a.disabled || a.disables != 1 || r.Status != metav1.ConditionTrue || cr.Status.Phase != userlifecyclev1alpha1.PhaseDeprovisioned {
				t.Fatalf("Ready %+v, phase %s, %+v", r, cr.Status.Phase, a)
			}
			f.says(t, userlifecyclev1alpha1.ReasonOtherAccountDisabled, otherDisabled+fmt.Sprintf(otherHandled, second.Name))
		})
	}
}

// questions counts, from now on, how often authn is asked who holds a username.
func (f *againFx) questions() func() int {
	n := 0
	f.authn.before = func(path, _ string) {
		if path == authn.Path {
			n++
		}
	}
	return func() int { return n }
}

// A deactivation that never found an account has ended nobody's access. An account that has the username now and is disabled already does not
// make it done: only another UserLifecycle that is about that account does, and no longer than there is one.
func TestADeactivationThatEndedNobodysAccessIsNotDone(t *testing.T) {
	f := newAgainFx(t, option.AccountMadeAgainReport, false, func(cr *userlifecyclev1alpha1.UserLifecycle) {
		cr.Status.AccountID, cr.Status.AccountDisabledAt, cr.Status.SessionsLoggedOutAt = "", nil, nil
	})
	delete(f.store.accounts, accountID)
	f.neverSignedIn(t)
	f.settle(t)
	a := &heldAccount{username: at.Affected, disabled: true}
	f.store.accounts[otherAccount] = a
	notDone := func(when string) {
		t.Helper()
		f.settle(t)
		cr := f.ul(t)
		r := cr.GetCondition(commonv1.TypeReady)
		if r.Status != metav1.ConditionFalse || r.Reason != userlifecyclev1alpha1.ReasonAccountChanged || cr.Status.Phase == userlifecyclev1alpha1.PhaseDeprovisioned {
			t.Fatalf("%s: it ended nobody's access and says it is done: Ready %+v, phase %s", when, r, cr.Status.Phase)
		}
		f.says(t, userlifecyclev1alpha1.ReasonOtherAccountDisabled, otherDisabled+releaseGone)
	}
	notDone("no UserLifecycle is about the account")
	second := deactivatedSecond()
	second.Spec.IdentityResources, second.Spec.IdentityProvider.Realm, second.Status.AccountID = nil, realmOfTests, otherAccount
	if err := f.e.kube.Create(context.Background(), second); err != nil {
		t.Fatal(err)
	}
	f.finished(t)
	if err := f.e.kube.Delete(context.Background(), second); err != nil {
		t.Fatal(err)
	}
	notDone("the UserLifecycle that was about the account is gone")
	if a.disables+a.enables+a.logouts != 0 {
		t.Fatalf("the account was touched: %+v", a)
	}
}

// A finished deactivation does not ask authn again because an account that is disabled already has the username, so it stays finished while
// authn does not answer.
func TestADisabledAccountDoesNotOpenAFinishedDeactivation(t *testing.T) {
	f := newAgainFx(t, option.AccountMadeAgainReport, false)
	f.finished(t)
	delete(f.store.accounts, accountID)
	f.store.accounts[otherAccount] = &heldAccount{username: at.Affected, disabled: true}
	f.settle(t)
	f.clk.Advance(answersKept + time.Hour) // no answer is remembered any more, and the names are not due to be asked again
	f.authn.fail[authn.Path] = "503 Unavailable"
	asked := f.questions()
	f.settle(t)
	cr := f.ul(t)
	r := cr.GetCondition(commonv1.TypeReady)
	if st, _ := f.cond(t); r.Status != metav1.ConditionTrue || st != "True" || cr.Status.Phase != userlifecyclev1alpha1.PhaseDeprovisioned {
		t.Fatalf("a disabled account opened a finished deactivation: Ready %+v, GrantsRemoved %s, phase %s", r, st, cr.Status.Phase)
	}
	if n := asked(); n != 0 {
		t.Fatalf("authn was asked %d time(s) although nothing is open", n)
	}
}

// The other account is disabled, and no UserLifecycle is about it: a grant under the username may be waiting for it. It is named, and not
// deleted, whoever authn says the username is. With a UserLifecycle that ended that account, a grant goes when authn holds the username for
// this person, and is named when nobody has signed in with it.
func TestAGrantThatMayBeTheOtherAccountsIsLeft(t *testing.T) {
	for _, c := range []struct{ signedIn, ended, deleted bool }{{true, false, false}, {false, false, false}, {true, true, true}, {false, true, false}} {
		t.Run(fmt.Sprintf("signed in=%v, ended=%v", c.signedIn, c.ended), func(t *testing.T) {
			f := newAgainFx(t, option.AccountMadeAgainReport, false)
			f.finished(t)
			f.madeAgain(t, accountID, otherAccount).disabled = true
			if !c.signedIn {
				delete(f.authn.people, at.Affected)
			}
			if c.ended {
				second := deactivatedSecond()
				second.Spec.IdentityResources, second.Spec.IdentityProvider.Realm, second.Status.AccountID = nil, realmOfTests, otherAccount
				if err := f.e.kube.Create(context.Background(), second); err != nil {
					t.Fatal(err)
				}
			}
			f.settle(t)
			r := f.ul(t).GetCondition(commonv1.TypeReady)
			if c.deleted {
				if f.bindings(t) != 0 || r.Status != metav1.ConditionTrue {
					t.Fatalf("%d grant(s), Ready %+v", f.bindings(t), r)
				}
				return
			}
			if f.bindings(t) != 1 || r.Status != metav1.ConditionFalse || r.Reason != userlifecyclev1alpha1.ReasonOwnerUnknown {
				t.Fatalf("%d grant(s), Ready %+v", f.bindings(t), r)
			}
		})
	}
}

// Active releases what was reported: the block goes and no account is changed. Deactivated after that is about the other account, and
// ends what authn holds for the earlier one too.
func TestActiveReleasesTheReport(t *testing.T) {
	f := newAgainFx(t, option.AccountMadeAgainReport, false)
	f.finished(t)
	a := f.madeAgain(t, accountID, otherAccount)
	f.passes(t, 3)
	f.says(t, userlifecyclev1alpha1.ReasonOtherAccountEnabled, otherEnabled+releaseGone)
	f.setState(t, userlifecyclev1alpha1.StateActive)
	f.passes(t, 4)
	cr := f.ul(t)
	f.says(t, "", "")
	f.untouched(t, a, "Active")
	if r := cr.GetCondition(commonv1.TypeReady); r.Status != metav1.ConditionTrue || cr.Status.AccountID != "" || f.blocked(at.Affected) || !slices.Equal(earlierIDs(cr), []string{accountID}) {
		t.Fatalf("Ready %+v, noted %q, blocked %v, earlier %v", r, cr.Status.AccountID, f.blocked(at.Affected), earlierIDs(cr))
	}
	f.setState(t, userlifecyclev1alpha1.StateDeactivated)
	if cr = f.finished(t); cr.Status.AccountID != otherAccount || !a.disabled || !f.blocked(at.Affected) || f.bindings(t) != 0 {
		t.Fatalf("noted %q, %+v, blocked %v, %d grant(s)", cr.Status.AccountID, a, f.blocked(at.Affected), f.bindings(t))
	}
}

// deletedFx is a person whose account this lifecycle has deleted.
func deletedFx(t *testing.T, mode string, retire bool) *againFx {
	t.Helper()
	f := newAgainFx(t, mode, retire)
	f.finished(t)
	f.clk.Advance(delPeriod + 2*time.Hour)
	for i := 0; i < 8 && !deletionFinished(f.ul(t)); i++ {
		f.pass(t)
	}
	if !deletionFinished(f.ul(t)) || !slices.Equal(f.store.deleted, []string{accountID}) {
		t.Fatalf("not deleted: %v, %+v", f.store.deleted, f.del(t))
	}
	return f
}

// After a finished deletion the username is looked at too. The account that has it is deactivated only where the username is retired.
func TestTheUsernameOfADeletedAccount(t *testing.T) {
	for _, c := range []struct {
		mode   string
		retire bool
	}{{option.AccountMadeAgainReport, false}, {option.AccountMadeAgainDeactivate, false}, {option.AccountMadeAgainReport, true}} {
		t.Run(fmt.Sprintf("%s/retire=%v", c.mode, c.retire), func(t *testing.T) {
			f := deletedFx(t, c.mode, c.retire)
			a := f.madeAgain(t, accountID, otherAccount)
			f.authn.fail[authn.RetirePath] = "503 Unavailable" // this object goes once the username is retired
			f.pass(t)
			release := releaseDeleted
			if c.retire {
				release = releaseRetired
			}
			f.says(t, userlifecyclev1alpha1.ReasonOtherAccountEnabled, otherEnabled+release)
			f.untouched(t, a, "the earlier one was deleted")
			if cr := f.ul(t); cr.Status.AccountID != accountID || !deletionFinished(cr) || len(f.store.deleted) != 1 {
				t.Fatalf("noted %q, deleted %v, %+v", cr.Status.AccountID, f.store.deleted, cr.Status.AccountDeletion)
			}
			if c.retire {
				return
			}
			if r := f.ul(t).GetCondition(commonv1.TypeReady); r.Status != metav1.ConditionFalse {
				t.Fatalf("Ready %+v", r)
			}
			a.disabled = true
			f.pass(t)
			f.says(t, userlifecyclev1alpha1.ReasonOtherAccountDisabled, otherDisabled+release)
			if r := f.ul(t).GetCondition(commonv1.TypeReady); r.Status != metav1.ConditionTrue {
				t.Fatalf("the other account is disabled: Ready %+v", r)
			}
			a.username = elsewhere
			f.pass(t)
			f.says(t, "", "")
		})
	}
	t.Run("deactivate, retired", func(t *testing.T) {
		f := deletedFx(t, option.AccountMadeAgainDeactivate, true)
		a := f.madeAgain(t, accountID, otherAccount)
		// Neither read may fail: by the id, and by the username.
		for _, call := range []string{"state " + accountID, "account " + at.Affected} {
			f.store.fail[call] = errors.New("502")
			f.passes(t, 2)
			f.untouched(t, a, "no answer to "+call)
			if cr := f.ul(t); cr.Status.AccountID != accountID || !deletionFinished(cr) || cr.DeletionTimestamp != nil || f.authn.people[at.Affected].retired {
				t.Fatalf("no answer to %s: noted %q, %+v", call, cr.Status.AccountID, cr.Status.AccountDeletion)
			}
			f.says(t, "", "")
			clear(f.store.fail)
		}
		from := f.clk.Now()
		cr := f.finished(t)
		if cr.Status.AccountID != otherAccount || !slices.Equal(earlierIDs(cr), []string{accountID}) || a.disables != 1 || a.logouts == 0 || f.bindings(t) != 0 {
			t.Fatalf("noted %q, earlier %v, %+v, %d grant(s)", cr.Status.AccountID, earlierIDs(cr), a, f.bindings(t))
		}
		if d := cr.Status.AccountDeletion; d == nil || d.DeletedAt != nil || d.DueAt == nil || d.DueAt.Time.Before(from.Add(delPeriod).Truncate(time.Second)) {
			t.Fatalf("the period does not begin anew: %+v", d)
		}
		f.says(t, "", "")
		f.clk.Advance(delPeriod + 2*time.Hour)
		f.untilGone(t)
		if !slices.Equal(f.store.deleted, []string{accountID, otherAccount}) || !f.authn.people[at.Affected].retired {
			t.Fatalf("deleted %v, username %+v", f.store.deleted, f.authn.people[at.Affected])
		}
	})
	t.Run("deactivate, retired, Active", func(t *testing.T) {
		f := deletedFx(t, option.AccountMadeAgainDeactivate, true)
		a := f.madeAgain(t, accountID, otherAccount)
		f.authn.fail[authn.RetirePath] = "503 Unavailable"
		f.setState(t, userlifecyclev1alpha1.StateActive)
		f.pass(t)
		f.untouched(t, a, "Active")
		f.says(t, userlifecyclev1alpha1.ReasonOtherAccountEnabled, otherEnabled+releaseRetired)
	})
	t.Run("deactivate, retired, it changes before it is taken", func(t *testing.T) {
		f := deletedFx(t, option.AccountMadeAgainDeactivate, true)
		a := f.madeAgain(t, accountID, otherAccount)
		f.store.before = func(call, who string) {
			if call == "state" && f.store.count("state ") == 2 {
				f.store.before = nil
				a.username = elsewhere
			}
		}
		f.pass(t)
		f.untouched(t, a, "it has another username")
		if cr := f.ul(t); cr.Status.AccountID != accountID || !deletionFinished(cr) || f.bindings(t) != 1 || f.store.count("disable ")+f.store.count("logout ") != 0 {
			t.Fatalf("noted %q, %v", cr.Status.AccountID, f.store.calls)
		}
	})
}

// The further read is made only when the account is gone.
func TestAPassOverAnAccountThatIsThereAsksNothingMore(t *testing.T) {
	f := newAgainFx(t, option.AccountMadeAgainDeactivate, false)
	f.finished(t)
	f.store.calls = nil
	f.pass(t)
	if n := f.store.count("account "); n != 0 {
		t.Fatalf("%d looks by username: %v", n, f.store.calls)
	}
	delete(f.store.accounts, accountID)
	f.store.calls = nil
	f.pass(t)
	if n := f.store.count("account "); n != 1 {
		t.Fatalf("%d looks by username once it is gone: %v", n, f.store.calls)
	}
}

// The whole way: the new account is deactivated from the start, the username stays blocked for the id that authn holds it for, the new
// account is deleted after a full period of its own, and what names either account goes with it.
func TestAnAccountMadeAgainIsDeactivated(t *testing.T) {
	f := newAgainFx(t, option.AccountMadeAgainDeactivate, true)
	first := f.finished(t)
	f.clk.Advance(delPeriod - time.Hour) // the first account would be deleted in an hour
	f.pass(t)
	a := f.madeAgain(t, accountID, otherAccount)
	from := f.clk.Now()
	f.sink.events = nil
	before := len(f.records())
	cr := f.finished(t)
	if !slices.Equal(earlierIDs(cr), []string{accountID}) || cr.Status.EarlierAccounts[0].ReplacedAt.Time.Before(from.Truncate(time.Second)) {
		t.Fatalf("earlier accounts %+v", cr.Status.EarlierAccounts)
	}
	if cr.Status.AccountID != otherAccount || cr.Status.AccountUsername != at.Affected || a.disables != 1 || a.logouts == 0 || len(a.clients) != 0 {
		t.Fatalf("status %q %q, account %+v", cr.Status.AccountID, cr.Status.AccountUsername, a)
	}
	for what, when := range map[string]*metav1.Time{"accountDisabledAt": cr.Status.AccountDisabledAt, "sessionsLoggedOutAt": cr.Status.SessionsLoggedOutAt,
		"deactivatedAt": cr.Status.DeactivatedAt, "deprovisionedAt": cr.Status.DeprovisionedAt} {
		if when == nil || when.Time.Before(from.Truncate(time.Second)) {
			t.Errorf("%s is %v, of the earlier account", what, when)
		}
	}
	if d := cr.Status.AccountDeletion; d == nil || d.DueAt == nil || d.DueAt.Time.Before(from.Add(delPeriod).Truncate(time.Second)) {
		t.Fatalf("the period does not begin anew: %+v (the earlier one: %+v)", d, first.Status.AccountDeletion)
	}
	recs := at.Pick(f.records()[before:], auditActionDeactivateUser, "put", audit.OutcomeSuccess)
	if len(recs) != 1 || at.Attrs(recs[0])[audit.KeyAffectedUserUID] != otherAccount {
		t.Fatalf("%d record(s) of the disabling, not of the new id", len(recs))
	}
	if p := f.authn.people[at.Affected]; p == nil || !p.blocked || p.subject != accountID || f.authn.count(authn.SessionUnblockPath) != 0 {
		t.Fatalf("the username at authn: %+v", p)
	}
	b := cr.Status.UsernameBlock
	if b == nil || b.AccountID != otherAccount || b.CompletedAt == nil || len(b.Names) != 1 || b.Names[0].AccountID != accountID || b.Names[0].Issuer != testIssuer {
		t.Fatalf("status.usernameBlock %+v", b)
	}

	f.objects(t, "first", accountID)
	f.objects(t, "second", otherAccount)
	f.objects(t, "theirs", similarID)
	f.finished(t) // the memberships of both accounts go first, and the period counts from then
	if len(f.store.deleted) != 0 {
		t.Fatalf("deleted %v before the period", f.store.deleted)
	}
	f.clk.Advance(delPeriod + 2*time.Hour)
	f.untilGone(t)
	if !slices.Equal(f.store.deleted, []string{otherAccount}) {
		t.Fatalf("deleted %v, want the new account only", f.store.deleted)
	}
	if p := f.authn.people[at.Affected]; p == nil || !p.retired {
		t.Fatalf("the username is not retired: %+v", p)
	}
	f.wantObjects(t, "first", false, "the earlier account's")
	f.wantObjects(t, "second", false, "the new account's")
	f.wantObjects(t, "theirs", true, "somebody else's")
}

// The id is stored before anything is written at the provider, and a pass that is cut off there is finished by the next one.
func TestTheNewIDIsStoredBeforeTheAccountIsDisabled(t *testing.T) {
	f := newAgainFx(t, option.AccountMadeAgainDeactivate, false)
	f.finished(t)
	a := f.madeAgain(t, accountID, otherAccount)
	stored := ""
	f.store.before = func(call, who string) {
		if who == otherAccount && (call == "disable" || call == "logout" || call == "revoke") && stored == "" {
			stored = "nothing"
			if cr := f.ul(t); cr.Status.AccountID == otherAccount && slices.Equal(earlierIDs(cr), []string{accountID}) && cr.Status.AccountDisabledAt == nil {
				stored = "the new id"
			}
		}
	}
	f.store.fail["disable "+otherAccount] = errors.New("cut off")
	f.passes(t, 2)
	if stored != "the new id" {
		t.Fatalf("stored before the first write: %q", stored)
	}
	f.untouched(t, a, "cut off")
	if cr := f.ul(t); cr.Status.AccountID != otherAccount || cr.Status.AccountDisabledAt != nil {
		t.Fatalf("after the cut-off: %q, disabled at %v", cr.Status.AccountID, cr.Status.AccountDisabledAt)
	}
	// Another process goes on.
	delete(f.store.fail, "disable "+otherAccount)
	f.e.warned, f.e.back, f.e.deletions, f.e.turns, f.e.answers = &onceSet{}, &passCounter{}, &deletionClock{}, nil, &nameAnswers{}
	cr := f.finished(t)
	if a.disables != 1 || !slices.Equal(earlierIDs(cr), []string{accountID}) {
		t.Fatalf("%d disables, earlier %v", a.disables, earlierIDs(cr))
	}
}

// cutOff is a pass that ends right after the new id was stored: nothing that follows is done, and no other status is written. Then another
// process goes on.
func (f *againFx) cutOff(t *testing.T) {
	t.Helper()
	const end = "the process ends here"
	f.store.before = func(call, who string) {
		if call == "disabled?" && who == otherAccount {
			panic(end)
		}
	}
	func() {
		defer func() {
			if r := recover(); r != nil && r != end {
				panic(r)
			}
		}()
		f.pass(t)
	}()
	f.store.before = nil
	f.e.warned, f.e.back, f.e.deletions, f.e.turns, f.e.answers = &onceSet{}, &passCounter{}, &deletionClock{}, nil, &nameAnswers{}
	if cr := f.ul(t); cr.Status.AccountID != otherAccount || cr.Status.AccountDisabledAt != nil || f.store.count("disable ") != 0 {
		t.Fatalf("not cut off after the new id was stored: noted %q, disabled at %v, %v", cr.Status.AccountID, cr.Status.AccountDisabledAt, f.store.calls)
	}
}

// What is stored with the new id is enough for another process: nothing of the earlier account counts for the new one.
func TestAPassThatEndsOnceTheNewIDIsStored(t *testing.T) {
	t.Run("the deletion of the earlier account was finished", func(t *testing.T) {
		f := deletedFx(t, option.AccountMadeAgainDeactivate, true)
		a := f.madeAgain(t, accountID, otherAccount)
		from := f.clk.Now()
		f.cutOff(t)
		f.settle(t)
		if !a.disabled || a.logouts == 0 || len(a.clients) != 0 || f.bindings(t) != 0 {
			t.Fatalf("the deletion of the earlier account counts for the new one, whose access did not end: %+v, %d grant(s)", a, f.bindings(t))
		}
		cr := f.finished(t)
		if d := cr.Status.AccountDeletion; d == nil || d.DeletedAt != nil || d.DueAt == nil || d.DueAt.Time.Before(from.Add(delPeriod).Truncate(time.Second)) {
			t.Fatalf("the period does not begin anew: %+v", d)
		}
		if !slices.Equal(f.store.deleted, []string{accountID}) {
			t.Fatalf("deleted %v", f.store.deleted)
		}
	})
	t.Run("somebody else disables the new account meanwhile", func(t *testing.T) {
		f := newAgainFx(t, option.AccountMadeAgainDeactivate, false)
		if f.finished(t).Status.SessionsLoggedOutAt == nil {
			t.Fatal("no sign-out of the earlier account is recorded")
		}
		a := f.madeAgain(t, accountID, otherAccount)
		f.cutOff(t)
		a.disabled = true
		f.settle(t)
		if a.logouts == 0 || f.bindings(t) != 0 {
			t.Fatalf("the sign-out of the earlier account counts for the new one: %d sign-out(s), %d grant(s)", a.logouts, f.bindings(t))
		}
	})
	t.Run("the groups of the new account cannot be read", func(t *testing.T) {
		// The deactivation of the earlier account begins here, with the groups on: only then is there a list of them.
		f := newAgainFx(t, option.AccountMadeAgainDeactivate, false, func(cr *userlifecyclev1alpha1.UserLifecycle) {
			s := &cr.Status
			s.DeactivatedAt, s.AccountDisabledAt, s.AccountDisabledSeenAt, s.SessionsLoggedOutAt = nil, nil, nil, nil
		})
		withProviderGroups(f.e)
		f.e.ul.ProviderGroups.RemovedKept = 720 * time.Hour
		earlier := f.store.accounts[accountID]
		earlier.disabled, earlier.groups = false, []idp.AccountGroup{{ID: "g-old", Path: "/old"}}
		if r := f.finished(t).Status.RemovedGroups; r == nil || r.AccountID != accountID || len(r.Items) != 1 {
			t.Fatalf("no list of the earlier account: %+v", r)
		}
		f.madeAgain(t, accountID, otherAccount)
		f.cutOff(t)
		f.store.fail["groups "+otherAccount] = errors.New("502")
		f.passes(t, 3)
		if r := f.ul(t).Status.RemovedGroups; r != nil && r.AccountID != otherAccount {
			t.Fatalf("the list of groups of an account that does not exist any more is kept: %+v", r)
		}
	})
}

// A status that somebody else has written meanwhile, or cannot be written: nothing is written at the provider in that pass.
func TestNothingIsWrittenWhenTheNewIDCannotBeStored(t *testing.T) {
	for name, set := range map[string]func(*againFx, bool){
		"conflict": func(f *againFx, on bool) { f.statusConflicts = map[bool]int{true: 1}[on] },
		"refused":  func(f *againFx, on bool) { f.failStatusPatch = on },
		"stale": func(f *againFx, on bool) {
			f.store.before = nil
			if on {
				done := false
				f.store.before = func(call, who string) { // the second look of the pass, right before the id is stored
					if call == "account" && who == at.Affected && f.store.count("account ") == 2 && !done {
						done = true
						cr := f.ul2()
						cr.Annotations = map[string]string{"example.com/changed": "yes"}
						if err := f.e.kube.Update(context.Background(), cr); err != nil {
							panic(err)
						}
					}
				}
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newAgainFx(t, option.AccountMadeAgainDeactivate, false)
			f.finished(t)
			a := f.madeAgain(t, accountID, otherAccount)
			set(f, true)
			f.pass(t)
			f.untouched(t, a, name)
			if cr := f.ul(t); cr.Status.AccountID != accountID || len(cr.Status.EarlierAccounts) != 0 {
				t.Fatalf("noted %q, earlier %v", cr.Status.AccountID, earlierIDs(cr))
			}
			set(f, false)
			if cr := f.finished(t); cr.Status.AccountID != otherAccount || !a.disabled {
				t.Fatalf("not taken after that: %q %+v", cr.Status.AccountID, a)
			}
		})
	}
}

func (f *againFx) ul2() *userlifecyclev1alpha1.UserLifecycle {
	cr := &userlifecyclev1alpha1.UserLifecycle{}
	if err := f.e.kube.Get(context.Background(), f.key, cr); err != nil {
		panic(err)
	}
	return cr
}

// Between the observation and the write the earlier account is back, or the other one is gone: nothing is taken.
func TestWhatWasFoundIsReadAgainBeforeItIsTaken(t *testing.T) {
	for name, change := range map[string]func(*againFx){
		"the earlier account is back": func(f *againFx) { f.store.accounts[accountID] = &heldAccount{username: elsewhere, disabled: true} },
		"nobody has the username":     func(f *againFx) { f.store.accounts[otherAccount].username = elsewhere },
		"a third account has the name": func(f *againFx) {
			f.store.accounts[otherAccount].username = elsewhere
			f.store.accounts[thirdAccount] = &heldAccount{username: at.Affected}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newAgainFx(t, option.AccountMadeAgainDeactivate, false)
			f.finished(t)
			a := f.madeAgain(t, accountID, otherAccount)
			f.store.before = func(call, who string) {
				if call == "state" && f.store.count("state ") == 2 {
					f.store.before = nil
					change(f)
				}
			}
			f.pass(t)
			f.untouched(t, a, name)
			if cr := f.ul(t); cr.Status.AccountID != accountID {
				t.Fatalf("noted %q", cr.Status.AccountID)
			}
		})
	}
}

// Made again twice: the username stays blocked for the first id, and both are kept.
func TestAnAccountMadeAgainTwice(t *testing.T) {
	f := newAgainFx(t, option.AccountMadeAgainDeactivate, true)
	f.finished(t)
	f.madeAgain(t, accountID, otherAccount)
	f.finished(t)
	a := f.madeAgain(t, otherAccount, thirdAccount)
	cr := f.finished(t)
	if cr.Status.AccountID != thirdAccount || !slices.Equal(earlierIDs(cr), []string{accountID, otherAccount}) || a.disables != 1 {
		t.Fatalf("noted %q, earlier %v, %+v", cr.Status.AccountID, earlierIDs(cr), a)
	}
	if b := cr.Status.UsernameBlock; len(b.Names) != 1 || b.Names[0].AccountID != accountID || b.AccountID != thirdAccount || !f.blocked(at.Affected) {
		t.Fatalf("status.usernameBlock %+v", b)
	}
	f.clk.Advance(delPeriod + 2*time.Hour)
	f.untilGone(t)
	if !slices.Equal(f.store.deleted, []string{thirdAccount}) || !f.authn.people[at.Affected].retired {
		t.Fatalf("deleted %v, username %+v", f.store.deleted, f.authn.people[at.Affected])
	}
}

// authn gives the username to the new account before the pass: the block is asked for again in the new account's name.
func TestAUsernameThatTheNewAccountSignedInWith(t *testing.T) {
	for name, blocked := range map[string]bool{"still blocked": true, "not blocked": false} {
		t.Run(name, func(t *testing.T) {
			f := newAgainFx(t, option.AccountMadeAgainDeactivate, false)
			f.finished(t)
			f.madeAgain(t, accountID, otherAccount)
			f.authn.people[at.Affected] = &standInPerson{subject: otherAccount, blocked: blocked, blockedAt: f.clk.Now()}
			cr := f.finished(t)
			if b := cr.Status.UsernameBlock; len(b.Names) != 1 || b.Names[0].AccountID != "" || b.Names[0].State != userlifecyclev1alpha1.UsernameBlocked || !f.blocked(at.Affected) {
				t.Fatalf("status.usernameBlock %+v, authn %+v", b, f.authn.people[at.Affected])
			}
			f.setState(t, userlifecyclev1alpha1.StateActive)
			f.passes(t, 4)
			if f.blocked(at.Affected) {
				t.Fatal("the block was not lifted")
			}
		})
	}
}

// Active again: the account noted then is enabled, and the block made for the earlier id is lifted with that id.
func TestActiveAgainAfterAnAccountWasMadeAgain(t *testing.T) {
	f := newAgainFx(t, option.AccountMadeAgainDeactivate, false)
	f.finished(t)
	a := f.madeAgain(t, accountID, otherAccount)
	f.finished(t)
	f.setState(t, userlifecyclev1alpha1.StateActive)
	f.passes(t, 4)
	cr := f.ul(t)
	if a.disabled || a.enables != 1 || f.blocked(at.Affected) || cr.Status.UsernameBlock != nil {
		t.Fatalf("account %+v, blocked %v, status %+v", a, f.blocked(at.Affected), cr.Status.UsernameBlock)
	}
	if c := cr.GetCondition(commonv1.TypeReady); c.Status != metav1.ConditionTrue {
		t.Fatalf("Ready %+v", c)
	}
	// An object that is Active leaves every account alone, and a deactivation after that goes the usual way.
	b := f.madeAgain(t, otherAccount, thirdAccount)
	f.passes(t, 4)
	f.untouched(t, b, "Active")
	f.setState(t, userlifecyclev1alpha1.StateDeactivated)
	if cr = f.finished(t); cr.Status.AccountID != thirdAccount || !b.disabled || !f.blocked(at.Affected) {
		t.Fatalf("noted %q, %+v, blocked %v", cr.Status.AccountID, b, f.blocked(at.Affected))
	}
}

// No account was there at the first look, and one is made later.
func TestAnAccountMadeWhereThereWasNone(t *testing.T) {
	for _, mode := range []string{option.AccountMadeAgainReport, option.AccountMadeAgainDeactivate} {
		t.Run(mode, func(t *testing.T) {
			f := newAgainFx(t, mode, false, func(cr *userlifecyclev1alpha1.UserLifecycle) {
				cr.Status.AccountID, cr.Status.AccountDisabledAt, cr.Status.SessionsLoggedOutAt = "", nil, nil
			})
			delete(f.store.accounts, accountID)
			f.neverSignedIn(t)
			f.passes(t, 4)
			if cr := f.ul(t); cr.Status.AccountNotFound == nil {
				t.Fatalf("no note: %+v", cr.Status)
			}
			a := f.madeAgain(t, accountID, otherAccount)
			f.ev.events = nil
			if mode == option.AccountMadeAgainReport {
				f.passes(t, 5)
				f.untouched(t, a, mode)
				cr := f.ul(t)
				if r := cr.GetCondition(commonv1.TypeReady); r.Status != metav1.ConditionFalse || r.Reason != userlifecyclev1alpha1.ReasonAccountChanged || cr.Status.AccountNotFound == nil || f.ev.count(reasonAccountMadeAgain) != 1 {
					t.Fatalf("Ready %+v, %d events", r, f.ev.count(reasonAccountMadeAgain))
				}
				return
			}
			if cr := f.finished(t); cr.Status.AccountID != otherAccount || cr.Status.AccountNotFound != nil || len(cr.Status.EarlierAccounts) != 0 || !a.disabled || a.logouts == 0 {
				t.Fatalf("noted %q, note %v, %+v", cr.Status.AccountID, cr.Status.AccountNotFound, a)
			}
		})
	}
}

// A recorded deletion is about one account only until it is finished.
func TestADeletionIsNeverTurnedToAnotherAccount(t *testing.T) {
	t.Run("being deleted", func(t *testing.T) {
		f := newAgainFx(t, option.AccountMadeAgainDeactivate, false)
		f.finished(t)
		f.store.fail["delete "+accountID] = errors.New("502")
		f.clk.Advance(delPeriod + 2*time.Hour)
		f.passes(t, 3)
		if d := f.del(t); d == nil || d.IntentRecordedAt == nil {
			t.Fatalf("no recorded deletion: %+v", d)
		}
		a := f.madeAgain(t, accountID, otherAccount)
		delete(f.store.fail, "delete "+accountID)
		f.passes(t, 5)
		f.untouched(t, a, "the deletion of the earlier one is recorded")
		if slices.Contains(f.store.deleted, otherAccount) || f.ul(t).Status.AccountID != accountID {
			t.Fatalf("deleted %v, noted %q", f.store.deleted, f.ul(t).Status.AccountID)
		}
		if !deletionFinished(f.ul(t)) {
			t.Fatalf("the deletion of an account that is gone is not finished: %+v", f.del(t))
		}
	})
}

// What speaks against going on with the account, one at a time.
func TestWhyAnAccountIsLeft(t *testing.T) {
	now := metav1.NewTime(time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC))
	later := metav1.NewTime(now.Add(time.Hour))
	type ul = userlifecyclev1alpha1.UserLifecycle
	other := func(change func(*ul)) *ul {
		o := deactivatedSecond()
		o.Spec.IdentityProvider.Realm, o.Status.AccountID, o.CreationTimestamp = realmOfTests, accountID, now
		change(o)
		return o
	}
	for name, c := range map[string]struct {
		change func(*ul)
		acc    idp.Account
		other  *ul
		want   string // part of the reason; "": it is taken
	}{
		"nothing":                               {},
		"the provider says it is a client's":    {acc: idp.Account{Service: true}, want: "account of a client"},
		"it has the name of a client's account": {acc: idp.Account{Username: "Service-Account-x"}, want: "account of a client"},
		"the deletion is announced": {change: func(cr *ul) {
			cr.Status.AccountDeletion = &userlifecyclev1alpha1.AccountDeletionStatus{IntentRecordedAt: &now}
		}, want: "is recorded"},
		"the deletion is finished, without retire": {change: func(cr *ul) {
			cr.Status.AccountDeletion = &userlifecyclev1alpha1.AccountDeletionStatus{State: userlifecyclev1alpha1.AccountDeletionDeleted, DeletedAt: &now}
		}, want: "is recorded"},
		"a date only":                          {change: func(cr *ul) { cr.Status.AccountDeletion = &userlifecyclev1alpha1.AccountDeletionStatus{DueAt: &now} }},
		"the earlier one was renamed":          {change: func(cr *ul) { cr.Status.AccountUsername = elsewhere }, want: "somebody else's"},
		"the same name in capitals":            {change: func(cr *ul) { cr.Status.AccountUsername = strings.ToUpper(at.Affected) }},
		"a deleted account is named":           {change: func(cr *ul) { cr.Spec.DeletedAccountID = accountID }, want: "spec.deletedAccountID"},
		"another is about it":                  {other: other(func(o *ul) { o.Status.AccountID = otherAccount }), want: "is about it"},
		"another is about it, by another name": {other: other(func(o *ul) { o.Status.AccountID, o.Spec.Username = otherAccount, strings.ToUpper(at.Affected) }), want: "is about it"},
		"another is Active":                    {other: other(func(o *ul) { o.Spec.State = userlifecyclev1alpha1.StateActive }), want: "is Active"},
		"another has found nothing yet":        {other: other(func(o *ul) { o.Status.AccountID = "" }), want: "finds it"},
		"another is older":                     {other: other(func(*ul) {}), want: "is older"},
		"another is younger":                   {other: other(func(o *ul) { o.CreationTimestamp = metav1.NewTime(later.Add(time.Hour)) })},
		"another is older and was renamed":     {other: other(func(o *ul) { o.Status.AccountUsername = elsewhere })},
		"another is older and deletes its account": {other: other(func(o *ul) {
			o.Status.AccountDeletion = &userlifecyclev1alpha1.AccountDeletionStatus{IntentRecordedAt: &now}
		})},
		"another is older, in another realm":      {other: other(func(o *ul) { o.Spec.IdentityProvider.Realm = "another" })},
		"another is older, with another username": {other: other(func(o *ul) { o.Spec.Username = similarName })},
		"another is older, without a provider":    {other: other(func(o *ul) { o.Spec.IdentityProvider = nil })},
		"another is older and is being deleted":   {other: other(func(o *ul) { o.DeletionTimestamp, o.Finalizers = &now, []string{"example.com/x"} })},
	} {
		t.Run(name, func(t *testing.T) {
			f := newAgainFx(t, option.AccountMadeAgainDeactivate, false)
			cr := f.ul(t)
			cr.CreationTimestamp = later
			if c.change != nil {
				c.change(cr)
			}
			if c.other != nil {
				deleting := c.other.DeletionTimestamp != nil
				o, st := c.other.DeepCopy(), c.other.Status
				o.DeletionTimestamp = nil
				if err := f.e.kube.Create(context.Background(), o); err != nil {
					t.Fatal(err)
				}
				o.Status = st
				if err := f.e.kube.Status().Update(context.Background(), o); err != nil {
					t.Fatal(err)
				}
				if deleting {
					if err := f.e.kube.Delete(context.Background(), o); err != nil {
						t.Fatal(err)
					}
				}
			}
			acc := c.acc
			acc.Found, acc.ID = true, otherAccount
			why, err := f.e.leavesNewcomer(context.Background(), cr, acc)
			if err != nil || (why == "") != (c.want == "") || !strings.Contains(why, c.want) {
				t.Fatalf("%q %v, want %q", why, err, c.want)
			}
		})
	}
}

// Two UserLifecycles for one username: the older one goes on with the account, the other one names it and is quiet, and the account is disabled once.
func TestTwoUserLifecyclesOfOneUsername(t *testing.T) {
	f := newAgainFx(t, option.AccountMadeAgainDeactivate, false)
	f.finished(t)
	second := deactivatedSecond()
	second.Spec.IdentityResources, second.Spec.IdentityProvider.Realm = nil, realmOfTests
	second.CreationTimestamp = metav1.NewTime(f.clk.Now())
	if err := f.e.kube.Create(context.Background(), second); err != nil {
		t.Fatal(err)
	}
	keys := []types.NamespacedName{{Name: "offboarding-2"}, f.key} // the younger one comes first each time
	both := func(n int) (out []*userlifecyclev1alpha1.UserLifecycle) {
		for i := 0; i < n; i++ {
			for _, k := range keys {
				f.key = k
				f.pass(t)
			}
			f.clk.Advance(15 * time.Second)
		}
		for _, k := range keys {
			f.key = k
			out = append(out, f.ul(t))
		}
		return out
	}
	if got := both(10); got[0].Status.AccountID != accountID || got[1].Status.AccountID != accountID {
		t.Fatalf("before: %q and %q", got[0].Status.AccountID, got[1].Status.AccountID)
	}
	a := f.madeAgain(t, accountID, otherAccount)
	got := both(10)
	if got[1].Status.AccountID != otherAccount || got[0].Status.AccountID != accountID || a.disables != 1 {
		t.Fatalf("younger %q, older %q, %d disables", got[0].Status.AccountID, got[1].Status.AccountID, a.disables)
	}
	if r := got[0].GetCondition(commonv1.TypeReady); r.Status != metav1.ConditionTrue {
		t.Fatalf("the younger one says %+v", r)
	}
	f.key = keys[0]
	f.says(t, userlifecyclev1alpha1.ReasonOtherAccountDisabled, otherDisabled+fmt.Sprintf(otherHandled, got[1].Name))
}

// The groups of the new account are noted for it, and the list of the earlier account is not mixed with it.
func TestTheGroupsOfAnAccountMadeAgain(t *testing.T) {
	f := newAgainFx(t, option.AccountMadeAgainDeactivate, false)
	withProviderGroups(f.e)
	f.e.ul.ProviderGroups.RemovedKept = 720 * time.Hour
	f.store.accounts[accountID].groups = []idp.AccountGroup{{ID: "g-old", Path: "/old"}}
	f.finished(t)
	a := f.madeAgain(t, accountID, otherAccount)
	a.groups = []idp.AccountGroup{{ID: "g-new", Path: "/new"}}
	f.store.before = func(call, _ string) {
		if call == "leave" {
			r := f.ul(t).Status.RemovedGroups
			if r == nil || r.AccountID != otherAccount || !slices.Equal(items(r), []string{"/new"}) {
				t.Errorf("the group is not noted before it is taken away: %+v", r)
			}
		}
	}
	cr := f.finished(t)
	if r := cr.Status.RemovedGroups; len(a.groups) != 0 || r == nil || r.AccountID != otherAccount || !slices.Equal(items(r), []string{"/new+"}) {
		t.Fatalf("groups %v, list %+v", a.groups, r)
	}
}

// The list keeps the first id and the newest ones, and no id twice.
func TestTheListOfEarlierAccounts(t *testing.T) {
	now := metav1.Now()
	var list []userlifecyclev1alpha1.EarlierAccount
	for i := 0; i < 30; i++ {
		list = withEarlier(list, fmt.Sprintf("id-%d", i), fmt.Sprintf("id-%d", i+1), now)
	}
	if len(list) != maxEarlierAccounts || list[0].AccountID != "id-0" || list[1].AccountID != "id-11" || list[maxEarlierAccounts-1].AccountID != "id-29" {
		t.Fatalf("%d entries, first %q, second %q", len(list), list[0].AccountID, list[1].AccountID)
	}
	if got := withEarlier(list, "id-30", "id-15", now); slices.ContainsFunc(got, func(a userlifecyclev1alpha1.EarlierAccount) bool { return a.AccountID == "id-15" }) || len(got) != maxEarlierAccounts {
		t.Fatalf("an id that is noted again stays in the list: %v", got)
	}
	if got := withEarlier(nil, "", "id-1", now); len(got) != 0 {
		t.Fatalf("no id was noted, and the list is %v", got)
	}
}

func TestAccountMadeAgainSetting(t *testing.T) {
	o, err := OptionsFromEnv()
	if err != nil || o.AccountMadeAgain != option.AccountMadeAgainReport {
		t.Fatalf("default: %q %v", o.AccountMadeAgain, err)
	}
	t.Setenv(EnvPrefix+"ACCOUNT_MADE_AGAIN", option.AccountMadeAgainDeactivate)
	if o, err = OptionsFromEnv(); err != nil || o.AccountMadeAgain != option.AccountMadeAgainDeactivate {
		t.Fatalf("deactivate: %q %v", o.AccountMadeAgain, err)
	}
	t.Setenv(EnvPrefix+"ACCOUNT_MADE_AGAIN", "delete")
	if _, err = OptionsFromEnv(); err == nil || !strings.Contains(err.Error(), "ACCOUNT_MADE_AGAIN") {
		t.Fatalf("an unknown value: %v", err)
	}
}
