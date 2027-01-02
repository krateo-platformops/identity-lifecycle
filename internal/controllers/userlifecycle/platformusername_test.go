package userlifecycle

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/audit/audittest"
	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	accountinvitationv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accountinvitation/v1alpha1"
	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	at "github.com/krateo-platformops/identity-lifecycle/internal/auditing/auditingtest"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/authn"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/option"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/overdue"
)

// The usernames at authn (userLifecycle.platformUsername), against a stand-in that answers as authn's contract says.

const (
	accountAnn  = "example.com/account-id"
	ownerLabel  = "example.com/owner-id"
	similarName = at.Affected + "-2"
	unknownID   = "0b2c6c1e-7777-4888-8999-aaaabbbbccce"
	similarID   = accountID + "0" // begins with the person's
	tokenLife   = time.Hour
)

// standInPerson is what authn keeps of a username. subject "": blocked, and nobody signed in with it.
type standInPerson struct {
	subject          string
	blocked, retired bool
	reserved         bool // kept for the subject, who has not signed in with it
	blockedAt        time.Time
}

type standIn struct {
	people     map[string]*standInPerson
	now        func() time.Time
	calls      []string          // "<path> <username>", without the checks
	fail       map[string]string // path: "<status> <cause>"
	lost       map[string]bool   // path: the work is done and the answer is a 503
	incomplete bool
	silent     bool // the answer to a block does not say whether it was there before
	unassigned []string
	before     func(path, username string)
}

func (s *standIn) count(path string) (n int) {
	for _, c := range s.calls {
		if strings.HasPrefix(c, path+" ") {
			n++
		}
	}
	return n
}

func (s *standIn) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Username string          `json:"username"`
		Claimant *authn.Claimant `json:"claimant"`
		Identity *authn.Claimant `json:"identity"`
	}
	answer := func(code int, v any) {
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	refuse := func(code int, cause string, more map[string]any) {
		c := map[string]any{"reason": cause}
		for k, v := range more {
			c[k] = v
		}
		answer(code, map[string]any{"kind": "Status", "details": map[string]any{"causes": []any{c}}})
	}
	if json.NewDecoder(r.Body).Decode(&in) != nil {
		refuse(400, "InvalidRequestBody", nil)
		return
	}
	path := r.URL.Path
	if path != authn.Path {
		s.calls = append(s.calls, path+" "+in.Username)
	}
	if s.before != nil {
		s.before(path, in.Username)
	}
	if f := s.fail[path]; f != "" {
		var code int
		var cause string
		_, _ = fmt.Sscanf(f, "%d %s", &code, &cause)
		refuse(code, cause, nil)
		return
	}
	done := func(v any) {
		if s.lost[path] {
			refuse(503, "SessionEndFailed", nil)
			return
		}
		answer(200, v)
	}
	p := s.people[in.Username]
	another := p != nil && !p.retired && p.subject != "" && in.Claimant != nil && p.subject != in.Claimant.Subject
	switch path {
	case authn.Path:
		switch {
		case p == nil:
			answer(200, map[string]any{"available": true})
		case p.retired:
			answer(200, map[string]any{"available": false, "reason": "name_claimed", "claimedBy": "another", "retired": true})
		case in.Claimant != nil && p.subject == in.Claimant.Subject:
			answer(200, map[string]any{"available": false, "reason": "name_claimed", "claimedBy": "you", "signedIn": !p.reserved})
		default: // another's, or blocked and nobody signed in with it
			answer(200, map[string]any{"available": false, "reason": "name_claimed", "claimedBy": "another"})
		}
	case authn.LookupPath:
		names := []any{}
		for n, q := range s.people {
			if q.subject == in.Identity.Subject && !q.retired {
				names = append(names, map[string]any{"username": n, "signedIn": !q.reserved})
			}
		}
		answer(200, map[string]any{"usernames": names, "complete": !s.incomplete, "unassigned": s.unassigned})
	case authn.SessionEndPath:
		if another {
			refuse(409, "NameClaimed", nil)
			return
		}
		if p == nil {
			p = &standInPerson{}
			s.people[in.Username] = p
		}
		already := p.blocked
		p.blocked, p.blockedAt = true, s.now()
		said := map[string]any{"ended": true, "blocked": true, "held": p.subject != ""}
		if !s.silent {
			said["alreadyBlocked"] = already
		}
		done(said)
	case authn.SessionUnblockPath:
		switch {
		case p != nil && p.retired:
			refuse(409, "NameRetired", nil)
		case another:
			refuse(409, "NameClaimed", nil)
		default:
			changed := p != nil && p.blocked
			if changed {
				if p.blocked = false; p.subject == "" {
					delete(s.people, in.Username)
				}
			}
			done(map[string]any{"changed": changed})
		}
	case authn.RetirePath:
		switch {
		case p != nil && p.retired:
			done(map[string]any{"retired": true})
		case another:
			refuse(409, "NameClaimed", nil)
		case p == nil || !p.blocked:
			refuse(409, "NotBlocked", nil)
		case s.now().Before(p.blockedAt.Add(tokenLife)):
			refuse(409, "NotEndedYet", map[string]any{"notBefore": p.blockedAt.Add(tokenLife).UTC().Format(time.RFC3339)})
		default:
			*p = standInPerson{blocked: true, retired: true}
			done(map[string]any{"retired": true})
		}
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

// nameGateway is a provider with two accounts that are spelled alike.
type nameGateway struct {
	*deleteGateway
	enables   int
	enableErr error
	disables  int
	back      bool // after its deletion the account exists again, with the same id
	renamed   bool // the account has another name by now, and another account has the person's username
}

func (g *nameGateway) AccountEnabled(ctx context.Context, id string) (bool, bool, error) {
	if !g.done {
		return g.deleteGateway.AccountEnabled(ctx, id)
	}
	if g.reading != nil {
		g.reading()
	}
	if g.accountReadErr != nil {
		return false, false, g.accountReadErr
	}
	found := g.back && id == accountID
	return found, found && !g.disabled, nil
}

func (g *nameGateway) Account(_ context.Context, username string) (idp.Account, error) {
	switch {
	case username == at.Affected && g.renamed:
		return idp.Account{Found: true, ID: otherAccount, Username: username, Issuer: testIssuer}, nil
	case username == at.Affected && !g.done:
		return idp.Account{Found: true, ID: accountID, Username: username, Issuer: testIssuer}, nil
	case username == at.Affected && g.reused:
		return idp.Account{Found: true, ID: otherAccount, Username: username, Enabled: !g.disabled, Issuer: testIssuer}, nil
	case username == similarName:
		return idp.Account{Found: true, ID: similarID, Username: username, Issuer: testIssuer}, nil
	}
	return idp.Account{Issuer: testIssuer}, nil
}

func (g *nameGateway) Enable(context.Context, string) (idp.Write, error) {
	g.enables++
	if g.enableErr != nil {
		return idp.Write{Method: http.MethodPut}, g.enableErr
	}
	g.disabled = false
	return idp.Write{Method: http.MethodPut, Status: http.StatusNoContent}, nil
}

// Disable disables the account, as a provider does: the next look finds it disabled.
func (g *nameGateway) Disable(ctx context.Context, username string) (idp.Write, error) {
	g.disables++
	w, err := g.deleteGateway.Disable(ctx, username)
	if err == nil {
		g.disabled = true
	}
	return w, err
}

type nameFx struct {
	*delFx
	authn *standIn
	idp   *nameGateway
}

// newNameFx: the person has signed in with their username, and so has somebody with a similar one.
func newNameFx(t *testing.T, retire bool, change ...func(*userlifecyclev1alpha1.UserLifecycle)) *nameFx {
	t.Helper()
	f := &nameFx{delFx: newDelFx(t, delPeriod, change...)}
	f.authn = &standIn{now: f.clk.Now, fail: map[string]string{}, lost: map[string]bool{},
		people: map[string]*standInPerson{at.Affected: {subject: accountID}, similarName: {subject: similarID}}}
	srv := httptest.NewServer(f.authn)
	t.Cleanup(srv.Close)
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("t"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.e.names = authn.New(authn.Config{URL: srv.URL, TokenFile: token})
	f.idp = &nameGateway{deleteGateway: f.gw}
	f.e.gw, f.e.apiReader = f.idp, f.e.kube
	f.e.ul.PlatformUsername = option.PlatformUsernameOptions{Block: true, Retire: retire, NamespaceAccountAnnotation: accountAnn}
	f.e.ul.MembershipOwnerLabel = ownerLabel
	return f
}

// neverSignedIn: authn knows nobody of the username, so no namespace was made for the person either.
func (f *nameFx) neverSignedIn(t *testing.T) {
	t.Helper()
	delete(f.authn.people, at.Affected)
	if err := f.e.kube.Delete(context.Background(), f.ns(t, "owned")); err != nil {
		t.Fatal(err)
	}
}

// deletedAccount passes until the account is deleted.
func (f *nameFx) deletedAccount(t *testing.T) {
	t.Helper()
	f.ended(t)
	f.clk.Advance(delPeriod + 2*time.Hour)
	for i := 0; i < 6; i++ {
		f.pass(t)
		if d := f.del(t); d != nil && d.State == userlifecyclev1alpha1.AccountDeletionDeleted {
			return
		}
	}
	t.Fatalf("the account was not deleted: %+v", f.del(t))
}

func (f *nameFx) ul(t *testing.T) *userlifecyclev1alpha1.UserLifecycle {
	t.Helper()
	cr, err := f.get(t)
	if err != nil {
		t.Fatal(err)
	}
	return cr
}

func (f *nameFx) gone(t *testing.T) bool {
	t.Helper()
	_, err := f.get(t)
	if err != nil && !apierrors.IsNotFound(err) {
		t.Fatal(err)
	}
	return err != nil
}

func (f *nameFx) untilGone(t *testing.T) {
	t.Helper()
	for i := 0; i < 12 && !f.gone(t); i++ {
		f.pass(t)
	}
	if !f.gone(t) {
		t.Fatalf("the UserLifecycle is still there: %+v", f.ul(t).Status.UsernameRetirement)
	}
}

// objects makes an access request and an invitation about the account id, named after it.
func (f *nameFx) objects(t *testing.T, prefix, id string) {
	t.Helper()
	// Their Namespace is there, as in a cluster: the records of their deletion say whether it is the preview sandbox.
	if err := f.e.kube.Create(context.Background(), &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "ns1"}}); err != nil && !apierrors.IsAlreadyExists(err) {
		t.Fatal(err)
	}
	ar := &accessrequestv1alpha1.AccessRequest{ObjectMeta: metav1.ObjectMeta{Namespace: "ns1", Name: prefix + "-request", UID: types.UID("u-" + prefix + "-request")}}
	ar.Status.KeycloakUserID = id
	inv := &accountinvitationv1alpha1.AccountInvitation{ObjectMeta: metav1.ObjectMeta{Namespace: "ns1", Name: prefix + "-invitation", UID: types.UID("u-" + prefix + "-invitation")}}
	inv.Status.KeycloakUserID = id
	for _, o := range []client.Object{ar, inv} {
		if err := f.e.kube.Create(context.Background(), o); err != nil {
			t.Fatal(err)
		}
	}
	f.membership(t, prefix+"-membership", id, nil)
}

func (f *nameFx) membership(t *testing.T, name, id string, labels map[string]string) {
	t.Helper()
	o := gm{name: name, ns: "ns1", accountID: id, realm: realmOfTests}.object()
	o.SetLabels(labels)
	if _, err := f.e.dyn.Resource(gmGVR).Namespace("ns1").Create(context.Background(), o, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
}

func (f *nameFx) has(t *testing.T, name string) bool {
	t.Helper()
	ctx, key := context.Background(), client.ObjectKey{Namespace: "ns1", Name: name}
	var err error
	switch {
	case strings.HasSuffix(name, "-request"):
		err = f.e.kube.Get(ctx, key, &accessrequestv1alpha1.AccessRequest{})
	case strings.HasSuffix(name, "-invitation"):
		err = f.e.kube.Get(ctx, key, &accountinvitationv1alpha1.AccountInvitation{})
	default:
		_, err = f.e.dyn.Resource(gmGVR).Namespace("ns1").Get(ctx, name, metav1.GetOptions{})
	}
	if err != nil && !apierrors.IsNotFound(err) {
		t.Fatal(err)
	}
	return err == nil
}

var kinds = []string{"-request", "-invitation", "-membership"}

func (f *nameFx) wantObjects(t *testing.T, prefix string, there bool, why string) {
	t.Helper()
	for _, k := range kinds {
		if f.has(t, prefix+k) != there {
			t.Fatalf("%s: %s%s there: %v, want %v", why, prefix, k, !there, there)
		}
	}
}

func (f *nameFx) blocked(name string) bool {
	p := f.authn.people[name]
	return p != nil && p.blocked
}

// --- block -----------------------------------------------------------------

func TestTheUsernameIsBlockedBeforeTheEndOfAccess(t *testing.T) {
	for name, signedIn := range map[string]bool{"signed in": true, "never signed in": false} {
		t.Run(name, func(t *testing.T) {
			f := newNameFx(t, false)
			if !signedIn {
				f.neverSignedIn(t)
			}
			var stored []userlifecyclev1alpha1.BlockedUsername
			f.authn.before = func(path, _ string) {
				if path == authn.SessionEndPath {
					stored = f.ul(t).Status.UsernameBlock.Names
				}
				if st, _ := f.cond(t); st == "True" && !f.blocked(at.Affected) {
					t.Error("GrantsRemoved is True before the username is blocked")
				}
			}
			f.ended(t)
			if want := []userlifecyclev1alpha1.BlockedUsername{{Username: at.Affected, State: userlifecyclev1alpha1.UsernameBlocking}}; !slices.Equal(stored, want) {
				t.Fatalf("stored before authn was asked: %+v", stored)
			}
			b := f.ul(t).Status.UsernameBlock
			if b == nil || b.CompletedAt == nil || b.AccountID != accountID || b.Issuer != testIssuer || len(b.Names) != 1 ||
				b.Names[0] != (userlifecyclev1alpha1.BlockedUsername{Username: at.Affected, State: userlifecyclev1alpha1.UsernameBlocked}) {
				t.Fatalf("status %+v", b)
			}
			if !f.blocked(at.Affected) || f.blocked(similarName) {
				t.Fatalf("blocked: the person %v, the similar name %v", f.blocked(at.Affected), f.blocked(similarName))
			}
			f.passes(t, 4)
			if st, r := f.cond(t); st != "True" || f.authn.count(authn.SessionEndPath) != 1 {
				t.Fatalf("GrantsRemoved %s/%s, calls %v", st, r, f.authn.calls)
			}
			recs := at.Pick(f.records(), auditActionBlockUsername, "post", audit.OutcomeSuccess)
			f.AssertRecords(t, recs, 1, allBodies)
			if found := f.NotAllowed(t); len(found) != 0 {
				t.Errorf("records that the audit library does not allow: %v", found)
			}
		})
	}
}

// A namespace that carries a username nobody has signed in with is named and waited for, whether the username is blocked or not.
func TestANamespaceWithAUsernameNobodySignedInWith(t *testing.T) {
	for name, block := range map[string]bool{"blocked": true, "not blocked": false} {
		t.Run(name, func(t *testing.T) {
			f := newNameFx(t, false)
			f.e.ul.PlatformUsername.Block = block
			delete(f.authn.people, at.Affected)
			for i := 0; i < 12; i++ {
				f.pass(t)
				f.clk.Advance(15 * time.Second)
			}
			f.wantCond(t, "False", string(userlifecyclev1alpha1.ReasonNamespaceOwnerUnproven))
			if f.blocked(at.Affected) != block || f.marked(t, "owned") {
				t.Fatalf("blocked %v, the namespace marked %v", f.blocked(at.Affected), f.marked(t, "owned"))
			}
			// A day later the names are asked about anew, and authn calls a blocked username that nobody signed in with another's: still
			// nothing is reported as done, not for one pass.
			f.clk.Advance(namesAskAgain + time.Minute)
			for i := 0; i < 3; i++ {
				f.pass(t)
				f.wantCond(t, "False", string(userlifecyclev1alpha1.ReasonNamespaceOwnerUnproven))
			}
		})
	}
}

// An authn that does not answer holds back GrantsRemoved, and nothing else.
func TestAnAuthnThatCannotBlockHoldsBackOnlyTheEnd(t *testing.T) {
	for name, answer := range map[string]string{"half-way": "503 SessionEndFailed", "no right": "403 SessionEndNotAllowed", "nowhere to keep it": "409 PeopleNamespaceNotSet"} {
		t.Run(name, func(t *testing.T) {
			f := newNameFx(t, false, func(cr *userlifecyclev1alpha1.UserLifecycle) { cr.Status.SessionsLoggedOutAt = nil })
			f.makeBinding(t, "owned")
			f.authn.fail[authn.SessionEndPath] = answer
			f.passes(t, 4)
			f.clk.Advance(time.Minute)
			f.passes(t, 3)
			if n := f.bindingsOfPerson(t); n != 0 {
				t.Fatalf("%d binding(s) of the person are left", n)
			}
			cr := f.ul(t)
			if cr.Status.SessionsLoggedOutAt == nil {
				t.Fatal("the person was not signed out")
			}
			st, reason := f.cond(t)
			if st != "False" || reason != string(userlifecyclev1alpha1.ReasonUsernameNotBlocked) || cr.Status.Phase == userlifecyclev1alpha1.PhaseDeprovisioned {
				t.Fatalf("GrantsRemoved %s/%s, phase %s", st, reason, cr.Status.Phase)
			}
			if b := cr.Status.UsernameBlock; b == nil || b.CompletedAt != nil || !strings.Contains(b.Message, strings.Fields(answer)[1]) {
				t.Fatalf("status %+v", b)
			}
			delete(f.authn.fail, authn.SessionEndPath)
			f.clk.Advance(signInWindow + time.Minute)
			f.ended(t)
		})
	}
}

// A username of another identity is never blocked.
func TestTheUsernameOfAnotherIsNotBlocked(t *testing.T) {
	f := newNameFx(t, true)
	f.authn.people[at.Affected].subject = unknownID
	f.passes(t, 8)
	if f.blocked(at.Affected) || f.authn.count(authn.SessionEndPath)+f.authn.count(authn.RetirePath) != 0 {
		t.Fatalf("calls %v", f.authn.calls)
	}
	if st, _ := f.cond(t); st == "True" {
		t.Fatal("GrantsRemoved is True although the name is another identity's")
	}
}

// It was nobody's when it was looked up, and another identity's when the block arrives: authn refuses, and it is not noted as the person's.
func TestAUsernameThatIsTakenMeanwhileIsLeft(t *testing.T) {
	f := newNameFx(t, false)
	delete(f.authn.people, at.Affected)
	f.authn.before = func(path, name string) {
		if path == authn.SessionEndPath && f.authn.people[name] == nil {
			f.authn.people[name] = &standInPerson{subject: unknownID}
		}
	}
	f.passes(t, 2)
	if b := f.ul(t).Status.UsernameBlock; f.blocked(at.Affected) || (b != nil && len(b.Names) != 0) {
		t.Fatalf("blocked %v, status %+v", f.blocked(at.Affected), b)
	}
}

// At authn nobody has the username, and while it is asked another account gets it at the identity provider: it is not blocked for the person.
func TestAUsernameThatAnotherAccountGetsMeanwhileIsNotBlocked(t *testing.T) {
	f := newNameFx(t, false)
	f.neverSignedIn(t)
	f.authn.before = func(path, _ string) { f.idp.renamed = f.idp.renamed || path == authn.LookupPath }
	f.passes(t, 3)
	if n := f.authn.count(authn.LookupPath); n == 0 || !f.idp.renamed {
		t.Fatal("the usernames were not looked up")
	}
	if b := f.ul(t).Status.UsernameBlock; f.blocked(at.Affected) || f.authn.count(authn.SessionEndPath) != 0 || (b != nil && len(b.Names) != 0) {
		t.Fatalf("calls %v, status %+v", f.authn.calls, b)
	}
}

// A username that could be the person's, and of which authn cannot say it, is said and holds the end back.
func TestAUsernameOfWhichItIsNotKnownWhoseItIs(t *testing.T) {
	f := newNameFx(t, false)
	delete(f.authn.people, at.Affected)
	f.authn.incomplete, f.authn.unassigned = true, []string{at.Affected}
	f.passes(t, 6)
	b := f.ul(t).Status.UsernameBlock
	if st, _ := f.cond(t); st == "True" || b == nil || b.Reason != userlifecyclev1alpha1.ReasonUsernameNamesUnclear || f.authn.count(authn.SessionEndPath) != 0 {
		t.Fatalf("status %+v, calls %v", b, f.authn.calls)
	}
}

// With the switch off nothing is asked of authn but what was asked before, and the status has neither field.
func TestTheUsernameIsNotBlockedWhenOff(t *testing.T) {
	f := newNameFx(t, false)
	f.e.ul.PlatformUsername, f.e.ul.MembershipOwnerLabel = option.PlatformUsernameOptions{}, ""
	f.deletedAccount(t)
	f.passes(t, 3)
	if cr := f.ul(t); len(f.authn.calls) != 0 || cr.Status.UsernameBlock != nil || cr.Status.UsernameRetirement != nil {
		t.Fatalf("calls %v, status %+v %+v", f.authn.calls, cr.Status.UsernameBlock, cr.Status.UsernameRetirement)
	}
}

// --- the way back ------------------------------------------------------------

func TestActiveAgainLiftsTheBlock(t *testing.T) {
	f := newNameFx(t, false)
	f.ended(t)
	f.setState(t, userlifecyclev1alpha1.StateActive)
	f.passes(t, 4)
	cr := f.ul(t)
	if f.blocked(at.Affected) || f.idp.enables != 1 || cr.Status.UsernameBlock != nil || cr.Status.AccountDisabledAt != nil {
		t.Fatalf("blocked %v, enables %d, status %+v", f.blocked(at.Affected), f.idp.enables, cr.Status.UsernameBlock)
	}
	if c := cr.GetCondition(commonv1.TypeReady); c.Status != metav1.ConditionTrue {
		t.Fatalf("Ready %+v", c)
	}
	f.AssertRecords(t, at.Pick(f.records(), auditActionUnblockUsername, "post", audit.OutcomeSuccess), 1, allBodies)
}

// Each half is tried again alone, and neither keeps the other from being done.
func TestActiveAgainWhenOnlyOneHalfWorks(t *testing.T) {
	t.Run("the block is not lifted", func(t *testing.T) {
		f := newNameFx(t, false)
		f.ended(t)
		f.authn.fail[authn.SessionUnblockPath] = "503 SessionEndFailed"
		f.setState(t, userlifecyclev1alpha1.StateActive)
		f.passes(t, 4)
		cr := f.ul(t)
		if f.idp.enables != 1 || cr.Status.AccountDisabledAt != nil {
			t.Fatalf("the account was not enabled: %d", f.idp.enables)
		}
		if c := cr.GetCondition(commonv1.TypeReady); c.Status != metav1.ConditionFalse || !strings.Contains(c.Message, "still blocked at authn") {
			t.Fatalf("Ready %+v", c)
		}
		delete(f.authn.fail, authn.SessionUnblockPath)
		f.passes(t, 3)
		if cr = f.ul(t); f.blocked(at.Affected) || cr.Status.UsernameBlock != nil || f.idp.enables != 1 || cr.GetCondition(commonv1.TypeReady).Status != metav1.ConditionTrue {
			t.Fatalf("blocked %v, status %+v", f.blocked(at.Affected), cr.Status.UsernameBlock)
		}
	})
	t.Run("the account is not enabled", func(t *testing.T) {
		f := newNameFx(t, false)
		f.ended(t)
		f.idp.enableErr = errors.New("502")
		f.setState(t, userlifecyclev1alpha1.StateActive)
		f.passes(t, 3)
		if f.blocked(at.Affected) || f.ul(t).Status.AccountDisabledAt == nil {
			t.Fatal("the block must be lifted, and the account noted as disabled")
		}
		calls := len(f.authn.calls)
		f.idp.enableErr = nil
		f.passes(t, 3)
		if cr := f.ul(t); cr.Status.AccountDisabledAt != nil || len(f.authn.calls) != calls {
			t.Fatalf("disabledAt %v, calls %v", cr.Status.AccountDisabledAt, f.authn.calls[calls:])
		}
	})
}

// A username that was blocked before, or of which the answer was lost, stays blocked when the person is Active again, and is named.
func TestABlockThatWasThereBeforeIsNotLifted(t *testing.T) {
	for name, set := range map[string]func(*nameFx){
		"blocked before":           func(f *nameFx) { f.authn.people[at.Affected].blocked = true },
		"authn does not say which": func(f *nameFx) { f.authn.silent = true },
		"the answer was lost": func(f *nameFx) {
			f.authn.lost[authn.SessionEndPath] = true
			f.pass(t)
			f.pass(t)
			delete(f.authn.lost, authn.SessionEndPath)
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newNameFx(t, false)
			set(f)
			f.ended(t)
			if b := f.ul(t).Status.UsernameBlock; len(b.Names) != 1 || !b.Names[0].BlockedBefore {
				t.Fatalf("status %+v", b)
			}
			f.setState(t, userlifecyclev1alpha1.StateActive)
			f.passes(t, 4)
			cr := f.ul(t)
			c := cr.GetCondition(commonv1.TypeReady)
			if !f.blocked(at.Affected) || f.authn.count(authn.SessionUnblockPath) != 0 || f.idp.enables != 1 ||
				cr.Status.UsernameBlock == nil || cr.Status.UsernameBlock.Reason != userlifecyclev1alpha1.ReasonUsernameBlockedBefore || !strings.Contains(c.Message, "an administrator lifts it") {
				t.Fatalf("calls %v, status %+v, Ready %+v", f.authn.calls, cr.Status.UsernameBlock, c)
			}
			events := len(f.ev.events)
			f.passes(t, 3)
			if len(f.ev.events) != events {
				t.Fatal("said again at each pass")
			}
			// An administrator lifted it. Deactivated again: the block is this lifecycle's now.
			f.authn.people[at.Affected].blocked, f.idp.disabled, f.authn.silent = false, false, false
			f.setState(t, userlifecyclev1alpha1.StateDeactivated)
			f.passes(t, 4)
			if b := f.ul(t).Status.UsernameBlock; !f.blocked(at.Affected) || len(b.Names) != 1 || b.Names[0].BlockedBefore {
				t.Fatalf("after the second end: blocked %v, %+v", f.blocked(at.Affected), b)
			}
		})
	}
}

// The username was retired at authn meanwhile: nothing lifts that. The account is enabled, Ready says what is the matter, and authn is asked once
// and not at every pass. A later end of access is not held back by it.
func TestActiveAgainWithARetiredUsername(t *testing.T) {
	f := newNameFx(t, false)
	f.ended(t)
	*f.authn.people[at.Affected] = standInPerson{blocked: true, retired: true}
	f.setState(t, userlifecyclev1alpha1.StateActive)
	f.passes(t, 4)
	check := func() {
		t.Helper()
		cr := f.ul(t)
		c, b := cr.GetCondition(commonv1.TypeReady), cr.Status.UsernameBlock
		if c.Status != metav1.ConditionFalse || !strings.Contains(c.Message, "is retired at authn") || !strings.Contains(c.Message, at.Affected) {
			t.Fatalf("Ready %+v", c)
		}
		if b == nil || b.Reason != userlifecyclev1alpha1.ReasonUsernameRetired || len(b.Names) != 1 || b.Names[0].State != userlifecyclev1alpha1.UsernameRetired {
			t.Fatalf("status %+v", b)
		}
		if f.idp.enables != 1 || cr.Status.AccountDisabledAt != nil || f.authn.count(authn.SessionUnblockPath) != 1 {
			t.Fatalf("enables %d, calls %v", f.idp.enables, f.authn.calls)
		}
	}
	check()
	events := len(f.ev.events)
	f.passes(t, 5)
	check()
	if len(f.ev.events) != events {
		t.Fatal("said again at each pass")
	}
	blocks := f.authn.count(authn.SessionEndPath)
	f.idp.disabled = false
	f.setState(t, userlifecyclev1alpha1.StateDeactivated)
	f.passes(t, 4)
	f.clk.Advance(signInWindow + time.Minute)
	f.ended(t)
	if n := f.authn.count(authn.SessionEndPath); n != blocks {
		t.Fatalf("%d block(s) asked for a retired username", n-blocks)
	}
}

// The records of ending and restoring access carry the account's id, and none when it is not known.
func TestTheRecordsNameTheAccountByItsID(t *testing.T) {
	f := newNameFx(t, false)
	f.ended(t)
	f.setState(t, userlifecyclev1alpha1.StateActive)
	f.passes(t, 3)
	f.idp.disabled = false
	f.setState(t, userlifecyclev1alpha1.StateDeactivated)
	f.passes(t, 4)
	for action, verb := range map[string]string{auditActionReactivateUser: "put", auditActionDeactivateUser: "put", auditActionLogout: "post"} {
		recs := at.Pick(f.records(), action, verb, audit.OutcomeSuccess)
		if len(recs) == 0 {
			t.Errorf("no record of %s", action)
		}
		for _, r := range recs {
			if a := at.Attrs(r); a[audit.KeyAffectedUserUID] != accountID || a[audit.KeyAffectedUser] != at.Affected || a[audit.KeyIdentityProviderRealm] != realmOfTests {
				t.Errorf("%s: affected user %q, id %q, realm %q", action, a[audit.KeyAffectedUser], a[audit.KeyAffectedUserUID], a[audit.KeyIdentityProviderRealm])
			}
		}
	}
	for _, id := range []string{accountID, ""} {
		cr := f.ul(t)
		cr.Status.AccountID = id
		before := len(f.records())
		f.e.emitIdP(context.Background(), cr, auditActionRevokeClient, "delete", idp.Write{Method: http.MethodDelete, Status: http.StatusNoContent}, nil)
		recs := f.records()[before:]
		if len(recs) != 1 {
			t.Fatalf("%d record(s)", len(recs))
		}
		if got, there := at.Attrs(recs[0])[audit.KeyAffectedUserUID]; got != id || there != (id != "") {
			t.Errorf("id %q written as %q (there: %v)", id, got, there)
		}
	}
}

// Deactivated again while the block was being lifted: it is this lifecycle's block all the same.
func TestDeactivatedAgainWhileTheBlockIsLifted(t *testing.T) {
	f := newNameFx(t, false)
	f.ended(t)
	f.authn.fail[authn.SessionUnblockPath] = "503 SessionEndFailed"
	f.setState(t, userlifecyclev1alpha1.StateActive)
	f.passes(t, 2)
	f.idp.disabled = false
	f.setState(t, userlifecyclev1alpha1.StateDeactivated)
	f.passes(t, 4)
	if b := f.ul(t).Status.UsernameBlock; !f.blocked(at.Affected) || len(b.Names) != 1 || b.Names[0].BlockedBefore || b.Names[0].State != userlifecyclev1alpha1.UsernameBlocked {
		t.Fatalf("status %+v", b)
	}
}

// The names as they are stored: the audit library's check takes any action it knows.
func TestTheNamesOfTheActionsOnAUsername(t *testing.T) {
	for _, c := range []struct{ got, want string }{
		{auditActionBlockUsername, "authn.session.end"},
		{auditActionUnblockUsername, "authn.session.unblock"},
		{auditActionRemoveRequest, "accessrequest.retention_delete"},
		{auditActionRemoveInvitation, "accountinvitation.retention_delete"},
		{auditActionRemoveLifecycle, "userlifecycle.retention_delete"},
	} {
		if c.got != c.want {
			t.Errorf("%q, want %q", c.got, c.want)
		}
	}
}

// --- retire --------------------------------------------------------------------

// The whole way: the username is retired, what names the account goes, the UserLifecycle last, and a person with a similar name keeps all.
func TestRetireAndRemoveWhatNamesTheAccount(t *testing.T) {
	for name, signedIn := range map[string]bool{"signed in": true, "never signed in": false} {
		t.Run(name, func(t *testing.T) {
			f := newNameFx(t, true)
			if !signedIn {
				f.neverSignedIn(t)
			}
			f.objects(t, "theirs", similarID)
			f.deletedAccount(t)
			f.objects(t, "mine", accountID)
			f.authn.before = func(path, _ string) {
				if path == authn.RetirePath {
					f.wantObjects(t, "mine", true, "before the username is retired")
				}
			}
			for i := 0; i < 12 && !f.gone(t); i++ {
				f.pass(t)
				if f.gone(t) || !f.ul(t).DeletionTimestamp.IsZero() {
					f.wantObjects(t, "mine", false, "the UserLifecycle is deleted")
				}
			}
			f.untilGone(t)
			if p := f.authn.people[at.Affected]; p == nil || !p.retired {
				t.Fatalf("not retired: %+v", p)
			}
			f.wantObjects(t, "theirs", true, "the other person's")
			if p := f.authn.people[similarName]; p.blocked || p.retired {
				t.Fatalf("the similar username was touched: %+v", p)
			}
			phases := map[string]int{}
			for _, ev := range f.sink.events {
				if ev.RecordPhase == audit.RecordPhaseIntent {
					phases[ev.Action]++
				}
				if ev.Action != auditActionUserDelete && ev.Action != auditActionRevokeIdentity && (ev.ObjectName != "" || ev.ObjectUID == "") {
					t.Errorf("record %+v", ev)
				}
				if (ev.Action == auditActionRemoveInvitation || ev.Action == auditActionRemoveLifecycle) && (ev.AffectedUser != at.Affected || ev.AffectedUserUID != accountID || ev.RequestID == "") {
					t.Errorf("record %+v", ev)
				}
			}
			f.wantObjectRecords(t, auditActionRemoveInvitation, auditActionRemoveLifecycle)
			if last := f.sink.events[len(f.sink.events)-1]; last.Action != auditActionRemoveLifecycle {
				t.Errorf("the last deletion announced is %s", last.Action)
			}
			for _, a := range []string{auditActionRemoveRequest, auditActionRemoveInvitation, auditActionRevokeIdentity, auditActionRemoveLifecycle} {
				if phases[a] != 1 || recordsOf(f.reconcileFixture, a, audit.OutcomeSuccess) != 1 {
					t.Errorf("%s: %d intent(s), %d result(s)", a, phases[a], recordsOf(f.reconcileFixture, a, audit.OutcomeSuccess))
				}
			}
			if found := f.NotAllowed(t); len(found) != 0 {
				t.Errorf("records that the audit library does not allow: %v", found)
			}
		})
	}
}

// wantObjectRecords: the library's check asks neither for the account's id nor for the phases of these deletions, so a forgotten one is seen
// only here. The realm is not for them.
func (f *nameFx) wantObjectRecords(t *testing.T, actions ...string) {
	t.Helper()
	for _, action := range actions {
		var intents []audit.Event
		for _, ev := range f.sink.events {
			if ev.Action == action {
				intents = append(intents, ev)
			}
		}
		results := at.Pick(f.records(), action, "delete", audit.OutcomeSuccess)
		if len(intents) != 1 || len(results) != 1 {
			t.Fatalf("%s: %d intent(s), %d result(s)", action, len(intents), len(results))
		}
		intent, result := intents[0], at.Attrs(results[0])
		if intent.RecordPhase != audit.RecordPhaseIntent || intent.Outcome != "" || intent.AffectedUserUID != accountID || intent.IdentityProvider.Realm != "" {
			t.Errorf("%s: intent %+v", action, intent)
		}
		_, realm := result[audit.KeyIdentityProviderRealm]
		if result[audit.KeyRecordPhase] != audit.RecordPhaseResult || result[audit.KeyAffectedUserUID] != accountID || realm ||
			result[audit.KeyRequestID] == "" || result[audit.KeyRequestID] != intent.RequestID {
			t.Errorf("%s: result %v", action, result)
		}
		audittest.AssertConformant(t, audit.WriterController, results[0])
	}
}

// Deleted before the switches were on: the username is blocked first, and retired when everything that was issued has ended.
func TestRetireAnAccountThatWasDeletedEarlier(t *testing.T) {
	f := newNameFx(t, true)
	f.e.ul.PlatformUsername.Block, f.e.ul.PlatformUsername.Retire = false, false
	f.deletedAccount(t)
	f.objects(t, "mine", accountID)
	f.e.ul.PlatformUsername.Block, f.e.ul.PlatformUsername.Retire = true, true
	f.pass(t)
	r := f.ul(t).Status.UsernameRetirement
	if !f.blocked(at.Affected) || r == nil || r.State != userlifecyclev1alpha1.RetirementWaiting || r.NotBefore == nil || !r.NotBefore.After(f.clk.Now().Add(tokenLife-time.Minute)) {
		t.Fatalf("status %+v", r)
	}
	if !strings.HasSuffix(r.Message, "can still be valid until then") {
		t.Fatalf("authn gave the time, and the message is %q", r.Message)
	}
	calls := len(f.authn.calls)
	f.passes(t, 3)
	if len(f.authn.calls) != calls {
		t.Fatalf("authn was asked before the time: %v", f.authn.calls[calls:])
	}
	f.wantObjects(t, "mine", true, "while it waits")
	f.clk.Advance(tokenLife + 2*time.Second)
	f.untilGone(t)
}

// authn fails at each of the calls: nothing of ours is deleted, the status says so, and it goes on once authn answers.
func TestRetireIsRepeatedAfterAFailure(t *testing.T) {
	for name, c := range map[string]struct {
		path, answer string
		lost         bool
	}{
		"the lookup":                 {authn.LookupPath, "503 UsernameLookupFailed", false},
		"the retirement":             {authn.RetirePath, "503 UsernameRetireFailed", false},
		"the answer was lost":        {authn.RetirePath, "", true},
		"no right":                   {authn.RetirePath, "403 UsernameRetireNotAllowed", false},
		"not served":                 {authn.RetirePath, "404 Unknown", false},
		"it is not known whose":      {authn.RetirePath, "409 IdentityUnknown", false},
		"the block does not hold":    {authn.RetirePath, "409 NotBlocked", false},
		"not ended, and no time for": {authn.RetirePath, "409 NotEndedYet", false},
	} {
		t.Run(name, func(t *testing.T) {
			f := newNameFx(t, true)
			f.ended(t)
			f.clk.Advance(delPeriod + 2*time.Hour)
			if f.authn.lost[c.path] = c.lost; c.answer != "" {
				f.authn.fail[c.path] = c.answer
			}
			f.passes(t, 6)
			f.objects(t, "mine", accountID)
			f.passes(t, 3)
			f.wantObjects(t, "mine", true, "the username is not retired")
			r := f.ul(t).Status.UsernameRetirement
			if r == nil || r.RetiredAt != nil || (r.Reason == "" && r.State != userlifecyclev1alpha1.RetirementWaiting) {
				t.Fatalf("status %+v", r)
			}
			if strings.HasSuffix(c.answer, " NotEndedYet") {
				want := "authn gives no time yet: it is asked again at "
				if r.NotBefore != nil {
					want += r.NotBefore.UTC().Format(time.RFC3339)
				}
				ready := f.ul(t).GetCondition(commonv1.TypeReady).Message
				if r.NotBefore == nil || !strings.HasSuffix(r.Message, want) || !strings.HasSuffix(ready, want) {
					t.Fatalf("status %+v, Ready says %q, want %q", r, ready, want)
				}
			}
			if r.Reason != "" {
				if held := heldAccounts([]userlifecyclev1alpha1.UserLifecycle{*f.ul(t)}, f.clk.Now()); len(held) != 1 || held[0].Reason != r.Reason {
					t.Fatalf("held %+v", held)
				}
			}
			delete(f.authn.fail, c.path)
			delete(f.authn.lost, c.path)
			f.clk.Advance(tokenLife + 10*time.Minute) // a block that was asked for again counts from then
			f.untilGone(t)
			f.wantObjects(t, "mine", false, "done")
		})
	}
}

// The calls that come before the retirement fail too: whose the username is, and the block when authn does not have it any more.
func TestRetireIsRepeatedWhenAnEarlierCallFails(t *testing.T) {
	for name, path := range map[string]string{"whose the username is": authn.Path, "the block": authn.SessionEndPath} {
		t.Run(name, func(t *testing.T) {
			f := newNameFx(t, true)
			f.deletedAccount(t)
			f.objects(t, "mine", accountID)
			f.authn.people[at.Affected].blocked = false
			f.authn.fail[path] = "503 Unavailable"
			f.passes(t, 4)
			f.wantObjects(t, "mine", true, "the username is not retired")
			if r := f.ul(t).Status.UsernameRetirement; r == nil || r.RetiredAt != nil || r.Reason != userlifecyclev1alpha1.ReasonUsernameNotRetired {
				t.Fatalf("status %+v", r)
			}
			delete(f.authn.fail, path)
			f.passes(t, 2)
			if r := f.ul(t).Status.UsernameRetirement; !f.blocked(at.Affected) || r.State != userlifecyclev1alpha1.RetirementWaiting {
				t.Fatalf("blocked %v, status %+v", f.blocked(at.Affected), r)
			}
			f.clk.Advance(tokenLife + 10*time.Minute)
			f.untilGone(t)
		})
	}
}

// A person who was invited and never signed in: the invitation goes with the account, and the username that authn keeps for the account is
// blocked and retired as one they signed in with. With retire off it stays blocked.
func TestAnInvitationThatWasNeverUsed(t *testing.T) {
	for _, retire := range []bool{true, false} {
		t.Run(fmt.Sprintf("retire %v", retire), func(t *testing.T) {
			f := newNameFx(t, retire)
			f.authn.people[at.Affected].reserved = true
			inv := &accountinvitationv1alpha1.AccountInvitation{ObjectMeta: metav1.ObjectMeta{Namespace: "ns1", Name: "mine-invitation", UID: "u-mine-invitation"}}
			inv.Spec.Username, inv.Status.Phase, inv.Status.KeycloakUserID = at.Affected, accountinvitationv1alpha1.PhaseMailSent, accountID
			if err := f.e.kube.Create(context.Background(), inv); err != nil {
				t.Fatal(err)
			}
			f.deletedAccount(t)
			if f.has(t, "mine-invitation") || !f.blocked(at.Affected) {
				t.Fatalf("invitation there %v, blocked %v", f.has(t, "mine-invitation"), f.blocked(at.Affected))
			}
			if !retire {
				f.passes(t, 3)
				if p := f.authn.people[at.Affected]; p.retired || !p.blocked {
					t.Fatalf("%+v", p)
				}
				return
			}
			f.untilGone(t)
			if p := f.authn.people[at.Affected]; !p.retired || p.subject != "" {
				t.Fatalf("not retired: %+v", p)
			}
		})
	}
}

// An object that comes back with a status from before, when everything was done already: it goes through the same steps, finds nothing left and ends
// like the first time. No account and no username of anybody is touched.
func TestAUserLifecycleThatComesBackWithAnOldStatus(t *testing.T) {
	over := func(f *nameFx) {
		*f.authn.people[at.Affected] = standInPerson{blocked: true, retired: true}
		f.gw.done, f.gw.accountGone = true, true
	}
	check := func(t *testing.T, f *nameFx) {
		t.Helper()
		f.untilGone(t)
		f.wantNoDelete(t, "the account is gone")
		if p := f.authn.people[similarName]; p.blocked || p.retired || f.idp.enables != 0 {
			t.Fatalf("the similar username %+v, enables %d", p, f.idp.enables)
		}
		f.wantObjects(t, "theirs", true, "the other person's")
	}
	t.Run("the account was still to be deleted", func(t *testing.T) {
		f := newNameFx(t, true)
		f.objects(t, "theirs", similarID)
		f.ended(t)
		if d := f.del(t); d == nil || d.State != userlifecyclev1alpha1.AccountDeletionWaiting {
			t.Fatalf("status %+v", d)
		}
		over(f)
		f.clk.Advance(delPeriod + 2*time.Hour)
		check(t, f)
	})
	t.Run("the account was deleted", func(t *testing.T) {
		f := newNameFx(t, true)
		f.objects(t, "theirs", similarID)
		f.deletedAccount(t)
		f.gw.deleted = nil
		over(f)
		check(t, f)
	})
}

// Set Active after the account was deleted: that account does not come back, and the retirement is finished.
func TestRetireGoesOnWhenSetActiveAfterTheDeletion(t *testing.T) {
	f := newNameFx(t, true)
	f.deletedAccount(t)
	f.setState(t, userlifecyclev1alpha1.StateActive)
	f.untilGone(t)
	if p := f.authn.people[at.Affected]; !p.retired || f.idp.enables != 0 {
		t.Fatalf("retired %v, enables %d", p.retired, f.idp.enables)
	}
}

// The same while the identity provider's address is not listed: that pass does nothing, and forgets nothing of what is still to be retired.
func TestRetireGoesOnWhenSetActiveWhileNotListed(t *testing.T) {
	f := newNameFx(t, true)
	f.deletedAccount(t)
	f.setState(t, userlifecyclev1alpha1.StateActive)
	f.e.notListed = refusal(t)
	f.passes(t, 2)
	if cr := f.ul(t); cr.Status.AccountID != accountID || !deletionFinished(cr) || cr.Status.UsernameBlock == nil {
		t.Fatalf("account %q, deletion %+v, block %+v", cr.Status.AccountID, cr.Status.AccountDeletion, cr.Status.UsernameBlock)
	}
	f.e.notListed = nil
	f.untilGone(t)
	if p := f.authn.people[at.Affected]; !p.retired || f.idp.enables != 0 {
		t.Fatalf("retired %v, enables %d", p.retired, f.idp.enables)
	}
}

// What still carries the account's id for something else holds everything back: nothing is deleted, and it is named.
func TestNothingIsDeletedWhileSomethingElseNamesTheAccount(t *testing.T) {
	labelled := map[string]string{ownerLabel: "x"}
	for name, c := range map[string]struct {
		set, take func(*testing.T, *nameFx)
		names     string
	}{
		"a namespace": {
			func(t *testing.T, f *nameFx) { f.annotate(t, accountID) },
			func(t *testing.T, f *nameFx) { f.annotate(t, "") }, "Namespace owned"},
		"a membership that belongs to something": {
			func(t *testing.T, f *nameFx) { f.membership(t, "area", accountID, labelled) },
			func(t *testing.T, f *nameFx) {
				if err := f.e.dyn.Resource(gmGVR).Namespace("ns1").Delete(context.Background(), "area", metav1.DeleteOptions{}); err != nil {
					t.Fatal(err)
				}
			}, "GroupMembership ns1/area"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newNameFx(t, true)
			f.deletedAccount(t)
			f.objects(t, "mine", accountID)
			c.set(t, f)
			f.passes(t, 6)
			f.wantObjects(t, "mine", true, name)
			r := f.ul(t).Status.UsernameRetirement
			if r.RetiredAt == nil || r.Reason != userlifecyclev1alpha1.ReasonRetirementOwnerObjects || !strings.Contains(r.Message, c.names) {
				t.Fatalf("status %+v", r)
			}
			if name != "a namespace" && !f.has(t, "area") {
				t.Fatal("the membership was deleted")
			}
			c.take(t, f)
			f.untilGone(t)
		})
	}
}

func (f *nameFx) annotate(t *testing.T, id string) {
	t.Helper()
	ns := &corev1.Namespace{}
	if err := f.e.kube.Get(context.Background(), client.ObjectKey{Name: "owned"}, ns); err != nil {
		t.Fatal(err)
	}
	if ns.Annotations[accountAnn] = id; id == "" {
		delete(ns.Annotations, accountAnn)
	}
	if err := f.e.kube.Update(context.Background(), ns); err != nil {
		t.Fatal(err)
	}
}

// Nothing is deleted without the confirmed record.
func TestNothingIsDeletedWithoutTheConfirmedRecord(t *testing.T) {
	f := newNameFx(t, true)
	f.deletedAccount(t)
	f.objects(t, "mine", accountID)
	f.sink.ok = false
	f.passes(t, 6)
	f.wantObjects(t, "mine", true, "the trail refuses")
	if r := f.ul(t).Status.UsernameRetirement; r.Reason != userlifecyclev1alpha1.ReasonRetirementAuditNotTaken {
		t.Fatalf("status %+v", r)
	}
	f.sink.ok = true
	f.untilGone(t)
}

// The same for the UserLifecycle itself, when everything else is gone.
func TestTheUserLifecycleIsNotDeletedWithoutTheConfirmedRecord(t *testing.T) {
	f := newNameFx(t, true)
	f.deletedAccount(t)
	f.objects(t, "mine", accountID)
	f.sink.during = func() {
		f.sink.ok = f.sink.events[len(f.sink.events)-1].Action != auditActionRemoveLifecycle
	}
	f.passes(t, 8)
	f.wantObjects(t, "mine", false, "their records are confirmed")
	if f.gone(t) || !f.ul(t).DeletionTimestamp.IsZero() {
		t.Fatal("the UserLifecycle is deleted without the confirmed record")
	}
	if r := f.ul(t).Status.UsernameRetirement; r.Reason != userlifecyclev1alpha1.ReasonRetirementAuditNotTaken {
		t.Fatalf("status %+v", r)
	}
	f.sink.during, f.sink.ok = nil, true
	f.untilGone(t)
}

// An object that a deployment tool would make again is named and left, and the UserLifecycle stays with it. So does a UserLifecycle of a tool.
func TestWhatIsDeclaredElsewhereIsNamed(t *testing.T) {
	t.Run("an invitation", func(t *testing.T) {
		f := newNameFx(t, true)
		f.deletedAccount(t)
		inv := &accountinvitationv1alpha1.AccountInvitation{ObjectMeta: metav1.ObjectMeta{Namespace: "ns1", Name: "mine-invitation",
			Annotations: map[string]string{"argocd.argoproj.io/tracking-id": "app"}}}
		inv.Status.KeycloakUserID = accountID
		if err := f.e.kube.Create(context.Background(), inv); err != nil {
			t.Fatal(err)
		}
		f.passes(t, 6)
		if r := f.ul(t).Status.UsernameRetirement; !f.has(t, "mine-invitation") || r.Reason != userlifecyclev1alpha1.ReasonRetirementDeclared || !strings.Contains(r.Message, "Argo CD") {
			t.Fatalf("status %+v", r)
		}
	})
	t.Run("the UserLifecycle", func(t *testing.T) {
		f := newNameFx(t, true, func(cr *userlifecyclev1alpha1.UserLifecycle) {
			cr.Labels = map[string]string{"app.kubernetes.io/managed-by": "Helm"}
		})
		f.deletedAccount(t)
		f.objects(t, "mine", accountID)
		f.passes(t, 6)
		f.wantObjects(t, "mine", false, "they are not declared")
		if r := f.ul(t).Status.UsernameRetirement; r.Reason != userlifecyclev1alpha1.ReasonRetirementDeclared || !strings.Contains(r.Message, "Helm") {
			t.Fatalf("status %+v", r)
		}
	})
}

// An access request that still has something to clean up is waited for; its finalizer is not touched.
func TestAnAccessRequestWithAFinalizerIsWaitedFor(t *testing.T) {
	f := newNameFx(t, true)
	f.deletedAccount(t)
	ar := &accessrequestv1alpha1.AccessRequest{ObjectMeta: metav1.ObjectMeta{Namespace: "ns1", Name: "mine-request", UID: "u1", Finalizers: []string{"example.com/copy"}}}
	ar.Status.KeycloakUserID = accountID
	if err := f.e.kube.Create(context.Background(), ar); err != nil {
		t.Fatal(err)
	}
	f.passes(t, 6)
	r := f.ul(t).Status.UsernameRetirement
	if !f.has(t, "mine-request") || r.Reason != userlifecyclev1alpha1.ReasonRetirementObjectsLeft || !strings.Contains(r.Message, "ns1/mine-request") {
		t.Fatalf("status %+v", r)
	}
	if err := f.e.kube.Get(context.Background(), client.ObjectKeyFromObject(ar), ar); err != nil || ar.DeletionTimestamp.IsZero() {
		t.Fatalf("not being deleted: %v %v", ar.DeletionTimestamp, err)
	}
	ar.Finalizers = nil
	if err := f.e.kube.Update(context.Background(), ar); err != nil {
		t.Fatal(err)
	}
	f.untilGone(t)
}

// --- memberships that belong to something else -----------------------------------

// At the end of access such a membership is left and named, and the end waits for it. Without the setting it is deleted, as ever.
func TestAMembershipThatBelongsToSomethingIsLeftAtTheEnd(t *testing.T) {
	labelled := map[string]string{ownerLabel: "x"}
	f := newNameFx(t, false)
	f.membership(t, "area", accountID, labelled)
	f.membership(t, "direct", accountID, nil)
	f.passes(t, 4)
	f.clk.Advance(time.Minute)
	f.passes(t, 3)
	st, reason := f.cond(t)
	if !f.has(t, "area") || f.has(t, "direct") || st != "False" || reason != string(userlifecyclev1alpha1.ReasonMembershipOwned) {
		t.Fatalf("area %v, direct %v, GrantsRemoved %s/%s", f.has(t, "area"), f.has(t, "direct"), st, reason)
	}
	if err := f.e.dyn.Resource(gmGVR).Namespace("ns1").Delete(context.Background(), "area", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	f.ended(t)

	off := newNameFx(t, false)
	off.e.ul.MembershipOwnerLabel = ""
	off.membership(t, "area", accountID, labelled)
	off.ended(t)
	if off.has(t, "area") {
		t.Fatal("without the setting the membership is deleted")
	}
}

// Without the setting a membership that something makes again is deleted at every pass, and the end is not reached until that stops.
func TestAMembershipThatIsMadeAgainHoldsTheEndBack(t *testing.T) {
	f := newNameFx(t, false)
	f.e.ul.MembershipOwnerLabel = ""
	for i := 0; i < 8; i++ {
		if !f.has(t, "area") {
			f.membership(t, "area", accountID, map[string]string{ownerLabel: "x"})
		}
		f.pass(t)
		if f.has(t, "area") {
			f.pass(t)
		}
		if st, reason := f.cond(t); st == "True" {
			t.Fatalf("GrantsRemoved True (%s) while the membership is made again", reason)
		}
		f.clk.Advance(time.Minute)
	}
	if f.has(t, "area") {
		t.Fatal("the membership is not deleted")
	}
	f.ended(t)
}

// --- settings --------------------------------------------------------------------

func TestPlatformUsernameSettings(t *testing.T) {
	full := func() *option.UserLifecycleOptions {
		return &option.UserLifecycleOptions{MembershipOwnerLabel: ownerLabel, AccountDeletion: option.AccountDeletionOptions{AfterAccessEnded: delPeriod},
			PlatformUsername: option.PlatformUsernameOptions{Block: true, Retire: true, NamespaceAccountAnnotation: accountAnn}}
	}
	if err := validatePlatformUsername(full()); err != nil {
		t.Fatal(err)
	}
	for want, change := range map[string]func(*option.UserLifecycleOptions){
		"USERNAME_BLOCK":                       func(o *option.UserLifecycleOptions) { o.PlatformUsername.Block = false },
		"ACCOUNT_DELETION_AFTER_ACCESS_ENDED":  func(o *option.UserLifecycleOptions) { o.AccountDeletion.AfterAccessEnded = 0 },
		"needs " + EnvPrefix + "MEMBERSHIP":    func(o *option.UserLifecycleOptions) { o.MembershipOwnerLabel = "" },
		"needs " + EnvPrefix + "NAMESPACE_ACC": func(o *option.UserLifecycleOptions) { o.PlatformUsername.NamespaceAccountAnnotation = "" },
		"is not a valid label":                 func(o *option.UserLifecycleOptions) { o.MembershipOwnerLabel = "a b" },
	} {
		o := full()
		change(o)
		if err := validatePlatformUsername(o); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", want, err)
		}
	}
	t.Setenv(EnvPrefix+"USERNAME_BLOCK", "true")
	o, err := OptionsFromEnv()
	if err != nil || !o.PlatformUsername.Block || o.PlatformUsername.Retire || o.PlatformUsername.RetireNamed {
		t.Fatalf("%+v %v", o, err)
	}
	t.Setenv(EnvPrefix+"USERNAME_RETIRE_NAMED", "true")
	if o, err = OptionsFromEnv(); err != nil || !o.PlatformUsername.RetireNamed || o.PlatformUsername.Retire {
		t.Fatalf("%+v %v", o, err)
	}
	t.Setenv(EnvPrefix+"USERNAME_BLOCK", "perhaps")
	if _, err := OptionsFromEnv(); err == nil {
		t.Fatal("a value that is neither true nor false is accepted")
	}
}

// Every reason a retirement is held back for has a class.
func TestEveryHeldReasonOfARetirementHasAClass(t *testing.T) {
	for _, r := range retirementReasons {
		if c, ok := overdue.Classes[r]; !ok || (c != overdue.ClassFault && c != overdue.ClassExpected) {
			t.Errorf("reason %q has no class in overdue.Classes", r)
		}
	}
}
