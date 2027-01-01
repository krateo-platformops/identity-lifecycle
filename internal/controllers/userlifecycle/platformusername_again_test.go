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

	"github.com/krateo-platformops/audit"
	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	at "github.com/krateo-platformops/identity-lifecycle/internal/auditing/auditingtest"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/authn"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
)

// --- the block and an account that cannot be disabled ------------------------------

// stillEnabled: the account is enabled and the provider refuses to disable it; the person has a grant and was not signed out.
func stillEnabled(t *testing.T) *nameFx {
	t.Helper()
	f := newNameFx(t, false, func(cr *userlifecyclev1alpha1.UserLifecycle) {
		cr.Status.AccountDisabledAt, cr.Status.SessionsLoggedOutAt = nil, nil
	})
	f.makeBinding(t, "owned")
	f.idp.disabled, f.gw.disableErr = false, errors.New("refused")
	f.gw.disable = idp.Write{Method: http.MethodPut}
	return f
}

func TestTheUsernameIsBlockedWhenTheAccountCannotBeDisabled(t *testing.T) {
	f := stillEnabled(t)
	bindings := f.bindingsOfPerson(t)
	f.passes(t, 3)
	cr := f.ul(t)
	if !f.blocked(at.Affected) || f.authn.count(authn.SessionEndPath) != 1 || cr.Status.UsernameBlock == nil || cr.Status.UsernameBlock.CompletedAt == nil {
		t.Fatalf("calls %v, status %+v", f.authn.calls, cr.Status.UsernameBlock)
	}
	if cr.Status.AccountDisabledAt != nil || cr.Status.SessionsLoggedOutAt != nil || bindings == 0 || f.bindingsOfPerson(t) != bindings {
		t.Fatalf("disabledAt %v, signed out %v, bindings %d, before %d", cr.Status.AccountDisabledAt, cr.Status.SessionsLoggedOutAt, f.bindingsOfPerson(t), bindings)
	}
	if st, _ := f.cond(t); st == "True" || recordsOf(f.reconcileFixture, auditActionDeactivateUser, audit.OutcomeFailure) != 3 ||
		recordsOf(f.reconcileFixture, auditActionBlockUsername, audit.OutcomeSuccess) != 1 || recordsOf(f.reconcileFixture, auditActionLogout, audit.OutcomeSuccess) != 0 {
		t.Fatalf("GrantsRemoved %s, or not the records wanted", st)
	}

	// Active again: nothing says that the account was disabled here, and the block is lifted all the same.
	f.setState(t, userlifecyclev1alpha1.StateActive)
	f.passes(t, 3)
	cr = f.ul(t)
	if f.blocked(at.Affected) || cr.Status.UsernameBlock != nil || f.authn.count(authn.SessionUnblockPath) != 1 || f.idp.enables != 0 {
		t.Fatalf("calls %v, status %+v, enables %d", f.authn.calls, cr.Status.UsernameBlock, f.idp.enables)
	}
	if c := cr.GetCondition(commonv1.TypeReady); c.Status != metav1.ConditionTrue {
		t.Fatalf("Ready %+v", c)
	}
}

// Both fail: the pass ends with both, and each has its record.
func TestTheAccountIsNotDisabledAndTheUsernameNotBlocked(t *testing.T) {
	f := stillEnabled(t)
	f.authn.fail[authn.SessionEndPath] = "503 SessionEndFailed"
	cr, e := f.ul(t), *f.e
	if _, err := e.Observe(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	err := e.Update(context.Background(), cr)
	if err == nil || !strings.Contains(err.Error(), "cannot disable user") || !strings.Contains(err.Error(), "cannot block a username") {
		t.Fatalf("error %v", err)
	}
	for _, a := range []string{auditActionDeactivateUser, auditActionBlockUsername} {
		if n := recordsOf(f.reconcileFixture, a, audit.OutcomeFailure); n != 1 {
			t.Errorf("%s: %d failure(s) recorded", a, n)
		}
	}
	delete(f.authn.fail, authn.SessionEndPath)
	f.gw.disableErr = nil
	f.passes(t, 4)
	f.clk.Advance(signInWindow + time.Minute)
	f.ended(t)
}

// The account is disabled first where that works.
func TestTheAccountIsDisabledBeforeTheUsernameIsBlocked(t *testing.T) {
	f := stillEnabled(t)
	f.gw.disableErr = nil
	asked := false
	f.authn.before = func(path, _ string) {
		if path == authn.SessionEndPath {
			if asked = true; !f.idp.disabled {
				t.Error("blocked before the account was disabled")
			}
		}
	}
	f.passes(t, 2)
	if !asked {
		t.Fatal("not blocked")
	}
}

// --- a blocked username is asked for again --------------------------------------------

// endedWithTurns: access has ended, and a controller has just started.
func endedWithTurns(t *testing.T, set ...func(*nameFx)) *nameFx {
	t.Helper()
	f := newNameFx(t, false)
	for _, s := range set {
		s(f)
	}
	f.ended(t)
	f.e.turns = &blockTurns{}
	return f
}

// verdicts are the parts of the status that a repeated block does not move.
func (f *nameFx) verdicts(t *testing.T) string {
	t.Helper()
	cr := f.ul(t)
	out := fmt.Sprintf("%s %v %v", cr.Status.Phase, cr.Status.UsernameBlock.CompletedAt, cr.Status.UsernameBlock.Names)
	for _, ct := range []commonv1.ConditionType{commonv1.TypeReady, userlifecyclev1alpha1.TypeGrantsRemoved, userlifecyclev1alpha1.TypeNamesChecked} {
		c := cr.GetCondition(ct)
		out += fmt.Sprintf(" | %s %s %s %s", ct, c.Status, c.Reason, c.Message)
	}
	return out
}

func (f *nameFx) blocks(t *testing.T, want int, when string) {
	t.Helper()
	if n := f.authn.count(authn.SessionEndPath); n != want {
		t.Fatalf("%s: %d block(s) asked for, want %d", when, n, want)
	}
}

func TestABlockedUsernameIsAskedForAgain(t *testing.T) {
	for name, set := range map[string]func(*nameFx){
		"authn has the block":    func(*nameFx) {},
		"authn does not say so":  func(f *nameFx) { f.authn.silent = true },
		"it was blocked earlier": func(f *nameFx) { f.authn.people[at.Affected].blocked = true },
	} {
		t.Run(name, func(t *testing.T) {
			f := endedWithTurns(t, set)
			before, records, events := f.verdicts(t), len(at.Pick(f.records(), auditActionBlockUsername, "post", audit.OutcomeSuccess)), len(f.ev.events)
			f.passes(t, 2)
			f.blocks(t, 1, "before its time")
			f.clk.Advance(blockAgainWithin)
			f.passes(t, 3)
			f.blocks(t, 2, "within an hour of the start, once")
			f.clk.Advance(blockAgainEvery - time.Minute)
			f.passes(t, 2)
			f.blocks(t, 2, "before the six hours")
			f.clk.Advance(2 * time.Minute)
			f.passes(t, 3)
			f.blocks(t, 3, "after six hours")
			if after := f.verdicts(t); after != before {
				t.Fatalf("the status moved:\n%s\n%s", before, after)
			}
			if n := len(at.Pick(f.records(), auditActionBlockUsername, "post", audit.OutcomeSuccess)); n != records || len(f.ev.events) != events {
				t.Fatalf("%d record(s) and %d event(s) more", n-records, len(f.ev.events)-events)
			}
		})
	}
}

// authn did not have it any more: one record, one event, and what is known of an earlier block stays.
func TestABlockThatAuthnDidNotHaveAnyMoreIsThereAgain(t *testing.T) {
	for name, earlier := range map[string]bool{"this lifecycle's": false, "blocked earlier": true} {
		t.Run(name, func(t *testing.T) {
			f := endedWithTurns(t, func(f *nameFx) { f.authn.people[at.Affected].blocked = earlier })
			before, records := f.verdicts(t), recordsOf(f.reconcileFixture, auditActionBlockUsername, audit.OutcomeSuccess)
			f.pass(t)
			f.authn.people[at.Affected].blocked = false
			f.clk.Advance(blockAgainWithin)
			f.passes(t, 3)
			if n := recordsOf(f.reconcileFixture, auditActionBlockUsername, audit.OutcomeSuccess) - records; !f.blocked(at.Affected) || n != 1 || f.ev.count(reasonUsernameBlockedAgain) != 1 {
				t.Fatalf("blocked %v, %d record(s), %d event(s)", f.blocked(at.Affected), n, f.ev.count(reasonUsernameBlockedAgain))
			}
			if after := f.verdicts(t); after != before || f.ul(t).Status.UsernameBlock.Names[0].BlockedBefore != earlier {
				t.Fatalf("the status moved:\n%s\n%s", before, after)
			}
			f.AssertRecords(t, at.Pick(f.records(), auditActionBlockUsername, "post", audit.OutcomeSuccess), records+1, allBodies)
		})
	}
}

// Another identity has it by now: it is taken out and said, and nothing of the other person's is touched.
func TestABlockedUsernameThatIsAnothersByNow(t *testing.T) {
	f := endedWithTurns(t)
	f.pass(t)
	*f.authn.people[at.Affected] = standInPerson{subject: unknownID}
	f.makeBinding(t, "owned")
	f.clk.Advance(blockAgainWithin)
	f.pass(t)
	b := f.ul(t).Status.UsernameBlock
	if f.blocked(at.Affected) || b == nil || len(b.Names) != 0 || !strings.Contains(b.Message, at.Affected) || !strings.Contains(b.Message, "NameClaimed") {
		t.Fatalf("blocked %v, status %+v", f.blocked(at.Affected), b)
	}
	f.passes(t, 4)
	f.blocks(t, 2, "after the refusal")
	if f.bindingsOfPerson(t) != 1 {
		t.Fatal("a grant of the other person was deleted")
	}
}

// No answer: the verdicts stay, and it is asked again at the next pass, until it is answered.
func TestABlockedUsernameIsAskedForUntilAuthnAnswers(t *testing.T) {
	f := endedWithTurns(t)
	before := f.verdicts(t)
	f.pass(t)
	f.authn.fail[authn.SessionEndPath] = "503 SessionEndFailed"
	f.clk.Advance(blockAgainWithin)
	f.passes(t, 3)
	f.blocks(t, 4, "authn does not answer")
	if after := f.verdicts(t); after != before {
		t.Fatalf("the status moved:\n%s\n%s", before, after)
	}
	if n := recordsOf(f.reconcileFixture, auditActionBlockUsername, audit.OutcomeFailure); n != 1 {
		t.Fatalf("%d record(s) of the same failure", n)
	}
	cr, e := f.ul(t), *f.e
	if _, err := e.Observe(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	if err := e.Update(context.Background(), cr); err == nil {
		t.Fatal("the failure is not returned")
	}
	delete(f.authn.fail, authn.SessionEndPath)
	f.passes(t, 3)
	f.blocks(t, 6, "once it answers, once more")
}

// Also while a deletion is due and held back; not any more once the account is deleted.
func TestABlockedUsernameIsAskedForUntilTheAccountIsDeleted(t *testing.T) {
	f := endedWithTurns(t)
	f.sink.ok = false
	f.clk.Advance(delPeriod + 2*time.Hour)
	f.passes(t, 4)
	if d := f.del(t); d == nil || d.Reason != userlifecyclev1alpha1.ReasonDeletionAuditUnconfirmed {
		t.Fatalf("status %+v", d)
	}
	n := f.authn.count(authn.SessionEndPath)
	f.clk.Advance(blockAgainEvery + blockAgainWithin)
	f.passes(t, 2)
	f.blocks(t, n+1, "while the deletion is held back")
	f.clk.Advance(blockAgainEvery + time.Minute) // its turn has come again, in the pass that deletes the account
	f.sink.ok = true
	f.passes(t, 2)
	if d := f.del(t); d.State != userlifecyclev1alpha1.AccountDeletionDeleted {
		t.Fatalf("status %+v", d)
	}
	f.clk.Advance(2 * blockAgainEvery)
	f.passes(t, 3)
	f.blocks(t, n+1, "after the deletion")
}

// The person is Active by then: the object in hand is not the stored one, and nothing is asked.
func TestABlockIsNotRepeatedForAPersonWhoIsActive(t *testing.T) {
	f := endedWithTurns(t)
	f.pass(t)
	cr, e := f.ul(t), *f.e
	f.setState(t, userlifecyclev1alpha1.StateActive)
	f.clk.Advance(blockAgainWithin)
	names := e.blockedToRepeat(cr)
	if len(names) != 1 {
		t.Fatalf("to repeat: %v", names)
	}
	if err := e.blockAgain(context.Background(), cr, names); !isStale(err) {
		t.Fatalf("error %v", err)
	}
	f.blocks(t, 1, "the person is Active")
	f.passes(t, 3)
	if _, there := f.e.turns.next(cr.UID); there || f.blocked(at.Affected) {
		t.Fatalf("turn kept %v, blocked %v", there, f.blocked(at.Affected))
	}
}

// The people are spread over the first hour, a username that was answered is not asked for twice in a turn, and the object comes back in time.
func TestTheTurnsAreSpread(t *testing.T) {
	now, turns := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC), &blockTurns{}
	minutes := map[int]int{}
	for i := 0; i < 600; i++ {
		uid := types.UID(fmt.Sprintf("00000000-0000-4000-8000-%012d", i))
		turns.due(uid, []string{"a"}, now)
		at, ok := turns.next(uid)
		if !ok || at.Before(now) || !at.Before(now.Add(blockAgainWithin)) {
			t.Fatalf("turn at %v", at)
		}
		minutes[int(at.Sub(now)/time.Minute)]++
	}
	for m, n := range minutes {
		if n > 60 {
			t.Errorf("%d of 600 in minute %d", n, m)
		}
	}
	if len(minutes) < 30 {
		t.Errorf("only %d different minutes", len(minutes))
	}

	uid, two, later := types.UID("u"), []string{"a", "b"}, now.Add(blockAgainWithin)
	turns.due(uid, two, now)
	if got := turns.due(uid, two, later); !slices.Equal(got, two) {
		t.Fatalf("due %v", got)
	}
	turns.answered(uid, "a")
	if got := turns.due(uid, two, later); !slices.Equal(got, []string{"b"}) {
		t.Fatalf("after one answer: %v", got)
	}
	if got := turns.due(uid, []string{"a"}, later); len(got) != 0 {
		t.Fatalf("nothing is left: %v", got)
	}
	if at, _ := turns.next(uid); !at.Equal(later.Add(blockAgainEvery)) {
		t.Fatalf("the turn did not end: %v", at)
	}
	cr := deactivated()
	cr.UID = uid
	hook := pollHook(nil, nil, nil, DefaultSecondLook, func() time.Time { return later }, nil, turns)
	if got := hook(cr, 24*time.Hour); got != blockAgainEvery+time.Second {
		t.Fatalf("comes back after %v", got)
	}
}

// --- an account that exists again -----------------------------------------------------

func (f *nameFx) retirement(t *testing.T) userlifecyclev1alpha1.UsernameRetirementStatus {
	t.Helper()
	if f.gone(t) || !f.ul(t).DeletionTimestamp.IsZero() {
		t.Fatal("the UserLifecycle is deleted")
	}
	r := f.ul(t).Status.UsernameRetirement
	if r == nil {
		t.Fatal("no status.usernameRetirement")
	}
	return *r
}

func TestAnAccountThatExistsAgainIsKeptDisabled(t *testing.T) {
	for name, enabled := range map[string]bool{"enabled": true, "disabled": false} {
		t.Run(name, func(t *testing.T) {
			f := newNameFx(t, true)
			f.deletedAccount(t)
			f.objects(t, "mine", accountID)
			f.idp.back, f.idp.disabled = true, !enabled
			records := recordsOf(f.reconcileFixture, auditActionDeactivateUser, audit.OutcomeSuccess)
			f.passes(t, 4)
			r := f.retirement(t)
			if r.Reason != userlifecyclev1alpha1.ReasonRetirementAccountExists || r.RetiredAt != nil || !strings.Contains(r.Message, "an administrator decides") {
				t.Fatalf("status %+v", r)
			}
			f.wantObjects(t, "mine", true, "the account exists again")
			want := 0
			if enabled {
				want = 1
			}
			if n := recordsOf(f.reconcileFixture, auditActionDeactivateUser, audit.OutcomeSuccess) - records; !f.idp.disabled || f.idp.disables != want || n != want {
				t.Fatalf("disabled %v, %d call(s), %d record(s)", f.idp.disabled, f.idp.disables, n)
			}
			if f.authn.count(authn.RetirePath) != 0 || len(f.gw.deleted) != 1 {
				t.Fatalf("calls %v, deleted %v", f.authn.calls, f.gw.deleted)
			}
			if held := heldAccounts([]userlifecyclev1alpha1.UserLifecycle{*f.ul(t)}, f.clk.Now()); len(held) != 1 || held[0].Reason != r.Reason {
				t.Fatalf("held %+v", held)
			}
			f.idp.back = false // an administrator deleted it
			f.untilGone(t)
			f.wantObjects(t, "mine", false, "done")
		})
	}
}

// The usernames are retired already, and the objects are not deleted yet.
func TestAnAccountThatExistsAgainAfterItsUsernamesAreRetired(t *testing.T) {
	f := newNameFx(t, true)
	f.deletedAccount(t)
	f.objects(t, "mine", accountID)
	f.annotate(t, accountID)
	f.passes(t, 3)
	if r := f.retirement(t); r.RetiredAt == nil {
		t.Fatalf("status %+v", r)
	}
	f.idp.back = true
	f.annotate(t, "")
	f.passes(t, 4)
	f.wantObjects(t, "mine", true, "the account exists again")
	if r := f.retirement(t); r.RetiredAt == nil || r.Reason != userlifecyclev1alpha1.ReasonRetirementAccountExists {
		t.Fatalf("status %+v", r)
	}
	f.idp.back = false
	f.untilGone(t)
}

// It is there between the first look of the last pass and the deletion of the UserLifecycle.
func TestTheAccountIsLookedForRightBeforeTheUserLifecycleIsDeleted(t *testing.T) {
	f := newNameFx(t, true)
	f.deletedAccount(t)
	reads := 0
	f.gw.reading = func() {
		reads++
		f.idp.back = reads > 1
	}
	f.passes(t, 3)
	if r := f.retirement(t); reads < 2 || r.Reason != userlifecyclev1alpha1.ReasonRetirementAccountExists || r.RetiredAt == nil {
		t.Fatalf("%d read(s), status %+v", reads, r)
	}
	for _, ev := range f.sink.events {
		if ev.Action == auditActionRemoveLifecycle {
			t.Fatal("the deletion of the UserLifecycle was announced")
		}
	}
}

// It cannot be read, or not be disabled: nothing goes on, and the status says why.
func TestNothingIsRetiredWhileItIsNotKnownWhetherTheAccountExists(t *testing.T) {
	for name, c := range map[string]struct {
		set    func(*nameFx)
		reason string
	}{
		"not read":     {func(f *nameFx) { f.gw.accountReadErr = errors.New("502") }, userlifecyclev1alpha1.ReasonUsernameNotRetired},
		"not disabled": {func(f *nameFx) { f.idp.back, f.idp.disabled, f.gw.disableErr = true, false, errors.New("502") }, userlifecyclev1alpha1.ReasonRetirementAccountExists},
	} {
		t.Run(name, func(t *testing.T) {
			f := newNameFx(t, true)
			f.deletedAccount(t)
			f.objects(t, "mine", accountID)
			c.set(f)
			f.passes(t, 3)
			if r := f.retirement(t); r.Reason != c.reason || r.RetiredAt != nil || f.authn.count(authn.RetirePath) != 0 {
				t.Fatalf("status %+v, calls %v", r, f.authn.calls)
			}
			f.wantObjects(t, "mine", true, name)
			f.gw.accountReadErr, f.gw.disableErr, f.idp.back = nil, nil, false
			f.untilGone(t)
		})
	}
}

// Another account has the username by now: it is not the deleted one, and it is not touched.
func TestAnotherAccountWithTheUsernameHoldsNothingBack(t *testing.T) {
	f := newNameFx(t, true)
	f.deletedAccount(t)
	f.idp.reused, f.idp.disabled = true, false
	f.untilGone(t)
	if f.idp.disables != 0 || f.idp.disabled || len(f.gw.deleted) != 1 {
		t.Fatalf("disables %d, deleted %v", f.idp.disables, f.gw.deleted)
	}
}
