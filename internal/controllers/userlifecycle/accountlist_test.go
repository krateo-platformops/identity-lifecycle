package userlifecycle

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/accountlist"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/option"
)

// The list of blocked and deleted accounts (userLifecycle.accountList).

// fakeList is the writer: with up it confirms what it was told at an earlier pass, and it refuses an entry that is not stored.
type fakeList struct {
	t     *testing.T
	f     *delFx
	up    bool
	sent  []accountlist.Entry // confirmed, in order
	cause string
	left  int // entries it was told at the last call
}

func (l *fakeList) Follow(_ types.UID, object string, pending []accountlist.Entry) ([]time.Time, string) {
	l.t.Helper()
	stored, err := l.f.get(l.t)
	if err != nil {
		l.t.Fatal(err)
	}
	out := make([]time.Time, len(pending))
	l.left = len(pending)
	for i, e := range pending {
		if s := stored.Status.AccountList; s == nil || !slices.ContainsFunc(s.Pending, func(p userlifecyclev1alpha1.AccountListEntry) bool { return entryOf(p).Same(e) }) {
			l.t.Fatalf("%s: the writer got an entry that is not stored: %+v", object, e)
		}
		if l.up {
			l.sent, out[i] = append(l.sent, e), l.f.clk.Now()
		}
	}
	if l.up {
		return out, ""
	}
	return out, l.cause
}

func (l *fakeList) kinds() string {
	var out []string
	for _, e := range l.sent {
		out = append(out, e.Kind)
	}
	return fmt.Sprint(out)
}

func newListFx(t *testing.T, period time.Duration, change ...func(*userlifecyclev1alpha1.UserLifecycle)) (*delFx, *fakeList) {
	t.Helper()
	f := newDelFx(t, period, change...)
	l := &fakeList{t: t, f: f, up: true, cause: accountlist.CauseUnreachable}
	f.e.list = l
	return f, l
}

func (f *delFx) list(t *testing.T) *userlifecyclev1alpha1.AccountListStatus {
	t.Helper()
	cr, err := f.get(t)
	if err != nil {
		t.Fatal(err)
	}
	return cr.Status.AccountList
}

func (f *delFx) pending(t *testing.T) string {
	t.Helper()
	var out []string
	if l := f.list(t); l != nil {
		for _, p := range l.Pending {
			out = append(out, p.Kind)
		}
	}
	return fmt.Sprint(out)
}

// notBlockedYet is a person whose account is still enabled.
func notBlockedYet(cr *userlifecyclev1alpha1.UserLifecycle) {
	cr.Status.AccountDisabledAt, cr.Status.AccountDisabledSeenAt, cr.Status.DeactivatedAt, cr.Status.SessionsLoggedOutAt = nil, nil, nil, nil
}

func TestWithoutAListNothingIsNoted(t *testing.T) {
	f := newDelFx(t, delPeriod)
	f.ended(t)
	f.clk.Advance(delPeriod + 2*time.Hour)
	f.passes(t, 3)
	if l := f.list(t); l != nil || len(f.gw.deleted) != 1 {
		t.Fatalf("status.accountList %+v, deleted %v", l, f.gw.deleted)
	}
}

// A block does not wait for the storage: the account is disabled, the sessions and grants end, and the entry stays pending, with the reason.
func TestABlockDoesNotWaitForTheStorage(t *testing.T) {
	f, l := newListFx(t, 0, notBlockedYet)
	l.up, f.gw.disabled = false, false
	f.pass(t)
	cr, _ := f.get(t)
	if cr.Status.AccountDisabledAt == nil || cr.Status.SessionsLoggedOutAt == nil {
		t.Fatalf("the first pass did not disable the account and end its sessions: %+v", cr.Status)
	}
	if f.pending(t) != "[blocked]" || !f.list(t).Pending[0].At.Time.Equal(cr.Status.AccountDisabledAt.Time) {
		t.Fatalf("pending %+v, want the block at %s", f.list(t), cr.Status.AccountDisabledAt)
	}
	f.gw.disabled = true
	f.clk.Advance(2 * time.Hour) // the window of a sign-in that was in progress
	f.ended(t)
	s := f.list(t)
	if f.pending(t) != "[blocked]" || s.Reason != accountlist.CauseUnreachable || s.Message == "" || s.Last.WrittenAt != nil {
		t.Fatalf("with the storage away: %+v", s)
	}
	l.up = true
	f.passes(t, 3)
	if s = f.list(t); len(s.Pending) != 0 || s.Reason != "" || s.Message != "" || s.Last == nil || s.Last.WrittenAt == nil || l.kinds() != "[blocked]" {
		t.Fatalf("with the storage back: %+v, sent %s", s, l.kinds())
	}
}

// Switched on, the list gets who is blocked already, with the time of that block, once.
func TestTheFirstPassNotesAnEarlierBlock(t *testing.T) {
	f, l := newListFx(t, 0)
	f.passes(t, 5)
	want := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	if len(l.sent) != 1 || !l.sent[0].Same(accountlist.Entry{AccountID: accountID, Realm: realmOfTests, Kind: accountlist.KindBlocked, At: want}) {
		t.Fatalf("sent %+v, want the block of %s once", l.sent, want)
	}
}

// A return to Active is noted in the write that takes accountDisabledAt away, later than the block, and a new block after it.
func TestUnblockedAndBlockedAgain(t *testing.T) {
	f, l := newListFx(t, 0)
	f.passes(t, 2)
	l.up = false
	f.setState(t, userlifecyclev1alpha1.StateActive)
	f.pass(t)
	if cr, _ := f.get(t); cr.Status.AccountDisabledAt != nil || f.pending(t) != "[unblocked]" {
		t.Fatalf("disabledAt %v, pending %s", cr.Status.AccountDisabledAt, f.pending(t))
	}
	f.gw.disabled = false
	f.passes(t, 2)
	// Blocked again within the same second.
	cr, _ := f.get(t)
	cr.Spec.State, cr.Status.AccountID = userlifecyclev1alpha1.StateDeactivated, accountID
	if err := f.e.kube.Update(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	fresh, _ := f.get(t)
	fresh.Status.AccountID = accountID
	if err := f.e.kube.Status().Update(context.Background(), fresh); err != nil {
		t.Fatal(err)
	}
	f.pass(t)
	if f.pending(t) != "[unblocked blocked]" {
		t.Fatalf("pending %s", f.pending(t))
	}
	p := f.list(t).Pending
	if !p[1].At.Time.After(p[0].At.Time) {
		t.Fatalf("the block (%s) is not later than the unblock (%s)", p[1].At, p[0].At)
	}
	l.up = true
	f.passes(t, 2)
	if l.kinds() != "[blocked unblocked blocked]" {
		t.Fatalf("sent %s", l.kinds())
	}
}

// An account that somebody else disabled is in the list as blocked; the return to Active does not enable it, and notes nothing.
func TestAnAccountSomebodyElseDisabled(t *testing.T) {
	f, l := newListFx(t, 0, func(cr *userlifecyclev1alpha1.UserLifecycle) { cr.Status.AccountDisabledAt = nil })
	f.passes(t, 3)
	f.setState(t, userlifecyclev1alpha1.StateActive)
	f.passes(t, 3)
	if l.kinds() != "[blocked]" || f.pending(t) != "[]" {
		t.Fatalf("sent %s, pending %s", l.kinds(), f.pending(t))
	}
}

// In the pass that finds the account disabled the time of it is still finer than an entry keeps it, and what the pass did is looked at
// again at its end. The block is noted once all the same.
func TestABlockIsNotedOnceInThePassThatFindsIt(t *testing.T) {
	f, l := newListFx(t, 0, notBlockedYet, hasFinalizer) // with the finalizer the first pass stores what it found
	f.clk.Advance(123456789 * time.Nanosecond)
	found := f.clk.Now()
	f.pass(t)
	cr, _ := f.get(t)
	if cr.Status.AccountDisabledAt != nil || cr.Status.AccountDisabledSeenAt == nil || cr.Status.SessionsLoggedOutAt == nil {
		t.Fatalf("one pass did not both find the account disabled by somebody else and sign it out: %+v", cr.Status)
	}
	if f.pending(t) != "[blocked]" || !f.list(t).Pending[0].At.Time.Equal(found.Truncate(time.Microsecond)) {
		t.Fatalf("after one pass: %+v, want the block once, at %s", f.list(t).Pending, found)
	}
	f.passes(t, 3)
	if l.kinds() != "[blocked]" || f.pending(t) != "[]" {
		t.Fatalf("sent %s, pending %s", l.kinds(), f.pending(t))
	}
}

// namedGateway knows the account by its name.
type namedGateway struct{ *deleteGateway }

func (namedGateway) Account(_ context.Context, username string) (idp.Account, error) {
	return idp.Account{Found: true, ID: accountID, Username: username}, nil
}

// The same with the list as the only setting. Nothing else follows from the time that is then kept.
func TestTheListAloneNotesWhatSomebodyElseDisabled(t *testing.T) {
	f, l := newListFx(t, 0, notBlockedYet, func(cr *userlifecyclev1alpha1.UserLifecycle) { cr.Status.AccountID = "" })
	f.e.ul, f.e.gw = &option.UserLifecycleOptions{}, namedGateway{f.gw}
	f.clk.Advance(123456789 * time.Nanosecond) // a real clock is finer than an entry keeps the time
	found := f.clk.Now().Truncate(time.Microsecond)
	// The first pass of a new object adds the finalizer, and what Observe found is not stored by it: the API server answers that write with
	// the status it has. The same write is a change of the object, so the next pass follows at once and not a poll later.
	before, _ := f.get(t)
	f.pass(t)
	after, _ := f.get(t)
	if len(before.Finalizers) != 0 || len(after.Finalizers) == 0 || after.ResourceVersion == before.ResourceVersion {
		t.Fatalf("the first pass did not change the object: finalizers %v -> %v", before.Finalizers, after.Finalizers)
	}
	f.pass(t)
	if f.pending(t) != "[blocked]" {
		t.Fatalf("pending after the second pass: %s", f.pending(t))
	}
	f.clk.Advance(time.Hour)
	f.passes(t, 3)
	if len(l.sent) != 1 || !l.sent[0].Same(accountlist.Entry{AccountID: accountID, Realm: realmOfTests, Kind: accountlist.KindBlocked, At: found}) {
		t.Fatalf("sent %+v, want the block once, at %s", l.sent, found)
	}
	cr, _ := f.get(t)
	if s := cr.Status; s.AccountDisabledAt != nil || s.AccessEndsBy != nil || s.GrantsRemovedNotBefore != nil || s.AccountDeletion != nil ||
		cr.GetCondition(userlifecyclev1alpha1.TypeGrantsRemoved).Status == metav1.ConditionTrue {
		t.Fatalf("the end of access is off, and the status says %+v", s)
	}
}

// The account is not deleted, and the audit trail is not asked, until the list has confirmed that the deletion begins.
func TestADeletionWaitsForItsEntry(t *testing.T) {
	f, l := newListFx(t, delPeriod)
	f.ended(t)
	l.up = false
	f.clk.Advance(delPeriod + 2*time.Hour)
	f.passes(t, 5)
	f.wantNoDelete(t, "the storage is away")
	d := f.del(t)
	if d.State != userlifecyclev1alpha1.AccountDeletionBlocked || d.Reason != userlifecyclev1alpha1.ReasonDeletionNotListed || d.Message == "" || len(f.sink.events) != 0 {
		t.Fatalf("status %+v, %d records", d, len(f.sink.events))
	}
	if f.pending(t) != "[deletion-begun]" {
		t.Fatalf("pending %s, want the entry once", f.pending(t))
	}
	cr, _ := f.get(t)
	if held := heldAccounts([]userlifecyclev1alpha1.UserLifecycle{*cr}, f.clk.Now()); len(held) != 1 || held[0].Reason != userlifecyclev1alpha1.ReasonDeletionNotListed {
		t.Fatalf("held %+v", held)
	}
	l.up = true
	f.passes(t, 4)
	if len(f.gw.deleted) != 1 || f.del(t).State != userlifecyclev1alpha1.AccountDeletionDeleted {
		t.Fatalf("deleted %v, status %+v", f.gw.deleted, f.del(t))
	}
	f.passes(t, 3)
	if l.kinds() != "[blocked deletion-begun deleted]" || f.pending(t) != "[]" {
		t.Fatalf("sent %s, pending %s", l.kinds(), f.pending(t))
	}
}

// The confirmation is there before the call to the provider.
func TestTheEntryIsConfirmedBeforeTheCall(t *testing.T) {
	f, l := newListFx(t, delPeriod)
	at := ""
	f.gw.during = func() { at = l.kinds() }
	f.ended(t)
	f.clk.Advance(delPeriod + 2*time.Hour)
	f.passes(t, 5)
	if at != "[blocked deletion-begun]" {
		t.Fatalf("at the call the list had %q", at)
	}
}

// A deletion that was recorded before a list was kept, and has not been made, waits for its entry as well.
func TestARecordedDeletionWaitsForItsEntry(t *testing.T) {
	f, l := newListFx(t, delPeriod)
	f.ended(t)
	f.e.list = nil
	f.gw.err = fmt.Errorf("the provider is down")
	f.clk.Advance(delPeriod + 2*time.Hour)
	f.passes(t, 2)
	if d := f.del(t); d.IntentRecordedAt == nil {
		t.Fatalf("status %+v, want the recorded intent", d)
	}
	f.gw.deleted, f.gw.err = nil, nil
	f.e.list, l.up = l, false
	f.passes(t, 3)
	f.wantNoDelete(t, "no entry")
	l.up = true
	f.passes(t, 4)
	if len(f.gw.deleted) != 1 || len(f.sink.events) != 1 {
		t.Fatalf("deleted %v, %d intents", f.gw.deleted, len(f.sink.events))
	}
}

// An entry that was confirmed long ago does not stand for a deletion made now.
func TestAnOldEntryIsNotedAnew(t *testing.T) {
	f, l := newListFx(t, delPeriod)
	f.ended(t)
	f.clk.Advance(delPeriod + 2*time.Hour)
	f.sink.ok = false
	f.passes(t, 3)
	if l.kinds() != "[blocked deletion-begun]" {
		t.Fatalf("sent %s", l.kinds())
	}
	f.clk.Advance(begunValid + time.Hour)
	f.sink.ok = true
	f.pass(t)
	f.wantNoDelete(t, "the entry is old")
	f.passes(t, 4)
	if len(f.gw.deleted) != 1 || l.kinds() != "[blocked deletion-begun deletion-begun deleted]" {
		t.Fatalf("deleted %v, sent %s", f.gw.deleted, l.kinds())
	}
}

// The deletion was noted as begun and is then taken back: the status claims no deletion, and the entry stays what it is, a record. Once the
// account was enabled in between, by whomever, a later deletion waits for an entry of its own.
func TestADeletionThatWasTakenBack(t *testing.T) {
	for _, by := range []string{"nobody", "the controller", "somebody else"} {
		t.Run("enabled by "+by, func(t *testing.T) {
			f, l := newListFx(t, 0)
			f.e.ul.AccountDeletion.AfterRequested = 24 * time.Hour
			f.ended(t)
			f.ask(t, true)
			f.passes(t, 2)
			f.sink.ok = false // the entry is confirmed, and the deletion goes no further
			f.clk.Advance(26 * time.Hour)
			f.passes(t, 3)
			if l.kinds() != "[blocked deletion-begun]" {
				t.Fatalf("sent %s", l.kinds())
			}
			f.ask(t, false)
			f.passes(t, 2)
			if d := f.del(t); d != nil {
				t.Fatalf("taken back, and the status says %+v", d)
			}
			if s := f.list(t); s.Last.Kind != accountlist.KindDeletionBegun || len(s.Pending) != 0 {
				t.Fatalf("list %+v", s)
			}
			want := "[blocked deletion-begun deleted]" // the confirmation of an hour ago still stands
			switch by {
			case "the controller":
				f.setState(t, userlifecyclev1alpha1.StateActive)
				f.passes(t, 2)
				f.setState(t, userlifecyclev1alpha1.StateDeactivated)
				cr, _ := f.get(t)
				again := metav1.NewTime(f.clk.Now().Add(time.Second))
				cr.Status.AccountID, cr.Status.AccountDisabledAt = accountID, &again
				if err := f.e.kube.Status().Update(context.Background(), cr); err != nil {
					t.Fatal(err)
				}
				want = "[blocked deletion-begun unblocked blocked deletion-begun deleted]"
			case "somebody else":
				cr, _ := f.get(t)
				again := metav1.NewTime(f.clk.Now().Add(time.Second))
				cr.Status.AccountDisabledAt = &again // the controller disabled it again
				if err := f.e.kube.Status().Update(context.Background(), cr); err != nil {
					t.Fatal(err)
				}
				want = "[blocked deletion-begun blocked deletion-begun deleted]"
			}
			f.passes(t, 3) // the window of a sign-in in progress starts with the new disabling
			f.clk.Advance(2 * time.Hour)
			f.ended(t)
			f.sink.ok = true
			f.ask(t, true)
			f.passes(t, 2)
			f.clk.Advance(26 * time.Hour)
			f.passes(t, 8)
			if l.kinds() != want || len(f.gw.deleted) != 1 {
				t.Fatalf("sent %s, want %s; deleted %v", l.kinds(), want, f.gw.deleted)
			}
		})
	}
}

// A pass that died after the account was deleted: the next one finds it gone and notes the deletion.
func TestADeletionThatWasCutOffIsNoted(t *testing.T) {
	f, l := newListFx(t, delPeriod)
	f.ended(t)
	f.clk.Advance(delPeriod + 2*time.Hour)
	f.gw.err = fmt.Errorf("the answer is lost")
	f.passes(t, 4)
	f.gw.err, f.gw.accountGone = nil, true
	f.passes(t, 4)
	if f.del(t).State != userlifecyclev1alpha1.AccountDeletionDeleted || l.kinds() != "[blocked deletion-begun deleted]" {
		t.Fatalf("status %+v, sent %s", f.del(t), l.kinds())
	}
}

// A UserLifecycle that is deleted stays until its entries are written; without a list it goes.
func TestADeletedUserLifecycleWaitsForItsEntries(t *testing.T) {
	for _, switchedOff := range []bool{false, true} {
		t.Run(fmt.Sprint("switched off ", switchedOff), func(t *testing.T) {
			f, l := newListFx(t, 0)
			l.up = false
			f.passes(t, 2)
			cr, _ := f.get(t)
			if err := f.e.kube.Delete(context.Background(), cr); err != nil {
				t.Fatal(err)
			}
			f.passes(t, 4)
			if f.pending(t) != "[blocked]" {
				t.Fatalf("pending %s", f.pending(t))
			}
			if switchedOff {
				f.e.list = nil
			} else {
				l.up = true
			}
			f.passes(t, 3)
			if _, err := f.get(t); !apierrors.IsNotFound(err) {
				t.Fatalf("the object is still there: %v", err)
			}
			if !switchedOff && l.kinds() != "[blocked]" {
				t.Fatalf("sent %s", l.kinds())
			}
		})
	}
}

// A UserLifecycle that is deleted before its block was noted: it is noted then, and waited for.
func TestADeletedUserLifecycleNotesWhatIsMissing(t *testing.T) {
	f, l := newListFx(t, 0)
	f.e.list = nil
	f.passes(t, 2)
	if f.list(t) != nil {
		t.Fatal("control: something is noted without a list")
	}
	cr, _ := f.get(t)
	if err := f.e.kube.Delete(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	f.e.list, l.up = l, false
	f.passes(t, 3)
	if f.pending(t) != "[blocked]" {
		t.Fatalf("pending %s", f.pending(t))
	}
	l.up = true
	f.passes(t, 3)
	if _, err := f.get(t); !apierrors.IsNotFound(err) || l.kinds() != "[blocked]" || l.left != 0 {
		t.Fatalf("read: %v, sent %s, the writer still holds %d", err, l.kinds(), l.left)
	}
}

// What happens while the list is switched off is noted for a person who has entries, and sent when it is on again.
func TestAnUnblockWhileTheListIsOff(t *testing.T) {
	f, l := newListFx(t, 0)
	f.passes(t, 3)
	f.e.list = nil
	f.setState(t, userlifecyclev1alpha1.StateActive)
	f.passes(t, 2)
	if f.pending(t) != "[unblocked]" {
		t.Fatalf("pending %s", f.pending(t))
	}
	f.e.list = l
	f.passes(t, 2)
	if l.kinds() != "[blocked unblocked]" || f.pending(t) != "[]" {
		t.Fatalf("sent %s, pending %s", l.kinds(), f.pending(t))
	}
}

func TestPendingEntriesAreBounded(t *testing.T) {
	e := func(id, kind string) userlifecyclev1alpha1.AccountListEntry {
		return userlifecyclev1alpha1.AccountListEntry{AccountID: id, Kind: kind}
	}
	got := dropSuperseded([]userlifecyclev1alpha1.AccountListEntry{e("a", "deleted"), e("b", "blocked"), e("b", "unblocked")}, e("c", "blocked"))
	if len(got) != 2 || got[0].AccountID != "a" || got[1].Kind != "unblocked" {
		t.Fatalf("left %+v: the newest entry of an account goes last", got)
	}
	ext := &external{list: &fakeList{}}
	cr := deactivated()
	cr.Status.AccountID, cr.Spec.IdentityProvider = accountID, &userlifecyclev1alpha1.IdentityProviderHook{Realm: "r"}
	for i := range maxPendingEntries + 5 {
		ext.note(cr, []string{"blocked", "unblocked"}[i%2], time.Now())
	}
	if n := len(cr.Status.AccountList.Pending); n != maxPendingEntries {
		t.Fatalf("%d pending entries", n)
	}
	now := time.Now()
	old := e("a", "blocked")
	old.NotedAt = metav1.NewTime(now.Add(-time.Hour))
	kinds, age := pendingEntries([]userlifecyclev1alpha1.UserLifecycle{{Status: userlifecyclev1alpha1.UserLifecycleStatus{AccountList: &userlifecyclev1alpha1.AccountListStatus{Pending: []userlifecyclev1alpha1.AccountListEntry{old}}}}, {}}, now)
	if kinds["blocked"] != 1 || age != 3600 {
		t.Fatalf("%v, %d", kinds, age)
	}
}

func TestAccountListFromEnv(t *testing.T) {
	set := func(kv map[string]string) {
		for k, v := range kv {
			t.Setenv(EnvPrefix+"ACCOUNT_LIST_"+k, v)
		}
	}
	if o, err := OptionsFromEnv(); err != nil || o.AccountList.On() {
		t.Fatalf("unset: %+v, %v", o, err)
	}
	set(map[string]string{"ENDPOINT": "http://s3.example.com", "REGION": "r", "BUCKET": "b", "PREFIX": "p", "ACCESS_KEY_ID_FILE": "/a", "SECRET_ACCESS_KEY_FILE": "/s"})
	if _, err := OptionsFromEnv(); err == nil {
		t.Fatal("http is accepted")
	}
	set(map[string]string{"ENDPOINT": "https://s3.example.com"})
	o, err := OptionsFromEnv()
	if err != nil || !o.AccountList.On() || !o.AccountList.PathStyle || o.AccountList.Prefix != "p" {
		t.Fatalf("%+v, %v", o, err)
	}
	set(map[string]string{"PATH_STYLE": "maybe"})
	if _, err := OptionsFromEnv(); err == nil {
		t.Fatal("a path style that is neither true nor false is accepted")
	}
}
