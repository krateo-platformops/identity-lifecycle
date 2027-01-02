package idpevents

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"go.opentelemetry.io/otel/attribute"
)

// changeOf returns a change of the account id, made by the same administrator.
func changeOf(n int, id string) AdminEvent {
	return adminEvent(n, time.Duration(n)*time.Minute, "UPDATE", "USER", "users/"+id)
}

// waitsAt asserts that a pass stops at an event, after exactly want records.
func waitsAt(t *testing.T, h *adminHarness, want int) {
	t.Helper()
	if _, err := h.ar.Pass(context.Background()); err == nil || len(h.sink.ids("example")) != want {
		t.Fatalf("want it to wait after %d records: %v, %v", want, err, h.sink.ids("example"))
	}
}

func lastRecord(h *adminHarness) (name string, unknown bool) {
	ev := h.sink.written[len(h.sink.written)-1]
	return ev.AffectedUser, ev.IdentityProvider.AffectedUserNameUnknown
}

func TestOneAccountThatKeepsFailingTakesTheWaitAwayFromNoOther(t *testing.T) {
	h := newAdminHarness(t)
	h.src.accounts["u-bert"] = "bert"
	status := &StatusError{Code: 500}
	h.src.accountErr = map[string]error{"u-sick": status, "u-bert": status}
	h.src.events = []AdminEvent{changeOf(1, "u-sick"), changeOf(2, "u-sick"), changeOf(3, "u-bert")}
	waitsAt(t, h, 0)
	h.clock.advance(10 * time.Minute)
	waitsAt(t, h, 2) // the sick account's second event does not wait, the other account's does
	delete(h.src.accountErr, "u-bert")
	mustPass(t, h.ar)
	if name, _ := lastRecord(h); name != "bert" {
		t.Fatalf("the other account has its name: %q", name)
	}
	if n := testutil.ToFloat64(h.m.lookupsGivenUp.WithLabelValues("example")); n != 2 {
		t.Fatalf("given up in %v records", n)
	}

	// Remembered for an hour after the last failure, not longer.
	h.clock.advance(59 * time.Minute)
	h.src.events = append(h.src.events, changeOf(4, "u-sick"))
	mustPass(t, h.ar)
	if _, unknown := lastRecord(h); !unknown || len(h.sink.written) != 4 {
		t.Fatal("remembered: written at once, and the record says that the name is not known")
	}
	h.clock.advance(61 * time.Minute)
	h.src.events = append(h.src.events, changeOf(5, "u-sick"))
	waitsAt(t, h, 4)
	h.clock.advance(9 * time.Minute) // the full time again: the last give-up is more than an hour ago
	waitsAt(t, h, 4)
	h.clock.advance(time.Minute)
	mustPass(t, h.ar)

	// An answer ends it: the next failure waits again.
	h.src.accounts["u-sick"] = "sick"
	delete(h.src.accountErr, "u-sick")
	h.src.events = append(h.src.events, changeOf(6, "u-sick"))
	mustPass(t, h.ar)
	if name, _ := lastRecord(h); name != "sick" {
		t.Fatalf("named again: %q", name)
	}
	h.src.accountErr["u-sick"] = status
	h.src.events = append(h.src.events, changeOf(7, "u-sick"))
	waitsAt(t, h, 6)
}

func TestAMissingRightHoldsOneEventUpAndNotEveryOne(t *testing.T) {
	h := newAdminHarness(t)
	h.src.lookupErr = &StatusError{Code: 403}
	for i := 1; i <= 20; i++ {
		id := fmt.Sprintf("u-%d", i)
		h.src.accounts[id] = id
		h.src.events = append(h.src.events, adminEvent(i, time.Duration(i)*time.Minute, "CREATE", "GROUP_MEMBERSHIP", "users/"+id+"/groups/g-team"))
	}
	// The administrator first, then the account, the group and the next account: three accounts without an answer are enough.
	waitsAt(t, h, 0)
	for i, wait := range []time.Duration{10 * time.Minute, time.Minute, time.Minute} {
		h.clock.advance(wait)
		waitsAt(t, h, i/2)
	}
	h.clock.advance(time.Minute)
	h.src.lookups = 0
	mustPass(t, h.ar)
	if len(h.sink.written) != 20 {
		t.Fatalf("%d written", len(h.sink.written))
	}
	// The administrator, the group and the accounts that are left: what was given up is not asked again in the same pass.
	if h.src.lookups != 21 {
		t.Fatalf("%d questions", h.src.lookups)
	}
	// However long the right is missing: once an hour one of them is waited for.
	h.clock.advance(5 * time.Hour)
	h.src.events = append(h.src.events, changeOf(21, "u-alice"), changeOf(22, "u-1"))
	waitsAt(t, h, 20)
	h.clock.advance(10 * time.Minute)
	mustPass(t, h.ar)
	if _, unknown := lastRecord(h); !unknown {
		t.Fatal("the name is not known")
	}
	// The right is back: names again, and a single failure waits again.
	h.src.lookupErr = nil
	h.src.events = append(h.src.events, changeOf(23, "u-1"))
	mustPass(t, h.ar)
	if name, _ := lastRecord(h); name != "u-1" {
		t.Fatalf("%q", name)
	}
	h.src.accountErr = map[string]error{"u-2": errors.New("timeout")}
	h.src.events = append(h.src.events, changeOf(24, "u-2"))
	waitsAt(t, h, 23)
}

func TestWhatIsRememberedHasALimit(t *testing.T) {
	var l lookups
	q := func(i int) lookup { return lookup{lookupAccount, fmt.Sprint(i)} }
	for i := range maxRemembered + 10 {
		l.giveUp(q(i), false, epoch.Add(time.Duration(i)*time.Millisecond))
	}
	now := epoch.Add(time.Minute)
	if len(l.remembered) != maxRemembered || l.expected(q(9), now) || !l.expected(q(10), now) || !l.expected(q(maxRemembered+9), now) {
		t.Fatalf("%d remembered: the ones with the oldest failure make room", len(l.remembered))
	}
}

func TestSlowLookupsAreSignsOfLife(t *testing.T) {
	h := newAdminHarness(t, func(s *Settings) { s.BatchSize, s.PageSize = 500, 500 })
	for i := 1; i <= 100; i++ {
		id := fmt.Sprintf("u-%d", i)
		h.src.accounts[id] = id
		h.src.events = append(h.src.events, adminEvent(i, time.Duration(i)*time.Second, "CREATE", "USER", "users/"+id))
	}
	h.src.onAsk = func(context.Context) error { h.clock.advance(30 * time.Second); return nil }
	start := h.clock.now()
	last, longest := start, time.Duration(0)
	h.ar.Beat = func() {
		now := h.clock.now()
		longest, last = max(longest, now.Sub(last)), now
	}
	mustPass(t, h.ar)
	if took := h.clock.now().Sub(start); took < 2*stuckAfter || len(h.sink.batches) != 1 {
		t.Fatalf("the test needs one long batch: %s, %d batches", took, len(h.sink.batches))
	}
	if longest > time.Minute {
		t.Fatalf("%s without a sign of life", longest)
	}
}

func TestOneLookupHasALimitAndAReaderThatHangsGivesNoSignOfLife(t *testing.T) {
	h := newAdminHarness(t, func(s *Settings) { s.LookupLimit = 20 * time.Millisecond })
	h.src.events = []AdminEvent{changeOf(1, "u-alice")}
	pass := func() chan error {
		done := make(chan error, 1)
		go func() { _, err := h.ar.Pass(context.Background()); done <- err }()
		return done
	}
	h.src.onAsk = func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }
	select {
	case err := <-pass():
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("a look-up that ran out of time failed: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the look-up has no limit")
	}

	asked, release := make(chan struct{}), make(chan struct{})
	h.src.onAsk = func(context.Context) error { close(asked); <-release; return errors.New("released") }
	beats := make(chan struct{}, 100)
	h.ar.Beat = func() { beats <- struct{}{} }
	done := pass()
	<-asked
	before := len(beats)
	time.Sleep(200 * time.Millisecond)
	if len(beats) != before {
		t.Fatal("a sign of life from a reader that hangs: the health check would never restart it")
	}
	close(release)
	<-done
	if lookupLimit*5 > stuckAfter {
		t.Fatal("the limit of one look-up must be far below the time after which the reader counts as stuck")
	}
}

func TestTheIDsOfAllPositionsFitIntoOneObject(t *testing.T) {
	for _, realms := range []int{1, 2, 20} {
		total := 0
		for _, n := range []int{userIDsInPosition / realms, adminIDsInPosition / realms} {
			p := Position{Version: positionVersion, Time: at(0), From: at(0)}
			for i := range n {
				p.IDs = append(p.IDs, Seen{ID: fmt.Sprintf("00000000-0000-4000-8000-%012d", i), Time: at(0)})
			}
			raw, err := json.Marshal(p)
			if err != nil {
				t.Fatal(err)
			}
			total += realms * (len(raw) + 253)
		}
		if total >= 1<<20 {
			t.Fatalf("%d realms: %d bytes", realms, total)
		}
	}
}

func TestATakeoverNamesThePersonOrSaysThatTheNameIsNotKnown(t *testing.T) {
	for _, known := range []bool{true, false} {
		h := newHarness(t)
		h.src.accounts["u-alice"] = Account{Name: "alice"}
		h.src.add(UserEvent{
			ID: "00000000-0000-4000-8000-000000000061", Time: at(time.Hour), Type: "IMPERSONATE", UserID: "u-alice", SessionID: "s",
			Details: map[string]string{"impersonator_id": "u-bob", "impersonator": "bob", "impersonator_realm": "master"},
		})
		sink, got := realSink()
		r := NewRealmReader("example", h.src, sink, h.store, h.r.Set, h.logs.logger(), nil)
		r.Now = h.clock.now
		if !known {
			h.src.accountErr["u-alice"] = &StatusError{Code: 403}
			if _, err := r.Pass(context.Background()); err == nil || len(got.recs) != 0 {
				t.Fatalf("it waits first: %v, %d records", err, len(got.recs))
			}
			h.clock.advance(10 * time.Minute)
		}
		mustPass(t, r)
		if len(got.recs) != 1 {
			t.Fatalf("%d records", len(got.recs))
		}
		has := map[string]string{}
		got.recs[0].WalkAttributes(func(kv attribute.KeyValue) bool { has[string(kv.Key)] = kv.Value.Emit(); return true })
		name, named := has["krateo.audit.affected_user.name"]
		marked := slices.Contains(strings.Split(has["krateo.audit.incomplete"], ","), "affected_user_name")
		if has["krateo.audit.affected_user.uid"] != "u-alice" || has["user.name"] != "bob" || named != known || marked == known || (known && name != "alice") {
			t.Fatalf("name known %v: %v", known, has)
		}
	}
}
