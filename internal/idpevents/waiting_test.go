package idpevents

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

// runUntil runs a reader as the program does, with its own pauses, until done or for at most limit. It returns how long that took on
// the clock of the bubble it is called in (testing/synctest): hours of it pass at once.
func runUntil(t *testing.T, r *RealmReader, limit time.Duration, done func() bool) time.Duration {
	t.Helper()
	start, base := time.Now(), r.Now()
	r.Now = func() time.Time { return base.Add(time.Since(start)) }
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan struct{})
	go func() { defer close(ended); r.Run(ctx, nil) }()
	for !done() && time.Since(start) < limit {
		time.Sleep(time.Second)
	}
	took := time.Since(start)
	cancel()
	<-ended
	if !done() {
		t.Fatalf("not done after %s", took)
	}
	return took
}

// failing adds n changes of different accounts whose look-ups fail. The administrator who made them can be looked up.
func (h *adminHarness) failing(n int) {
	if h.src.accountErr == nil {
		h.src.accountErr = map[string]error{}
	}
	for i := range n {
		id := fmt.Sprintf("u-sick%04d", i)
		h.src.accounts[id], h.src.accountErr[id] = id, &StatusError{Code: 500}
		h.src.events = append(h.src.events, changeOf(i+1, id))
	}
}

func (h *adminHarness) written(n int) func() bool {
	return func() bool { return len(h.sink.ids("example")) >= n }
}

// bigPages makes a pass over many events cheap.
func bigPages(s *Settings) { s.PageSize, s.BatchSize = 500, 500 }

// The worst case the documentation states: a thousand different accounts that all fail, while everything else works.
func TestAThousandFailingAccountsHoldTheReaderUpForALimitedTime(t *testing.T) {
	const n = 1000
	for _, c := range []struct {
		name     string
		hang     bool
		min, max time.Duration
	}{
		{"each try fails at once", false, 16*time.Hour + 48*time.Minute, 16*time.Hour + 50*time.Minute},
		{"each try takes its whole minute", true, 33 * time.Hour, 34*time.Hour + 10*time.Minute},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := newAdminHarness(t, bigPages)
				h.failing(n)
				if c.hang {
					h.src.hang = h.src.accountErr
				}
				took := runUntil(t, h.ar, 300*time.Hour, h.written(n))
				t.Logf("%d failing accounts: %s", n, took)
				if took < c.min || took > c.max {
					t.Fatalf("%s, want %s to %s", took, c.min, c.max)
				}
				if got := testutil.ToFloat64(h.m.lookupsGivenUp.WithLabelValues("example")); got != n {
					t.Fatalf("given up in %v records", got)
				}
			})
		})
	}
}

func TestFiftyFailingAccountsWithAWorkingAdministrator(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newAdminHarness(t, bigPages)
		h.failing(50)
		// Ten minutes for the first, a minute for each of the others.
		if took := runUntil(t, h.ar, 48*time.Hour, h.written(50)); took > time.Hour {
			t.Fatalf("%s", took)
		}
		for _, ev := range h.sink.written {
			if ev.UserName != "admin-bob" || ev.AffectedUser != "" || ev.AffectedUserUID == "" || !ev.IdentityProvider.AffectedUserNameUnknown {
				t.Fatalf("the administrator has a name, the account is marked: %+v", ev)
			}
		}
	})
}

func TestFailingAndWorkingSignInsInTurn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const pairs = 50
		h := newHarness(t, bigPages)
		for i := range pairs {
			sick, well := fmt.Sprintf("sick%d", i), fmt.Sprintf("well%d", i)
			h.src.accounts[sick], h.src.accounts[well] = Account{Name: sick}, Account{Name: well}
			h.src.accountErr[sick] = &StatusError{Code: 500}
			a, b := ev(2*i, time.Duration(2*i)*time.Minute), ev(2*i+1, time.Duration(2*i+1)*time.Minute)
			a.UserID, b.UserID = sick, well
			h.src.add(a, b)
		}
		took := runUntil(t, h.r, 48*time.Hour, func() bool { return len(h.sink.ids("example")) == 2*pairs })
		if took > time.Hour {
			t.Fatalf("%s", took)
		}
		for _, ev := range h.sink.written {
			if want := strings.HasPrefix(ev.UserID, "well"); (ev.UserName != "") != want {
				t.Fatalf("%s has the name %q", ev.UserID, ev.UserName)
			}
		}
	})
}

func TestAProviderThatFailsOneReadInEveryTenMinutes(t *testing.T) {
	for n, limit := range map[int]time.Duration{1: 12 * time.Minute, 50: 70 * time.Minute} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := newAdminHarness(t, bigPages)
				h.failing(n)
				start, failed := time.Now(), time.Duration(0)
				h.src.onRead = func() error {
					if slot := time.Since(start) / (10 * time.Minute); slot > failed {
						failed = slot
						return errors.New("connection reset")
					}
					return nil
				}
				if took := runUntil(t, h.ar, 48*time.Hour, h.written(n)); took > limit {
					t.Fatalf("%s: the waiting starts over", took)
				}
				if failed == 0 {
					t.Fatal("control: no read failed")
				}
			})
		})
	}
}

// The provider fades out and comes back slowly: look-ups fail before the events cannot be read any more, and for a while after they can.
func TestNothingIsGivenUpBecauseTheProviderWasAway(t *testing.T) {
	const people = 20
	for _, c := range []struct {
		name   string
		before int           // accounts that fail all the time, so that the reader has given one up just before
		gone   time.Duration // the events cannot be read from here on
	}{
		{"the first look-up that fails", 0, 599 * time.Second},
		{"soon after a give-up", 1, 659 * time.Second},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := newAdminHarness(t, bigPages)
				h.failing(c.before)
				for i := range people {
					id := fmt.Sprintf("u-%d", i)
					h.src.accounts[id] = id
					h.src.events = append(h.src.events, changeOf(100+i, id))
				}
				start := time.Now()
				var back time.Time
				h.src.onRead = func() error {
					since := time.Since(start)
					if since >= c.gone && since < c.gone+30*time.Minute {
						return errors.New("connection refused")
					}
					if since >= c.gone && back.IsZero() {
						back = time.Now()
					}
					return nil
				}
				h.src.onAsk = func(context.Context) error {
					fading := testutil.ToFloat64(h.m.lookupsGivenUp.WithLabelValues("example")) >= float64(c.before)
					if fading && (back.IsZero() || time.Since(back) < 20*time.Second) {
						return &StatusError{Code: 503}
					}
					return nil
				}
				took := runUntil(t, h.ar, 48*time.Hour, h.written(c.before+people))
				if took < c.gone+30*time.Minute || took > c.gone+40*time.Minute {
					t.Fatalf("%s", took)
				}
				for _, ev := range h.sink.written[c.before:] {
					if ev.AffectedUser != ev.AffectedUserUID || ev.UserName != "admin-bob" {
						t.Fatalf("a name is missing: %+v", ev)
					}
				}
			})
		})
	}
}

// Each sign-in asks one question only, so nothing else of the kind is answered while one waits.
func TestABrokenAccountLeavesTheNextSignInAFewTries(t *testing.T) {
	h := newHarness(t)
	signIn := func(n int, id string, err error) {
		e := ev(n, time.Duration(n)*time.Minute)
		e.UserID = id
		h.src.accounts[id], h.src.accountErr[id] = Account{Name: id}, err
		h.src.add(e)
	}
	waits := func(want int) {
		t.Helper()
		if _, err := h.r.Pass(context.Background()); err == nil || len(h.sink.written) != want {
			t.Fatalf("want it to wait after %d records: %v, %d written", want, err, len(h.sink.written))
		}
	}
	broken := &StatusError{Code: 500}
	signIn(1, "sick1", broken)
	signIn(2, "well1", broken)
	waits(0)
	h.clock.advance(10 * time.Minute)
	waits(1)
	h.clock.advance(30 * time.Second)
	waits(1)
	delete(h.src.accountErr, "well1")
	mustPass(t, h.r)
	if got := h.sink.written[1].UserName; got != "well1" {
		t.Fatalf("the name of an account that failed for half a minute: %q", got)
	}

	// Three different ones in a row, with no answer in between: the kind is silent, for an hour.
	for i := 3; i <= 5; i++ {
		signIn(i, fmt.Sprintf("sick%d", i), broken)
		waits(i - 1)
		h.clock.advance(time.Minute)
		mustPass(t, h.r)
	}
	signIn(6, "sick6", broken)
	mustPass(t, h.r)
	h.clock.advance(61 * time.Minute)
	signIn(7, "well2", broken)
	waits(6)
	delete(h.src.accountErr, "well2")
	mustPass(t, h.r)
	if got := h.sink.written[6].UserName; got != "well2" {
		t.Fatalf("an hour later: %q", got)
	}
}

// Giving up asks the provider once more whether it answers at all: that counts as a question of the pass too.
func TestTheQuestionsOfGivingUpCountForTheLimitOfAPass(t *testing.T) {
	h := newAdminHarness(t, bigPages)
	h.feed.MaxLookups = 10
	h.failing(30)
	for id := range h.src.accountErr {
		h.ar.look.giveUp(lookup{lookupAccount, id}, false, h.clock.now())
	}
	if mustPass(t, h.ar) {
		t.Fatal("the pass did not stop")
	}
	if asked := h.src.lookups + h.src.reads; asked > 13 || len(h.sink.written) == 0 { // the page, and the last event's second question
		t.Fatalf("%d questions, %d written", asked, len(h.sink.written))
	}
}

func TestTheTimeOfAnOutageDoesNotCount(t *testing.T) {
	h := newAdminHarness(t)
	h.failing(1)
	waitsAt(t, h, 0)
	h.clock.advance(2 * time.Minute)
	h.src.readErr = errors.New("connection refused")
	waitsAt(t, h, 0)
	h.clock.advance(30 * time.Minute)
	h.src.readErr = nil
	waitsAt(t, h, 0)
	h.clock.advance(7 * time.Minute)
	waitsAt(t, h, 0) // nine minutes of ten
	h.clock.advance(time.Minute)
	mustPass(t, h.ar)
}

// Every outage gives a look-up a few more tries, but not without an end.
func TestAProviderThatComesAndGoesDoesNotStopTheReader(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newAdminHarness(t, bigPages)
		h.failing(1)
		start := time.Now()
		h.src.onRead = func() error {
			if time.Since(start)/(20*time.Second)%2 == 1 {
				return errors.New("connection reset")
			}
			return nil
		}
		if took := runUntil(t, h.ar, 48*time.Hour, h.written(1)); took > 40*time.Minute {
			t.Fatalf("%s", took)
		}
	})
}
