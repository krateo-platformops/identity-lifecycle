package idpevents

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
)

// epoch is a fixed time well in the past of every test run: no record of these tests is "in the future".
var epoch = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

// at is the epoch plus d, in milliseconds.
func at(d time.Duration) int64 { return epoch.Add(d).UnixMilli() }

// fakeClock is a clock a test moves by hand.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// fakeSource is a provider's event store in memory. Events with the same time come back in an order that flips on
// every call, as a database free to order ties may do.
type fakeSource struct {
	mu         sync.Mutex
	events     []UserEvent
	accounts   map[string]Account
	accountErr map[string]error
	failReads  int
	reads      []int64 // the `from` of every read
	flip       bool
}

func (s *fakeSource) add(es ...UserEvent) {
	s.mu.Lock()
	s.events = append(s.events, es...)
	s.mu.Unlock()
}

func (s *fakeSource) UserEvents(_ context.Context, from int64, max int) ([]UserEvent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reads = append(s.reads, from)
	if s.failReads > 0 {
		s.failReads--
		return nil, errors.New("the provider is away")
	}
	s.flip = !s.flip
	var out []UserEvent
	for _, e := range s.events {
		if e.Time >= from {
			out = append(out, e)
		}
	}
	flip := s.flip
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Time != out[j].Time {
			return out[i].Time < out[j].Time
		}
		if flip {
			return out[i].ID > out[j].ID
		}
		return out[i].ID < out[j].ID
	})
	if len(out) > max {
		out = out[:max]
	}
	return append([]UserEvent(nil), out...), nil
}

func (s *fakeSource) Account(_ context.Context, id string) (Account, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.accountErr[id]; err != nil {
		return Account{}, err
	}
	if a, ok := s.accounts[id]; ok {
		return a, nil
	}
	return Account{}, ErrNotFound
}

// fakeSink takes records, holds them until a flush, and then says they were accepted, unless the test makes the
// flush fail or lose them.
type fakeSink struct {
	mu          sync.Mutex
	written     []audit.Event // every Emit that was taken, in order
	staged      []audit.Event
	accepted    map[string]bool
	acceptCount map[string]int
	batches     [][]audit.Event // what each successful flush accepted
	emitErr     func(audit.Event) error
	flushErr    error
	dropOnFlush bool // the flush says nothing is wrong, but the records are lost
	flushes     int
	forgotten   int
}

func key(realm, id string) string { return realm + "/" + id }

func (s *fakeSink) Emit(_ context.Context, ev audit.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.emitErr != nil {
		if err := s.emitErr(ev); err != nil {
			var ee *audit.EmitError
			if !errors.As(err, &ee) {
				return err
			}
			s.take(ev)
			return err
		}
	}
	s.take(ev)
	return nil
}

func (s *fakeSink) take(ev audit.Event) {
	s.written = append(s.written, ev)
	s.staged = append(s.staged, ev)
}

func (s *fakeSink) Flush(context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.flushes++
	staged := s.staged
	s.staged = nil
	if s.flushErr != nil {
		return s.flushErr
	}
	if s.dropOnFlush {
		return nil
	}
	if s.accepted == nil {
		s.accepted, s.acceptCount = map[string]bool{}, map[string]int{}
	}
	for _, ev := range staged {
		k := key(ev.IdentityProvider.Realm, ev.SourceEvent.ID)
		s.accepted[k] = true
		s.acceptCount[k]++
	}
	if len(staged) > 0 {
		s.batches = append(s.batches, staged)
	}
	return nil
}

func (s *fakeSink) Accepted(realm, id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.accepted[key(realm, id)]
}

// Waiting is false: this sink has no queue, what a failed flush had is lost (outage_test.go has the sink with the real queue).
func (s *fakeSink) Waiting(string, string) bool { return false }

func (s *fakeSink) Forget(realm, id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.accepted, key(realm, id))
	s.forgotten++
}

// ids returns the source ids of the records the sink accepted, in the order accepted.
func (s *fakeSink) ids(realm string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, b := range s.batches {
		for _, ev := range b {
			if ev.IdentityProvider.Realm == realm {
				out = append(out, ev.SourceEvent.ID)
			}
		}
	}
	return out
}

// logBuf is a logger that writes JSON lines into a buffer a test can search.
type logBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *logBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *logBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

func (l *logBuf) logger() *slog.Logger {
	return slog.New(slog.NewJSONHandler(l, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

// ev is a LOGIN event of account u1, id n, at epoch+d.
func ev(n int, d time.Duration) UserEvent {
	return UserEvent{ID: fmt.Sprintf("e%05d", n), Time: at(d), Type: "LOGIN", ClientID: "example-portal", UserID: "u1", IPAddress: "192.0.2.1"}
}

// harness is a reader on fakes.
type harness struct {
	src   *fakeSource
	sink  *fakeSink
	store *MemStore
	clock *fakeClock
	logs  *logBuf
	r     *RealmReader
}

func newHarness(t *testing.T, mut ...func(*Settings)) *harness {
	t.Helper()
	h := &harness{
		src:   &fakeSource{accounts: map[string]Account{"u1": {Name: "alice"}}, accountErr: map[string]error{}},
		sink:  &fakeSink{},
		store: &MemStore{},
		clock: &fakeClock{t: epoch.Add(24 * time.Hour)},
		logs:  &logBuf{},
	}
	set := DefaultSettings()
	set.PageSize, set.BatchSize = 4, 7
	for _, m := range mut {
		m(&set)
	}
	h.r = h.reader("example", set)
	return h
}

// reader makes another reader on the same fakes (a restart, or a second realm).
func (h *harness) reader(realm string, set Settings) *RealmReader {
	r := NewRealmReader(realm, h.src, h.sink, h.store, set, h.logs.logger(), nil)
	r.Now = h.clock.now
	r.markCaughtUp()
	return r
}

func mustPass(t *testing.T, r *RealmReader) bool {
	t.Helper()
	done, err := r.Pass(context.Background())
	if err != nil {
		t.Fatalf("pass: %v", err)
	}
	return done
}

func distinct(ids []string) map[string]int {
	m := map[string]int{}
	for _, id := range ids {
		m[id]++
	}
	return m
}

// loadFixture reads the events of testdata/user-events.json.
func loadFixture(t *testing.T) []UserEvent {
	t.Helper()
	raw, err := os.ReadFile("testdata/user-events.json")
	if err != nil {
		t.Fatal(err)
	}
	var out []UserEvent
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// planted are the values that must never reach a record or a log line. Most occur in testdata/user-events.json; the rest in the sample cases and the table of accounts_test.go.
var planted = []string{
	"TYPED.Alice", "TYPED.Bob", "TYPED.Nobody", "PLANTED-CODE", "PLANTED-STATE", "PLANTED-TOKEN", "PLANTED-SESSION",
	"PLANTED-CREDENTIAL-ID", "PLANTED-OLD-VALUE", "PLANTED-NEW-VALUE", "PLANTED-DEPT", "https://app.example.com", "alice@example.com", "old@example.com", "x=y",
	"PLANTED-CONTENT", "PLANTED-DETAIL", "TYPED.OldAlice", "nobody@example.com", "example-session-1", "example-session-2",
}

// leaks returns the planted values found in text.
func leaks(text string) []string {
	var out []string
	for _, p := range planted {
		if strings.Contains(text, p) {
			out = append(out, p)
		}
	}
	return out
}
