package idpevents

import (
	"context"
	"fmt"
	"sort"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
)

// ackSink is a Sink on the real Acks: a flush marks what was staged, as the acknowledging exporter does.
type ackSink struct {
	acks    *auditing.Acks
	staged  []string
	emitted int
	peak    int
}

func (s *ackSink) Emit(_ context.Context, ev audit.Event) error {
	s.staged = append(s.staged, auditing.AckKeyIDPEvent(ev.IdentityProvider.Realm, ev.SourceEvent.ID))
	s.emitted++
	return nil
}

func (s *ackSink) Flush(context.Context) error {
	for _, k := range s.staged {
		s.acks.Mark(k)
	}
	s.staged = nil
	s.peak = max(s.peak, s.acks.Len())
	return nil
}

func (s *ackSink) Accepted(realm, id string) bool {
	return s.acks.Confirmed(auditing.AckKeyIDPEvent(realm, id))
}
func (s *ackSink) Waiting(realm, id string) bool {
	return s.acks.Waiting(auditing.AckKeyIDPEvent(realm, id))
}
func (s *ackSink) Forget(realm, id string) { s.acks.Forget(auditing.AckKeyIDPEvent(realm, id)) }

// sortedSource is a provider with a big sorted store, read by binary search.
type sortedSource struct{ events []UserEvent }

func (s *sortedSource) UserEvents(_ context.Context, from int64, max int) ([]UserEvent, error) {
	i := sort.Search(len(s.events), func(i int) bool { return s.events[i].Time >= from })
	j := min(i+max, len(s.events))
	return append([]UserEvent(nil), s.events[i:j]...), nil
}

func (s *sortedSource) Account(context.Context, string) (Account, error) {
	return Account{Name: "alice"}, nil
}

// A backlog of hundreds of thousands of stored events must not pile up in the acknowledgements: after each stored
// position the acknowledgements of its batch are forgotten, so what is held stays about one batch, not the backlog.
func TestABigBacklogDoesNotPileUpAcknowledgements(t *testing.T) {
	const n = 200000
	src := &sortedSource{}
	for i := 0; i < n; i++ {
		src.events = append(src.events, UserEvent{ID: fmt.Sprintf("b%06d", i), Time: at(time.Duration(i) * 100 * time.Millisecond), Type: "LOGIN", ClientID: "example-portal", UserID: "u1"})
	}
	sink := &ackSink{acks: auditing.NewAcks()}
	set := DefaultSettings()
	set.PageSize, set.BatchSize = 500, 500
	r := NewRealmReader("example", src, sink, &MemStore{}, set, nil, nil)
	r.Now = func() time.Time { return epoch.Add(30 * 24 * time.Hour) }
	done, err := r.Pass(context.Background())
	if err != nil || !done {
		t.Fatalf("done=%v err=%v", done, err)
	}
	if sink.emitted != n {
		t.Fatalf("%d records written, want %d", sink.emitted, n)
	}
	if left := sink.acks.Len(); left != 0 {
		t.Fatalf("%d acknowledgements left after the pass", left)
	}
	if sink.peak > set.BatchSize {
		t.Fatalf("the acknowledgements peaked at %d, more than one batch (%d)", sink.peak, set.BatchSize)
	}
}
