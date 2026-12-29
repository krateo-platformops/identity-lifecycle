package userlifecycle

import (
	"testing"
	"time"
)

// The times of a deletion are those of the answers: the audit trail's and the identity provider's, however long each took.
func TestAccountDeletionTimesAreThoseOfTheAnswers(t *testing.T) {
	f := newDelFx(t, delPeriod)
	f.ended(t)
	f.clk.Advance(delPeriod + 2*time.Hour)
	var accepted, answered time.Time
	f.sink.during = func() { f.clk.Advance(20 * time.Second); accepted = f.clk.Now() }
	f.gw.during = func() { f.clk.Advance(30 * time.Second); answered = f.clk.Now() }
	f.passes(t, 3)
	d := f.del(t)
	if accepted.IsZero() || answered.IsZero() || d == nil || d.IntentRecordedAt == nil || d.DeletedAt == nil {
		t.Fatalf("accepted %s, answered %s, status %+v", accepted, answered, d)
	}
	if !d.IntentRecordedAt.Time.Equal(accepted) {
		t.Errorf("intentRecordedAt %s, want the time the trail accepted the record, %s", d.IntentRecordedAt.UTC(), accepted)
	}
	if !d.DeletedAt.Time.Equal(answered) {
		t.Errorf("deletedAt %s, want the time the provider answered, %s", d.DeletedAt.UTC(), answered)
	}
}
