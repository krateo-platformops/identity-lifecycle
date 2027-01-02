package idpevents

import (
	"context"
	"time"
)

// An entry is one stored event of either kind, as the reading loop sees it: what it needs to order events, to tell one
// from its copy and to name it in a log line. Exactly one of user and admin is set.
type entry struct {
	id    string
	time  int64
	label string // fit for a metric label and a log line
	user  *UserEvent
	admin *AdminEvent
}

// A feed is one kind of a realm's stored events. The reading loop (RealmReader) is the same for both kinds; each has a
// position of its own, so that one can be switched on later than the other and neither holds the other up.
type feed interface {
	// positionKey is the key of this feed's position, for the realm.
	positionKey(realm string) string
	// read returns the events from a time on, oldest first, at most max.
	read(ctx context.Context, from int64, max int) ([]entry, error)
	// begin returns the mapping of one pass, which asks through l: the answers are remembered for that pass only.
	begin(l *lookups) passMapper
}

// A passMapper turns the events of one pass into records.
type passMapper interface {
	// mapEntry maps one event. The error is a look-up that failed; what was given up (see lookups) is no error but not known.
	mapEntry(ctx context.Context, realm string, e entry) (Mapped, error)
	// exhausted is true when the pass has asked the provider for as much as one pass may: the rest is for the next one.
	exhausted() bool
}

// A watcher is a feed that looks at the provider's store beside reading it.
type watcher interface {
	// storedAgain is called once in each pass that had a position, as soon as the events up to that position have been read:
	// with the position and the ids that were found.
	storedAgain(realm string, pos Position, found map[string]bool, now time.Time)
	// afterPass is called after every pass that did not fail.
	afterPass(ctx context.Context, realm string, now time.Time)
}

// userFeed are the user events: what people do themselves.
type userFeed struct {
	src      Source
	programs *Programs
}

func (f userFeed) positionKey(realm string) string { return realm }

func (f userFeed) read(ctx context.Context, from int64, max int) ([]entry, error) {
	page, err := f.src.UserEvents(ctx, from, max)
	if err != nil {
		return nil, err
	}
	out := make([]entry, len(page))
	for i := range page {
		e := &page[i]
		out[i] = entry{id: e.ID, time: e.Time, label: TypeLabel(e.Type), user: e}
	}
	return out, nil
}

func (f userFeed) begin(l *lookups) passMapper {
	return userPass{&Mapper{Src: f.src, Programs: f.programs, look: l}}
}

type userPass struct{ m *Mapper }

func (p userPass) mapEntry(ctx context.Context, realm string, e entry) (Mapped, error) {
	return p.m.Map(ctx, realm, *e.user)
}

func (p userPass) exhausted() bool { return false }
