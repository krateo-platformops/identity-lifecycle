package idpevents

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/krateo-platformops/audit"
)

// AdminEvent is one stored admin event of the provider: a change made through its admin API, by a person in the
// provider's console or by a program. Only what says who, when, what kind and about what is decoded. The content of the
// change (Keycloak's representation) and the event's details are NOT decoded: they hold names, addresses and settings,
// and a realm may store them, but they are never read here.
type AdminEvent struct {
	ID   string `json:"id"`
	Time int64  `json:"time"`
	// RealmID is the provider's internal id of the realm the event belongs to.
	RealmID string `json:"realmId"`
	// OperationType is CREATE, UPDATE, DELETE or ACTION.
	OperationType string `json:"operationType"`
	// ResourceType is the kind of thing that was changed, such as GROUP_MEMBERSHIP.
	ResourceType string `json:"resourceType"`
	// ResourcePath is the thing that was changed, such as users/<id>/groups/<id>. It is empty when the realm's general
	// settings were changed.
	ResourcePath string `json:"resourcePath"`
	// Error is the provider's code for why the change failed. Keycloak stores changes that succeeded only.
	Error       string `json:"error"`
	AuthDetails struct {
		// RealmID is the internal id of the actor's realm.
		RealmID string `json:"realmId"`
		// ClientID is the internal id of the client the actor used.
		ClientID string `json:"clientId"`
		// UserID is the id of the actor's account.
		UserID    string `json:"userId"`
		IPAddress string `json:"ipAddress"`
	} `json:"authDetails"`
}

// Storing is what a realm stores at the moment.
type Storing struct {
	UserEvents  bool `json:"eventsEnabled"`
	AdminEvents bool `json:"adminEventsEnabled"`
	// Types are the types of user events that are stored.
	Types []string `json:"enabledEventTypes"`
}

// An AdminSource is the provider's store of admin events, and what their mapping looks up.
type AdminSource interface {
	// AdminEvents is UserEvents for admin events.
	AdminEvents(ctx context.Context, from int64, max int) ([]AdminEvent, error)
	// Account looks an account up by id; ErrNotFound means it is gone.
	Account(ctx context.Context, id string) (Account, error)
	// UserGroups returns the full paths of all groups an account is in; ErrNotFound means the account is gone.
	UserGroups(ctx context.Context, id string) ([]string, error)
	// GroupPath returns a group's full path; ErrNotFound means it is gone.
	GroupPath(ctx context.Context, id string) (string, error)
	// Storing says what the realm stores.
	Storing(ctx context.Context) (Storing, error)
}

// An AccountSource looks accounts up.
type AccountSource interface {
	Account(ctx context.Context, id string) (Account, error)
}

// adminPositionSuffix makes the key of the admin events' position from the realm's name.
const adminPositionSuffix = ".admin-events"

// AdminPositionKey is the key of the position of a realm's admin events.
func AdminPositionKey(realm string) string { return realm + adminPositionSuffix }

// AdminFeed are a realm's admin events.
type AdminFeed struct {
	Src      AdminSource
	Programs *Programs
	// AdministrationRealm is the name of the realm whose administrators can act in every other realm (Keycloak: master).
	AdministrationRealm string
	// Administrators looks up an account of the administration realm. Nil when the reader has no client there: an
	// administrator of that realm is then recorded by id, without a name.
	Administrators AccountSource
	// MaxLookups is how many questions one pass may ask the provider about people and groups. What is left is read by
	// the next pass: an import of thousands of people does not become a burst of questions. Zero: no limit.
	MaxLookups int
	// KeptFor is how long the realm is known to keep its admin events: an event dealt with that is younger than this and
	// is no longer there was removed by somebody.
	KeptFor time.Duration
	Log     *slog.Logger
	Metrics *AdminMetrics

	mu          sync.Mutex
	storing     map[string]bool // the last answer, by kind
	offLogged   map[string]time.Time
	goneLogged  string
	checkLogged time.Time
	lacking     string // the optional types the realm does not store, as last logged
}

func (f *AdminFeed) logger() *slog.Logger {
	if f.Log == nil {
		return slog.New(slog.DiscardHandler)
	}
	return f.Log
}

func (f *AdminFeed) positionKey(realm string) string { return AdminPositionKey(realm) }

func adminLabel(e *AdminEvent) string { return TypeLabel(e.OperationType + "_" + e.ResourceType) }

func (f *AdminFeed) read(ctx context.Context, from int64, max int) ([]entry, error) {
	page, err := f.Src.AdminEvents(ctx, from, max)
	if err != nil {
		return nil, err
	}
	out := make([]entry, len(page))
	for i := range page {
		e := &page[i]
		out[i] = entry{id: e.ID, time: e.Time, label: adminLabel(e), admin: e}
	}
	return out, nil
}

func (f *AdminFeed) begin(l *lookups) passMapper {
	return &adminPass{feed: f, look: l, accounts: map[string]account{}, administrators: map[string]account{}, groups: map[string]string{}}
}

// adminPass is the mapping of one pass over admin events.
type adminPass struct {
	feed           *AdminFeed
	look           *lookups
	accounts       map[string]account
	administrators map[string]account
	groups         map[string]string // "" for a group that is gone
}

func (p *adminPass) exhausted() bool {
	return p.feed.MaxLookups > 0 && p.look != nil && p.look.asked >= p.feed.MaxLookups
}

// account looks an account of the event's realm up, once per pass.
func (p *adminPass) account(ctx context.Context, id string) (account, error) {
	return p.named(ctx, p.accounts, lookup{lookupAccount, id}, p.feed.Src)
}

// named looks an account up at src and remembers the answer in known.
func (p *adminPass) named(ctx context.Context, known map[string]account, q lookup, src AccountSource) (account, error) {
	if a, ok := known[q.id]; ok {
		return a, nil
	}
	acc, err := lookUp(ctx, p.look, q, src.Account)
	switch {
	case errors.Is(err, errNotKnown):
		return account{}, nil
	case err != nil && !errors.Is(err, ErrNotFound):
		return account{}, err
	}
	a := account{found: err == nil && acc.Name != "", acc: acc}
	known[q.id] = a
	return a, nil
}

// administrator looks an account of the administration realm up, once per pass.
func (p *adminPass) administrator(ctx context.Context, id string) (account, error) {
	if p.feed.Administrators == nil {
		return account{}, nil
	}
	return p.named(ctx, p.administrators, lookup{lookupAdministrator, id}, p.feed.Administrators)
}

// group looks a group's path up, once per pass; "" means it is gone or not known.
func (p *adminPass) group(ctx context.Context, id string) (string, error) {
	if g, ok := p.groups[id]; ok {
		return g, nil
	}
	g, err := lookUp(ctx, p.look, lookup{lookupGroup, id}, p.feed.Src.GroupPath)
	switch {
	case errors.Is(err, errNotKnown):
		return "", nil
	case err != nil && !errors.Is(err, ErrNotFound):
		return "", err
	}
	p.groups[id] = g
	return g, nil
}

// resourceUserProfile is the one kind whose path begins with users/ and is about no person: the realm's profile settings.
const resourceUserProfile = "USER_PROFILE"

// about reads from an event's path whom and which group it is about. person is the account's id, group the group's id.
// created is true when the event is that an account came into being. It goes by the path and not by the kind alone: an
// account that is added by an import of many things at once is stored with the kind REALM.
func about(e *AdminEvent) (person, group string, created bool) {
	seg := strings.Split(strings.Trim(e.ResourcePath, "/"), "/")
	// Somebody cleared the failed sign-ins of one account.
	if len(seg) == 4 && seg[0] == "attack-detection" && seg[1] == "brute-force" {
		seg = seg[2:]
	}
	if len(seg) < 2 || seg[1] == "" {
		return "", "", false
	}
	switch seg[0] {
	case "users":
		if e.ResourceType == resourceUserProfile {
			return "", "", false
		}
		person = seg[1]
		if len(seg) == 4 && seg[2] == "groups" {
			group = seg[3]
		}
		created = len(seg) == 2 && e.OperationType == "CREATE"
	case "groups":
		// groups/<id>/children names the PARENT of the group that was made or moved: the path says so, and the record has
		// no group id, because the group it is about is not named.
		if len(seg) == 2 || seg[2] != "children" {
			group = seg[1]
		}
	case "default-groups":
		group = seg[1]
	}
	return person, group, created
}

var adminActions = map[string]string{
	"CREATE": audit.ActionIDPAdminCreate,
	"UPDATE": audit.ActionIDPAdminUpdate,
	"DELETE": audit.ActionIDPAdminDelete,
	"ACTION": audit.ActionIDPAdminAction,
}

// mapEntry maps one admin event. An error is a look-up that failed (not a person or a group that is gone): the event is
// neither written nor skipped, and the caller decides whether it waits.
func (p *adminPass) mapEntry(ctx context.Context, realm string, en entry) (Mapped, error) {
	e := en.admin
	action, ok := adminActions[e.OperationType]
	if !ok {
		return Mapped{Skip: SkipNotInTable}, nil
	}
	out := audit.Event{
		Time:        time.UnixMilli(e.Time).UTC(),
		Action:      action,
		Outcome:     audit.OutcomeSuccess,
		SourceEvent: audit.SourceEvent{ID: e.ID, Type: e.OperationType},
		IdentityProvider: audit.IdentityProvider{
			Realm: realm, ClientID: e.AuthDetails.ClientID,
			ResourceType: e.ResourceType, ResourcePath: e.ResourcePath,
		},
		ClientAddress: address(e.AuthDetails.IPAddress),
	}
	if e.Error != "" {
		out.Outcome = audit.OutcomeFailure
		out.IdentityProvider.ErrorCode = errCode(e.Error)
	}

	// Who did it. An actor of another realm can only be one of the administration realm: no other may act here.
	if id := e.AuthDetails.UserID; id != "" {
		out.UserID = id
		var who account
		var err error
		if e.AuthDetails.RealmID == "" || e.AuthDetails.RealmID == e.RealmID {
			who, err = p.account(ctx, id)
		} else {
			out.IdentityProvider.ActorRealm = p.feed.AdministrationRealm
			if realm == p.feed.AdministrationRealm {
				out.IdentityProvider.ActorRealm = e.AuthDetails.RealmID
			} else {
				who, err = p.administrator(ctx, id)
			}
		}
		if err != nil {
			return Mapped{}, err
		}
		if who.found {
			out.UserName = who.acc.Name
		}
		// Only a listed program is called one. For everybody else the class stays out, which the library marks: the
		// provider does not say whether an account is a person's.
		if p.feed.Programs.Is(e.AuthDetails.ClientID, id) {
			out.ActorClass = audit.ClassService
		}
	}

	person, group, created := about(e)
	if person != "" {
		out.AffectedUserUID = person
		acc, err := p.account(ctx, person)
		if err != nil {
			return Mapped{}, err
		}
		if acc.found {
			out.AffectedUser = acc.acc.Name
		} else {
			out.IdentityProvider.AffectedUserNameUnknown = true
		}
		if created && out.Outcome == audit.OutcomeSuccess {
			// The provider writes no event for the groups an account is created with. They are asked for now, and the record
			// says that this is what was there at the time of reading.
			if acc.found {
				groups, err := lookUp(ctx, p.look, lookup{lookupGroups, person}, p.feed.Src.UserGroups)
				switch {
				case errors.Is(err, ErrNotFound), errors.Is(err, errNotKnown):
					out.IdentityProvider.GroupsAtReadingUnknown = true
				case err != nil:
					return Mapped{}, err
				default:
					out.IdentityProvider.GroupsAtReading = append([]string{}, groups...)
				}
			} else {
				out.IdentityProvider.GroupsAtReadingUnknown = true
			}
		}
	}
	if group != "" {
		out.IdentityProvider.GroupID = group
		path, err := p.group(ctx, group)
		if err != nil {
			return Mapped{}, err
		}
		out.MembershipGroup = path
		out.IdentityProvider.MembershipGroupUnknown = path == ""
	}
	return Mapped{Event: out}, nil
}

// storedAgain compares what was dealt with before with what the provider still has. Every event in the position's window
// was read from the provider once; one that is missing and is younger than KeptFor was not removed by age.
func (f *AdminFeed) storedAgain(realm string, pos Position, found map[string]bool, now time.Time) {
	missing, newest := 0, ""
	for _, s := range pos.IDs {
		if now.Sub(time.UnixMilli(s.Time)) >= f.KeptFor || found[s.ID] {
			continue
		}
		missing++
		newest = s.ID // the ids are kept in the order of time
	}
	f.Metrics.setMissing(realm, missing)
	if missing == 0 {
		return
	}
	f.mu.Lock()
	say := f.goneLogged != newest
	f.goneLogged = newest
	f.mu.Unlock()
	if say {
		f.Metrics.removed(realm)
		f.logger().Warn("Admin events this reader has dealt with are no longer stored, and they are not old enough to have been removed by age: somebody cleared them",
			"realm", realm, "missing", missing, "newest_id", newest, "kept_for", f.KeptFor.String())
	}
}

// storingLogEvery is how often the log repeats that a realm stores no events.
const storingLogEvery = time.Hour

// afterPass asks the provider whether the realm still stores its events: with storing switched off the admin API answers
// with the old events and no error, so the reader would look well while nothing new arrives.
func (f *AdminFeed) afterPass(ctx context.Context, realm string, now time.Time) {
	f.Programs.Hint(now)
	st, err := f.Src.Storing(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		f.Metrics.storingUnknown(realm)
		f.mu.Lock()
		say := f.checkLogged.IsZero() || now.Sub(f.checkLogged) >= storingLogEvery
		if say {
			f.checkLogged = now
		}
		f.mu.Unlock()
		if say {
			f.logger().Warn("Whether the realm stores its events could not be read", "realm", realm, "error", err.Error())
		}
		return
	}
	f.sayLacking(realm, st)
	for _, k := range []struct {
		kind string
		on   bool
	}{{"admin", st.AdminEvents}, {"user", st.UserEvents}} {
		f.Metrics.setStoring(realm, k.kind, k.on)
		f.mu.Lock()
		if f.storing == nil {
			f.storing, f.offLogged = map[string]bool{}, map[string]time.Time{}
		}
		was, known := f.storing[k.kind]
		f.storing[k.kind] = k.on
		last := f.offLogged[k.kind]
		say := !k.on && (!known || was || now.Sub(last) >= storingLogEvery)
		if say {
			f.offLogged[k.kind] = now
		}
		f.mu.Unlock()
		switch {
		case say:
			f.logger().Warn("The realm does not store these events at the moment: what happens now will not be in the audit trail", "realm", realm, "events", k.kind)
		case k.on && known && !was:
			f.logger().Warn("The realm stores these events again: what happened in between is not in the audit trail", "realm", realm, "events", k.kind)
		}
	}
}

// sayLacking says once which types the reader could record and the realm does not store. The reader works without them, so
// it is no error; what they would say is missing from the audit trail.
func (f *AdminFeed) sayLacking(realm string, st Storing) {
	var lacking []string
	if st.UserEvents {
		for _, t := range OptionalTypes() {
			if !slices.Contains(st.Types, t) {
				lacking = append(lacking, t)
			}
		}
	}
	now := strings.Join(lacking, " ")
	f.mu.Lock()
	say := now != "" && now != f.lacking
	f.lacking = now
	f.mu.Unlock()
	if say {
		f.logger().Warn("The realm does not store every type this reader can record: what these would say is not in the audit trail", "realm", realm, "types", now)
	}
}
