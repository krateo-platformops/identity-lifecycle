package idpevents

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"go.opentelemetry.io/otel/attribute"
)

// testPrograms lists two programs: one of the realm itself, one of the administration realm.
func testPrograms() *Programs {
	return NewPrograms([]Program{
		{Name: "job", ClientID: "c-job", AccountID: "u-svc"},
		{Name: "configuration", ClientID: "c-kog", AccountID: "u-kog"},
	}, epoch, nil)
}

// adminEvent is a change made by admin-bob of the realm in the provider's console.
func adminEvent(n int, d time.Duration, op, kind, path string) AdminEvent {
	e := AdminEvent{ID: fmt.Sprintf("a%05d", n), Time: at(d), RealmID: "r-example", OperationType: op, ResourceType: kind, ResourcePath: path}
	e.AuthDetails.RealmID, e.AuthDetails.ClientID, e.AuthDetails.UserID, e.AuthDetails.IPAddress = "r-example", "c-console", "u-admin", "192.0.2.20"
	return e
}

// fakeAdminSource is a provider's store of admin events in memory, with people and groups, that counts what it is asked.
type fakeAdminSource struct {
	mu         sync.Mutex
	events     []AdminEvent
	accounts   map[string]string
	groups     map[string]string // id -> path
	members    map[string][]string
	storing    Storing
	storingErr error
	lookupErr  error
	groupsErr  map[string]error // by account
	accountErr map[string]error
	hang       map[string]error            // accounts whose look-up gives no answer before its time is over
	onAsk      func(context.Context) error // called for each question about people and groups
	onRead     func() error                // called for each question for the events
	pathErr    error
	readErr    error
	lookups    int
	reads      int
}

func newAdminSource() *fakeAdminSource {
	return &fakeAdminSource{
		accounts: map[string]string{"u-admin": "admin-bob", "u-alice": "alice", "u-svc": "service-account-job"},
		groups:   map[string]string{"g-team": "/departments/team"},
		members:  map[string][]string{"u-alice": {"/departments/team", "/all"}},
		storing:  Storing{UserEvents: true, AdminEvents: true, Types: []string{"IMPERSONATE", "LOGIN"}},
	}
}

func (s *fakeAdminSource) AdminEvents(_ context.Context, from int64, max int) ([]AdminEvent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reads++
	if s.readErr != nil {
		return nil, s.readErr
	}
	if s.onRead != nil {
		if err := s.onRead(); err != nil {
			return nil, err
		}
	}
	var out []AdminEvent
	for _, e := range s.events {
		if e.Time >= from {
			out = append(out, e)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Time < out[j].Time })
	if len(out) > max {
		out = out[:max]
	}
	return slices.Clone(out), nil
}

func (s *fakeAdminSource) ask(ctx context.Context) error {
	s.lookups++
	if s.onAsk != nil {
		if err := s.onAsk(ctx); err != nil {
			return err
		}
	}
	return s.lookupErr
}

func (s *fakeAdminSource) Account(ctx context.Context, id string) (Account, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ask(ctx); err != nil {
		return Account{}, err
	}
	if s.hang[id] != nil {
		<-ctx.Done()
		return Account{}, ctx.Err()
	}
	if err := s.accountErr[id]; err != nil {
		return Account{}, err
	}
	if n, ok := s.accounts[id]; ok {
		return Account{Name: n}, nil
	}
	return Account{}, ErrNotFound
}

func (s *fakeAdminSource) UserGroups(ctx context.Context, id string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ask(ctx); err != nil {
		return nil, err
	}
	if err := s.groupsErr[id]; err != nil {
		return nil, err
	}
	if _, ok := s.accounts[id]; !ok {
		return nil, ErrNotFound
	}
	return s.members[id], nil
}

func (s *fakeAdminSource) GroupPath(ctx context.Context, id string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ask(ctx); err != nil {
		return "", err
	}
	if s.pathErr != nil {
		return "", s.pathErr
	}
	if g, ok := s.groups[id]; ok {
		return g, nil
	}
	return "", ErrNotFound
}

func (s *fakeAdminSource) Storing(context.Context) (Storing, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.storing, s.storingErr
}

type adminHarness struct {
	*harness
	src  *fakeAdminSource
	feed *AdminFeed
	m    *AdminMetrics
	reg  *prometheus.Registry
	ar   *RealmReader
}

func newAdminHarness(t *testing.T, mut ...func(*Settings)) *adminHarness {
	t.Helper()
	h := &adminHarness{harness: newHarness(t, mut...), src: newAdminSource(), reg: prometheus.NewRegistry()}
	m, err := NewAdminMetrics(h.reg)
	if err != nil {
		t.Fatal(err)
	}
	h.m = m
	h.feed = &AdminFeed{Src: h.src, Programs: testPrograms(), AdministrationRealm: "master", KeptFor: 24 * time.Hour, Log: h.logs.logger(), Metrics: m}
	h.restart()
	return h
}

// restart makes a new reader on the same provider, collector and position.
func (h *adminHarness) restart() {
	h.ar = NewAdminReader("example", h.feed, h.sink, h.store, h.r.Set, h.logs.logger(), h.m.Metrics)
	h.ar.Now = h.clock.now
	h.ar.markCaughtUp()
}

func (h *adminHarness) mapOne(t *testing.T, e AdminEvent) audit.Event {
	t.Helper()
	m, err := h.feed.begin(nil).mapEntry(context.Background(), "example", entry{id: e.ID, time: e.Time, admin: &e})
	if err != nil || m.Skip != "" {
		t.Fatalf("skip %q, err %v", m.Skip, err)
	}
	return m.Event
}

func TestEveryKindOfChangeNamesWhomAndWhichGroupItIsAbout(t *testing.T) {
	h := newAdminHarness(t)
	for _, c := range []struct {
		op, kind, path                 string
		action, person, name, group, p string
		groupUnknown, asked            bool
	}{
		{op: "CREATE", kind: "USER", path: "users/u-alice", action: audit.ActionIDPAdminCreate, person: "u-alice", name: "alice", asked: true},
		{op: "CREATE", kind: "REALM", path: "users/u-alice", action: audit.ActionIDPAdminCreate, person: "u-alice", name: "alice", asked: true},
		{op: "UPDATE", kind: "USER", path: "users/u-alice", action: audit.ActionIDPAdminUpdate, person: "u-alice", name: "alice"},
		{op: "CREATE", kind: "USER", path: "users/u-alice/federated-identity/corp", action: audit.ActionIDPAdminCreate, person: "u-alice", name: "alice"},
		{op: "ACTION", kind: "USER", path: "users/u-alice/reset-password", action: audit.ActionIDPAdminAction, person: "u-alice", name: "alice"},
		{op: "CREATE", kind: "GROUP_MEMBERSHIP", path: "users/u-alice/groups/g-team", action: audit.ActionIDPAdminCreate, person: "u-alice", name: "alice", group: "g-team", p: "/departments/team"},
		{op: "DELETE", kind: "GROUP_MEMBERSHIP", path: "users/u-alice/groups/g-gone", action: audit.ActionIDPAdminDelete, person: "u-alice", name: "alice", group: "g-gone", groupUnknown: true},
		{op: "CREATE", kind: "REALM_ROLE_MAPPING", path: "users/u-alice/role-mappings/realm", action: audit.ActionIDPAdminCreate, person: "u-alice", name: "alice"},
		{op: "CREATE", kind: "REALM_ROLE_MAPPING", path: "groups/g-team/role-mappings/realm", action: audit.ActionIDPAdminCreate, group: "g-team", p: "/departments/team"},
		{op: "CREATE", kind: "GROUP", path: "groups/g-team/children", action: audit.ActionIDPAdminCreate},
		{op: "CREATE", kind: "GROUP", path: "default-groups/g-team", action: audit.ActionIDPAdminCreate, group: "g-team", p: "/departments/team"},
		{op: "DELETE", kind: "USER_LOGIN_FAILURE", path: "attack-detection/brute-force/users/u-alice", action: audit.ActionIDPAdminDelete, person: "u-alice", name: "alice"},
		{op: "UPDATE", kind: "USER_PROFILE", path: "users/profile", action: audit.ActionIDPAdminUpdate},
		{op: "UPDATE", kind: "REALM", path: "", action: audit.ActionIDPAdminUpdate},
		{op: "UPDATE", kind: "CLIENT", path: "clients/c-app", action: audit.ActionIDPAdminUpdate},
		{op: "CREATE", kind: "A_KIND_OF_A_LATER_VERSION", path: "things/1", action: audit.ActionIDPAdminCreate},
	} {
		t.Run(c.op+" "+c.kind+" "+c.path, func(t *testing.T) {
			ev := h.mapOne(t, adminEvent(1, time.Hour, c.op, c.kind, c.path))
			p := ev.IdentityProvider
			if ev.Action != c.action || ev.AffectedUserUID != c.person || ev.AffectedUser != c.name || p.GroupID != c.group || ev.MembershipGroup != c.p || p.MembershipGroupUnknown != c.groupUnknown {
				t.Fatalf("%+v", ev)
			}
			if (p.GroupsAtReading != nil) != c.asked || p.GroupsAtReadingUnknown {
				t.Fatalf("groups at reading: %v, unknown %v", p.GroupsAtReading, p.GroupsAtReadingUnknown)
			}
			if p.ResourceType != c.kind || p.ResourcePath != c.path || ev.SourceEvent.Type != c.op || ev.ClientAddress != "192.0.2.20" {
				t.Fatalf("%+v", ev)
			}
			if ev.UserID != "u-admin" || ev.UserName != "admin-bob" || ev.ActorClass != "" || p.ActorRealm != "" || p.ClientID != "c-console" {
				t.Fatalf("the actor: %+v", ev)
			}
		})
	}
}

func TestGroupsAtReadingTellNoneFromNotKnown(t *testing.T) {
	h := newAdminHarness(t)
	h.src.accounts["u-alone"] = "carol"
	ev := h.mapOne(t, adminEvent(1, time.Hour, "CREATE", "USER", "users/u-alone"))
	if g := ev.IdentityProvider.GroupsAtReading; g == nil || len(g) != 0 {
		t.Fatalf("asked and none is an empty list: %#v", g)
	}
	ev = h.mapOne(t, adminEvent(2, time.Hour, "CREATE", "USER", "users/u-gone"))
	p := ev.IdentityProvider
	if p.GroupsAtReading != nil || !p.GroupsAtReadingUnknown || !p.AffectedUserNameUnknown || ev.AffectedUserUID != "u-gone" {
		t.Fatalf("an account that is gone: %+v", ev)
	}
}

func TestOnlyAListedProgramIsCalledOne(t *testing.T) {
	h := newAdminHarness(t)
	h.feed.Programs = NewPrograms([]Program{{Name: "configuration", ClientID: "c-kog", AccountID: "u-kog"}}, epoch, h.logs.logger())
	by := func(realm, client, user string) audit.Event {
		e := adminEvent(1, time.Hour, "UPDATE", "CLIENT", "clients/x")
		e.AuthDetails.RealmID, e.AuthDetails.ClientID, e.AuthDetails.UserID = realm, client, user
		return h.mapOne(t, e)
	}
	// An account somebody named like a program's is a person until the list says otherwise.
	if ev := by("r-example", "c-job", "u-svc"); ev.UserName != "service-account-job" || ev.ActorClass != "" {
		t.Fatalf("a name is no proof: %+v", ev)
	}
	if h.feed.Programs.Seen(0) {
		t.Fatal("not seen yet")
	}
	// The account fits, the client does not: not a program, written all the same, and the log says so once.
	for range 2 {
		if ev := by("r-main", "c-other", "u-kog"); ev.ActorClass != "" || ev.UserID != "u-kog" {
			t.Fatalf("%+v", ev)
		}
	}
	if n := strings.Count(h.logs.String(), "check the list"); n != 1 {
		t.Fatalf("%d lines about the list, want 1", n)
	}
	if ev := by("r-main", "c-kog", "u-other"); ev.ActorClass != "" {
		t.Fatalf("the client alone is no proof: %+v", ev)
	}
	if ev := by("r-main", "c-kog", "u-kog"); ev.ActorClass != audit.ClassService || ev.IdentityProvider.ActorRealm != "master" {
		t.Fatalf("%+v", ev)
	}
	if !h.feed.Programs.Seen(0) {
		t.Fatal("seen now")
	}
}

func TestAProgramThatMakesNoChangeIsAHintOnceAndNoError(t *testing.T) {
	logs := &logBuf{}
	p := NewPrograms([]Program{{Name: "quiet", ClientID: "c", AccountID: "u"}, {Name: "busy", ClientID: "c2", AccountID: "u2"}}, epoch, logs.logger())
	p.Is("c2", "u2")
	p.Hint(epoch.Add(23 * time.Hour))
	if logs.String() != "" {
		t.Fatalf("too early: %s", logs)
	}
	p.Hint(epoch.Add(24 * time.Hour))
	p.Hint(epoch.Add(48 * time.Hour))
	out := logs.String()
	if strings.Count(out, "\n") != 1 || !strings.Contains(out, `"program":"quiet"`) || !strings.Contains(out, `"level":"INFO"`) {
		t.Fatalf("one hint about the quiet one: %s", out)
	}
}

func TestAnAdministratorOfTheAdministrationRealm(t *testing.T) {
	h := newAdminHarness(t)
	e := adminEvent(1, time.Hour, "UPDATE", "USER", "users/u-alice")
	e.AuthDetails.RealmID, e.AuthDetails.UserID = "r-main", "u-main"
	ev := h.mapOne(t, e)
	if ev.UserID != "u-main" || ev.UserName != "" || ev.ActorClass != "" || ev.IdentityProvider.ActorRealm != "master" {
		t.Fatalf("without a client there: the id and the realm: %+v", ev)
	}
	main := newAdminSource()
	main.accounts = map[string]string{"u-main": "main-admin"}
	h.feed.Administrators = main
	if ev = h.mapOne(t, e); ev.UserName != "main-admin" {
		t.Fatalf("with a client there: the name too: %+v", ev)
	}
	// The same id in this realm is another account: never looked up here.
	h.src.accounts["u-main"] = "mallory"
	h.feed.Administrators = nil
	if ev = h.mapOne(t, e); ev.UserName != "" {
		t.Fatalf("named after an account of another realm: %+v", ev)
	}
}

func TestAnAdministratorWhoseNameCannotBeLookedUpIsWaitedForLikeEverybody(t *testing.T) {
	ctx := context.Background()
	for _, recovers := range []bool{true, false} {
		h := newAdminHarness(t)
		main := newAdminSource()
		main.accounts, main.lookupErr = map[string]string{"u-main": "main-admin"}, &StatusError{Code: 403}
		h.feed.Administrators = main
		e := adminEvent(1, time.Hour, "UPDATE", "USER", "users/u-alice")
		e.AuthDetails.RealmID, e.AuthDetails.UserID = "r-main", "u-main"
		h.src.events = []AdminEvent{e}
		for range 2 {
			if _, err := h.ar.Pass(ctx); err == nil || len(h.sink.written) != 0 {
				t.Fatalf("it waits: %v, %d written", err, len(h.sink.written))
			}
			h.clock.advance(9 * time.Minute)
		}
		want, givenUp := "", 1.0
		if recovers {
			main.lookupErr, want, givenUp = nil, "main-admin", 0
		}
		mustPass(t, h.ar)
		got := h.sink.written[0]
		if got.UserID != "u-main" || got.UserName != want || got.AffectedUser != "alice" || got.IdentityProvider.ActorRealm != "master" {
			t.Fatalf("recovers %v: %+v", recovers, got)
		}
		if n := testutil.ToFloat64(h.m.lookupsGivenUp.WithLabelValues("example")); n != givenUp {
			t.Fatalf("recovers %v: given up %v times", recovers, n)
		}
	}
}

func TestALookupThatFailsIsTriedAgainAndNothingIsWrittenMeanwhile(t *testing.T) {
	h := newAdminHarness(t)
	h.src.events = []AdminEvent{adminEvent(1, time.Hour, "CREATE", "GROUP_MEMBERSHIP", "users/u-alice/groups/g-team")}
	h.src.lookupErr = errors.New("away")
	if _, err := h.ar.Pass(context.Background()); err == nil {
		t.Fatal("a failed look-up is an error")
	}
	if len(h.sink.written) != 0 {
		t.Fatal("written without knowing whom it is about")
	}
	h.src.lookupErr, h.src.pathErr = nil, errors.New("away")
	if _, err := h.ar.Pass(context.Background()); err == nil || len(h.sink.written) != 0 {
		t.Fatal("a group that could not be looked up is not a group that is gone")
	}
	h.src.pathErr = nil
	mustPass(t, h.ar)
	if got := h.sink.ids("example"); fmt.Sprint(got) != "[a00001]" {
		t.Fatalf("%v", got)
	}
}

func TestALookupThatNeverWorksDoesNotStopTheReader(t *testing.T) {
	ctx := context.Background()
	setup := func(t *testing.T, cause error) *adminHarness {
		h := newAdminHarness(t)
		h.src.accounts["u-sick"] = "sick"
		h.src.groupsErr = map[string]error{"u-sick": cause}
		h.src.events = []AdminEvent{
			adminEvent(1, time.Hour, "CREATE", "USER", "users/u-sick"),
			adminEvent(2, 2*time.Hour, "CREATE", "USER", "users/u-alice"),
		}
		return h
	}
	check := func(t *testing.T, h *adminHarness, givenUp float64) {
		t.Helper()
		if got := h.sink.ids("example"); fmt.Sprint(got) != "[a00001 a00002]" {
			t.Fatalf("%v", got)
		}
		sick, alice := h.sink.written[0].IdentityProvider, h.sink.written[1].IdentityProvider
		if sick.GroupsAtReading != nil || !sick.GroupsAtReadingUnknown || len(alice.GroupsAtReading) != 2 || alice.GroupsAtReadingUnknown {
			t.Fatalf("%+v / %+v", sick, alice)
		}
		if h.sink.written[0].AffectedUser != "sick" {
			t.Fatal("what can be looked up is still in the record")
		}
		if got := testutil.ToFloat64(h.m.lookupsGivenUp.WithLabelValues("example")); got != givenUp || strings.Count(h.logs.String(), "could not be looked up") != 1 {
			t.Fatalf("given up: %v; %s", got, h.logs)
		}
	}
	waits := func(t *testing.T, h *adminHarness) {
		t.Helper()
		if _, err := h.ar.Pass(ctx); err == nil || len(h.sink.written) != 0 {
			t.Fatalf("it waits: %v, %d written", err, len(h.sink.written))
		}
	}
	for _, code := range []int{500, 403} {
		t.Run(fmt.Sprintf("status %d each time ends after ten minutes", code), func(t *testing.T) {
			h := setup(t, &StatusError{Code: code})
			waits(t, h)
			h.clock.advance(9 * time.Minute)
			waits(t, h)
			h.clock.advance(time.Minute)
			mustPass(t, h.ar)
			check(t, h, 1)
		})
	}
	t.Run("an outage is waited for without an end", func(t *testing.T) {
		h := setup(t, &StatusError{Code: 500})
		waits(t, h)
		h.src.readErr = errors.New("connection refused")
		for range 20 {
			h.clock.advance(5 * time.Minute)
			waits(t, h)
		}
		h.src.readErr = nil
		waits(t, h) // the time of the outage does not count
		h.src.groupsErr = nil
		mustPass(t, h.ar)
		if len(h.sink.written) != 2 || h.sink.written[0].IdentityProvider.GroupsAtReadingUnknown || testutil.ToFloat64(h.m.lookupsGivenUp.WithLabelValues("example")) != 0 {
			t.Fatalf("%+v", h.sink.written)
		}
	})
	t.Run("an outage that begins in the middle of a pass", func(t *testing.T) {
		h := setup(t, nil)
		failed := &failedLookup{lookup: lookup{lookupAccount, "x"}, cause: &StatusError{Code: 500}}
		h.ar.look.giveUp(failed.lookup, false, h.clock.now())
		answered := h.ar.giveUpLookup(ctx, entry{id: "x", time: 1}, failed)
		h.src.readErr = errors.New("connection refused")
		if !answered || h.ar.giveUpLookup(ctx, entry{id: "x", time: 1}, failed) {
			t.Fatal("given up although the provider does not answer")
		}
	})
	t.Run("many such people do not wait one after the other", func(t *testing.T) {
		h := setup(t, nil)
		h.src.events = nil
		for i := range 50 {
			id := fmt.Sprintf("u-sick%d", i)
			h.src.accounts[id], h.src.groupsErr[id] = id, &StatusError{Code: 500}
			h.src.events = append(h.src.events, adminEvent(i+1, time.Hour+time.Duration(i)*time.Second, "CREATE", "USER", "users/"+id))
		}
		waits(t, h)
		for _, wait := range []time.Duration{10 * time.Minute, time.Minute} {
			h.clock.advance(wait)
			if _, err := h.ar.Pass(ctx); err == nil {
				t.Fatal("the next one has a few tries")
			}
		}
		h.clock.advance(time.Minute)
		mustPass(t, h.ar) // three in a row: groups are not waited for
		if len(h.sink.written) != 50 {
			t.Fatalf("%d written", len(h.sink.written))
		}
	})
}

func TestASignInWhoseNameIsNeverFoundDoesNotStopTheReader(t *testing.T) {
	h := newHarness(t)
	h.src.add(ev(1, time.Second), ev(2, 2*time.Second))
	h.src.accountErr["u1"] = &StatusError{Code: 403}
	if _, err := h.r.Pass(context.Background()); err == nil || len(h.sink.written) != 0 {
		t.Fatalf("it waits first: %v", err)
	}
	h.clock.advance(10 * time.Minute)
	mustPass(t, h.r)
	if len(h.sink.written) != 2 || h.sink.written[0].UserID != "u1" || h.sink.written[0].UserName != "" || h.sink.written[0].ActorClass != "" {
		t.Fatalf("the id stays, the name is not known: %+v", h.sink.written)
	}
}

// The two kinds of events have readers of their own: a failure of one holds the other up in neither direction.
func TestTheTwoKindsDoNotHoldEachOtherUp(t *testing.T) {
	h := newAdminHarness(t)
	h.src.events = []AdminEvent{adminEvent(1, time.Hour, "CREATE", "USER", "users/u-alice")}
	h.harness.src.events = []UserEvent{{ID: "e1", Time: at(time.Hour), Type: "LOGIN", ClientID: "app", UserID: "u1"}}
	h.src.lookupErr = errors.New("status 500")
	if _, err := h.ar.Pass(context.Background()); err == nil {
		t.Fatal("the admin events wait")
	}
	mustPass(t, h.r)
	if got := h.sink.ids("example"); fmt.Sprint(got) != "[e1]" {
		t.Fatalf("the sign-in is written meanwhile: %v", got)
	}
	h.src.lookupErr = nil
	h.harness.src.events = append(h.harness.src.events, UserEvent{ID: "e2", Time: at(2 * time.Hour), Type: "LOGIN", ClientID: "app", UserID: "u2"})
	h.harness.src.accountErr["u2"] = errors.New("status 500")
	if _, err := h.r.Pass(context.Background()); err == nil {
		t.Fatal("the sign-ins wait")
	}
	mustPass(t, h.ar)
	if got := h.sink.ids("example"); fmt.Sprint(got) != "[e1 a00001]" {
		t.Fatalf("the change is written meanwhile: %v", got)
	}
}

func TestAdminEventsHaveAPositionOfTheirOwnAndNothingIsWrittenTwice(t *testing.T) {
	h := newAdminHarness(t)
	h.harness.src.add(ev(1, time.Hour), ev(2, 2*time.Hour))
	mustPass(t, h.r)
	// Switched on later than the user events: what the provider still has comes too.
	for i := 1; i <= 10; i++ {
		h.src.events = append(h.src.events, adminEvent(i, time.Duration(i)*time.Minute, "UPDATE", "CLIENT", "clients/x"))
	}
	mustPass(t, h.ar)
	if n := len(h.sink.ids("example")); n != 12 {
		t.Fatalf("%d records, want 2 and 10", n)
	}
	h.restart()
	mustPass(t, h.ar)
	h.src.events = append(h.src.events, adminEvent(11, 9*time.Minute, "UPDATE", "CLIENT", "clients/x")) // stored late
	mustPass(t, h.ar)
	mustPass(t, h.r)
	for id, n := range distinct(h.sink.ids("example")) {
		if n != 1 {
			t.Errorf("%s written %d times", id, n)
		}
	}
	if n := len(h.sink.ids("example")); n != 13 {
		t.Fatalf("%d records, want 13", n)
	}
	a, _ := h.store.Get("example.admin-events")
	u, _ := h.store.Get("example")
	if a.Time != at(10*time.Minute) || u.Time != at(2*time.Hour) {
		t.Fatalf("positions: admin %d, user %d", a.Time, u.Time)
	}
}

// A large import: thousands of people made with a group each. Every one costs questions; a pass asks a limited number,
// and the position never goes past a record the collector has not accepted.
func TestALargeImportIsReadInSeveralPassesAndNothingIsLost(t *testing.T) {
	const people, limit = 5000, 400
	h := newAdminHarness(t, func(s *Settings) { s.PageSize, s.BatchSize = 500, 500 })
	h.feed.MaxLookups = limit
	for i := range people {
		id := fmt.Sprintf("p%05d", i)
		h.src.accounts[id], h.src.members[id] = "person-"+id, []string{"/imported"}
		h.src.events = append(h.src.events, adminEvent(i, time.Hour+time.Duration(i/7)*time.Millisecond, "CREATE", "USER", "users/"+id))
	}
	passes := 0
	for done := false; !done; passes++ {
		if passes > 100 {
			t.Fatal("it does not come to an end")
		}
		if passes == 3 { // the collector is away for one pass
			h.sink.dropOnFlush = true
			if _, err := h.ar.Pass(context.Background()); err == nil {
				t.Fatal("a batch that was not accepted is an error")
			}
			h.sink.dropOnFlush = false
		}
		if passes == 6 {
			h.restart()
		}
		before := h.src.lookups
		done = mustPass(t, h.ar)
		if asked := h.src.lookups - before; asked > limit+1 {
			t.Fatalf("a pass asked %d questions, the limit is %d", asked, limit)
		}
		accepted := distinct(h.sink.ids("example"))
		pos, _ := h.store.Get("example.admin-events")
		for _, e := range h.src.events {
			if e.Time < pos.Time && accepted[e.ID] == 0 {
				t.Fatalf("the position went past %s, which is not written", e.ID)
			}
		}
	}
	got := distinct(h.sink.ids("example"))
	if len(got) != people {
		t.Fatalf("%d people in the records, want %d", len(got), people)
	}
	for id, n := range got {
		if n != 1 {
			t.Fatalf("%s accepted %d times", id, n)
		}
	}
	if passes < people*2/limit {
		t.Fatalf("%d passes: the limit did nothing", passes)
	}
	for _, ev := range h.sink.written {
		if fmt.Sprint(ev.IdentityProvider.GroupsAtReading) != "[/imported]" {
			t.Fatalf("a person without the group: %+v", ev)
		}
	}
}

func TestEventsSomebodyClearedAreMissedOnceAndLoudly(t *testing.T) {
	h := newAdminHarness(t)
	h.clock.t = epoch.Add(3 * time.Hour)
	for i := 1; i <= 3; i++ {
		h.src.events = append(h.src.events, adminEvent(i, 2*time.Hour+time.Duration(i)*time.Second, "UPDATE", "CLIENT", "clients/x"))
	}
	mustPass(t, h.ar)
	mustPass(t, h.ar)
	missing := func() float64 { return testutil.ToFloat64(h.m.missing.WithLabelValues("example")) }
	if missing() != 0 || strings.Contains(h.logs.String(), "no longer stored") {
		t.Fatal("nothing is missing yet")
	}
	// Cleared, and a new change before the next pass: the clearing is said all the same.
	h.src.events = []AdminEvent{adminEvent(4, 3*time.Hour, "UPDATE", "CLIENT", "clients/x")}
	mustPass(t, h.ar)
	if missing() != 3 || strings.Count(h.logs.String(), "no longer stored") != 1 {
		t.Fatalf("missing %v\n%s", missing(), h.logs)
	}
	// The position is about the new event now.
	h.clock.advance(time.Minute)
	mustPass(t, h.ar)
	if n := testutil.ToFloat64(h.m.removals.WithLabelValues("example")); n != 1 {
		t.Fatalf("one removal, counted %v", n)
	}
	// Cleared and nothing new: every pass finds the same ones missing, and it is said once.
	h.src.events = nil
	mustPass(t, h.ar)
	mustPass(t, h.ar)
	if n := testutil.ToFloat64(h.m.removals.WithLabelValues("example")); n != 2 || strings.Count(h.logs.String(), "no longer stored") != 2 {
		t.Fatalf("a second removal, said once: counted %v\n%s", n, h.logs)
	}
	// More events in the window than one page holds: none of them is missing.
	h3 := newAdminHarness(t)
	h3.clock.t = epoch.Add(3 * time.Hour)
	for i := 1; i <= 3*h3.ar.Set.PageSize; i++ {
		h3.src.events = append(h3.src.events, adminEvent(i, 2*time.Hour+time.Duration(i)*time.Second, "UPDATE", "CLIENT", "clients/x"))
	}
	mustPass(t, h3.ar)
	mustPass(t, h3.ar)
	if strings.Contains(h3.logs.String(), "no longer stored") {
		t.Fatalf("only the first page was looked at: %s", h3.logs)
	}
	// Removed by age: no alarm.
	h2 := newAdminHarness(t)
	h2.src.events = []AdminEvent{adminEvent(1, 0, "UPDATE", "CLIENT", "clients/x")}
	mustPass(t, h2.ar)
	h2.clock.advance(time.Hour)
	h2.src.events = nil
	mustPass(t, h2.ar)
	if strings.Contains(h2.logs.String(), "no longer stored") {
		t.Fatalf("an event older than the realm keeps it: %s", h2.logs)
	}
}

func TestAnOperationTheReaderDoesNotKnowIsCountedAndNotRecorded(t *testing.T) {
	h := newAdminHarness(t)
	h.src.events = []AdminEvent{adminEvent(1, time.Hour, "PURGE", "USER", "users/u-alice")}
	mustPass(t, h.ar)
	if n := testutil.ToFloat64(h.m.skipped.WithLabelValues("example", "PURGE_USER", SkipNotInTable)); n != 1 || len(h.sink.written) != 0 {
		t.Fatalf("counted %v, %d written", n, len(h.sink.written))
	}
}

func TestAFailedChangeNamesTheAccountToo(t *testing.T) {
	h := newAdminHarness(t)
	for _, op := range []string{"CREATE", "UPDATE", "DELETE", "ACTION"} {
		e := adminEvent(1, time.Hour, op, "USER", "users/u-alice")
		e.Error = "not_allowed"
		if ev := h.mapOne(t, e); ev.Outcome != audit.OutcomeFailure || ev.AffectedUserUID != "u-alice" {
			t.Fatalf("%s: %+v", op, ev)
		}
	}
}

func TestATypeTheRealmDoesNotStoreIsSaidOnce(t *testing.T) {
	h := newAdminHarness(t)
	lines := func() int { return strings.Count(h.logs.String(), "does not store every type") }
	mustPass(t, h.ar)
	if lines() != 0 {
		t.Fatalf("it is stored: %s", h.logs)
	}
	h.src.storing.Types = []string{"LOGIN"}
	mustPass(t, h.ar)
	mustPass(t, h.ar)
	if lines() != 1 || !strings.Contains(h.logs.String(), "IMPERSONATE") {
		t.Fatalf("want one line that names the type: %s", h.logs)
	}
	h.src.storing.UserEvents = false
	mustPass(t, h.ar)
	h.src.storing.UserEvents = true
	mustPass(t, h.ar)
	if lines() != 2 {
		t.Fatal("storing nothing at all has a line of its own; once it stores again the type is named again")
	}
}

func TestStoringSwitchedOffIsSaid(t *testing.T) {
	h := newAdminHarness(t)
	storing := func(kind string) float64 { return testutil.ToFloat64(h.m.storing.WithLabelValues("example", kind)) }
	lines := func(s string) int { return strings.Count(h.logs.String(), s) }
	mustPass(t, h.ar)
	if storing("admin") != 1 || storing("user") != 1 || lines("does not store") != 0 {
		t.Fatalf("both are stored: %s", h.logs)
	}
	h.src.storing.AdminEvents = false
	mustPass(t, h.ar)
	mustPass(t, h.ar)
	if storing("admin") != 0 || storing("user") != 1 || lines("does not store") != 1 {
		t.Fatalf("said once, about one kind: %s", h.logs)
	}
	h.clock.advance(time.Hour)
	mustPass(t, h.ar)
	if lines("does not store") != 2 {
		t.Fatal("repeated after an hour")
	}
	h.src.storing.AdminEvents = true
	mustPass(t, h.ar)
	if storing("admin") != 1 || lines("stores these events again") != 1 {
		t.Fatalf("%s", h.logs)
	}
	h.src.storingErr = errors.New("away")
	if done := mustPass(t, h.ar); !done || testutil.ToFloat64(h.m.storingFails.WithLabelValues("example")) != 1 {
		t.Fatal("a check that fails does not stop the reading, and is counted")
	}
}

func TestAnAdministratorActingAsAPersonIsNeverThePerson(t *testing.T) {
	ctx := context.Background()
	m := fixtureMapper()
	take := UserEvent{ID: "i1", Time: at(time.Hour), Type: "IMPERSONATE", UserID: "u-alice", SessionID: "s", Details: map[string]string{"impersonator_id": "u-bob", "impersonator": "bob", "impersonator_realm": "example"}}
	got, err := m.Map(ctx, "example", take)
	ev := got.Event
	if err != nil || ev.Action != audit.ActionIDPAccountImpersonated || ev.UserID != "u-bob" || ev.UserName != "bob" || ev.AffectedUserUID != "u-alice" || ev.AffectedUser != "alice" || ev.ActorClass != "" || ev.IdentityProvider.ActorRealm != "" {
		t.Fatalf("%v %+v", err, ev)
	}
	// No administrator in the event: the account does not become the actor.
	take.Details = nil
	if got, _ = m.Map(ctx, "example", take); got.Skip != "" || got.Event.UserID != "" || got.Event.UserName != "" || got.Event.AffectedUserUID != "u-alice" {
		t.Fatalf("%+v", got)
	}
	// An attempt that failed names the account too.
	failed := take
	failed.Type, failed.Error = "IMPERSONATE_ERROR", "not_allowed"
	if got, _ = m.Map(ctx, "example", failed); got.Skip != "" || got.Event.Outcome != audit.OutcomeFailure || got.Event.AffectedUserUID != "u-alice" {
		t.Fatalf("%+v", got)
	}
	// No account: no record of it is possible.
	take.UserID = ""
	if got, _ = m.Map(ctx, "example", take); got.Skip != SkipNoAccount {
		t.Fatalf("%+v", got)
	}
	// What happens in that session carries the administrator; an ordinary sign-in carries none.
	in := UserEvent{ID: "i2", Time: at(time.Hour), Type: "LOGIN", ClientID: "app", UserID: "u-alice", Details: map[string]string{"impersonator_id": "u-main", "impersonator": "main-admin", "impersonator_realm": "master"}}
	got, _ = m.Map(ctx, "example", in)
	if got.Event.UserID != "u-alice" || got.Event.IdentityProvider.Impersonator != (audit.Impersonator{ID: "u-main", Name: "main-admin", Realm: "master"}) {
		t.Fatalf("%+v", got.Event)
	}
	in.Details = nil
	if got, _ = m.Map(ctx, "example", in); got.Event.IdentityProvider.Impersonator != (audit.Impersonator{}) {
		t.Fatalf("%+v", got.Event)
	}
	if slices.Contains(WantedTypes(), impersonateType) || !slices.Contains(OptionalTypes(), impersonateType) {
		t.Fatal("a realm that does not store the type is still read")
	}
}

const storedAdminEvents = `[
 {"id":"00000000-0000-4000-8000-000000000051","time":1796083201000,"realmId":"r-example","authDetails":{"realmId":"r-example","clientId":"c-console","userId":"u-admin","ipAddress":"192.0.2.20"},
  "operationType":"CREATE","resourceType":"GROUP_MEMBERSHIP","resourcePath":"users/u-alice/groups/g-team","representation":"{\"name\":\"PLANTED-CONTENT\"}","details":{"username":"TYPED.Alice","email":"alice@example.com","x":"PLANTED-DETAIL"}},
 {"id":"00000000-0000-4000-8000-000000000052","time":1796083202000,"realmId":"r-example","authDetails":{"realmId":"r-main","clientId":"c-kog","userId":"u-kog","ipAddress":"192.0.2.21"},
  "operationType":"CREATE","resourceType":"USER","resourcePath":"users/u-alice","representation":"{\"credentials\":\"PLANTED-CONTENT\"}"},
 {"id":"00000000-0000-4000-8000-000000000053","time":1796083203000,"realmId":"r-example","authDetails":{"realmId":"r-example","clientId":"c-console","userId":"u-admin","ipAddress":"192.0.2.20"},
  "operationType":"UPDATE","resourceType":"REALM","representation":"{\"smtpServer\":\"PLANTED-CONTENT\"}"}
]`

// The real library, the real client of the provider and the real answers' shape: every record passes the library's own
// check, and the content of a change, which a realm may store, reaches neither a record nor the log.
func TestTheContentOfAChangeReachesNoRecordAndEveryRecordIsValid(t *testing.T) {
	f := &fakeKeycloak{
		users: map[string]string{"u-alice": `{"id":"u-alice","username":"alice","email":"alice@example.com"}`, "u-admin": `{"id":"u-admin","username":"admin-bob"}`},
		answers: map[string]string{
			"/admin/realms/example/admin-events":         storedAdminEvents,
			"/admin/realms/example/events/config":        `{"eventsEnabled":true,"adminEventsEnabled":true,"adminEventsDetailsEnabled":true}`,
			"/admin/realms/example/users/u-alice/groups": `[{"id":"g-team","path":"/departments/team"},{"id":"g-all","path":"/all"}]`,
			"/admin/realms/example/groups/g-team":        `{"id":"g-team","path":"/departments/team"}`,
		},
	}
	h := newAdminHarness(t)
	h.clock.t = time.UnixMilli(1796083203000).Add(time.Hour)
	h.feed.Src = newKeycloakSource(t, f)
	sink, c := realSink()
	r := NewAdminReader("example", h.feed, sink, h.store, DefaultSettings(), h.logs.logger(), nil)
	r.Now = h.clock.now
	if !mustPass(t, r) {
		t.Fatal("the pass did not reach the end")
	}
	if len(c.recs) != 3 {
		t.Fatalf("%d records, want 3", len(c.recs))
	}
	for i := range c.recs {
		rec := &c.recs[i]
		var attrs []attribute.KeyValue
		rec.WalkAttributes(func(kv attribute.KeyValue) bool { attrs = append(attrs, kv); return true })
		for _, v := range audit.CheckRecord(audit.WriterIdentityProvider, rec.EventName(), attrs) {
			if v.Reason != audit.ReasonIncomplete { // a gap the schema allows, and the record marks
				t.Errorf("record %d (%s): %s", i, rec.EventName(), v)
			}
		}
	}
	all := dump(c)
	if found := leaks(all + h.logs.String()); len(found) > 0 {
		t.Errorf("planted values found: %v", found)
	}
	for _, want := range []string{"/departments/team", "admin-bob", "u-kog", "GROUP_MEMBERSHIP"} {
		if !strings.Contains(all, want) {
			t.Errorf("control: the records do not say %q", want)
		}
	}
	for _, q := range f.requests {
		if strings.HasPrefix(q, "GET /admin/realms/example/admin-events") && q != "GET /admin/realms/example/admin-events?dateFrom=0&direction=asc&max=500" {
			t.Errorf("asked %q", q)
		}
	}
	if b, _ := json.Marshal(AdminEvent{}); strings.Contains(string(b), "representation") || strings.Contains(string(b), `"details"`) {
		t.Error("the content or the details are decoded")
	}
}

func TestGroupsOfAnAccountAreReadToTheEnd(t *testing.T) {
	page := func(n int) string {
		var g []string
		for i := range n {
			g = append(g, fmt.Sprintf(`{"path":"/g%d"}`, i))
		}
		return "[" + strings.Join(g, ",") + "]"
	}
	f := &fakeKeycloak{answers: map[string]string{"/admin/realms/example/users/u/groups": page(3)}}
	src := newKeycloakSource(t, f)
	got, err := src.UserGroups(context.Background(), "u")
	if err != nil || len(got) != 3 || len(f.requests) != 1 {
		t.Fatalf("%v %v %v", got, err, f.requests)
	}
	f.onGet = func(n int) string {
		if n == 2 {
			return page(groupsPage)
		}
		return page(1)
	}
	if got, err = src.UserGroups(context.Background(), "u"); err != nil || len(got) != groupsPage+1 {
		t.Fatalf("%d %v", len(got), err)
	}
	if !strings.Contains(f.requests[2], "first=500") {
		t.Fatalf("the second page: %v", f.requests)
	}
	// A later page that cannot be read: an error and no list, never the part that was read.
	f.requests = nil
	f.onGet = func(n int) string {
		if n == 1 {
			return page(groupsPage)
		}
		return "not an answer"
	}
	if got, err = src.UserGroups(context.Background(), "u"); err == nil || got != nil {
		t.Fatalf("a part of the groups was handed over: %d, %v", len(got), err)
	}
	f.onGet = nil
	if _, err = src.GroupPath(context.Background(), "gone"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a group that is gone: %v", err)
	}
	f.answers["/admin/realms/example/groups/g1"] = `{"id":"g2","path":"/other"}`
	if got, err := src.GroupPath(context.Background(), "g1"); err == nil {
		t.Fatalf("the answer is about another group: %q", got)
	}
	var status *StatusError
	if err := notMissing(ErrNotFound); !errors.As(err, &status) || status.Code != http.StatusNotFound {
		t.Fatalf("a realm that is not there is an error, not a realm without events: %v", err)
	}
}

func TestTheSettingsOfTheAdminEvents(t *testing.T) {
	m := goodEnv()
	c, err := ConfigFrom(env(m))
	if err != nil || c.Admin.Enabled || c.Settings.MaxIDs != 10000 {
		t.Fatalf("off by default: %+v %v", c.Admin, err)
	}
	m[EnvPrefix+"PROGRAMS"] = "not read while it is off"
	if _, err = ConfigFrom(env(m)); err != nil {
		t.Fatal(err)
	}
	m[EnvPrefix+"ADMIN_EVENTS"] = "true"
	if _, err = ConfigFrom(env(m)); err == nil {
		t.Fatal("a list that is none is refused")
	}
	m[EnvPrefix+"PROGRAMS"] = `[{"name":"k","clientId":"c","accountId":"a"}]`
	c, err = ConfigFrom(env(m))
	if err != nil || !c.Admin.Enabled || c.Admin.AdministrationRealm != "master" || c.Admin.MaxLookups != 2000 || c.Admin.KeptFor != 24*time.Hour || len(c.Admin.Programs) != 1 {
		t.Fatalf("%+v %v", c, err)
	}
	if c.Settings.MaxIDs != 10000 || c.Admin.MaxIDs != 5000 {
		t.Fatalf("each kind has its own share of the position: %d and %d", c.Settings.MaxIDs, c.Admin.MaxIDs)
	}
	for _, r := range adminReaders(c, make([]*KeycloakSource, len(c.Realms)), nil, &fakeSink{}, &MemStore{}, nil, nil) {
		if r.Set.MaxIDs != 5000 {
			t.Fatalf("the reader of the admin events keeps %d ids", r.Set.MaxIDs)
		}
	}
	for name, bad := range map[string]map[string]string{
		"a program without an account":  {"PROGRAMS": `[{"name":"k","clientId":"c"}]`},
		"an account listed twice":       {"PROGRAMS": `[{"name":"k","clientId":"c","accountId":"a"},{"name":"l","clientId":"d","accountId":"a"}]`},
		"a name listed twice":           {"PROGRAMS": `[{"name":"k","clientId":"c","accountId":"a"},{"name":"k","clientId":"d","accountId":"b"}]`},
		"no look-ups":                   {"ADMIN_MAX_LOOKUPS": "0"},
		"days":                          {"ADMIN_KEPT_DAYS": "-1"},
		"administration realm":          {"ADMINISTRATION_REALM": "a/b"},
		"a realm named like a position": {"REALMS": `[{"realm":"a","url":"http://k","clientId":"c","secretFile":"/s"},{"realm":"a.admin-events","url":"http://k","clientId":"c","secretFile":"/s"}]`},
	} {
		n := goodEnv()
		n[EnvPrefix+"ADMIN_EVENTS"] = "true"
		for k, v := range bad {
			n[EnvPrefix+k] = v
		}
		if _, err := ConfigFrom(env(n)); err == nil {
			t.Errorf("%s is refused", name)
		}
	}
}
