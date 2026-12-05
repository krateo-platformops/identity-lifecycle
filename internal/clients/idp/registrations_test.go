package idp_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
)

// fakeEvents is Keycloak's events API as measured on 26.6.3. Any other admin
// path is a test failure: the cleanup must never read clients.
type fakeEvents struct {
	t           *testing.T
	config      map[string]any
	events      []map[string]any // newest first
	adminPaths  []string         // resourcePath of the recorded admin events
	fail        map[string]int
	adminAsked  []string
	ignoreTypes bool
}

func (f *fakeEvents) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	const admin = "/admin/realms/krateo/"
	path := strings.TrimPrefix(r.URL.Path, admin)
	if s := f.fail[path]; s != 0 {
		w.WriteHeader(s)
		return
	}
	var out any
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/realms/krateo/protocol/openid-connect/token":
		out = map[string]string{"access_token": "t"}
	case r.Method != http.MethodGet || !strings.HasPrefix(r.URL.Path, admin):
		f.t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		return
	case path == "events/config":
		out = f.config
	case path == "events":
		first, _ := strconv.Atoi(r.URL.Query().Get("first"))
		limit, _ := strconv.Atoi(r.URL.Query().Get("max"))
		page := []map[string]any{}
		n := 0
		for _, e := range f.events {
			if e["type"] != r.URL.Query().Get("type") && !(f.ignoreTypes && r.URL.Query().Get("type") == "CLIENT_REGISTER") {
				continue
			}
			if n >= first && len(page) < limit {
				page = append(page, e)
			}
			n++
		}
		out = page
	case path == "admin-events":
		q := r.URL.Query().Get("resourcePath")
		f.adminAsked = append(f.adminAsked, q)
		found := []map[string]string{}
		for _, p := range f.adminPaths {
			prefix, wild := strings.CutSuffix(q, "*")
			if p == q || (wild && strings.HasPrefix(p, prefix)) {
				found = append(found, map[string]string{"resourcePath": p})
			}
		}
		out = found
	default:
		f.t.Errorf("the cleanup must read events only, got GET %s", r.URL.Path)
		return
	}
	_ = json.NewEncoder(w).Encode(out)
}

const week = 7 * 24 * time.Hour

func recordedConfig() map[string]any {
	return map[string]any{"eventsEnabled": true, "eventsExpiration": 7776000, "adminEventsEnabled": true,
		"enabledEventTypes": []string{"LOGIN", "CLIENT_REGISTER", "CLIENT_DELETE"}}
}

func event(kind, id string, age time.Duration) map[string]any {
	return map[string]any{"type": kind, "clientId": id, "time": time.Now().Add(-age).UnixMilli()}
}

func neverEnabled(t *testing.T, f *fakeEvents) ([]string, error) {
	t.Helper()
	f.t = t
	srv := httptest.NewServer(f)
	defer srv.Close()
	kc := idp.NewKeycloak(idp.KeycloakOpts{BaseURL: srv.URL + "/", Realm: "krateo", ClientID: "c", ClientSecret: "s"})
	got, err := kc.NeverEnabled(context.Background(), time.Now().Add(-week))
	ids := []string{}
	for _, r := range got {
		ids = append(ids, r.ClientID)
	}
	return ids, err
}

func TestNeverEnabledRule(t *testing.T) {
	byUser := event("CLIENT_REGISTER", "by-a-user", 10*24*time.Hour)
	byUser["userId"] = "u-1"
	f := &fakeEvents{
		config: recordedConfig(),
		events: []map[string]any{
			event("CLIENT_REGISTER", "fresh", 24*time.Hour),
			event("CLIENT_DELETE", "self-deleted", 8*24*time.Hour),
			event("CLIENT_REGISTER", "untouched-new", 8*24*time.Hour),
			event("CLIENT_REGISTER", "enabled", 9*24*time.Hour),
			event("CLIENT_REGISTER", "touched-beneath", 9*24*time.Hour),
			event("CLIENT_REGISTER", "admin-deleted", 9*24*time.Hour),
			event("CLIENT_REGISTER", "self-deleted", 9*24*time.Hour),
			byUser,
			event("CLIENT_REGISTER", "pattern*", 10*24*time.Hour),
			event("CLIENT_REGISTER", "untouched-old", 30*24*time.Hour),
		},
		adminPaths: []string{"clients/enabled", "clients/touched-beneath/protocol-mappers/models/m", "clients/admin-deleted"},
	}
	got, err := neverEnabled(t, f)
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(got) != "[untouched-old untouched-new]" {
		t.Fatalf("want exactly the two untouched registrations, oldest first, got %v", got)
	}
	for _, q := range f.adminAsked {
		if strings.Contains(q, "fresh") || strings.Contains(q, "pattern") {
			t.Fatalf("no admin-event read for a fresh or pattern-shaped id, got %q", q)
		}
	}
}

// A client deleted and registered again under the same id counts from its
// LAST registration.
func TestNeverEnabledDeletionBeforeRegistrationDoesNotHideIt(t *testing.T) {
	got, err := neverEnabled(t, &fakeEvents{config: recordedConfig(), events: []map[string]any{
		event("CLIENT_REGISTER", "again", 8*24*time.Hour),
		event("CLIENT_DELETE", "again", 9*24*time.Hour),
		event("CLIENT_REGISTER", "again", 10*24*time.Hour),
	}})
	if err != nil || fmt.Sprint(got) != "[again]" {
		t.Fatalf("want [again], got %v %v", got, err)
	}
}

func TestNeverEnabledReadsEveryPage(t *testing.T) {
	f := &fakeEvents{config: recordedConfig()}
	for i := 0; i < 250; i++ {
		f.events = append(f.events, event("CLIENT_REGISTER", fmt.Sprintf("c-%03d", i), 8*24*time.Hour+time.Duration(i)*time.Second))
	}
	got, err := neverEnabled(t, f)
	if err != nil || len(got) != 250 {
		t.Fatalf("want 250 over three pages, got %d %v", len(got), err)
	}
}

// The answer's type is checked, so a server that ignores the filter cannot
// turn another event into a registration.
func TestNeverEnabledChecksTheEventType(t *testing.T) {
	got, err := neverEnabled(t, &fakeEvents{config: recordedConfig(), ignoreTypes: true, events: []map[string]any{event("LOGIN", "portal", 9*24*time.Hour)}})
	if err != nil || len(got) != 0 {
		t.Fatalf("want none, got %v %v", got, err)
	}
}

func TestNeverEnabledRefusesWhenEventsCannotTell(t *testing.T) {
	for name, change := range map[string]func(map[string]any){
		"user events off":                 func(c map[string]any) { c["eventsEnabled"] = false },
		"admin events off":                func(c map[string]any) { c["adminEventsEnabled"] = false },
		"registrations not recorded":      func(c map[string]any) { c["enabledEventTypes"] = []string{"CLIENT_DELETE"} },
		"deletions not recorded":          func(c map[string]any) { c["enabledEventTypes"] = []string{"CLIENT_REGISTER"} },
		"kept exactly as long as the age": func(c map[string]any) { c["eventsExpiration"] = int(week.Seconds()) },
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeEvents{config: recordedConfig(), events: []map[string]any{event("CLIENT_REGISTER", "x", 8*24*time.Hour)}}
			change(f.config)
			if got, err := neverEnabled(t, f); !errors.Is(err, idp.ErrEventsNotRecorded) || len(got) != 0 {
				t.Fatalf("want ErrEventsNotRecorded and no candidate, got %v %v", got, err)
			}
		})
	}
	// Control: kept without limit (0) answers.
	f := &fakeEvents{config: recordedConfig(), events: []map[string]any{event("CLIENT_REGISTER", "x", 8*24*time.Hour)}}
	f.config["eventsExpiration"] = 0
	if got, err := neverEnabled(t, f); err != nil || len(got) != 1 {
		t.Fatalf("events kept without limit must answer, got %v %v", got, err)
	}
}

// A read that fails is a failure, never a shorter list.
func TestNeverEnabledFailedReadIsAnError(t *testing.T) {
	for _, path := range []string{"events/config", "events", "admin-events"} {
		f := &fakeEvents{config: recordedConfig(), fail: map[string]int{path: http.StatusForbidden},
			events: []map[string]any{event("CLIENT_REGISTER", "x", 8*24*time.Hour)}}
		got, err := neverEnabled(t, f)
		if err == nil || errors.Is(err, idp.ErrEventsNotRecorded) || len(got) != 0 {
			t.Fatalf("%s refused: want an error and no candidate, got %v %v", path, got, err)
		}
	}
}

// Snapshot is the same predicate with no age threshold, and reports the
// registrations deleted since: the fresh one is in, the deleted one is named.
func TestSnapshotIsTheSamePredicateWithoutTheAgeThreshold(t *testing.T) {
	f := &fakeEvents{
		t:      t,
		config: recordedConfig(),
		events: []map[string]any{
			event("CLIENT_REGISTER", "fresh", time.Minute),
			event("CLIENT_DELETE", "gone", 2*time.Hour),
			event("CLIENT_REGISTER", "gone", 3*time.Hour),
			event("CLIENT_REGISTER", "enabled", 4*time.Hour),
		},
		adminPaths: []string{"clients/enabled"},
	}
	srv := httptest.NewServer(f)
	defer srv.Close()
	kc := idp.NewKeycloak(idp.KeycloakOpts{BaseURL: srv.URL, Realm: "krateo", ClientID: "c", ClientSecret: "s"})
	snap, err := kc.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Untouched) != 1 || snap.Untouched[0].ClientID != "fresh" {
		t.Fatalf("want only the fresh untouched registration, got %+v", snap.Untouched)
	}
	if !snap.Deleted["gone"] || snap.Deleted["enabled"] || snap.Deleted["fresh"] {
		t.Fatalf("want only gone deleted, got %v", snap.Deleted)
	}
}
