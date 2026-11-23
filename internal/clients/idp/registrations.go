package idp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ErrEventsNotRecorded: the realm does not record the events that tell a
// never-enabled registration from any other client, or does not keep them
// long enough. Nothing can be told, so nothing is listed.
var ErrEventsNotRecorded = errors.New("the realm does not record the events the cleanup reads")

const (
	eventClientRegister = "CLIENT_REGISTER"
	eventClientDelete   = "CLIENT_DELETE"
	eventsPage          = 100
)

// A Registration is a client that registered itself.
type Registration struct {
	ClientID     string
	RegisteredAt time.Time
}

// A RegistrationGateway lists self-registered clients nobody enabled.
type RegistrationGateway interface {
	// NeverEnabled returns the clients that registered themselves before
	// `before` and that no administrator touched, oldest first.
	NeverEnabled(ctx context.Context, before time.Time) ([]Registration, error)
}

// NeverEnabled reads events only (realm-management view-events):
//
//	GET /admin/realms/{realm}/events/config
//	GET /admin/realms/{realm}/events?type=..&first=N&max=100
//	GET /admin/realms/{realm}/admin-events?resourcePath=clients/{clientId}*&max=1
//
// It never reads clients: view-clients answers every client's secret. A client
// registered anonymously has its clientId as its internal id (Keycloak 26.6.3),
// so the registration event leads to the admin events' resourcePath. The
// trailing * is needed: a change beneath a client (a mapper, a scope) is
// recorded under clients/{id}/..., which an exact path does not match.
func (k *Keycloak) NeverEnabled(ctx context.Context, before time.Time) ([]Registration, error) {
	tok, err := k.token(ctx)
	if err != nil {
		return nil, err
	}
	if err := k.checkEventsRecorded(ctx, tok, before); err != nil {
		return nil, err
	}

	// Registrations are read BEFORE deletions: a client deleted in between is
	// then in the second read. Newest registration of a clientId wins.
	registered := map[string]time.Time{}
	if err := k.eachEvent(ctx, tok, eventClientRegister, func(e keycloakEvent) {
		if e.ClientID == "" || e.UserID != "" {
			return // not an anonymous registration
		}
		if at := time.UnixMilli(e.Time); at.After(registered[e.ClientID]) {
			registered[e.ClientID] = at
		}
	}); err != nil {
		return nil, err
	}
	if err := k.eachEvent(ctx, tok, eventClientDelete, func(e keycloakEvent) {
		if at, ok := registered[e.ClientID]; ok && !time.UnixMilli(e.Time).Before(at) {
			delete(registered, e.ClientID)
		}
	}); err != nil {
		return nil, err
	}

	out := []Registration{}
	for id, at := range registered {
		if !at.Before(before) {
			continue
		}
		touched, err := k.adminTouched(ctx, tok, id)
		if err != nil {
			return nil, err
		}
		if !touched {
			out = append(out, Registration{ClientID: id, RegisteredAt: at})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].RegisteredAt.Equal(out[j].RegisteredAt) {
			return out[i].RegisteredAt.Before(out[j].RegisteredAt)
		}
		return out[i].ClientID < out[j].ClientID
	})
	return out, nil
}

type keycloakEvent struct {
	Time     int64  `json:"time"`
	Type     string `json:"type"`
	ClientID string `json:"clientId"`
	UserID   string `json:"userId"`
}

// checkEventsRecorded: without every one of these a registration somebody
// enabled, or deleted, could be listed.
func (k *Keycloak) checkEventsRecorded(ctx context.Context, tok string, before time.Time) error {
	var cfg struct {
		EventsEnabled      bool     `json:"eventsEnabled"`
		EventsExpiration   int64    `json:"eventsExpiration"` // seconds; 0 = kept
		EnabledEventTypes  []string `json:"enabledEventTypes"`
		AdminEventsEnabled bool     `json:"adminEventsEnabled"`
	}
	if err := k.adminGet(ctx, tok, "events/config", nil, &cfg); err != nil {
		return err
	}
	switch {
	case !cfg.EventsEnabled:
		return fmt.Errorf("%w: user events are off", ErrEventsNotRecorded)
	case !cfg.AdminEventsEnabled:
		return fmt.Errorf("%w: admin events are off", ErrEventsNotRecorded)
	}
	for _, t := range []string{eventClientRegister, eventClientDelete} {
		if !slices.Contains(cfg.EnabledEventTypes, t) {
			return fmt.Errorf("%w: user events of type %s are not recorded", ErrEventsNotRecorded, t)
		}
	}
	kept := time.Duration(cfg.EventsExpiration) * time.Second
	if age := time.Since(before); kept > 0 && kept <= age {
		return fmt.Errorf("%w: user events are kept %s, which must exceed %s", ErrEventsNotRecorded, kept, age.Round(time.Second))
	}
	return nil
}

// eachEvent pages through the realm's events of one type, newest first. An
// event recorded while paging shifts the later pages by one, so an event can be
// read twice; callers keep one entry per client.
func (k *Keycloak) eachEvent(ctx context.Context, tok, eventType string, f func(keycloakEvent)) error {
	for first := 0; ; first += eventsPage {
		var page []keycloakEvent
		q := url.Values{"type": {eventType}, "first": {strconv.Itoa(first)}, "max": {strconv.Itoa(eventsPage)}}
		if err := k.adminGet(ctx, tok, "events", q, &page); err != nil {
			return err
		}
		for _, e := range page {
			if e.Type == eventType { // the filter, checked
				f(e)
			}
		}
		if len(page) < eventsPage {
			return nil
		}
	}
}

// adminTouched: an administrator changed, enabled or deleted the client, or
// anything beneath it.
func (k *Keycloak) adminTouched(ctx context.Context, tok, clientID string) (bool, error) {
	if strings.ContainsAny(clientID, "*%_/") {
		// Not an id Keycloak generated: a pattern character would widen the
		// match, and a client not registered anonymously is none of ours.
		return true, nil
	}
	var events []json.RawMessage
	q := url.Values{"resourcePath": {"clients/" + clientID + "*"}, "max": {"1"}}
	if err := k.adminGet(ctx, tok, "admin-events", q, &events); err != nil {
		return false, err
	}
	return len(events) > 0, nil
}

// adminGet reads {base}/admin/realms/{realm}/{path}.
func (k *Keycloak) adminGet(ctx context.Context, tok, path string, q url.Values, out any) error {
	uri := fmt.Sprintf("%s/admin/realms/%s/%s", k.baseURL(), url.PathEscape(k.opts.Realm), path)
	if len(q) > 0 {
		uri += "?" + q.Encode()
	}
	if err := k.getJSON(ctx, tok, uri, out); err != nil {
		return fmt.Errorf("keycloak: read %s: %w", path, err)
	}
	return nil
}
