// Package idpevents reads an identity provider's own stored events (the user events a provider such as Keycloak keeps
// for a realm) and writes them as audit records of the identity_provider writer class, so that every sign-in to every
// application of the realm can be found in the audit trail.
//
// The reader fetches through the provider's admin API, never through its log. A record counts as written only once
// the collector has accepted it; only then does the stored position move on. Nothing is skipped when the provider or
// the collector is away: the reader retries with back-off and says, in a metric and in its log, that it is behind.
//
// Only user events are read today. The admin events of a provider are a second source of the same shape: a new Source
// method and a mapping next to mapping.go, nothing else changes.
package idpevents

import (
	"context"
	"errors"

	"github.com/krateo-platformops/audit"
)

// Scope is the instrumentation scope of the reader's records: the population a query for the identity_provider
// writer selects.
const Scope = "github.com/krateo-platformops/identity-lifecycle/audit/idp"

// UserEvent is one stored user event of the provider, as the admin API returns it. Only the fields the mapping reads
// are decoded: nothing else of the provider's answer is kept, so it cannot reach a record or a log line by accident.
type UserEvent struct {
	// ID is the provider's own id of the event (a UUID for Keycloak): the key readers deduplicate by.
	ID string `json:"id"`
	// Time is the event's time in milliseconds since the Unix epoch.
	Time int64 `json:"time"`
	// Type is the provider's own type, such as LOGIN_ERROR.
	Type string `json:"type"`
	// ClientID is the application the person used.
	ClientID string `json:"clientId"`
	// UserID is the provider's id of the account the event is about, when it knows one.
	UserID string `json:"userId"`
	// IPAddress is the exact address the provider saw.
	IPAddress string `json:"ipAddress"`
	// SessionID is the provider's id of the session the event belongs to, when it has one. It is carried so that the
	// record's session hash is one line once the audit library has the key; it is never logged and never written as it is.
	SessionID string `json:"sessionId,omitempty"`
	// Error is the provider's code for why the event failed.
	Error string `json:"error"`
	// Details are the provider's free-form details. The mapping reads only the keys on its allow-list.
	Details map[string]string `json:"details"`
}

// Account is what the provider says about an account, looked up by id.
type Account struct {
	// Name is the account's name at the time of the look-up.
	Name string
	// Service is true for the account of a program (a client's service account).
	Service bool
}

// ErrNotFound is the provider's answer that the account does not exist (any more). It is the only answer that means
// "gone"; every other failure is transient.
var ErrNotFound = errors.New("idpevents: not found")

// A Source is the provider's event store and account directory.
type Source interface {
	// UserEvents returns the stored user events with a time at or after from (milliseconds), oldest first, at most
	// max of them. Events with the same time may come in any order. Paging is by time: the caller asks again from the
	// last time it saw and ignores the ids it already has.
	UserEvents(ctx context.Context, from int64, max int) ([]UserEvent, error)
	// Account looks an account up by the provider's id. ErrNotFound means it is gone.
	Account(ctx context.Context, id string) (Account, error)
}

// A Sink takes the audit records and says which of them the collector has accepted.
type Sink interface {
	// Emit hands one record over. The error is the library's EmitChecked error.
	Emit(ctx context.Context, ev audit.Event) error
	// Flush sends what is queued to the collector and returns when that was tried.
	Flush(ctx context.Context) error
	// Accepted reports whether the collector accepted the record of this event of this realm.
	Accepted(realm, id string) bool
	// Waiting reports whether the record of this event was handed over and is not known to be lost: it is still on its way to the
	// collector, or accepted. It must not be handed over again.
	Waiting(realm, id string) bool
	// Forget drops what the sink remembers of the acceptance of this event. The reader calls it once the position that
	// protects the event is stored, so that a long backlog does not pile up in memory.
	Forget(realm, id string)
}
