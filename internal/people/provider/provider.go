// Package provider is what the people service reads at the identity provider. It only reads.
package provider

import (
	"context"
	"errors"
	"time"
)

// An Unanswered is a read that got no answer to what was asked: the provider was not reached or did not answer in time,
// answered 429 or 5xx, or refused this service itself. Nothing was learned about anybody.
type Unanswered struct {
	Err error
	// RetryAfter is what the provider said; 0 when it said nothing.
	RetryAfter time.Duration
	// TokenRefused: the provider gave the token and then refused it (401 or 403).
	TokenRefused bool
	// OneThing: the provider answered, with an error about what was asked: another read may be answered. False when the
	// provider as a whole gave no answer. It says nothing when the error is ErrNoToken too.
	OneThing bool
}

// Error implements error.
func (u *Unanswered) Error() string { return u.Err.Error() }

// Unwrap gives the cause.
func (u *Unanswered) Unwrap() error { return u.Err }

// Every error that is not ErrNotFound means "could not be read": never an empty or a shortened answer.
var (
	ErrNotFound = errors.New("provider: not found")
	// ErrNoToken: this service got no token from the provider, whatever the reason: it can read nothing.
	ErrNoToken = errors.New("provider: no token")
	// ErrCapped: there are more than the caller's cap.
	ErrCapped = errors.New("provider: more than the cap")
	// ErrClientSecrets: the provider shows this service the secrets of clients. It must not be able to read them.
	ErrClientSecrets = errors.New("provider: client secrets are shown to this service")
)

// An Account is one account at the provider.
type Account struct {
	ID, Username, FirstName, LastName, Email string
	Enabled                                  bool
	FederationLink                           string // "" for an account the provider holds itself
}

// A Group is one group, with its full path.
type Group struct{ ID, Path string }

// SignIn is what an account has to sign in with.
type SignIn struct {
	Password      bool
	Passkey       bool
	Link          bool // to an enabled outside provider that signs people in
	StorePassword bool // a password held by a user store the provider reads
}

// Possible says whether there is anything to sign in with.
func (s SignIn) Possible() bool { return s.Password || s.Passkey || s.Link || s.StorePassword }

// A Provider reads accounts and groups.
type Provider interface {
	// Issuer is the issuer exactly as in the ID tokens (the discovery document).
	Issuer(ctx context.Context) (string, error)
	Account(ctx context.Context, id string) (Account, error)
	// ByUsername matches the whole username exactly.
	ByUsername(ctx context.Context, username string) (Account, error)
	// Search is one page. Service accounts are not wanted, and none are filtered by the caller of the provider.
	Search(ctx context.Context, query string, first, limit int) ([]Account, error)
	// Group is the group with this full path.
	Group(ctx context.Context, path string) (Group, error)
	// Subgroups are the direct children.
	Subgroups(ctx context.Context, id string) ([]Group, error)
	// Members are the direct members only, service accounts included; ErrCapped above max, never a short list.
	Members(ctx context.Context, id string, max int) ([]Account, error)
	SignIn(ctx context.Context, a Account) (SignIn, error)
	// Linked says whether an outside provider or a user store knows the account as well: deleted, it could come back.
	Linked(ctx context.Context, a Account) (bool, error)
	// ServiceAccountIDs are the account ids of every client with service accounts on: complete, or an error.
	ServiceAccountIDs(ctx context.Context) (map[string]bool, error)
}
