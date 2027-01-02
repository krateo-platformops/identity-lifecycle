// Package idp provides the identity-provider hook points invoked by the
// user lifecycle controller: disable the user account and fire an OIDC
// back-channel logout so that active sessions are killed immediately,
// while the reconcile loop de-provisions downstream identities.
package idp

import (
	"context"

	"github.com/krateo-platformops/plumbing/kubeutil/errortext"
)

// ErrUserNotFound: the identity provider has no account of that username.
var ErrUserNotFound error = errortext.New("the identity provider has no such user")

// ErrNoAccounts: this gateway knows no accounts (no identity-provider hook).
var ErrNoAccounts error = errortext.New("no identity provider is configured")

// An Account is the identity behind a username at the identity provider.
type Account struct {
	Found bool
	ID    string // the user's id, the sub of its tokens
	// Username is the account's username now: a pinned gateway (see Pinned) finds the account after a rename too.
	Username string
	Enabled  bool // true also where the provider does not say it
	// Service: the provider says that the account belongs to a client. Not every version says it.
	Service bool
	// Issuer is the iss of the provider's tokens, as its discovery document names it. Empty when it could not be read, or when
	// it is not the iss of the token the provider gave to this client: a wrong issuer makes every identity look like another one.
	// It is there without an account too: an account that was deleted still has its names on the platform.
	Issuer string
}

// A Write is the admin write a gateway call sent to the identity provider,
// for its audit record: the HTTP method and the status the provider answered.
// The zero Write means nothing was sent (the call found its effect already
// there, or failed before sending).
type Write struct {
	// Method is the HTTP method sent; empty when nothing was sent.
	Method string
	// Status is the status code the provider answered; 0 when it did not
	// answer (a transport error).
	Status int
}

// Sent reports whether the write reached the wire.
func (w Write) Sent() bool { return w.Method != "" }

// A Gateway is the identity-provider hook point contract.
type Gateway interface {
	// IsDisabled returns true if the user account is disabled at the
	// identity provider (or does not exist there anymore).
	IsDisabled(ctx context.Context, username string) (bool, error)

	// AccountState answers IsDisabled and, for a disabled account when withSessions is set, the number of its open sessions, with one
	// token and one read of the account. A session count that cannot be read is an error, never none.
	AccountState(ctx context.Context, username string, withSessions bool) (State, error)

	// Account looks the username up. No such account is Found false, not an error.
	Account(ctx context.Context, username string) (Account, error)

	// Disable disables the user account at the identity provider.
	Disable(ctx context.Context, username string) (Write, error)

	// Enable enables the user account at the identity provider. An account
	// already enabled sends nothing (the zero Write); no account at all is
	// ErrUserNotFound.
	Enable(ctx context.Context, username string) (Write, error)

	// Logout revokes every active session of the user, propagating an
	// OIDC back-channel logout to the clients that registered one.
	Logout(ctx context.Context, username string) (Write, error)

	// ClientGrants returns the ids of the clients that still hold the user's
	// consent or an offline session of theirs, sorted; none for an account
	// that does not exist. Logout makes their older tokens stale, but keeps the
	// consent and the session entry.
	ClientGrants(ctx context.Context, username string) ([]string, error)

	// RevokeClientGrant revokes the user's consent to the client and ends its
	// offline sessions for good (enabling the account again does not revive
	// them). A grant that is already gone answers 404.
	RevokeClientGrant(ctx context.Context, username, clientID string) (Write, error)
}

// Pinned is gw for one account only: every call finds the account by this id, whatever username it is given and whatever the account is
// called by now. An account that was renamed is still found, and another one that has the username now is never reached. No id pins nothing.
func Pinned(gw Gateway, id string) Gateway {
	if p, ok := gw.(pinner); ok && id != "" {
		return p.Pinned(id)
	}
	return gw
}

type pinner interface{ Pinned(id string) Gateway }

// State is what one read of an account says.
type State struct {
	// Disabled: the account is disabled, or does not exist.
	Disabled bool
	// Gone: the account does not exist (Disabled is true as well).
	Gone bool
	// Username is the account's username now; empty when it does not exist or the gateway does not say it.
	Username string
	// Sessions: how many sessions of the account are open; asked only for a disabled account, and only when the caller wants them.
	Sessions int
	// SessionsErr: the sessions were asked for and could not be read. The account itself was read: Disabled is true, Sessions is not known.
	// An error of the read of the account is the error of AccountState, not this.
	SessionsErr error
}

// A NopGateway is used when no identity-provider hook is configured: the
// account is considered already disabled (session revocation is handled
// out-of-band) and hooks are no-ops.
type NopGateway struct{}

// AccountState says disabled, with no session.
func (NopGateway) AccountState(_ context.Context, _ string, _ bool) (State, error) {
	return State{Disabled: true}, nil
}

// IsDisabled always returns true.
func (NopGateway) IsDisabled(_ context.Context, _ string) (bool, error) { return true, nil }

// Account knows none.
func (NopGateway) Account(_ context.Context, _ string) (Account, error) {
	return Account{}, ErrNoAccounts
}

// Disable does nothing.
func (NopGateway) Disable(_ context.Context, _ string) (Write, error) { return Write{}, nil }

// Enable does nothing.
func (NopGateway) Enable(_ context.Context, _ string) (Write, error) { return Write{}, nil }

// Logout does nothing.
func (NopGateway) Logout(_ context.Context, _ string) (Write, error) { return Write{}, nil }

// ClientGrants returns none.
func (NopGateway) ClientGrants(_ context.Context, _ string) ([]string, error) { return nil, nil }

// RevokeClientGrant does nothing.
func (NopGateway) RevokeClientGrant(_ context.Context, _, _ string) (Write, error) {
	return Write{}, nil
}
