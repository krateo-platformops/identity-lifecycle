// Package idp provides the identity-provider hook points invoked by the
// user lifecycle controller: disable the user account and fire an OIDC
// back-channel logout so that active sessions are killed immediately,
// while the reconcile loop de-provisions downstream identities.
package idp

import "context"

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

	// Disable disables the user account at the identity provider.
	Disable(ctx context.Context, username string) (Write, error)

	// Logout revokes every active session of the user, propagating an
	// OIDC back-channel logout to the clients that registered one.
	Logout(ctx context.Context, username string) (Write, error)
}

// A NopGateway is used when no identity-provider hook is configured: the
// account is considered already disabled (session revocation is handled
// out-of-band) and hooks are no-ops.
type NopGateway struct{}

// IsDisabled always returns true.
func (NopGateway) IsDisabled(_ context.Context, _ string) (bool, error) { return true, nil }

// Disable does nothing.
func (NopGateway) Disable(_ context.Context, _ string) (Write, error) { return Write{}, nil }

// Logout does nothing.
func (NopGateway) Logout(_ context.Context, _ string) (Write, error) { return Write{}, nil }
