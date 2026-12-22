package provisioning

import (
	"context"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/authn"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
)

// The krateo.action logical verbs of a reservation, next to ActionNameCheck.
const (
	ActionReserve = "username.reserve"
	ActionRelease = "username.release"
)

// The closed-set record bodies of a reservation.
const (
	BodyReserved      = "username reserved"
	BodyReserveFailed = "username reservation failed"
	BodyReleased      = "username released"
	BodyReleaseFailed = "username release failed"
)

// Reserve holds the username for the account before the person signs in, so that nobody
// else gets it in between. Where names are not reserved nothing is sent, and the result
// is done. Repeating it is safe.
func (s *Steps) Reserve(ctx context.Context, r Request, c authn.Claimant) authn.Result {
	res, w := s.Reservations.Reserve(WithSession(ctx, r.Cause.UID), r.Username, c)
	s.recordReservation(ctx, r, ActionReserve, BodyReserved, BodyReserveFailed, res, w)
	return res
}

// Release gives up a reservation nobody used. A name the person has signed in under stays
// with the account, and the result is done all the same.
func (s *Steps) Release(ctx context.Context, r Request, c authn.Claimant) authn.Result {
	res, w := s.Reservations.Release(WithSession(ctx, r.Cause.UID), r.Username, c)
	s.recordReservation(ctx, r, ActionRelease, BodyReleased, BodyReleaseFailed, res, w)
	return res
}

func (s *Steps) recordReservation(ctx context.Context, r Request, action, success, failure string, res authn.Result, w authn.Write) {
	if res.Outcome == authn.Off {
		return // nothing was sent
	}
	Emit(ctx, s.Audit, r, Record{Action: action, Verb: "post", Address: s.Names.Address(), Success: success, Failure: failure,
		Write: idp.Write{Method: w.Method, Status: w.Status}})
}
