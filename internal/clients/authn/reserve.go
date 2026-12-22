package authn

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
)

// Reserving a username for one identity before its first sign-in (authn >= 0.82.0):
//
//	POST <authn>/usernames/reserve   {"username": "<name>", "claimant": {"strategy": "oidc", "issuer": "<iss>", "subject": "<id>"}}
//	POST <authn>/usernames/release   the same body
//
// The answers are authn's table (docs/api.md, "/usernames/reserve and /usernames/release answers"). Every outcome is
// a Result, never an error, and belongs to exactly ONE of four classes, so that a caller cannot forget a case:
//
//	Done()        go on: Reserved, Released, InUse, Off
//	RetrySoon()   nothing was decided: try again with a growing delay (Unavailable)
//	RetrySlowly() an operator has to do something; the object waits with the Message and goes on by itself once it
//	              is fixed (NotAllowed, Misconfigured)
//	Final()       this name cannot be used; the caller fails with a clear reason (Taken, Invalid)
//
// Reserve is safe to repeat (an answer "changed": false is still Reserved). The Message names the username and never
// the claimant (no subject, no issuer, no address).

// Paths of the two calls on authn's internal listener.
const (
	ReservePath = "/usernames/reserve"
	ReleasePath = "/usernames/release"
)

// An Outcome is what authn (or this client) answered to a reserve or a release.
type Outcome string

const (
	// Reserved: the name is held for the claimant (Changed: written now, or false: it already was).
	Reserved Outcome = "Reserved"
	// Released: the unused reservation is gone (Changed true), or there was nothing to release (Changed false).
	Released Outcome = "Released"
	// InUse: release only, 409 NameInUse: the person has signed in and the name stays with the account. Go on.
	InUse Outcome = "InUse"
	// Off: reserving is switched off on this installation; nothing was sent. Go on without a reservation.
	Off Outcome = "Off"
	// Unavailable: authn did not decide (503, a transport failure, an answer that could not be read).
	Unavailable Outcome = "Unavailable"
	// NotAllowed: authn refuses this service (403 UsernameReserveNotAllowed): the mapping lacks the opt-in.
	NotAllowed Outcome = "NotAllowed"
	// Misconfigured: this client cannot call authn as configured (no token, a CA or URL that does not fit, other
	// 401/403, a 400 that says the request was malformed).
	Misconfigured Outcome = "Misconfigured"
	// Taken: 409 on reserve: another account holds the name, or it is bound, provisioned, held or reserved.
	Taken Outcome = "Taken"
	// Invalid: 422 NameInvalid: not a name authn issues.
	Invalid Outcome = "Invalid"
)

// A Result is the answer to Reserve or Release.
type Result struct {
	Outcome Outcome
	// Changed: for Reserved, the shell was written now; for Released, a reservation was deleted.
	Changed bool
	// Cause is authn's details.causes[0].reason (NameClaimed, NameBound, NameProvisioned, NameHeldLegacy,
	// NameReserved, NameInvalid, NameInUse, UsernameReserveNotAllowed, UsernameReserveFailed ...), or one of this
	// client's closed words (NoToken, BadURL, CABundle, CertificateUntrusted, PlainHTTPToHTTPS, Transport,
	// UnreadableAnswer). A bare identifier, fit for a condition reason.
	Cause string
	// Username is the name asked about, for the Message.
	Username string
}

// Done: go on with the work (the name is held, or nothing needed releasing, or reserving is off).
func (r Result) Done() bool {
	switch r.Outcome {
	case Reserved, Released, InUse, Off:
		return true
	}
	return false
}

// RetrySoon: nothing was decided; try again soon, with a growing delay.
func (r Result) RetrySoon() bool { return r.Outcome == Unavailable }

// RetrySlowly: an operator has to act (the opt-in, the credentials, the URL); the caller keeps the object waiting
// with Message and goes on by itself once it works.
func (r Result) RetrySlowly() bool { return r.Outcome == NotAllowed || r.Outcome == Misconfigured }

// Final: this name cannot be used.
func (r Result) Final() bool { return r.Outcome == Taken || r.Outcome == Invalid }

// Message is one sentence for a condition or an event. It names the username and nothing of the claimant.
func (r Result) Message() string {
	u := fmt.Sprintf("%q", r.Username)
	switch r.Outcome {
	case Reserved:
		if r.Changed {
			return "the username " + u + " is reserved for this account"
		}
		return "the username " + u + " was already reserved for this account"
	case Released:
		if r.Changed {
			return "the reservation of the username " + u + " was released"
		}
		return "nothing to release for the username " + u
	case InUse:
		return "the username " + u + " stays with the account: it has signed in"
	case Off:
		return "names aren't reserved on this installation"
	case Unavailable:
		return "authn did not decide on the username " + u + " (" + r.Cause + "); it is tried again"
	case NotAllowed:
		return "authn does not allow this service to reserve names: set spec.usernameReserve.allowed: true on its ServiceAccount mapping (needs authn and authn-crds 0.82.0 or later); retried"
	case Misconfigured:
		return "this service cannot call authn's username reservation (" + r.Cause + "): fix its credentials or address; retried"
	case Taken:
		return "the username " + u + " cannot be used: " + takenWhy(r.Cause)
	case Invalid:
		return "the username " + u + " is not a name authn issues"
	}
	return "unknown outcome"
}

func takenWhy(cause string) string {
	switch cause {
	case "NameClaimed":
		return "another account holds it"
	case "NameBound":
		return "a RoleBinding or ClusterRoleBinding already names it"
	case "NameProvisioned":
		return "an administrator provisioned it as a user or service"
	case "NameHeldLegacy":
		return "an older entry holds it and an administrator has to decide"
	case "NameReserved":
		return "it is a reserved name"
	}
	return "authn holds it (" + cause + ")"
}

// A Reserver is the client's reservation calls, for the callers that are given one (and their stand-ins).
type Reserver interface {
	Reserve(ctx context.Context, username string, claimant Claimant) (Result, Write)
	Release(ctx context.Context, username string, claimant Claimant) (Result, Write)
}

var _ Reserver = (*Client)(nil)

// Reserve holds username for the claimant. Off, nothing is sent and the Result is Off.
func (c *Client) Reserve(ctx context.Context, username string, claimant Claimant) (Result, Write) {
	return c.reserveCall(ctx, ReservePath, username, claimant)
}

// Release deletes the claimant's unused reservation of username. Off, nothing is sent and the Result is Off.
func (c *Client) Release(ctx context.Context, username string, claimant Claimant) (Result, Write) {
	return c.reserveCall(ctx, ReleasePath, username, claimant)
}

func (c *Client) reserveCall(ctx context.Context, path, username string, claimant Claimant) (Result, Write) {
	res := Result{Username: username}
	if !c.cfg.UsernameReserve {
		res.Outcome = Off
		return res, Write{}
	}
	body, _ := json.Marshal(struct {
		Username string   `json:"username"`
		Claimant Claimant `json:"claimant"`
	}{username, claimant})
	ans, perr := c.post(ctx, path, body)
	if perr != nil {
		res.Cause = perr.Cause
		res.Outcome = Unavailable
		if perr.Class == ClassMisconfigured {
			res.Outcome = Misconfigured
		}
		return res, ans.w
	}
	reserve := path == ReservePath
	if ans.status == http.StatusOK {
		var v struct {
			Reserved *bool `json:"reserved"`
			Changed  *bool `json:"changed"`
			Released *bool `json:"released"`
		}
		if json.Unmarshal(ans.raw, &v) != nil {
			res.Outcome, res.Cause = Unavailable, "UnreadableAnswer"
			return res, ans.w
		}
		switch {
		case reserve && v.Reserved != nil && *v.Reserved && v.Changed != nil:
			res.Outcome, res.Changed = Reserved, *v.Changed
		case !reserve && v.Released != nil:
			res.Outcome, res.Changed = Released, *v.Released
		default:
			res.Outcome, res.Cause = Unavailable, "UnreadableAnswer"
		}
		return res, ans.w
	}

	cause := "Unknown"
	var st status
	if json.Unmarshal(ans.raw, &st) == nil {
		switch {
		case len(st.Details.Causes) > 0 && st.Details.Causes[0].Reason != "":
			cause = st.Details.Causes[0].Reason
		case st.Reason != "":
			cause = st.Reason
		}
	}
	res.Cause = closedCause(cause)
	switch ans.status {
	case http.StatusConflict:
		switch {
		case reserve:
			res.Outcome = Taken
		case res.Cause == "NameInUse":
			res.Outcome = InUse
		default:
			res.Outcome = Unavailable // a 409 authn's table does not give for a release: nothing is known
		}
	case http.StatusUnprocessableEntity:
		res.Outcome = Invalid
	case http.StatusForbidden:
		res.Outcome = Misconfigured
		if res.Cause == "UsernameReserveNotAllowed" {
			res.Outcome = NotAllowed
		}
	case http.StatusUnauthorized, http.StatusBadRequest:
		res.Outcome = Misconfigured
	default: // 503 UsernameReserveFailed, and anything else authn's table does not give
		res.Outcome = Unavailable
	}
	return res, ans.w
}
