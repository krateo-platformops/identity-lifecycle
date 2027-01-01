// Package authn is the client of authn's internal listener. The username check (the lookup is in lookup.go, the
// reservation in reserve.go, blocking and retiring in block.go):
//
//	POST http://<authn-release>-internal.<authn-ns>.svc:8090/usernames/check
//	Authorization: Bearer <the controller's projected ServiceAccount token, audience authn>
//	{"username":"<name>", "claimant":{"strategy":"oidc","issuer":"<iss>","subject":"<sub>"}}
//
// The claimant is optional (authn >= 0.46.0): the identity the caller expects
// to hold the name. With it, a name_claimed answer adds claimedBy "you" or
// "another", compared byte for byte with the claim authn recorded at sign-in.
//
// 200 answers the verdict ({"available":true} or {"available":false,
// "reason":..., "claimedBy":...}); anything else is authn's Status body, whose cause is
// details.causes[0].reason. The caller FAILS CLOSED on everything but a 200
// verdict: an error here means "not known to be available".
//
// The request carries the caller's trace context and baggage through the
// OTel propagators, so authn's audit row joins the controller's.
package authn

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/cabundle"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/httpx"
	"github.com/krateo-platformops/plumbing/kubeutil/errortext"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
)

// Path of the check on authn's internal listener.
const Path = "/usernames/check"

// Reasons authn gives for an unavailable name (its guard order: reserved,
// invalid, claimed / held_legacy, provisioned, bound).
const (
	ReasonInvalid         = "invalid"
	ReasonReserved        = "reserved"
	ReasonNameClaimed     = "name_claimed"
	ReasonNameHeldLegacy  = "name_held_legacy"
	ReasonNameProvisioned = "name_provisioned"
	ReasonNameBound       = "name_bound"
	// ReasonUnknown stands for a reason outside that closed set.
	ReasonUnknown = "unknown"
)

var knownReasons = map[string]bool{
	ReasonInvalid: true, ReasonReserved: true, ReasonNameClaimed: true,
	ReasonNameHeldLegacy: true, ReasonNameProvisioned: true, ReasonNameBound: true,
}

// A Verdict is authn's 200 answer.
type Verdict struct {
	Available bool
	// Reason is set when the name is not available (one of the Reason*).
	Reason string
	// ClaimedBy answers a claimant on a name_claimed verdict: ClaimedByYou
	// when the claim is the claimant's, ClaimedByAnother when authn says
	// anything else; empty without a claimant, on any other verdict, and when
	// authn does not say. Only an explicit "you" counts as this user.
	ClaimedBy string
	// SignedIn says, with ClaimedBy "you", whether the account has signed in under the name (SignedInYes) or the
	// name is only reserved (SignedInNo). SignedInUnknown when authn did not say (an authn before 0.82.0) and
	// whenever ClaimedBy is not "you": that is never "signed in".
	SignedIn string
	// Retired: authn keeps only the name, and nobody gets it (authn >= 0.123.0, beside a name_claimed reason only).
	Retired bool
}

// The SignedIn answers.
const (
	SignedInYes = "yes"
	SignedInNo  = "no"
	// SignedInUnknown is the zero value: authn did not say.
	SignedInUnknown = ""
)

// The claimedBy answers.
const (
	ClaimedByYou     = "you"
	ClaimedByAnother = "another"
)

// A Claimant is the identity the caller expects to hold the name: for a
// Keycloak user, strategy oidc, the realm issuer exactly as in its ID tokens,
// and the user's id.
type Claimant struct {
	Strategy string `json:"strategy"`
	Issuer   string `json:"issuer"`
	Subject  string `json:"subject"`
}

// A Class sorts the failures for the caller's condition: a misconfigured
// opt-in or caller (401/403), a request authn refused (400), or authn not
// answering a verdict (503, a transport error, an unreadable answer).
type Class string

const (
	ClassMisconfigured Class = "Misconfigured"
	ClassRejected      Class = "Rejected"
	ClassUnavailable   Class = "Unavailable"
)

// An Error is any outcome that is not a verdict.
type Error struct {
	Class Class
	// Status is the HTTP status authn answered (0 when it did not answer).
	Status int
	// Cause is authn's details.causes[0].reason (or its Status reason), e.g.
	// UsernameCheckNotAllowed; for a failure before or without an answer, a
	// closed literal of this client (NoToken, Transport, UnreadableAnswer).
	Cause string
	// RetryAfter is what authn's Retry-After header said; 0 when it said nothing.
	RetryAfter time.Duration
	// call names the call in the two texts; empty is the check.
	call string
}

func (e *Error) name() string {
	if e.call == "" {
		return "check"
	}
	return e.call
}

func (e *Error) Error() string {
	if e.Status != 0 {
		return fmt.Sprintf("authn username %s: %s (HTTP %d, %s)", e.name(), e.Cause, e.Status, e.Class)
	}
	return fmt.Sprintf("authn username %s: %s (%s)", e.name(), e.Cause, e.Class)
}

// Unwrap is the public text: the class, the status and, when it is one of this client's own words, the cause. A cause that authn
// answered is not part of it.
func (e *Error) Unwrap() error {
	public := "authn username " + e.name() + " failed (" + string(e.Class)
	if e.Status != 0 {
		public += fmt.Sprintf(", HTTP %d", e.Status)
	}
	switch e.Cause {
	case "IncompleteIdentity", "NoToken", "BadURL", "CABundle", "CertificateUntrusted", "Transport", "PlainHTTPToHTTPS", "UnreadableAnswer":
		public += ", " + e.Cause
	}
	return errortext.NewError(public+")", nil)
}

// Unanswered says that nothing was learned: authn was not reached or did not answer in time, answered 429 or 5xx, or
// refused this caller or could not be called as configured. An answer that was understood or not, about the question
// itself, is not one.
func (e *Error) Unanswered() bool {
	switch e.Class {
	case ClassMisconfigured:
		return true
	case ClassUnavailable:
		return e.Status == 0 || e.Status == http.StatusTooManyRequests || e.Status >= http.StatusInternalServerError
	}
	return false
}

// Reach opens a connection to authn's internal listener and closes it: whether the network lets this process there. It
// sends nothing.
func (c *Client) Reach(ctx context.Context) error {
	u, err := url.Parse(c.cfg.URL)
	if err != nil || u.Hostname() == "" {
		return &Error{Class: ClassMisconfigured, Cause: "BadURL", call: "reach"}
	}
	port := u.Port()
	if port == "" {
		port = "80"
		if u.Scheme == "https" {
			port = "443"
		}
	}
	conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", net.JoinHostPort(u.Hostname(), port))
	if err != nil {
		return &Error{Class: ClassUnavailable, Cause: "Transport", call: "reach"}
	}
	return conn.Close()
}

// A Write is what the call sent, for its audit record: the method once the
// request was built, and the status authn answered.
type Write struct {
	Method string
	Status int
}

// Config configures the client.
type Config struct {
	// URL is authn's internal base URL, e.g. http://authn-internal.krateo-system.svc:8090.
	URL string
	// TokenFile is the projected ServiceAccount token (audience authn),
	// re-read on every call: the kubelet rotates it.
	TokenFile string
	// Propagator injects the trace context and baggage
	// (otel.GetTextMapPropagator() when nil).
	Propagator propagation.TextMapPropagator
	// CAFile, when set, is a PEM bundle (a trust-manager Bundle's ConfigMap key) that the client
	// trusts EXACTLY for authn's HTTPS internal listener (authn >= 0.49.0, internal.tls), re-read
	// when it changes. Empty: the default transport (plain http, or a publicly trusted https URL).
	CAFile string
	// HTTP is the client (a 10s-timeout default when nil; with CAFile, its transport trusts CAFile).
	HTTP *http.Client
	// UsernameReserve switches Reserve and Release on. Off (the default), they send nothing and answer Off: the
	// caller goes on without a reservation. On needs an authn whose check says signedIn (>= 0.82.0).
	UsernameReserve bool
}

// A Client calls authn's username check.
type Client struct {
	cfg Config
	ca  *cabundle.Transport
}

// New returns a Client.
func New(cfg Config) *Client {
	cfg.URL = strings.TrimSuffix(cfg.URL, "/")
	c := &Client{cfg: cfg}
	if cfg.HTTP == nil {
		c.cfg.HTTP = &http.Client{Timeout: 10 * time.Second}
	}
	if c.cfg.HTTP.CheckRedirect == nil { // the token and the username go to the configured address only
		h := *c.cfg.HTTP
		h.CheckRedirect = httpx.NoRedirect
		c.cfg.HTTP = &h
	}
	if cfg.CAFile != "" {
		c.ca = cabundle.New(cfg.CAFile, false) // authn's internal listener: exactly its CA, never the system roots
		h := *c.cfg.HTTP
		h.Transport = c.ca
		c.cfg.HTTP = &h
	}
	return c
}

// Address is authn's endpoint, for the audit record's server.address.
func (c *Client) Address() string { return c.cfg.URL }

// maxAnswer bounds what is read of an answer.
const maxAnswer = 64 << 10

// plainHTTPToHTTPS is the body of Go's TLS server's 400 to a plain-HTTP request (net/http).
const plainHTTPToHTTPS = "Client sent an HTTP request to an HTTPS server"

type status struct {
	Reason  string `json:"reason"`
	Details struct {
		Causes []struct {
			Reason string `json:"reason"`
		} `json:"causes"`
	} `json:"details"`
}

// answer is what authn said to one POST.
type answer struct {
	status int
	raw    []byte
	w      Write
	// retryAfter is the answer's Retry-After header, read; 0 without one.
	retryAfter time.Duration
}

// post sends a JSON body to path on authn's internal listener, with the projected token and the trace context. A
// non-nil *Error means there is no usable answer (no token, a bad URL or CA, a transport failure, an unreadable
// answer); the Write is then still what was sent. It follows no redirect.
func (c *Client) post(ctx context.Context, path string, body []byte) (answer, *Error) {
	tok, err := os.ReadFile(c.cfg.TokenFile)
	if err != nil || len(bytes.TrimSpace(tok)) == 0 {
		return answer{}, &Error{Class: ClassMisconfigured, Cause: "NoToken"}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.URL+path, bytes.NewReader(body))
	if err != nil {
		return answer{}, &Error{Class: ClassMisconfigured, Cause: "BadURL"}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+string(bytes.TrimSpace(tok)))
	prop := c.cfg.Propagator
	if prop == nil {
		prop = otel.GetTextMapPropagator()
	}
	prop.Inject(ctx, propagation.HeaderCarrier(req.Header))

	a := answer{w: Write{Method: http.MethodPost}}
	if c.ca != nil {
		// A missing or empty CA bundle is a misconfiguration, not authn being unavailable: say so
		// before dialling, rather than as an opaque transport error.
		if _, err := c.ca.Current(); err != nil {
			return a, &Error{Class: ClassMisconfigured, Cause: "CABundle"}
		}
	}
	res, err := c.cfg.HTTP.Do(req)
	if err != nil {
		// authn's certificate not signed by the trusted CA (wrong bundle, or https without one) is a
		// misconfiguration to fix, not authn being down.
		var verr *tls.CertificateVerificationError
		if errors.As(err, &verr) {
			return a, &Error{Class: ClassMisconfigured, Cause: "CertificateUntrusted"}
		}
		return a, &Error{Class: ClassUnavailable, Cause: "Transport"}
	}
	defer res.Body.Close()
	a.status, a.w.Status = res.StatusCode, res.StatusCode
	a.retryAfter = retryAfter(res.Header.Get("Retry-After"), time.Now())
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxAnswer))
	a.raw = raw
	// Plain http to authn's HTTPS internal listener: Go's TLS server answers this fixed 400 and closes
	// the connection, so the read may also fail part-way. It is a misconfigured url (http:// where
	// authn serves https), not authn being unavailable or refusing the request: say so.
	if res.StatusCode == http.StatusBadRequest && bytes.Contains(raw, []byte(plainHTTPToHTTPS)) {
		return a, &Error{Class: ClassMisconfigured, Status: res.StatusCode, Cause: "PlainHTTPToHTTPS"}
	}
	// A 200 cut short is not told from one that cannot be read, so Unanswered is false for it: the caller refuses either way.
	if err != nil {
		return a, &Error{Class: ClassUnavailable, Status: res.StatusCode, Cause: "UnreadableAnswer"}
	}
	return a, nil
}

// Check asks authn whether username is available. A nil error comes with a
// verdict; any other outcome is an *Error, and the caller fails closed.
// Check asks whether username is available; a non-nil claimant also asks
// whose claim holds it.
func (c *Client) Check(ctx context.Context, username string, claimant *Claimant) (Verdict, Write, error) {
	body, _ := json.Marshal(struct {
		Username string    `json:"username"`
		Claimant *Claimant `json:"claimant,omitempty"`
	}{username, claimant})
	ans, perr := c.post(ctx, Path, body)
	if perr != nil {
		return Verdict{}, ans.w, perr
	}
	w, raw := ans.w, ans.raw
	if ans.status == http.StatusOK {
		var v struct {
			Available *bool  `json:"available"`
			Reason    string `json:"reason"`
			ClaimedBy string `json:"claimedBy"`
			SignedIn  *bool  `json:"signedIn"`
			Retired   bool   `json:"retired"`
		}
		if json.Unmarshal(raw, &v) != nil || v.Available == nil {
			return Verdict{}, w, &Error{Class: ClassUnavailable, Status: ans.status, Cause: "UnreadableAnswer"}
		}
		if *v.Available {
			return Verdict{Available: true}, w, nil
		}
		reason := v.Reason
		if !knownReasons[reason] {
			reason = ReasonUnknown
		}
		by, signed := "", SignedInUnknown
		if claimant != nil && reason == ReasonNameClaimed {
			// An authn that sends no claimedBy at all says neither.
			if v.ClaimedBy != "" {
				by = ClaimedByAnother
			}
			if v.ClaimedBy == ClaimedByYou {
				by = ClaimedByYou
				// authn >= 0.82.0 says whether the account has signed in or the name is only reserved
				// (the field exists only with claimedBy "you"). Missing is unknown, never "signed in".
				if v.SignedIn != nil && *v.SignedIn {
					signed = SignedInYes
				} else if v.SignedIn != nil {
					signed = SignedInNo
				}
			}
		}
		return Verdict{Available: false, Reason: reason, ClaimedBy: by, SignedIn: signed,
			Retired: v.Retired && reason == ReasonNameClaimed && by != ClaimedByYou}, w, nil
	}

	return Verdict{}, w, refusal(ans)
}

// refusal reads an answer that is not a 200: authn's Status body and its Retry-After.
func refusal(ans answer) *Error {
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
	class := ClassUnavailable
	switch {
	case ans.status == http.StatusUnauthorized || ans.status == http.StatusForbidden:
		class = ClassMisconfigured
	case ans.status == http.StatusBadRequest:
		class = ClassRejected
	}
	return &Error{Class: class, Status: ans.status, Cause: closedCause(cause), RetryAfter: ans.retryAfter}
}

// retryAfter reads a Retry-After header.
func retryAfter(v string, now time.Time) time.Duration { return httpx.RetryAfter(v, now) }

// closedCause keeps a cause to a bare identifier (it goes into a condition
// reason): anything else becomes Unknown.
func closedCause(s string) string {
	if s == "" || len(s) > 64 {
		return "Unknown"
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9') {
			return "Unknown"
		}
	}
	return s
}

// AsError returns err as an *Error, if it is one.
func AsError(err error) (*Error, bool) {
	var e *Error
	ok := errors.As(err, &e)
	return e, ok
}
