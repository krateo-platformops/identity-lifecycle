// Package authn is the client of authn's internal username check:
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
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/httpx"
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
	// when the claim is the claimant's, ClaimedByAnother otherwise; empty
	// without a claimant or on any other verdict. A value outside the two is
	// read as ClaimedByAnother: only an explicit "you" counts as this user.
	ClaimedBy string
}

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
}

func (e *Error) Error() string {
	if e.Status != 0 {
		return fmt.Sprintf("authn username check: %s (HTTP %d, %s)", e.Cause, e.Status, e.Class)
	}
	return fmt.Sprintf("authn username check: %s (%s)", e.Cause, e.Class)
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
}

// A Client calls authn's username check.
type Client struct {
	cfg Config
	ca  *caTransport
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
		c.ca = newCATransport(cfg.CAFile)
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

// Check asks authn whether username is available. A nil error comes with a
// verdict; any other outcome is an *Error, and the caller fails closed.
// Check asks whether username is available; a non-nil claimant also asks
// whose claim holds it.
func (c *Client) Check(ctx context.Context, username string, claimant *Claimant) (Verdict, Write, error) {
	tok, err := os.ReadFile(c.cfg.TokenFile)
	if err != nil || len(bytes.TrimSpace(tok)) == 0 {
		return Verdict{}, Write{}, &Error{Class: ClassMisconfigured, Cause: "NoToken"}
	}
	body, _ := json.Marshal(struct {
		Username string    `json:"username"`
		Claimant *Claimant `json:"claimant,omitempty"`
	}{username, claimant})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.URL+Path, bytes.NewReader(body))
	if err != nil {
		return Verdict{}, Write{}, &Error{Class: ClassMisconfigured, Cause: "BadURL"}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+string(bytes.TrimSpace(tok)))
	prop := c.cfg.Propagator
	if prop == nil {
		prop = otel.GetTextMapPropagator()
	}
	prop.Inject(ctx, propagation.HeaderCarrier(req.Header))

	w := Write{Method: http.MethodPost}
	if c.ca != nil {
		// A missing or empty CA bundle is a misconfiguration, not authn being unavailable: say so
		// before dialling, rather than as an opaque transport error.
		if _, err := c.ca.current(); err != nil {
			return Verdict{}, w, &Error{Class: ClassMisconfigured, Cause: "CABundle"}
		}
	}
	res, err := c.cfg.HTTP.Do(req)
	if err != nil {
		// authn's certificate not signed by the trusted CA (wrong bundle, or https without one) is a
		// misconfiguration to fix, not authn being down.
		var verr *tls.CertificateVerificationError
		if errors.As(err, &verr) {
			return Verdict{}, w, &Error{Class: ClassMisconfigured, Cause: "CertificateUntrusted"}
		}
		return Verdict{}, w, &Error{Class: ClassUnavailable, Cause: "Transport"}
	}
	defer res.Body.Close()
	w.Status = res.StatusCode
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxAnswer))
	// Plain http to authn's HTTPS internal listener: Go's TLS server answers this fixed 400 and closes
	// the connection, so the read may also fail part-way. It is a misconfigured url (http:// where
	// authn serves https), not authn being unavailable or refusing the request: say so.
	if res.StatusCode == http.StatusBadRequest && bytes.Contains(raw, []byte(plainHTTPToHTTPS)) {
		return Verdict{}, w, &Error{Class: ClassMisconfigured, Status: res.StatusCode, Cause: "PlainHTTPToHTTPS"}
	}
	if err != nil {
		return Verdict{}, w, &Error{Class: ClassUnavailable, Status: res.StatusCode, Cause: "UnreadableAnswer"}
	}

	if res.StatusCode == http.StatusOK {
		var v struct {
			Available *bool  `json:"available"`
			Reason    string `json:"reason"`
			ClaimedBy string `json:"claimedBy"`
		}
		if json.Unmarshal(raw, &v) != nil || v.Available == nil {
			return Verdict{}, w, &Error{Class: ClassUnavailable, Status: res.StatusCode, Cause: "UnreadableAnswer"}
		}
		if *v.Available {
			return Verdict{Available: true}, w, nil
		}
		reason := v.Reason
		if !knownReasons[reason] {
			reason = ReasonUnknown
		}
		by := ""
		if claimant != nil && reason == ReasonNameClaimed {
			by = ClaimedByAnother
			if v.ClaimedBy == ClaimedByYou {
				by = ClaimedByYou
			}
		}
		return Verdict{Available: false, Reason: reason, ClaimedBy: by}, w, nil
	}

	cause := "Unknown"
	var st status
	if json.Unmarshal(raw, &st) == nil {
		switch {
		case len(st.Details.Causes) > 0 && st.Details.Causes[0].Reason != "":
			cause = st.Details.Causes[0].Reason
		case st.Reason != "":
			cause = st.Reason
		}
	}
	cause = closedCause(cause)
	class := ClassUnavailable
	switch {
	case res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden:
		class = ClassMisconfigured
	case res.StatusCode == http.StatusBadRequest:
		class = ClassRejected
	}
	return Verdict{}, w, &Error{Class: class, Status: res.StatusCode, Cause: cause}
}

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
