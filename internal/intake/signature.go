package intake

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// HubSpot request signatures, as HubSpot's "Validating requests" guide
// (https://developers.hubspot.com/docs/apps/legacy-apps/authentication/validating-requests)
// defines them, both signed with the HubSpot app's client secret:
//
//   - v3: X-HubSpot-Signature-v3 = base64(HMAC-SHA256(secret,
//     method + uri + body + timestamp)), timestamp = X-HubSpot-Request-Timestamp
//     (milliseconds); a request older than 5 minutes is rejected; in the uri,
//     the percent-encodings of : / ? @ ! $ ' ( ) * , ; are decoded.
//   - v2: X-HubSpot-Signature-Version: v2 and X-HubSpot-Signature =
//     hex(SHA-256(secret + method + uri + body)), uri exactly as requested.
//     The guide, and the knowledge-base article on workflow webhooks, name
//     v2 as the signature of a workflow "Send a webhook" action. It has no
//     timestamp: a replay is answered as a duplicate (one request per email).
//
// A request carrying v3 is verified on v3 only.
//
// v2 has no timestamp: a captured v2 request could be replayed for ever (and
// revive a request an administrator deleted). So a v2 request must carry its
// freshness INSIDE the signed body: the field V2TimestampField (a workflow
// body key mapped to the contact's last form-submission time), epoch
// milliseconds or RFC 3339, within V2MaxSkew of now. A v2 request without it
// is refused. The uri is the public URL the
// request was sent to (PublicBaseURL, then the request-target as received):
// the gateway must not rewrite the path.

// Signature headers.
const (
	HeaderSignatureV3 = "X-HubSpot-Signature-v3"
	HeaderTimestamp   = "X-HubSpot-Request-Timestamp"
	HeaderSignature   = "X-HubSpot-Signature"
	HeaderVersion     = "X-HubSpot-Signature-Version"
)

// MaxSignatureAge is how old a v3 timestamp may be.
const MaxSignatureAge = 5 * time.Minute

// Signature verification errors.
var (
	ErrNoSignature  = errors.New("no supported HubSpot signature")
	ErrBadSignature = errors.New("the HubSpot signature does not match")
	ErrStale        = errors.New("the HubSpot request timestamp is stale")
	ErrNoTimestamp  = errors.New("the v2-signed body carries no usable timestamp field")
)

// Defaults of the v2 freshness check.
const (
	DefaultV2TimestampField = "submitted_at"
	DefaultV2MaxSkew        = 10 * time.Minute
)

// A Verifier checks HubSpot request signatures.
type Verifier struct {
	// PublicBaseURL is the scheme and host HubSpot sent the request to,
	// e.g. https://cmp.example.com.
	PublicBaseURL string
	// AllowV2 accepts a v2 signature on a request that carries no v3, when
	// its signed body carries a fresh V2TimestampField.
	AllowV2 bool
	// V2TimestampField is the body key holding the v2 request's freshness
	// (DefaultV2TimestampField when empty).
	V2TimestampField string
	// V2MaxSkew bounds how far that timestamp may be from now
	// (DefaultV2MaxSkew when zero).
	V2MaxSkew time.Duration
	// Now is the clock (time.Now when nil).
	Now func() time.Time
}

// Verify checks r (whose body is body) against secret.
func (v Verifier) Verify(r *http.Request, body, secret []byte) error {
	if len(secret) == 0 {
		return ErrNoSignature
	}
	uri := strings.TrimSuffix(v.PublicBaseURL, "/") + requestTarget(r)
	if sig := r.Header.Get(HeaderSignatureV3); sig != "" {
		ts := r.Header.Get(HeaderTimestamp)
		ms, err := strconv.ParseInt(ts, 10, 64)
		if err != nil {
			return ErrStale
		}
		now := time.Now
		if v.Now != nil {
			now = v.Now
		}
		age := now().Sub(time.UnixMilli(ms))
		if age > MaxSignatureAge || age < -MaxSignatureAge {
			return ErrStale
		}
		want := SignV3(secret, r.Method, decodeV3URI(uri), body, ts)
		if subtle.ConstantTimeCompare([]byte(sig), []byte(want)) != 1 {
			return ErrBadSignature
		}
		return nil
	}
	if v.AllowV2 && strings.EqualFold(r.Header.Get(HeaderVersion), "v2") {
		sig := strings.ToLower(r.Header.Get(HeaderSignature))
		want := SignV2(secret, r.Method, uri, body)
		if sig == "" || subtle.ConstantTimeCompare([]byte(sig), []byte(want)) != 1 {
			return ErrBadSignature
		}
		return v.fresh(body)
	}
	return ErrNoSignature
}

// fresh checks the v2-signed body's timestamp field: present, parseable, and
// within V2MaxSkew of now. The body is authenticated by the v2 signature, so
// the field cannot be changed without breaking it.
func (v Verifier) fresh(body []byte) error {
	field, skew := v.V2TimestampField, v.V2MaxSkew
	if field == "" {
		field = DefaultV2TimestampField
	}
	if skew <= 0 {
		skew = DefaultV2MaxSkew
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(body, &m) != nil {
		return ErrNoTimestamp
	}
	raw, ok := m[field]
	if !ok {
		return ErrNoTimestamp
	}
	var at time.Time
	var n json.Number
	var s string
	switch {
	case json.Unmarshal(raw, &n) == nil:
		ms, err := n.Int64()
		if err != nil {
			return ErrNoTimestamp
		}
		at = time.UnixMilli(ms)
	case json.Unmarshal(raw, &s) == nil:
		if ms, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64); err == nil {
			at = time.UnixMilli(ms)
		} else if t, err := time.Parse(time.RFC3339, strings.TrimSpace(s)); err == nil {
			at = t
		} else {
			return ErrNoTimestamp
		}
	default:
		return ErrNoTimestamp
	}
	now := time.Now
	if v.Now != nil {
		now = v.Now
	}
	if d := now().Sub(at); d > skew || d < -skew {
		return ErrStale
	}
	return nil
}

// SignV3 is the v3 signature of a request.
func SignV3(secret []byte, method, uri string, body []byte, timestamp string) string {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(method))
	m.Write([]byte(uri))
	m.Write(body)
	m.Write([]byte(timestamp))
	return base64.StdEncoding.EncodeToString(m.Sum(nil))
}

// SignV2 is the v2 signature of a request.
func SignV2(secret []byte, method, uri string, body []byte) string {
	h := sha256.New()
	h.Write(secret)
	h.Write([]byte(method))
	h.Write([]byte(uri))
	h.Write(body)
	return hex.EncodeToString(h.Sum(nil))
}

// requestTarget is the path and query as the client sent them.
func requestTarget(r *http.Request) string {
	if r.RequestURI != "" {
		return r.RequestURI
	}
	return r.URL.RequestURI()
}

var v3Decoder = strings.NewReplacer(
	"%3A", ":", "%3a", ":",
	"%2F", "/", "%2f", "/",
	"%3F", "?", "%3f", "?",
	"%40", "@",
	"%21", "!",
	"%24", "$",
	"%27", "'",
	"%28", "(",
	"%29", ")",
	"%2A", "*", "%2a", "*",
	"%2C", ",", "%2c", ",",
	"%3B", ";", "%3b", ";",
)

// decodeV3URI decodes, in the uri, the percent-encodings the v3 scheme lists.
func decodeV3URI(uri string) string { return v3Decoder.Replace(uri) }
