package intake

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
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
// A request carrying v3 is verified on v3 only. The uri is the public URL the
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
)

// A Verifier checks HubSpot request signatures.
type Verifier struct {
	// PublicBaseURL is the scheme and host HubSpot sent the request to,
	// e.g. https://cmp.example.com.
	PublicBaseURL string
	// AllowV2 accepts a v2 signature on a request that carries no v3.
	AllowV2 bool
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
		return nil
	}
	return ErrNoSignature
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
