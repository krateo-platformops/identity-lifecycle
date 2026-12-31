// Package httpx holds what every outbound client of the controller shares.
package httpx

import (
	"net/http"
	"strconv"
	"time"
)

// NoRedirect is an http.Client.CheckRedirect that follows none: the client returns the 3xx response itself, and its
// caller reports the status. These clients send a secret or a token (a client secret, a bearer token, contact data),
// and Go re-sends a POST body on a 307 or 308 and keeps the headers on a same-host https to http downgrade, so a
// redirect could hand them to another address.
func NoRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// maxRetryAfter bounds a Retry-After that is taken over.
const maxRetryAfter = 24 * time.Hour

// RetryAfter reads a Retry-After header, in seconds or as an HTTP date. Anything else, or a moment that has passed, is 0.
func RetryAfter(v string, now time.Time) time.Duration {
	if n, err := strconv.ParseUint(v, 10, 32); err == nil {
		return min(time.Duration(n)*time.Second, maxRetryAfter)
	}
	if at, err := http.ParseTime(v); err == nil && at.After(now) {
		return min(at.Sub(now), maxRetryAfter)
	}
	return 0
}
