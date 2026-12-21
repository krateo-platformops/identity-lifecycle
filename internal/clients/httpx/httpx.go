// Package httpx holds what every outbound client of the controller shares.
package httpx

import "net/http"

// NoRedirect is an http.Client.CheckRedirect that follows none: the client returns the 3xx response itself, and its
// caller reports the status. These clients send a secret or a token (a client secret, a bearer token, contact data),
// and Go re-sends a POST body on a 307 or 308 and keeps the headers on a same-host https to http downgrade, so a
// redirect could hand them to another address.
func NoRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
