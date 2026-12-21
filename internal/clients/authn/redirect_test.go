package authn

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// A redirect is never followed: the username check carries the controller's token, and a 307 or 308 would re-send it and
// the body to another address. It is the usual failure of the check: unavailable, with the status.
func TestCheckFollowsNoRedirect(t *testing.T) {
	for _, code := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		var hits atomic.Int32
		other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, other.URL+"/x", code) }))
		c := New(Config{URL: srv.URL, TokenFile: tokenFile(t, fixtureToken)})
		_, _, err := c.Check(context.Background(), "ada", nil)
		e, ok := AsError(err)
		if !ok || e.Class != ClassUnavailable || e.Status != code {
			t.Fatalf("%d: want an unavailable error carrying the status, got %v", code, err)
		}
		srv.Close()
		other.Close()
		if hits.Load() != 0 {
			t.Fatalf("%d: the redirect target received %d requests", code, hits.Load())
		}
	}
}
