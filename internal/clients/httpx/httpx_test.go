package httpx

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// A client with NoRedirect hands back the 3xx and sends nothing to the target, for every redirect code that keeps the body.
func TestNoRedirectSendsNothingToTheTarget(t *testing.T) {
	for _, code := range []int{307, 308, 302} {
		var hits atomic.Int32
		other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, other.URL, code) }))
		res, err := (&http.Client{CheckRedirect: NoRedirect}).Post(srv.URL, "text/plain", strings.NewReader("secret"))
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, res.Body)
		res.Body.Close()
		srv.Close()
		other.Close()
		if res.StatusCode != code || hits.Load() != 0 {
			t.Fatalf("%d: status %d, target hits %d", code, res.StatusCode, hits.Load())
		}
	}
}
