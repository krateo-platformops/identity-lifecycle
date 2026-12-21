package hubspot

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

// A redirect is never followed: a 307 or 308 would re-send the contact data and the token to another address. It ends as an
// error carrying the status, which the callers treat like any CRM failure.
func TestNoRedirectIsFollowed(t *testing.T) {
	for _, code := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		var hits atomic.Int32
		other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, other.URL+"/x", code) }))
		c := New(Config{PortalID: "146", FormGUID: "form-1", FormsBaseURL: srv.URL, APIBaseURL: srv.URL, ProcessingConsentText: "x"})
		ctx := context.Background()
		calls := map[string]func() error{
			"submit": func() error { _, err := c.SubmitForm(ctx, Submission{Email: "a@example.com"}); return err },
			"update": func() error {
				_, err := c.UpdateContact(ctx, "tok", ContactRef{ID: "42"}, map[string]string{"k": "v"})
				return err
			},
			"find":    func() error { _, _, err := c.FindContact(ctx, "tok", ContactRef{ID: "42"}); return err },
			"archive": func() error { _, err := c.ArchiveContact(ctx, "tok", "42"); return err },
		}
		for name, call := range calls {
			err := call()
			if err == nil || !strings.Contains(err.Error(), "unexpected status") || !strings.Contains(err.Error(), strconv.Itoa(code)) {
				t.Fatalf("%d %s: want an error carrying the status, got %v", code, name, err)
			}
		}
		srv.Close()
		other.Close()
		if hits.Load() != 0 {
			t.Fatalf("%d: the redirect target received %d requests", code, hits.Load())
		}
	}
}
