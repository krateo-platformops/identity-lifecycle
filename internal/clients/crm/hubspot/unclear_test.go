package hubspot

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm"
)

// Only a clear answer for exactly the configured type is an answer. Every other case is unclear: an error, never "not subscribed".
func TestSubscribedUnclearCases(t *testing.T) {
	status, body := http.StatusOK, ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	c := New(Config{APIBaseURL: srv.URL})
	for _, tc := range []struct {
		name   string
		status int
		body   string
	}{
		{"404", 404, `{}`},
		{"403", 403, `{}`},
		{"401", 401, `{}`},
		{"429", 429, `{}`},
		{"500", 500, ``},
		{"an empty list", 200, `{"status":"COMPLETE","results":[]}`},
		{"no list", 200, `{"status":"COMPLETE"}`},
		{"the type is missing from the list", 200, `{"status":"COMPLETE","results":[{"subscriptionId":8,"status":"SUBSCRIBED"}]}`},
		{"an unknown status", 200, `{"status":"COMPLETE","results":[{"subscriptionId":7,"status":"PENDING_CONFIRMATION"}]}`},
		{"an empty status", 200, `{"status":"COMPLETE","results":[{"subscriptionId":7}]}`},
		{"not complete", 200, `{"status":"PENDING","results":[{"subscriptionId":7,"status":"UNSUBSCRIBED"}]}`},
		{"unreadable", 200, `<html>`},
		{"the old v3 shape", 200, `{"recipient":"a@example.com","subscriptionStatuses":[{"id":"7","status":"NOT_SUBSCRIBED"}]}`},
		{"a similar id is not the type", 200, `{"status":"COMPLETE","results":[{"subscriptionId":77,"status":"UNSUBSCRIBED"}]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, body = tc.status, tc.body
			sub, _, err := c.Subscribed(context.Background(), "tok", "a@example.com", 7)
			var u *crm.UnclearError
			if err == nil || !errors.As(err, &u) || sub.Subscribed || sub.Status != "" {
				t.Fatalf("want an unclear error, got %+v %v", sub, err)
			}
			if strings.Contains(err.Error(), "example.com") || strings.Contains(err.Error(), "tok") {
				t.Fatalf("the error names the address or the token: %v", err)
			}
		})
	}
}

// For both settings and every unclear answer, nothing is removed: no archive and no erase request is sent, nothing is cleared.
func TestUnclearAnswerRemovesNothing(t *testing.T) {
	copied := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	ours := &Contact{ID: "42", CreatedAt: copied.Add(time.Second)}
	unclearErr := &crm.UnclearError{Reason: "x"}
	for _, removal := range []string{RemovalArchive, RemovalErase} {
		for name, serr := range map[string]error{"unclear": unclearErr, "transport": errors.New("hubspot: read communication preferences: timeout")} {
			t.Run(removal+" "+name, func(t *testing.T) {
				f := &fake{contact: ours, subErr: serr}
				p := NewProviderOn(f, Config{NewsletterSubscriptionTypeID: 7, AfterRejection: removal, AfterApproval: removal}, tokenFile(t, "tok"))
				res, err := p.Cleanup(context.Background(), crm.Request{Email: "a@example.invalid"}, crm.Origin{Decision: crm.DecisionRejected, ContactBeforeCopy: crm.ContactAbsent, Portal: true, CopiedAt: &copied})
				if err == nil || res != "" || strings.Join(f.calls, ",") != "find,subscribed" {
					t.Fatalf("result %q err %v calls %v", res, err, f.calls)
				}
			})
		}
	}
}

// The one measured error with no entry at all is "not subscribed"; every other shape stays unclear.
func TestSubscribedNoEntryIsRecognisedOnlyByTheExactMeasuredShape(t *testing.T) {
	status, body := http.StatusOK, ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	c := New(Config{APIBaseURL: srv.URL})
	one := `{"category":"OBJECT_NOT_FOUND","status":"error","message":"x","context":{"subscriberIdString":["a"]}}`
	for _, tc := range []struct {
		name, body string
		clear      bool
	}{
		{"the measured error and no entry", `{"status":"COMPLETE","numErrors":1,"errors":[` + one + `],"results":[]}`, true},
		{"two errors", `{"status":"COMPLETE","numErrors":2,"errors":[` + one + `,` + one + `],"results":[]}`, false},
		{"another category", `{"status":"COMPLETE","numErrors":1,"errors":[{"category":"OTHER"}],"results":[]}`, false},
		{"another subCategory", `{"status":"COMPLETE","numErrors":1,"errors":[{"category":"OBJECT_NOT_FOUND","subCategory":"OTHER"}],"results":[]}`, false},
		{"the category with an empty subCategory", `{"status":"COMPLETE","numErrors":1,"errors":[{"category":"OBJECT_NOT_FOUND","subCategory":""}],"results":[]}`, true},
		{"the error and an entry of another type", `{"status":"COMPLETE","numErrors":1,"errors":[` + one + `],"results":[{"subscriptionId":8,"status":"SUBSCRIBED"}]}`, false},
		{"the error and an entry of the type", `{"status":"COMPLETE","numErrors":1,"errors":[` + one + `],"results":[{"subscriptionId":7,"status":"UNSUBSCRIBED"}]}`, false},
		{"the error but not complete", `{"status":"PENDING","numErrors":1,"errors":[` + one + `],"results":[]}`, false},
		{"numErrors 1 and no error listed", `{"status":"COMPLETE","numErrors":1,"results":[]}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body = tc.body
			sub, _, err := c.Subscribed(context.Background(), "tok", "a@example.com", 7)
			if tc.clear {
				if err != nil || sub.Subscribed {
					t.Fatalf("want a clear 'not subscribed', got %+v %v", sub, err)
				}
				return
			}
			var u *crm.UnclearError
			if err == nil || !errors.As(err, &u) || sub.Status != "" {
				t.Fatalf("want an unclear error, got %+v %v", sub, err)
			}
		})
	}
}
