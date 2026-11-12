package hubspot

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSubmissionBody(t *testing.T) {
	c := New(Config{PortalID: "146", FormGUID: "g", ProcessingConsentText: "I agree", NewsletterSubscriptionTypeID: 7,
		NewsletterConsentText: "News", PageURI: "https://cmp.example.com/request-access", PageName: "Request access"})
	b, err := c.SubmissionBody(Submission{Email: "a@example.com", FirstName: "A", Username: "a", Phone: "",
		ConsentProcessing: true, ConsentNewsletter: false}, time.UnixMilli(1700000000000))
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		SubmittedAt         string
		Fields              []struct{ ObjectTypeID, Name, Value string }
		Context             map[string]string
		LegalConsentOptions struct {
			Consent struct {
				ConsentToProcess bool
				Text             string
				Communications   []struct {
					Value              bool
					SubscriptionTypeID int64
					Text               string
				}
			}
		}
	}
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, f := range got.Fields {
		if f.ObjectTypeID != "0-1" {
			t.Fatalf("field %s objectTypeId %q", f.Name, f.ObjectTypeID)
		}
		names = append(names, f.Name)
	}
	if strings.Join(names, ",") != "email,firstname" {
		t.Fatalf("fields %v (empty values are left out; the forms carry no username)", names)
	}
	lc := got.LegalConsentOptions.Consent
	if got.SubmittedAt != "1700000000000" || !lc.ConsentToProcess || lc.Text != "I agree" ||
		len(lc.Communications) != 1 || lc.Communications[0].SubscriptionTypeID != 7 || lc.Communications[0].Value {
		t.Fatalf("body %s", b)
	}
	if got.Context["pageUri"] != "https://cmp.example.com/request-access" {
		t.Fatalf("context %v", got.Context)
	}
}

func TestCallsAndErrors(t *testing.T) {
	var lastAuth, lastURI string
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastAuth, lastURI = r.Header.Get("Authorization"), r.URL.RequestURI()
		_, _ = io.ReadAll(r.Body)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"message":"contact a@example.com not found"}`))
	}))
	defer srv.Close()
	c := New(Config{PortalID: "146", FormGUID: "form-1", FormsBaseURL: srv.URL + "/", APIBaseURL: srv.URL, ProcessingConsentText: "x"})
	ctx := context.Background()

	if w, err := c.SubmitForm(ctx, Submission{Email: "a@example.com"}); err != nil || w.Status != 200 || lastAuth != "" ||
		lastURI != "/submissions/v3/integration/submit/146/form-1" {
		t.Fatalf("submit: %v %+v auth %q uri %q", err, w, lastAuth, lastURI)
	}
	const token = "pat-test-token-value"
	if w, err := c.UpdateContact(ctx, token, ContactRef{ID: "42"}, map[string]string{PropertyAccess: "approved"}); err != nil ||
		w.Method != http.MethodPatch || lastAuth != "Bearer "+token || lastURI != "/crm/v3/objects/contacts/42" {
		t.Fatalf("update: %v %+v %q", err, w, lastURI)
	}
	status = http.StatusNotFound
	_, err := c.UpdateContact(ctx, token, ContactRef{Email: "a@example.com"}, map[string]string{PropertyAccess: "approved"})
	if err == nil || strings.Contains(err.Error(), token) || strings.Contains(err.Error(), "a@example.com") {
		t.Fatalf("an error carries the status only, got %v", err)
	}
	if w, err := c.UpdateContact(ctx, "", ContactRef{ID: "42"}, nil); err == nil || w.Sent() {
		t.Fatal("no token: nothing sent")
	}
}
