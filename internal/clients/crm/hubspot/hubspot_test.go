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
		NewsletterConsentText: "News"})
	b, err := c.SubmissionBody(Submission{Email: "a@example.com", FirstName: "A", Username: "a", Phone: "",
		ConsentProcessing: true, ConsentNewsletter: false}, time.UnixMilli(1700000000000))
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		SubmittedAt         string
		Fields              []struct{ ObjectTypeID, Name, Value string }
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
	// HubSpot accepts a submission with a page address and creates no contact: the body never carries a context.
	if strings.Contains(string(b), "context") || strings.Contains(string(b), "pageUri") || strings.Contains(string(b), "pageName") {
		t.Fatalf("the body carries a page context: %s", b)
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

func TestRetentionCalls(t *testing.T) {
	type call struct{ method, uri, auth string }
	var calls []call
	status, body := http.StatusOK, ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, call{r.Method, r.URL.RequestURI(), r.Header.Get("Authorization")})
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	c := New(Config{APIBaseURL: srv.URL})
	ctx := context.Background()
	const token = "pat-test-token-value"

	body = `{"id":"42","properties":{"createdate":"2026-12-20T10:00:00.123Z"}}`
	ct, _, err := c.FindContact(ctx, token, ContactRef{Email: "a@example.com"})
	if err != nil || ct == nil || ct.ID != "42" || !ct.CreatedAt.Equal(time.Date(2026, 12, 20, 10, 0, 0, 123000000, time.UTC)) {
		t.Fatalf("find: %v %+v", err, ct)
	}
	if got := calls[0]; got.method != "GET" || got.auth != "Bearer "+token || got.uri != "/crm/v3/objects/contacts/a@example.com?idProperty=email&properties=createdate" && got.uri != "/crm/v3/objects/contacts/a%40example.com?idProperty=email&properties=createdate" {
		t.Fatalf("find call %+v", got)
	}
	if _, _, err := c.FindContact(ctx, token, ContactRef{ID: "42"}); err != nil || calls[1].uri != "/crm/v3/objects/contacts/42?properties=createdate" {
		t.Fatalf("find by id: %v %+v", err, calls[1])
	}
	status = http.StatusNotFound
	if ct, _, err := c.FindContact(ctx, token, ContactRef{Email: "a@example.com"}); err != nil || ct != nil {
		t.Fatalf("404 is no contact, not an error: %v %v", err, ct)
	}
	status = http.StatusServiceUnavailable
	if _, _, err := c.FindContact(ctx, token, ContactRef{Email: "a@example.com"}); err == nil || strings.Contains(err.Error(), "a@example.com") {
		t.Fatalf("a 503 is an error that names no address: %v", err)
	}

	status = http.StatusOK
	body = `{"status":"COMPLETE","results":[{"subscriberIdString":"a@example.com","channel":"EMAIL","subscriptionId":6,"status":"SUBSCRIBED","legalBasis":"CONSENT_WITH_NOTICE"},{"subscriptionId":"7","status":"UNSUBSCRIBED"},{"subscriptionId":8,"status":"NOT_SPECIFIED"}]}`
	calls = nil
	if sub, _, err := c.Subscribed(ctx, token, "a@example.com", 7); err != nil || sub.Subscribed || sub.Status != "UNSUBSCRIBED" {
		t.Fatalf("type 7 unsubscribed: %+v %v", sub, err)
	}
	if got := calls[0]; got.method != "GET" || got.auth != "Bearer "+token || got.uri != StatusesPath+"a@example.com?channel=EMAIL" && got.uri != StatusesPath+"a%40example.com?channel=EMAIL" {
		t.Fatalf("subscription call %+v", got)
	}
	if sub, _, err := c.Subscribed(ctx, token, "a@example.com", 6); err != nil || !sub.Subscribed || sub.LegalBasis != "CONSENT_WITH_NOTICE" {
		t.Fatalf("type 6 subscribed, with its legal basis: %+v %v", sub, err)
	}
	if sub, _, err := c.Subscribed(ctx, token, "a@example.com", 8); err != nil || sub.Subscribed || sub.Status != "NOT_SPECIFIED" {
		t.Fatalf("type 8 not specified is a clear no: %+v %v", sub, err)
	}

	calls = nil
	status = http.StatusNoContent
	if w, err := c.ArchiveContact(ctx, token, "42"); err != nil || w.Method != "DELETE" || calls[0].uri != "/crm/v3/objects/contacts/42" {
		t.Fatalf("archive: %v %+v %+v", err, w, calls)
	}
	status = http.StatusNotFound
	if _, err := c.ArchiveContact(ctx, token, "42"); err != nil {
		t.Fatalf("already gone is done: %v", err)
	}
	status = http.StatusInternalServerError
	if _, err := c.ArchiveContact(ctx, token, "42"); err == nil {
		t.Fatal("a 500 must be an error")
	}
}

func fieldNames(t *testing.T, c *Client, s Submission) (names []string, values map[string]string) {
	t.Helper()
	b, err := c.SubmissionBody(s, time.UnixMilli(1700000000000))
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Fields []struct{ ObjectTypeID, Name, Value string }
	}
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	values = map[string]string{}
	for _, f := range got.Fields {
		if f.ObjectTypeID != "0-1" {
			t.Fatalf("field %s objectTypeId %q", f.Name, f.ObjectTypeID)
		}
		names = append(names, f.Name)
		values[f.Name] = f.Value
	}
	return names, values
}

func TestSubmissionBodyFormUsernameProperty(t *testing.T) {
	s := Submission{Email: "a@example.invalid", FirstName: "A", LastName: "B", Username: "user-1", UseCase: "uc"}

	// unset: no username field, and the body is the same as before the value existed.
	names, _ := fieldNames(t, New(Config{PortalID: "1", FormGUID: "g", ProcessingConsentText: "EXAMPLE processing text"}), s)
	if strings.Join(names, ",") != "email,firstname,lastname,krateo_demo_use_case" {
		t.Fatalf("unset: fields %v", names)
	}

	// set: one more field, last, in the configured property, objectTypeId 0-1.
	c := New(Config{PortalID: "1", FormGUID: "g", ProcessingConsentText: "EXAMPLE processing text", FormUsernameProperty: "username"})
	names, values := fieldNames(t, c, s)
	if strings.Join(names, ",") != "email,firstname,lastname,krateo_demo_use_case,username" || values["username"] != "user-1" {
		t.Fatalf("set: fields %v values %v", names, values)
	}
	// the order is stable between calls.
	again, _ := fieldNames(t, c, s)
	if strings.Join(again, ",") != strings.Join(names, ",") {
		t.Fatalf("order changed: %v then %v", names, again)
	}
}

func TestConfigClearedProperties(t *testing.T) {
	base := strings.Join(ClearedProperties, ",")
	if got := strings.Join((Config{}).ClearedProperties(), ","); got != base {
		t.Fatalf("unset: %s, want %s", got, base)
	}
	if got := strings.Join((Config{FormUsernameProperty: "username"}).ClearedProperties(), ","); got != base+",username" {
		t.Fatalf("set: %s", got)
	}
	// the package list is not changed by a configured property, and a property already in it is not doubled.
	if got := strings.Join((Config{FormUsernameProperty: PropertyUsername}).ClearedProperties(), ","); got != base {
		t.Fatalf("duplicate: %s", got)
	}
	if strings.Join(ClearedProperties, ",") != base {
		t.Fatal("package ClearedProperties was modified")
	}
}
