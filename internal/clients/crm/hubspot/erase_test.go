package hubspot

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm"
)

// The contacts a cleanup removes are chosen by the same rules whatever the setting; erase only changes
// how they are removed. Every kept contact is kept under both settings.
func TestProviderCleanupContactRemoval(t *testing.T) {
	copied := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	after, before := &Contact{ID: "42", CreatedAt: copied.Add(time.Second)}, &Contact{ID: "42", CreatedAt: copied.Add(-time.Hour)}
	portal := crm.Origin{Portal: true, CopiedAt: &copied}
	cfg := func(removal string, subType int64) Config {
		return Config{ContactRemoval: removal, NewsletterSubscriptionTypeID: subType}
	}
	for _, c := range []struct {
		name       string
		f          *fake
		cfg        Config
		o          crm.Origin
		wantResult string
		wantCalls  string
	}{
		{"erase: created by the copy, not subscribed", &fake{contact: after}, cfg(RemovalErase, 7), portal, crm.ResultErased, "find,subscribed,erase"},
		{"erase: created by the copy, no subscription type configured", &fake{contact: after}, cfg(RemovalErase, 0), portal, crm.ResultErased, "find,erase"},
		{"erase: not found", &fake{}, cfg(RemovalErase, 7), portal, crm.ResultNotFound, "find"},
		{"erase: subscribed contact is kept", &fake{contact: after, subscribed: true}, cfg(RemovalErase, 7), portal, crm.ResultCleared, "find,subscribed,update"},
		{"erase: contact that existed before is kept", &fake{contact: before}, cfg(RemovalErase, 7), portal, crm.ResultCleared, "find,update"},
		{"erase: creation not shown is kept", &fake{contact: &Contact{ID: "42"}}, cfg(RemovalErase, 7), portal, crm.ResultCleared, "find,update"},
		{"erase: the copy was never sent is kept", &fake{contact: after}, cfg(RemovalErase, 7), crm.Origin{Portal: true}, crm.ResultCleared, "find,update"},
		{"erase: not a portal request is kept", &fake{contact: after}, cfg(RemovalErase, 7), crm.Origin{CopiedAt: &copied}, crm.ResultCleared, "find,update"},
		{"archive: created by the copy", &fake{contact: after}, cfg(RemovalArchive, 7), portal, crm.ResultArchived, "find,subscribed,archive"},
		{"unset is archive", &fake{contact: after}, cfg("", 0), portal, crm.ResultArchived, "find,archive"},
		{"an unknown value never erases", &fake{contact: after}, cfg("purge", 0), portal, crm.ResultArchived, "find,archive"},
		{"archive: subscribed contact is kept", &fake{contact: after, subscribed: true}, cfg(RemovalArchive, 7), portal, crm.ResultCleared, "find,subscribed,update"},
		{"archive: contact that existed before is kept", &fake{contact: before}, cfg(RemovalArchive, 7), portal, crm.ResultCleared, "find,update"},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := NewProviderOn(c.f, c.cfg, tokenFile(t, "tok"))
			got, err := p.Cleanup(context.Background(), crm.Request{Email: "a@example.invalid"}, c.o)
			if err != nil || got != c.wantResult || strings.Join(c.f.calls, ",") != c.wantCalls {
				t.Fatalf("result %q err %v calls %v", got, err, c.f.calls)
			}
			if got == crm.ResultErased && c.f.erased != "42" {
				t.Fatalf("erased %q, want the contact's object id", c.f.erased)
			}
		})
	}
}

// A failed subscription check fails closed under erase too: nothing is erased.
func TestProviderEraseFailsClosed(t *testing.T) {
	copied := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	f := &fake{contact: &Contact{ID: "42", CreatedAt: copied.Add(time.Second)}, subErr: errors.New("hubspot: unexpected status 503")}
	p := NewProviderOn(f, Config{ContactRemoval: RemovalErase, NewsletterSubscriptionTypeID: 7}, tokenFile(t, "tok"))
	if res, err := p.Cleanup(context.Background(), crm.Request{}, crm.Origin{Portal: true, CopiedAt: &copied}); err == nil || res != "" || strings.Contains(strings.Join(f.calls, ","), "erase") {
		t.Fatalf("a failed subscription check must not erase: %q %v %v", res, err, f.calls)
	}
}

// The permanent delete is reached by object id only. No request to the endpoint may carry idProperty,
// in its body or its query, and no email address: HubSpot puts an address that matches no contact on a
// block list.
func TestEraseContactIsByObjectIDOnly(t *testing.T) {
	type call struct{ method, uri, body string }
	var calls []call
	status := http.StatusNoContent
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		calls = append(calls, call{r.Method, r.URL.RequestURI(), string(b)})
		w.WriteHeader(status)
	}))
	defer srv.Close()
	c := New(Config{APIBaseURL: srv.URL})
	ctx := context.Background()

	w, err := c.EraseContact(ctx, "tok", "42")
	if err != nil || w.Method != http.MethodPost || w.Status != http.StatusNoContent || len(calls) != 1 {
		t.Fatalf("erase: %v %+v %+v", err, w, calls)
	}
	if calls[0].method != http.MethodPost || calls[0].uri != ErasePath {
		t.Fatalf("erase call %+v", calls[0])
	}
	var body map[string]any
	if err := json.Unmarshal([]byte(calls[0].body), &body); err != nil || len(body) != 1 || body["objectId"] != "42" {
		t.Fatalf("the body must be exactly {objectId}: %q %v", calls[0].body, err)
	}

	// Anything that is not a numeric object id never reaches the wire.
	for _, id := range []string{"", "a@example.com", "42@example.com", "4 2", "-1", "42?idProperty=email", "../42"} {
		calls = nil
		if _, err := c.EraseContact(ctx, "tok", id); err == nil || len(calls) != 0 {
			t.Fatalf("id %q must be refused before any request: %v %v", id, err, calls)
		}
	}
	if w, err := c.EraseContact(ctx, "", "42"); err == nil || w.Sent() {
		t.Fatal("no token: nothing sent")
	}

	// A contact already gone is done; another status is an error that leaves the copy to be tried again.
	status = http.StatusNotFound
	if _, err := c.EraseContact(ctx, "tok", "42"); err != nil {
		t.Fatalf("already gone is done: %v", err)
	}
	for _, st := range []int{http.StatusBadRequest, http.StatusForbidden, http.StatusConflict, http.StatusTooManyRequests, http.StatusInternalServerError} {
		status = st
		if _, err := c.EraseContact(ctx, "tok", "42"); err == nil {
			t.Fatalf("status %d must be an error", st)
		}
	}
	for _, cl := range calls {
		if strings.Contains(cl.body, "idProperty") || strings.Contains(cl.uri, "idProperty") || strings.Contains(cl.body, "@") {
			t.Fatalf("a request to the erase endpoint carried an address or idProperty: %+v", cl)
		}
	}
}

func TestFromEnvContactRemoval(t *testing.T) {
	vals := map[string]string{}
	for _, k := range []string{"PORTAL_ID", "FORM_GUID", "FORMS_URL", "PROCESSING_CONSENT_TEXT", "TOKEN_FILE"} {
		vals["P_CRM_HUBSPOT_"+k] = "x"
	}
	e := crm.Env{Prefix: "P_",
		String: func(k, d string) string {
			if v, ok := vals[k]; ok {
				return v
			}
			return d
		},
		Int: func(string, int) int { return 0 }}
	if _, missing := FromEnv(e); len(missing) != 0 {
		t.Fatalf("unset is archive: %v", missing)
	}
	for _, v := range []string{"archive", "erase"} {
		vals["P_CRM_HUBSPOT_CONTACT_REMOVAL"] = v
		if p, missing := FromEnv(e); len(missing) != 0 || p.(*Provider).cfg.ContactRemoval != v {
			t.Fatalf("%s: %v", v, missing)
		}
	}
	vals["P_CRM_HUBSPOT_CONTACT_REMOVAL"] = "purge"
	if _, missing := FromEnv(e); len(missing) != 1 || !strings.Contains(missing[0], "CONTACT_REMOVAL") {
		t.Fatalf("an unknown value must be refused: %v", missing)
	}
}
