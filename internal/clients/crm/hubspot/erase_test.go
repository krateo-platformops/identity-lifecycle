package hubspot

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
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

// A contact found by id in the recycle bin: erase takes it out under the same rules; a contact that must be kept stays there.
func TestProviderCleanupOfAnArchivedContact(t *testing.T) {
	copied := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	ours := &Contact{ID: "42", CreatedAt: copied.Add(time.Second), Archived: true}
	before := &Contact{ID: "42", CreatedAt: copied.Add(-time.Hour), Archived: true}
	for _, c := range []struct {
		name      string
		f         *fake
		removal   string
		want      string
		wantCalls string
	}{
		{"erase: ours, not subscribed", &fake{contact: ours}, RemovalErase, crm.ResultErased, "find,subscribed,erase"},
		{"erase: ours but subscribed", &fake{contact: ours, subscribed: true}, RemovalErase, crm.ResultNotFoundRecoverable, "find,subscribed"},
		{"erase: existed before", &fake{contact: before}, RemovalErase, crm.ResultNotFoundRecoverable, "find"},
		{"archive: ours is in the bin already", &fake{contact: ours}, RemovalArchive, crm.ResultArchived, "find,subscribed"},
		{"archive: existed before", &fake{contact: before}, RemovalArchive, crm.ResultNotFoundRecoverable, "find"},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := NewProviderOn(c.f, Config{ContactRemoval: c.removal, NewsletterSubscriptionTypeID: 7}, tokenFile(t, "tok"))
			got, err := p.Cleanup(context.Background(), crm.Request{Email: "a@example.invalid"}, crm.Origin{Portal: true, CopiedAt: &copied, ContactID: "42"})
			if err != nil || got != c.want || strings.Join(c.f.calls, ",") != c.wantCalls {
				t.Fatalf("result %q err %v calls %v", got, err, c.f.calls)
			}
			if c.f.ref.ID != "42" || c.f.ref.Email != "" {
				t.Fatalf("looked up by %+v, want the stored id only", c.f.ref)
			}
		})
	}
}

func TestProviderCleanupNotFoundByAddress(t *testing.T) {
	copied := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for removal, want := range map[string]string{RemovalArchive: crm.ResultNotFound, RemovalErase: crm.ResultNotFoundRecoverable} {
		p := NewProviderOn(&fake{}, Config{ContactRemoval: removal}, tokenFile(t, "tok"))
		if got, err := p.Cleanup(context.Background(), crm.Request{Email: "a@example.invalid"}, crm.Origin{Portal: true, CopiedAt: &copied}); err != nil || got != want {
			t.Fatalf("%s: %q %v", removal, got, err)
		}
		// with the stored id the contact is known to have existed: plain notfound
		p = NewProviderOn(&fake{}, Config{ContactRemoval: removal}, tokenFile(t, "tok"))
		if got, err := p.Cleanup(context.Background(), crm.Request{}, crm.Origin{Portal: true, CopiedAt: &copied, ContactID: "42"}); err != nil || got != crm.ResultNotFound {
			t.Fatalf("%s with an id: %q %v", removal, got, err)
		}
	}
}

// The id is stored (Found) before any change is made; a failure to store stops the cleanup.
func TestProviderCleanupStoresTheIDFirst(t *testing.T) {
	copied := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	f := &fake{contact: &Contact{ID: "42", CreatedAt: copied.Add(time.Second)}}
	var order []string
	f.onCall = func(k string) { order = append(order, k) }
	p := NewProviderOn(f, Config{ContactRemoval: RemovalErase}, tokenFile(t, "tok"))
	o := crm.Origin{Portal: true, CopiedAt: &copied, Found: func(_ context.Context, id string) error { order = append(order, "stored:"+id); return nil }}
	if res, err := p.Cleanup(context.Background(), crm.Request{Email: "a@example.invalid"}, o); err != nil || res != crm.ResultErased {
		t.Fatalf("%q %v", res, err)
	}
	if strings.Join(order, ",") != "find,stored:42,erase" {
		t.Fatalf("order %v", order)
	}
	f2 := &fake{contact: f.contact}
	o.Found = func(context.Context, string) error { return errors.New("cannot store") }
	if _, err := p.Cleanup(context.Background(), crm.Request{}, o); err == nil {
		t.Fatal("a failed store must stop the cleanup")
	}
	p = NewProviderOn(f2, Config{ContactRemoval: RemovalErase}, tokenFile(t, "tok"))
	if _, err := p.Cleanup(context.Background(), crm.Request{}, o); err == nil || strings.Contains(strings.Join(f2.calls, ","), "erase") {
		t.Fatalf("nothing may be changed when the id cannot be stored: %v", f2.calls)
	}
}

// By id HubSpot is asked for the recycle bin too; by address it is not.
func TestFindContactArchivedLookup(t *testing.T) {
	var uris []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		uris = append(uris, r.URL.RequestURI())
		if strings.Contains(r.URL.RawQuery, "archived=true") {
			_, _ = w.Write([]byte(`{"id":"42","archived":true,"properties":{"createdate":"2026-12-20T10:00:00.123Z"}}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	c := New(Config{APIBaseURL: srv.URL})
	ct, _, err := c.FindContact(context.Background(), "tok", ContactRef{ID: "42"})
	if err != nil || ct == nil || !ct.Archived || len(uris) != 2 {
		t.Fatalf("%+v %v %v", ct, err, uris)
	}
	uris = nil
	ct, _, err = c.FindContact(context.Background(), "tok", ContactRef{Email: "a@example.com"})
	if err != nil || ct != nil || len(uris) != 1 || strings.Contains(uris[0], "archived") {
		t.Fatalf("by address: %+v %v %v", ct, err, uris)
	}
}

// An erase answered with 404 is not proof: it counts only when a new look by id finds the contact neither live nor archived.
func TestEraseAnsweredWith404(t *testing.T) {
	copied := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name       string
		contact    *Contact
		vanish     bool
		wantErased bool
		wantAction bool
	}{
		{"404 and the contact is gone everywhere: done", &Contact{ID: "42", CreatedAt: copied.Add(time.Second)}, true, true, false},
		{"404 and the contact is still in the recycle bin: held", &Contact{ID: "42", CreatedAt: copied.Add(time.Second), Archived: true}, false, false, true},
		{"404 and the contact is still live: held", &Contact{ID: "42", CreatedAt: copied.Add(time.Second)}, false, false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := &fake{contact: c.contact, eraseStatus: http.StatusNotFound, vanishOnErase: c.vanish}
			p := NewProviderOn(f, Config{ContactRemoval: RemovalErase}, tokenFile(t, "tok"))
			res, err := p.Cleanup(context.Background(), crm.Request{Email: "a@example.invalid"}, crm.Origin{Portal: true, CopiedAt: &copied})
			var act *crm.ActionError
			if c.wantErased && (err != nil || res != crm.ResultErased) {
				t.Fatalf("want erased: %q %v", res, err)
			}
			if c.wantAction && (!errors.As(err, &act) || res != "" || strings.Contains(err.Error(), "a@example") || act.Needed == "") {
				t.Fatalf("want an action error that records nothing as erased: %q %v", res, err)
			}
		})
	}
}

// Every entry of the type counts, in any order; errors listed with COMPLETE make the answer unclear.
func TestSubscribedSeveralEntries(t *testing.T) {
	body := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(body)) }))
	defer srv.Close()
	c := New(Config{APIBaseURL: srv.URL})
	e := func(id int, st string) string {
		return `{"subscriptionId":` + strconv.Itoa(id) + `,"status":"` + st + `"}`
	}
	wrap := func(extra string, entries ...string) string {
		return `{"status":"COMPLETE",` + extra + `"results":[` + strings.Join(entries, ",") + `]}`
	}
	for _, tc := range []struct {
		name       string
		body       string
		subscribed bool
		unclear    bool
	}{
		{"subscribed first", wrap("", e(7, "SUBSCRIBED"), e(7, "UNSUBSCRIBED")), true, false},
		{"subscribed last", wrap("", e(7, "UNSUBSCRIBED"), e(7, "SUBSCRIBED")), true, false},
		{"subscribed and unknown", wrap("", e(7, "PENDING"), e(7, "SUBSCRIBED")), true, false},
		{"not subscribed in both", wrap("", e(7, "NOT_SPECIFIED"), e(7, "UNSUBSCRIBED")), false, false},
		{"one no and one unknown, either order", wrap("", e(7, "UNSUBSCRIBED"), e(7, "PENDING")), false, true},
		{"one unknown and one no", wrap("", e(7, "PENDING"), e(7, "UNSUBSCRIBED")), false, true},
		{"errors counted", wrap(`"numErrors":1,`, e(7, "UNSUBSCRIBED")), false, true},
		{"errors listed", wrap(`"errors":[{"message":"x"}],`, e(7, "UNSUBSCRIBED")), false, true},
		{"another type subscribed does not count", wrap("", e(8, "SUBSCRIBED"), e(7, "UNSUBSCRIBED")), false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body = tc.body
			sub, _, err := c.Subscribed(context.Background(), "tok", "a@example.com", 7)
			var u *crm.UnclearError
			if tc.unclear != errors.As(err, &u) || (!tc.unclear && err != nil) || sub.Subscribed != tc.subscribed {
				t.Fatalf("%+v %v", sub, err)
			}
		})
	}
}
