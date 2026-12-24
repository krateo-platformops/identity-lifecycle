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
	portal := crm.Origin{Decision: crm.DecisionRejected, ContactBeforeCopy: crm.ContactAbsent, Portal: true, CopiedAt: &copied}
	cfg := func(removal string, subType int64) Config {
		return Config{AfterRejection: removal, AfterApproval: removal, NewsletterSubscriptionTypeID: subType}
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
		{"archive: created by the copy, no subscription type configured: no subscription is checked", &fake{contact: after}, cfg(RemovalArchive, 0), portal, crm.ResultArchived, "find,archive"},
		{"erase: not found by address, no stored id: may be in the recycle bin", &fake{}, cfg(RemovalErase, 7), portal, crm.ResultNotFoundRecoverable, "find"},
		{"archive: not found", &fake{}, cfg(RemovalArchive, 7), portal, crm.ResultNotFound, "find"},
		{"erase: subscribed contact is kept", &fake{contact: after, subscribed: true}, cfg(RemovalErase, 7), portal, crm.ResultCleared, "find,subscribed,update"},
		{"erase: contact that existed before is kept", &fake{contact: before}, cfg(RemovalErase, 7), portal, crm.ResultCleared, "find,update"},
		{"erase: creation not shown is kept", &fake{contact: &Contact{ID: "42"}}, cfg(RemovalErase, 7), portal, crm.ResultCleared, "find,update"},
		{"erase: the copy was never sent is kept", &fake{contact: after}, cfg(RemovalErase, 7), crm.Origin{Decision: crm.DecisionRejected, ContactBeforeCopy: crm.ContactAbsent, Portal: true}, crm.ResultCleared, "find,update"},
		{"erase: not a portal request is kept", &fake{contact: after}, cfg(RemovalErase, 7), crm.Origin{Decision: crm.DecisionRejected, ContactBeforeCopy: crm.ContactAbsent, CopiedAt: &copied}, crm.ResultCleared, "find,update"},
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
	p := NewProviderOn(f, Config{AfterRejection: RemovalErase, AfterApproval: RemovalErase, NewsletterSubscriptionTypeID: 7}, tokenFile(t, "tok"))
	if res, err := p.Cleanup(context.Background(), crm.Request{}, crm.Origin{Decision: crm.DecisionRejected, ContactBeforeCopy: crm.ContactAbsent, Portal: true, CopiedAt: &copied}); err == nil || res != "" || strings.Contains(strings.Join(f.calls, ","), "erase") {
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
	typeID := false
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
		Int: func(k string, d int) int {
			if typeID {
				return 1234
			}
			return d
		}}
	if _, missing := FromEnv(e); len(missing) != 0 {
		t.Fatalf("unset is archive: %v", missing)
	}
	typeID = true // erase is accepted with a subscription type id; without it, see below
	for _, k := range []string{"CONTACT_REMOVAL_AFTER_REJECTION", "CONTACT_REMOVAL_AFTER_APPROVAL"} {
		for _, v := range []string{"keep", "archive", "erase"} {
			vals["P_CRM_HUBSPOT_"+k] = v
			p, missing := FromEnv(e)
			got := p.(*Provider).cfg.AfterRejection
			if strings.HasSuffix(k, "APPROVAL") {
				got = p.(*Provider).cfg.AfterApproval
			}
			if len(missing) != 0 || got != v {
				t.Fatalf("%s=%s: %v %q", k, v, missing, got)
			}
		}
		vals["P_CRM_HUBSPOT_"+k] = "purge"
		if _, missing := FromEnv(e); len(missing) != 1 || !strings.Contains(missing[0], k) {
			t.Fatalf("%s: an unknown value must be refused: %v", k, missing)
		}
		delete(vals, "P_CRM_HUBSPOT_"+k)
	}
}

// Erase is refused without the subscription type id (a contact is erased for good only after its subscription to that type has been
// checked); archive and keep need no id; the id with erase is accepted.
func TestFromEnvEraseNeedsTheSubscriptionType(t *testing.T) {
	for _, c := range []struct {
		rejection, approval string
		typeID              int
		refused             bool
	}{
		{"erase", "archive", 0, true},
		{"archive", "erase", 0, true},
		{"erase", "erase", 0, true},
		{"erase", "keep", 0, true},
		{"erase", "archive", 1234, false},
		{"archive", "erase", 1234, false},
		{"archive", "archive", 0, false},
		{"keep", "keep", 0, false},
		{"archive", "keep", 0, false},
	} {
		vals := map[string]string{
			"P_CRM_HUBSPOT_CONTACT_REMOVAL_AFTER_REJECTION": c.rejection, "P_CRM_HUBSPOT_CONTACT_REMOVAL_AFTER_APPROVAL": c.approval,
		}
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
			Int: func(k string, d int) int {
				if k == "P_CRM_HUBSPOT_NEWSLETTER_SUBSCRIPTION_TYPE_ID" {
					return c.typeID
				}
				return d
			}}
		_, missing := FromEnv(e)
		if c.refused != (len(missing) == 1 && strings.Contains(missing[0], "CRM_HUBSPOT_NEWSLETTER_SUBSCRIPTION_TYPE_ID")) || (!c.refused && len(missing) != 0) {
			t.Errorf("rejection=%s approval=%s typeID=%d: refused=%v, got %v", c.rejection, c.approval, c.typeID, c.refused, missing)
		}
	}
}

// What is done follows the request's settled decision; no decision that can be read clearly keeps the contact, and so does a setting of keep.
func TestRemovalByDecision(t *testing.T) {
	copied := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	ours := &Contact{ID: "42", CreatedAt: copied.Add(time.Second)}
	for _, c := range []struct {
		name               string
		afterRej, afterApp string
		decision           string
		want               string
	}{
		{"rejected follows afterRejection (erase)", RemovalErase, RemovalArchive, crm.DecisionRejected, crm.ResultErased},
		{"approved follows afterApproval (archive)", RemovalErase, RemovalArchive, crm.DecisionApproved, crm.ResultArchived},
		{"approved follows afterApproval (erase)", RemovalArchive, RemovalErase, crm.DecisionApproved, crm.ResultErased},
		{"rejected, keep", RemovalKeep, RemovalErase, crm.DecisionRejected, crm.ResultCleared},
		{"approved, keep", RemovalErase, RemovalKeep, crm.DecisionApproved, crm.ResultCleared},
		{"no decision read clearly: keep, whatever the settings", RemovalErase, RemovalErase, "", crm.ResultCleared},
		{"an unknown decision: keep", RemovalErase, RemovalErase, "pending", crm.ResultCleared},
		{"unset settings are archive", "", "", crm.DecisionRejected, crm.ResultArchived},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := &fake{contact: ours}
			p := NewProviderOn(f, Config{NewsletterSubscriptionTypeID: 7, AfterRejection: c.afterRej, AfterApproval: c.afterApp}, tokenFile(t, "tok"))
			o := crm.Origin{Decision: c.decision, ContactBeforeCopy: crm.ContactAbsent, Portal: true, CopiedAt: &copied}
			if got, err := p.Cleanup(context.Background(), crm.Request{Email: "a@example.invalid"}, o); err != nil || got != c.want {
				t.Fatalf("%q %v", got, err)
			}
		})
	}
}

// The proof that the copy created the contact: erase needs the answer "absent" stored before the copy; archive refuses "present" and accepts a
// copy sent before the answer was stored (the date rule alone, as before).
func TestProofTheContactIsOurs(t *testing.T) {
	copied := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	ahead := &Contact{ID: "42", CreatedAt: copied.Add(time.Second)} // what HubSpot's clock being ahead looks like for an old contact
	for _, c := range []struct {
		name, removal, before string
		want                  string
	}{
		{"erase, absent", RemovalErase, crm.ContactAbsent, crm.ResultErased},
		{"erase, present", RemovalErase, crm.ContactPresent, crm.ResultCleared},
		{"erase, no answer", RemovalErase, "", crm.ResultCleared},
		{"archive, absent", RemovalArchive, crm.ContactAbsent, crm.ResultArchived},
		{"archive, present", RemovalArchive, crm.ContactPresent, crm.ResultCleared},
		{"archive, no answer: the date rule", RemovalArchive, "", crm.ResultArchived},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := &fake{contact: ahead}
			p := NewProviderOn(f, Config{NewsletterSubscriptionTypeID: 7, AfterRejection: c.removal, AfterApproval: c.removal}, tokenFile(t, "tok"))
			o := crm.Origin{Decision: crm.DecisionRejected, ContactBeforeCopy: c.before, Portal: true, CopiedAt: &copied}
			if got, err := p.Cleanup(context.Background(), crm.Request{Email: "a@example.invalid"}, o); err != nil || got != c.want {
				t.Fatalf("%q %v calls %v", got, err, f.calls)
			}
		})
	}
}

// The look before the copy: a live contact for the address, found by the address; a failed look is an error (the copy is not sent).
func TestContactBeforeCopy(t *testing.T) {
	for _, c := range []struct {
		name    string
		f       *fake
		want    bool
		wantErr bool
	}{
		{"none", &fake{}, false, false},
		{"one", &fake{contact: &Contact{ID: "42"}}, true, false},
		{"fails", &fake{findErr: errors.New("hubspot: find contact: unexpected status 503")}, false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := NewProviderOn(c.f, Config{}, tokenFile(t, "tok"))
			got, err := p.ContactBeforeCopy(context.Background(), crm.Request{Email: "a@example.invalid"})
			if got != c.want || (err != nil) != c.wantErr || c.f.ref.Email != "a@example.invalid" || c.f.ref.ID != "" {
				t.Fatalf("%v %v by %+v", got, err, c.f.ref)
			}
		})
	}
	p := NewProviderOn(&fake{}, Config{}, "/nonexistent/token")
	if _, err := p.ContactBeforeCopy(context.Background(), crm.Request{Email: "a@example.invalid"}); err == nil {
		t.Fatal("no token: an error, so that the copy is not sent")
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
			p := NewProviderOn(c.f, Config{AfterRejection: c.removal, AfterApproval: c.removal, NewsletterSubscriptionTypeID: 7}, tokenFile(t, "tok"))
			got, err := p.Cleanup(context.Background(), crm.Request{Email: "a@example.invalid"}, crm.Origin{Decision: crm.DecisionRejected, ContactBeforeCopy: crm.ContactAbsent, Portal: true, CopiedAt: &copied, ContactID: "42"})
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
		p := NewProviderOn(&fake{}, Config{NewsletterSubscriptionTypeID: 7, AfterRejection: removal, AfterApproval: removal}, tokenFile(t, "tok"))
		if got, err := p.Cleanup(context.Background(), crm.Request{Email: "a@example.invalid"}, crm.Origin{Decision: crm.DecisionRejected, ContactBeforeCopy: crm.ContactAbsent, Portal: true, CopiedAt: &copied}); err != nil || got != want {
			t.Fatalf("%s: %q %v", removal, got, err)
		}
		// with the stored id the contact is known to have existed: plain notfound
		p = NewProviderOn(&fake{}, Config{NewsletterSubscriptionTypeID: 7, AfterRejection: removal, AfterApproval: removal}, tokenFile(t, "tok"))
		if got, err := p.Cleanup(context.Background(), crm.Request{}, crm.Origin{Decision: crm.DecisionRejected, ContactBeforeCopy: crm.ContactAbsent, Portal: true, CopiedAt: &copied, ContactID: "42"}); err != nil || got != crm.ResultNotFound {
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
	p := NewProviderOn(f, Config{NewsletterSubscriptionTypeID: 7, AfterRejection: RemovalErase, AfterApproval: RemovalErase}, tokenFile(t, "tok"))
	o := crm.Origin{Decision: crm.DecisionRejected, ContactBeforeCopy: crm.ContactAbsent, Portal: true, CopiedAt: &copied, Found: func(_ context.Context, id string) error { order = append(order, "stored:"+id); return nil }}
	if res, err := p.Cleanup(context.Background(), crm.Request{Email: "a@example.invalid"}, o); err != nil || res != crm.ResultErased {
		t.Fatalf("%q %v", res, err)
	}
	if strings.Join(order, ",") != "find,stored:42,subscribed,erase" {
		t.Fatalf("order %v", order)
	}
	f2 := &fake{contact: f.contact}
	o.Found = func(context.Context, string) error { return errors.New("cannot store") }
	if _, err := p.Cleanup(context.Background(), crm.Request{}, o); err == nil {
		t.Fatal("a failed store must stop the cleanup")
	}
	p = NewProviderOn(f2, Config{NewsletterSubscriptionTypeID: 7, AfterRejection: RemovalErase, AfterApproval: RemovalErase}, tokenFile(t, "tok"))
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
			p := NewProviderOn(f, Config{NewsletterSubscriptionTypeID: 7, AfterRejection: RemovalErase, AfterApproval: RemovalErase}, tokenFile(t, "tok"))
			res, err := p.Cleanup(context.Background(), crm.Request{Email: "a@example.invalid"}, crm.Origin{Decision: crm.DecisionRejected, ContactBeforeCopy: crm.ContactAbsent, Portal: true, CopiedAt: &copied})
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

// Several entries of one type: an UNSUBSCRIBED is what the answer says whatever its place, because the newsletter step writes for
// NOT_SPECIFIED and a write would go over the person's own choice.
func TestAnUnsubscribeWinsOverNotSpecifiedInAnyOrder(t *testing.T) {
	for _, order := range [][2]string{{"NOT_SPECIFIED", "UNSUBSCRIBED"}, {"UNSUBSCRIBED", "NOT_SPECIFIED"}} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"status":"COMPLETE","results":[{"subscriptionId":7,"status":"` + order[0] + `"},{"subscriptionId":7,"status":"` + order[1] + `"}]}`))
		}))
		sub, _, err := New(Config{APIBaseURL: srv.URL}).Subscribed(context.Background(), "tok", "a@example.com", 7)
		srv.Close()
		if err != nil || sub.Subscribed || sub.Status != "UNSUBSCRIBED" {
			t.Fatalf("%v: %+v %v", order, sub, err)
		}
	}
}

// HubSpot's createdate is the submission's own time in milliseconds; the copy time the controller stores is in whole seconds. A copy time with
// a finer part must not put the contact "before" the copy; a contact a second or more before still is not ours, and a contact that was
// there before the copy is never ours, whatever its date says.
func TestTheDateRuleComparesToTheWholeSecond(t *testing.T) {
	copied := time.Date(2026, 12, 1, 10, 0, 0, 123456789, time.UTC)
	for _, c := range []struct {
		name    string
		created time.Time
		before  string
		want    string
	}{
		{"created at the copy time cut to milliseconds", copied.Truncate(time.Millisecond), crm.ContactAbsent, crm.ResultArchived},
		{"created at the whole second of the copy", copied.Truncate(time.Second), crm.ContactAbsent, crm.ResultArchived},
		{"created a second before the whole second", copied.Truncate(time.Second).Add(-time.Second), crm.ContactAbsent, crm.ResultCleared},
		{"created an hour before", copied.Add(-time.Hour), crm.ContactAbsent, crm.ResultCleared},
		{"there before the copy, whatever the date says", copied.Add(time.Second), crm.ContactPresent, crm.ResultCleared},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := &fake{contact: &Contact{ID: "42", CreatedAt: c.created}}
			p := NewProviderOn(f, Config{AfterRejection: RemovalArchive, AfterApproval: RemovalArchive}, tokenFile(t, "tok"))
			o := crm.Origin{Decision: crm.DecisionRejected, ContactBeforeCopy: c.before, Portal: true, CopiedAt: &copied}
			if got, err := p.Cleanup(context.Background(), crm.Request{Email: "a@example.invalid"}, o); err != nil || got != c.want {
				t.Fatalf("%q %v", got, err)
			}
		})
	}
}
