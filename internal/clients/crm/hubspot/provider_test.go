package hubspot

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm"
)

// fake is a Gateway that records what the provider asks of it.
type fake struct {
	Gateway
	calls      []string
	contact    *Contact
	subscribed bool
	findErr    error
	subErr     error
	updated    map[string]string
	ref        ContactRef
	erased     string
	onCall     func(string)
	// eraseStatus, when set, is what the permanent delete answers; vanishOnErase makes the contact unfindable once it was asked.
	eraseStatus   int
	vanishOnErase bool
	// updateErr, when set, is what the contact update answers.
	updateErr error
	// subStatus is the status the subscription read names (empty: SUBSCRIBED when subscribed is set, else no status); subReadStatus,
	// when set, is the HTTP status of that read, which is then an error; setStatus, when set, is the HTTP status of the subscription
	// write, which is then an error; set records the writes (email, type, explanation).
	subStatus     string
	subReadStatus int
	setStatus     int
	set           []string
}

func (f *fake) rec(k string) {
	f.calls = append(f.calls, k)
	if f.onCall != nil {
		f.onCall(k)
	}
}
func (f *fake) FindContact(_ context.Context, tok string, ref ContactRef) (*Contact, Write, error) {
	f.rec("find")
	f.ref = ref
	if tok != "tok" {
		return nil, Write{}, errors.New("wrong token")
	}
	if f.vanishOnErase && f.erased != "" {
		return nil, Write{}, f.findErr
	}
	return f.contact, Write{}, f.findErr
}
func (f *fake) Subscribed(context.Context, string, string, int64) (Subscription, Write, error) {
	f.rec("subscribed")
	if f.subReadStatus != 0 {
		return Subscription{}, Write{Method: http.MethodGet, Status: f.subReadStatus}, &crm.UnclearError{Reason: "refused"}
	}
	return Subscription{Subscribed: f.subscribed || f.subStatus == "SUBSCRIBED", Status: f.subStatus}, Write{}, f.subErr
}
func (f *fake) SetSubscription(_ context.Context, tok, email string, typ int64, explanation string) (Write, error) {
	f.rec("set")
	f.set = append(f.set, email+"|"+strconv.FormatInt(typ, 10)+"|"+explanation)
	if f.setStatus != 0 {
		return Write{Method: http.MethodPost, Status: f.setStatus}, errors.New("refused")
	}
	return Write{Method: http.MethodPost, Status: 200}, nil
}
func (f *fake) ArchiveContact(context.Context, string, string) (Write, error) {
	f.rec("archive")
	return Write{Method: http.MethodDelete, Status: 204}, nil
}
func (f *fake) EraseContact(_ context.Context, _ string, id string) (Write, error) {
	f.rec("erase")
	f.erased = id
	if f.eraseStatus != 0 {
		return Write{Method: http.MethodPost, Status: f.eraseStatus}, nil
	}
	return Write{Method: http.MethodPost, Status: 204}, nil
}
func (f *fake) UpdateContact(_ context.Context, _ string, ref ContactRef, p map[string]string) (Write, error) {
	f.rec("update")
	f.ref, f.updated = ref, p
	if f.updateErr != nil {
		return Write{Method: http.MethodPatch, Status: 404}, f.updateErr
	}
	return Write{Method: http.MethodPatch, Status: 200}, nil
}
func (f *fake) FormsAddress() string { return "https://forms.example.invalid" }
func (f *fake) APIAddress() string   { return "https://api.example.invalid" }
func (f *fake) SubmitForm(_ context.Context, s Submission) (Write, error) {
	f.rec("submit")
	if s.Username == "" {
		return Write{}, errors.New("no username")
	}
	return Write{Method: http.MethodPost, Status: 200}, nil
}

func tokenFile(t *testing.T, v string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(p, []byte(v+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestProviderNameAndAddresses(t *testing.T) {
	p := NewProviderOn(&fake{}, Config{}, "")
	if p.Name() != "hubspot" || p.CopyAddress() != "https://forms.example.invalid" ||
		p.OutcomeAddress() != "https://api.example.invalid" || p.CleanupAddress() != "https://api.example.invalid" {
		t.Fatalf("%s %s %s %s", p.Name(), p.CopyAddress(), p.OutcomeAddress(), p.CleanupAddress())
	}
}

func TestProviderCopyRequestSendsTheRequest(t *testing.T) {
	f := &fake{}
	p := NewProviderOn(f, Config{}, "")
	if _, err := p.CopyRequest(context.Background(), crm.Request{Email: "a@example.invalid", Username: "u"}); err != nil || strings.Join(f.calls, ",") != "submit" {
		t.Fatalf("%v %v", f.calls, err)
	}
}

func TestProviderRecordOutcome(t *testing.T) {
	f := &fake{}
	p := NewProviderOn(f, Config{FormUsernameProperty: "username"}, tokenFile(t, "tok"))
	at := time.UnixMilli(1700000000123)
	if _, err := p.RecordOutcome(context.Background(), crm.Request{Email: "a@example.invalid", Username: "u1"}, crm.Outcome{Access: crm.AccessApproved, DecidedAt: &at}); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{PropertyAccess: "approved", PropertyUsername: "u1", PropertyDecidedAt: "1700000000123"}
	if len(f.updated) != len(want) {
		t.Fatalf("props %v, want %v (never the form's username property)", f.updated, want)
	}
	for k, v := range want {
		if f.updated[k] != v {
			t.Fatalf("props %v, want %v", f.updated, want)
		}
	}
	if f.ref.Email != "a@example.invalid" || f.ref.ID != "" {
		t.Fatalf("a portal contact is addressed by email: %+v", f.ref)
	}
	// no decision time: the property is not written; an inbound contact id addresses the contact by id.
	if _, err := p.RecordOutcome(context.Background(), crm.Request{Email: "a@example.invalid", Username: "u1", InboundContactID: "77"}, crm.Outcome{Access: crm.AccessActive}); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.updated[PropertyDecidedAt]; ok || f.ref.ID != "77" || f.ref.Email != "" {
		t.Fatalf("props %v ref %+v", f.updated, f.ref)
	}
}

func TestProviderTokenUnreadableIsAnErrorBeforeTheWire(t *testing.T) {
	for name, file := range map[string]string{"unset": "", "absent": filepath.Join(t.TempDir(), "absent"), "empty": tokenFile(t, "")} {
		f := &fake{}
		p := NewProviderOn(f, Config{}, file)
		if w, err := p.RecordOutcome(context.Background(), crm.Request{}, crm.Outcome{Access: crm.AccessActive}); err == nil || w.Sent() || len(f.calls) != 0 {
			t.Fatalf("%s: outcome %v %v %v", name, w, err, f.calls)
		}
		if _, err := p.Cleanup(context.Background(), crm.Request{}, crm.Origin{}); err == nil || len(f.calls) != 0 {
			t.Fatalf("%s: cleanup %v %v", name, err, f.calls)
		}
	}
}

func TestProviderCleanup(t *testing.T) {
	copied := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	after, before := &Contact{ID: "42", CreatedAt: copied.Add(time.Second)}, &Contact{ID: "42", CreatedAt: copied.Add(-time.Hour)}
	portal := crm.Origin{Decision: crm.DecisionRejected, ContactBeforeCopy: crm.ContactAbsent, Portal: true, CopiedAt: &copied}
	for _, c := range []struct {
		name       string
		f          *fake
		cfg        Config
		o          crm.Origin
		wantResult string
		wantCalls  string
		wantProps  []string
	}{
		{"not found", &fake{}, Config{}, portal, crm.ResultNotFound, "find", nil},
		{"created by the copy, not subscribed: archived", &fake{contact: after}, Config{NewsletterSubscriptionTypeID: 7}, portal, crm.ResultArchived, "find,subscribed,archive", nil},
		{"created by the copy, no subscription type configured: archived, none asked", &fake{contact: after}, Config{}, portal, crm.ResultArchived, "find,archive", nil},
		{"created by the copy, subscribed: kept and cleared", &fake{contact: after, subscribed: true}, Config{NewsletterSubscriptionTypeID: 7}, portal, crm.ResultCleared, "find,subscribed,update", ClearedProperties},
		{"existed before: kept and cleared, subscription not asked", &fake{contact: before}, Config{NewsletterSubscriptionTypeID: 7}, portal, crm.ResultCleared, "find,update", ClearedProperties},
		{"the copy was never sent: kept", &fake{contact: after}, Config{}, crm.Origin{Decision: crm.DecisionRejected, ContactBeforeCopy: crm.ContactAbsent, Portal: true}, crm.ResultCleared, "find,update", ClearedProperties},
		{"not a portal request: kept", &fake{contact: after}, Config{}, crm.Origin{Decision: crm.DecisionRejected, ContactBeforeCopy: crm.ContactAbsent, CopiedAt: &copied}, crm.ResultCleared, "find,update", ClearedProperties},
		{"creation not shown: kept", &fake{contact: &Contact{ID: "42"}}, Config{}, portal, crm.ResultCleared, "find,update", ClearedProperties},
		{"kept with the form's username property: it is cleared too", &fake{contact: before}, Config{FormUsernameProperty: "username"}, portal, crm.ResultCleared, "find,update", append(append([]string(nil), ClearedProperties...), "username")},
		{"archived with the form's username property: no clearing write", &fake{contact: after}, Config{FormUsernameProperty: "username"}, portal, crm.ResultArchived, "find,archive", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := NewProviderOn(c.f, c.cfg, tokenFile(t, "tok"))
			got, err := p.Cleanup(context.Background(), crm.Request{Email: "a@example.invalid"}, c.o)
			if err != nil || got != c.wantResult || strings.Join(c.f.calls, ",") != c.wantCalls {
				t.Fatalf("result %q err %v calls %v", got, err, c.f.calls)
			}
			if len(c.f.updated) != len(c.wantProps) {
				t.Fatalf("cleared %v, want %v", c.f.updated, c.wantProps)
			}
			for _, k := range c.wantProps {
				if v, ok := c.f.updated[k]; !ok || v != "" {
					t.Fatalf("%s not cleared: %v", k, c.f.updated)
				}
			}
		})
	}
}

func TestProviderCleanupErrorsLeaveTheCopy(t *testing.T) {
	copied := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	f := &fake{contact: &Contact{ID: "42", CreatedAt: copied.Add(time.Second)}, subErr: errors.New("hubspot: unexpected status 503")}
	p := NewProviderOn(f, Config{NewsletterSubscriptionTypeID: 7}, tokenFile(t, "tok"))
	if res, err := p.Cleanup(context.Background(), crm.Request{}, crm.Origin{Decision: crm.DecisionRejected, ContactBeforeCopy: crm.ContactAbsent, Portal: true, CopiedAt: &copied}); err == nil || res != "" || strings.Contains(strings.Join(f.calls, ","), "archive") {
		t.Fatalf("a failed subscription check must fail closed: %q %v %v", res, err, f.calls)
	}
	f = &fake{findErr: errors.New("hubspot: unexpected status 503")}
	p = NewProviderOn(f, Config{}, tokenFile(t, "tok"))
	if _, err := p.Cleanup(context.Background(), crm.Request{}, crm.Origin{}); err == nil {
		t.Fatal("a failed find must be an error")
	}
}

func TestFromEnv(t *testing.T) {
	vals := map[string]string{}
	e := crm.Env{Prefix: "P_",
		String: func(k, d string) string {
			if v, ok := vals[k]; ok {
				return v
			}
			return d
		},
		Int: func(string, int) int { return 0 }}
	_, missing := FromEnv(e)
	if strings.Join(missing, ",") != "CRM_HUBSPOT_PORTAL_ID,CRM_HUBSPOT_FORM_GUID,CRM_HUBSPOT_FORMS_URL,CRM_HUBSPOT_PROCESSING_CONSENT_TEXT,CRM_HUBSPOT_TOKEN_FILE" {
		t.Fatalf("missing %v", missing)
	}
	for _, k := range []string{"PORTAL_ID", "FORM_GUID", "FORMS_URL", "PROCESSING_CONSENT_TEXT", "TOKEN_FILE"} {
		vals["P_CRM_HUBSPOT_"+k] = "x"
	}
	p, missing := FromEnv(e)
	if len(missing) != 0 || p.Name() != "hubspot" {
		t.Fatalf("%v %v", p, missing)
	}
}

func TestFromEnvEmptyFormsURLIsAStartupErrorWithNoRegionalFallback(t *testing.T) {
	vals := map[string]string{}
	for _, k := range []string{"PORTAL_ID", "FORM_GUID", "PROCESSING_CONSENT_TEXT", "TOKEN_FILE"} {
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
	p, missing := FromEnv(e)
	if strings.Join(missing, ",") != "CRM_HUBSPOT_FORMS_URL" {
		t.Fatalf("missing %v", missing)
	}
	if got := p.CopyAddress(); got != "" {
		t.Fatalf("an empty Forms host must stay empty, got %q", got)
	}
}

// The longest a write or look-up can take is derived from the client's own timeout and its most calls, and the client really gives up
// at that timeout: the controller's margin before the cleanup is built on both.
func TestWriteTimeoutIsTheClientsLongestOperation(t *testing.T) {
	if got := New(Config{}).http.Timeout; got != CallTimeout {
		t.Fatalf("the client's timeout is %s, the constant %s", got, CallTimeout)
	}
	p := NewProviderOn(&fake{}, Config{}, "")
	if got, want := p.WriteTimeout(), time.Duration(MaxCallsPerOperation)*CallTimeout; got != want {
		t.Fatalf("WriteTimeout %s, want %s", got, want)
	}
	if p.WriteTimeout() < CallTimeout {
		t.Fatalf("an operation takes at least one call: %s < %s", p.WriteTimeout(), CallTimeout)
	}
}
