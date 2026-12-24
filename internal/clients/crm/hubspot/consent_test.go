package hubspot

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm"
)

const versionProp = "newsletter_consent_version"

func TestOutcomeWritesTheNewsletterVersionOnlyWhenConfigured(t *testing.T) {
	for name, tc := range map[string]struct {
		cfg     Config
		version string
		want    bool
	}{
		"configured and consented": {Config{NewsletterConsentVersionProperty: versionProp}, "2026-12/en", true},
		"property not configured":  {Config{}, "2026-12/en", false},
		"no newsletter consent":    {Config{NewsletterConsentVersionProperty: versionProp}, "", false},
	} {
		t.Run(name, func(t *testing.T) {
			f := &fake{}
			p := NewProviderOn(f, tc.cfg, tokenFile(t, "tok"))
			if _, err := p.RecordOutcome(context.Background(), crm.Request{Email: "a@example.invalid", NewsletterConsentVersion: tc.version}, crm.Outcome{Access: crm.AccessApproved}); err != nil {
				t.Fatal(err)
			}
			v, ok := f.updated[versionProp]
			if ok != tc.want || (ok && v != "2026-12/en") {
				t.Fatalf("props %v", f.updated)
			}
		})
	}
}

// The newsletter version property is the proof of a consent that outlives the request: a cleanup that
// keeps the contact never clears it, whatever the reason the contact is kept; a contact that is archived
// or erased takes it along, and no update is made for it.
func TestCleanupNeverClearsTheVersionOfAKeptContact(t *testing.T) {
	copied := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	after, before := &Contact{ID: "42", CreatedAt: copied.Add(time.Second)}, &Contact{ID: "42", CreatedAt: copied.Add(-time.Hour)}
	origin := func(o crm.Origin) crm.Origin {
		o.Decision, o.Portal, o.CopiedAt, o.ContactBeforeCopy = crm.DecisionRejected, true, &copied, crm.ContactAbsent
		return o
	}
	cases := map[string]struct {
		f      *fake
		cfg    Config
		o      crm.Origin
		result string
	}{
		"kept for its subscription":         {&fake{contact: after, subscribed: true}, Config{NewsletterSubscriptionTypeID: 7}, origin(crm.Origin{}), crm.ResultCleared},
		"existed before the copy":           {&fake{contact: before, subscribed: true}, Config{NewsletterSubscriptionTypeID: 7}, origin(crm.Origin{ContactBeforeCopy: crm.ContactPresent}), crm.ResultCleared},
		"kept by the setting":               {&fake{contact: after}, Config{NewsletterSubscriptionTypeID: 7, AfterRejection: RemovalKeep}, origin(crm.Origin{}), crm.ResultCleared},
		"not created by the copy, no proof": {&fake{contact: after}, Config{}, crm.Origin{Decision: crm.DecisionRejected}, crm.ResultCleared},
		"no subscription type, not ours":    {&fake{contact: before}, Config{}, origin(crm.Origin{ContactBeforeCopy: crm.ContactPresent}), crm.ResultCleared},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			tc.cfg.NewsletterConsentVersionProperty = versionProp
			res, err := NewProviderOn(tc.f, tc.cfg, tokenFile(t, "tok")).Cleanup(context.Background(), crm.Request{}, tc.o)
			if err != nil || res != tc.result {
				t.Fatalf("%q %v", res, err)
			}
			if _, cleared := tc.f.updated[versionProp]; cleared || len(tc.f.updated) != len(ClearedProperties) {
				t.Fatalf("the version property must stay on a kept contact: %v", tc.f.updated)
			}
		})
	}
	withProp := Config{NewsletterConsentVersionProperty: versionProp}
	for _, c := range withProp.ClearedProperties() {
		if c == versionProp {
			t.Fatal("the version property is in ClearedProperties")
		}
	}
	for _, mode := range []string{RemovalArchive, RemovalErase} {
		f := &fake{contact: after}
		cfg := Config{NewsletterSubscriptionTypeID: 7, NewsletterConsentVersionProperty: versionProp, AfterRejection: mode}
		res, err := NewProviderOn(f, cfg, tokenFile(t, "tok")).Cleanup(context.Background(), crm.Request{}, origin(crm.Origin{}))
		if err != nil || (res != crm.ResultArchived && res != crm.ResultErased) || f.updated != nil {
			t.Fatalf("%s: %q %v updated %v", mode, res, err, f.updated)
		}
	}
}

func submissionBody(t *testing.T, cfg Config, s Submission) (map[string]any, error) {
	t.Helper()
	b, err := New(cfg).SubmissionBody(s, time.UnixMilli(1700000000000))
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m, nil
}

func consentOf(m map[string]any) map[string]any {
	return m["legalConsentOptions"].(map[string]any)["consent"].(map[string]any)
}

func TestSubmissionCarriesTheRecordedTexts(t *testing.T) {
	cfg := Config{PortalID: "1", FormGUID: "g", ProcessingConsentText: "legacy processing", NewsletterSubscriptionTypeID: 7, NewsletterConsentText: "legacy news"}
	m, err := submissionBody(t, cfg, Submission{ConsentProcessing: true, ConsentNewsletter: true,
		ProcessingConsentText: "EXAMPLE recorded processing", NewsletterConsentText: "EXAMPLE recorded news"})
	if err != nil {
		t.Fatal(err)
	}
	c := consentOf(m)
	comm := c["communications"].([]any)[0].(map[string]any)
	if c["text"] != "EXAMPLE recorded processing" || comm["text"] != "EXAMPLE recorded news" || comm["value"] != true {
		t.Fatalf("%v", c)
	}
	// A request filed before consent versions: the configured texts.
	m, err = submissionBody(t, cfg, Submission{ConsentProcessing: true, ConsentNewsletter: true})
	if err != nil {
		t.Fatal(err)
	}
	c = consentOf(m)
	if c["text"] != "legacy processing" || c["communications"].([]any)[0].(map[string]any)["text"] != "legacy news" {
		t.Fatalf("%v", c)
	}
}

func TestSubmissionWithoutAnyProcessingTextIsNotSent(t *testing.T) {
	_, err := submissionBody(t, Config{PortalID: "1", FormGUID: "g"}, Submission{ConsentProcessing: true})
	if err == nil || !strings.Contains(err.Error(), "no processing consent text") {
		t.Fatalf("%v", err)
	}
}

func TestDeclinedNewsletterWithoutATextIsNotSent(t *testing.T) {
	cfg := Config{PortalID: "1", FormGUID: "g", NewsletterSubscriptionTypeID: 7}
	m, err := submissionBody(t, cfg, Submission{ConsentProcessing: true, ProcessingConsentText: "EXAMPLE"})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := consentOf(m)["communications"]; ok {
		t.Fatalf("an empty text was sent for a declined consent: %v", consentOf(m))
	}
}

func TestFromEnvNeedsNoProcessingTextWithConsentVersions(t *testing.T) {
	vals := map[string]string{"P_CONSENT_FILE": "/etc/consent/catalog.json", "P_CRM_HUBSPOT_NEWSLETTER_CONSENT_VERSION_PROPERTY": versionProp}
	e := crm.Env{Prefix: "P_",
		String: func(k, d string) string {
			if v, ok := vals[k]; ok {
				return v
			}
			return d
		},
		Int: func(string, int) int { return 0 }}
	_, missing := FromEnv(e)
	if strings.Contains(strings.Join(missing, ","), "PROCESSING_CONSENT_TEXT") || len(missing) != 4 {
		t.Fatalf("missing %v", missing)
	}
	p, _ := FromEnv(e)
	if p.(*Provider).cfg.NewsletterConsentVersionProperty != versionProp {
		t.Fatal("the property is not read")
	}
}

// A first tick that was a notice is not copied as a consent to process.
func TestNoticeIsNotCopiedAsConsent(t *testing.T) {
	c := New(Config{ProcessingConsentText: "EXAMPLE"})
	if _, err := c.SubmissionBody(Submission{Email: "a@example.com", ConsentProcessing: true, ProcessingKind: "notice"}, time.Now()); err == nil {
		t.Fatal("a notice was copied as a consent")
	}
	body, err := c.SubmissionBody(Submission{Email: "a@example.com", ConsentProcessing: true, ProcessingKind: "consent"}, time.Now())
	if err != nil || !strings.Contains(string(body), `"consentToProcess":true`) {
		t.Fatalf("%v %s", err, body)
	}
}

// Without any text to show (the request records none and none is configured) nothing reaches
// HubSpot: the submission is refused before the call is made.
func TestNoProcessingTextSendsNothing(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
	defer srv.Close()
	c := New(Config{PortalID: "1", FormGUID: "g", FormsBaseURL: srv.URL})
	if _, err := c.SubmitForm(context.Background(), Submission{Email: "a@example.invalid", ConsentProcessing: true}); err == nil {
		t.Fatal("a submission without any text was accepted")
	}
	if n := calls.Load(); n != 0 {
		t.Fatalf("%d call(s) reached HubSpot", n)
	}
	// The control: with a text the same client does send.
	c = New(Config{PortalID: "1", FormGUID: "g", FormsBaseURL: srv.URL, ProcessingConsentText: "EXAMPLE processing text"})
	_, _ = c.SubmitForm(context.Background(), Submission{Email: "a@example.invalid", ConsentProcessing: true})
	if calls.Load() != 1 {
		t.Fatalf("with a text the call was not made (%d)", calls.Load())
	}
}
