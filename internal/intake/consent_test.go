package intake

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/identity-lifecycle/internal/consent"
)

// The texts are EXAMPLES for tests, not consent wording.
func testCatalog() *consent.Catalog {
	return &consent.Catalog{
		DefaultLanguage: "en",
		Processing: consent.Purpose{Kind: consent.KindNotice, Current: "2026-12", Versions: []consent.Version{
			{Name: "2026-06", Texts: []consent.Text{{Language: "en", Text: "EXAMPLE old processing text"}}},
			{Name: "2026-12", Texts: []consent.Text{{Language: "en", Text: "EXAMPLE processing text"}, {Language: "it", Text: "ESEMPIO testo"}}},
		}},
		Newsletter: consent.Purpose{Current: "2026-12", Versions: []consent.Version{
			{Name: "2026-12", Texts: []consent.Text{{Language: "en", Text: "EXAMPLE newsletter text"}}},
		}},
	}
}

func withConsent(c *consent.Catalog) func(*Config) { return func(cfg *Config) { cfg.Consent = c } }

func consentForm() map[string]any {
	b := validPortal()
	b["processingConsentVersion"] = "2026-12/it"
	b["newsletterConsentVersion"] = "2026-12/en"
	return b
}

type refusal struct {
	Error  string   `json:"error"`
	Code   string   `json:"code"`
	Fields []string `json:"fields"`
}

func TestConsentIsRecordedByTheService(t *testing.T) {
	f := newFixture(t, withConsent(testCatalog()))
	fixed := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	f.srv.now = func() time.Time { return fixed }
	assertAccepted(t, f.post(PathRequests, consentForm(), nil))
	c := f.list()[0].Spec.Consent
	if c == nil || c.Processing.Version != "2026-12/it" || c.Processing.SHA256 != consent.Hash("ESEMPIO testo") || c.Processing.Text != "ESEMPIO testo" || !c.Processing.At.Time.Equal(fixed) {
		t.Fatalf("%+v", c)
	}
	if c.Newsletter == nil || c.Newsletter.Version != "2026-12/en" || c.Newsletter.SHA256 != consent.Hash("EXAMPLE newsletter text") || c.Newsletter.Text != "EXAMPLE newsletter text" {
		t.Fatalf("%+v", c.Newsletter)
	}
}

func TestNoNewsletterRecordWhenNotGiven(t *testing.T) {
	f := newFixture(t, withConsent(testCatalog()))
	b := consentForm()
	b["consentNewsletter"] = false
	b["newsletterConsentVersion"] = "anything" // ignored when the consent is not given
	assertAccepted(t, f.post(PathRequests, b, nil))
	if c := f.list()[0].Spec.Consent; c == nil || c.Newsletter != nil {
		t.Fatalf("%+v", c)
	}
}

func TestRefusedVersions(t *testing.T) {
	for name, tc := range map[string]struct {
		set    map[string]any
		code   string
		fields string
	}{
		"old version, no longer offered": {map[string]any{"processingConsentVersion": "2026-06/en"}, consent.CodeTextChanged, "processingConsentVersion"},
		"unknown version":                {map[string]any{"processingConsentVersion": "2030-01/en"}, consent.CodeTextChanged, "processingConsentVersion"},
		"language the version lacks":     {map[string]any{"processingConsentVersion": "2026-12/de"}, consent.CodeTextChanged, "processingConsentVersion"},
		"no version (an older form)":     {map[string]any{"processingConsentVersion": nil}, consent.CodeTextChanged, "processingConsentVersion"},
		"newsletter text of another one": {map[string]any{"newsletterConsentVersion": "2026-06/en"}, consent.CodeTextChanged, "newsletterConsentVersion"},
		"newsletter given, no version":   {map[string]any{"newsletterConsentVersion": nil}, consent.CodeTextChanged, "newsletterConsentVersion"},
		"both versions do not fit":       {map[string]any{"processingConsentVersion": "2026-06/en", "newsletterConsentVersion": "2030-01/en"}, consent.CodeTextChanged, "processingConsentVersion,newsletterConsentVersion"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, withConsent(testCatalog()))
			b := consentForm()
			for k, v := range tc.set {
				if v == nil {
					delete(b, k)
				} else {
					b[k] = v
				}
			}
			w := f.post(PathRequests, b, nil)
			var got refusal
			_ = json.Unmarshal(w.Body.Bytes(), &got)
			if w.Code != http.StatusConflict || got.Code != tc.code || strings.Join(got.Fields, ",") != tc.fields || got.Error != consent.Messages[tc.code] {
				t.Fatalf("%d %s", w.Code, w.Body.String())
			}
			if len(f.list()) != 0 {
				t.Fatal("a refused form created a submission")
			}
		})
	}
}

func TestNewsletterNotOfferedIsRefused(t *testing.T) {
	c := testCatalog()
	c.Newsletter.Current = "" // nothing receives it
	f := newFixture(t, withConsent(c))
	w := f.post(PathRequests, consentForm(), nil)
	var got refusal
	_ = json.Unmarshal(w.Body.Bytes(), &got)
	if w.Code != http.StatusConflict || got.Code != consent.CodeNotOffered || strings.Join(got.Fields, ",") != "consentNewsletter" {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	if len(f.list()) != 0 {
		t.Fatal("a refused form created a submission")
	}
	// Declining the newsletter is fine when it is not offered.
	b := consentForm()
	b["consentNewsletter"] = false
	delete(b, "newsletterConsentVersion")
	assertAccepted(t, f.post(PathRequests, b, nil))
}

func TestStaticRulesComeBeforeConsent(t *testing.T) {
	f := newFixture(t, withConsent(testCatalog()))
	b := consentForm()
	b["email"] = "nope"
	b["processingConsentVersion"] = "2030-01/en"
	if w := f.post(PathRequests, b, nil); w.Code != http.StatusBadRequest {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
}

func TestVersionRefusedWhenConsentVersionsAreOff(t *testing.T) {
	f := newFixture(t)
	if w := f.post(PathRequests, consentForm(), nil); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `"body"`) {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	b := validPortal()
	assertAccepted(t, f.post(PathRequests, b, nil))
	if f.list()[0].Spec.Consent != nil {
		t.Fatal("a record without consent versions")
	}
}

func TestConfigServesTheOfferedTexts(t *testing.T) {
	get := func(f *fixture) []byte {
		w := f.get(PathConfig)
		if w.Code != http.StatusOK {
			t.Fatalf("%d", w.Code)
		}
		return w.Body.Bytes()
	}
	off := get(newFixture(t, func(c *Config) { c.ConfirmationTTL = time.Hour }))
	if strings.Contains(string(off), "consent") {
		t.Fatalf("consent versions off: the body is unchanged, got %s", off)
	}
	on := get(newFixture(t, func(c *Config) { c.ConfirmationTTL = time.Hour }, withConsent(testCatalog())))
	var got struct {
		Consent consent.View `json:"consent"`
	}
	if err := json.Unmarshal(on, &got); err != nil || got.Consent.Processing.Current != "2026-12" || len(got.Consent.Processing.Texts) != 2 || got.Consent.Newsletter == nil {
		t.Fatalf("%s %v", on, err)
	}
	if strings.Contains(string(on), "old processing") {
		t.Fatal("an older text is served")
	}
	c := testCatalog()
	c.Newsletter.Current = ""
	if b := get(newFixture(t, func(c *Config) { c.ConfirmationTTL = time.Hour }, withConsent(c))); strings.Contains(string(b), "newsletter") {
		t.Fatalf("an unoffered newsletter is in the config: %s", b)
	}
}

func TestWebhookConsent(t *testing.T) {
	post := func(f *fixture, set map[string]any) *struct {
		code int
		body string
	} {
		m := webhookBody()
		for k, v := range set {
			m[k] = v
		}
		b, _ := json.Marshal(m)
		w := f.post(PathHubSpot, b, f.signedV3(b, f.now.Add(-time.Minute)))
		return &struct {
			code int
			body string
		}{w.Code, w.Body.String()}
	}
	t.Run("recorded", func(t *testing.T) {
		f := newFixture(t, withConsent(testCatalog()))
		if r := post(f, map[string]any{"consent_processing_version": "2026-12/en", "consent_newsletter": "true", "consent_newsletter_version": "2026-12/en"}); r.code != http.StatusAccepted {
			t.Fatalf("%+v", r)
		}
		c := f.list()[0].Spec.Consent
		if c == nil || c.Processing.Version != "2026-12/en" || c.Newsletter == nil {
			t.Fatalf("%+v", c)
		}
	})
	t.Run("no version is refused, with the code", func(t *testing.T) {
		f := newFixture(t, withConsent(testCatalog()))
		if r := post(f, nil); r.code != http.StatusConflict || !strings.Contains(r.body, consent.CodeTextChanged) {
			t.Fatalf("%+v", r)
		}
		if len(f.list()) != 0 {
			t.Fatal("created")
		}
	})
	t.Run("newsletter not offered is recorded as not given", func(t *testing.T) {
		c := testCatalog()
		c.Newsletter.Current = ""
		f := newFixture(t, withConsent(c))
		if r := post(f, map[string]any{"consent_processing_version": "2026-12/en", "consent_newsletter": "true"}); r.code != http.StatusAccepted {
			t.Fatalf("%+v", r)
		}
		s := f.list()[0].Spec
		if s.ConsentNewsletter || s.Consent == nil || s.Consent.Newsletter != nil {
			t.Fatalf("%+v", s)
		}
	})
	t.Run("off: as before", func(t *testing.T) {
		f := newFixture(t)
		if r := post(f, nil); r.code != http.StatusAccepted {
			t.Fatalf("%+v", r)
		}
		if f.list()[0].Spec.Consent != nil {
			t.Fatal("a record without consent versions")
		}
	})
}

// The refusal has exactly the three fields agreed with the form, and the 400 for an invalid entry
// has no code at all.
func TestRefusalShapeAndOrder(t *testing.T) {
	c := testCatalog()
	c.Newsletter.Current = ""
	f := newFixture(t, withConsent(c))
	// A version that does not fit AND a newsletter that is not offered: one code, the first.
	b := consentForm()
	b["processingConsentVersion"] = "2030-01/en"
	w := f.post(PathRequests, b, nil)
	var raw map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &raw)
	if w.Code != http.StatusConflict || len(raw) != 3 || raw["code"] != consent.CodeTextChanged ||
		raw["error"] != "the text has changed, please read it again" {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	w = f.post(PathRequests, consentForm(), nil)
	_ = json.Unmarshal(w.Body.Bytes(), &raw)
	if w.Code != http.StatusConflict || len(raw) != 3 || raw["code"] != consent.CodeNotOffered || raw["error"] != "this consent is not offered" {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	// An invalid entry is answered first, with today's 400 and no code, whatever the versions.
	b = consentForm()
	b["email"] = "nope"
	b["processingConsentVersion"] = "2030-01/en"
	w = f.post(PathRequests, b, nil)
	if w.Code != http.StatusBadRequest || strings.Contains(w.Body.String(), "code") || w.Body.String() != "{\"error\":\"invalid request\",\"fields\":[\"email\"]}\n" {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
}

func TestRecordCarriesTheKind(t *testing.T) {
	f := newFixture(t, withConsent(testCatalog()))
	assertAccepted(t, f.post(PathRequests, consentForm(), nil))
	if c := f.list()[0].Spec.Consent; c.Processing.Kind != consent.KindNotice {
		t.Fatalf("%+v", c)
	}
}

// The address of the privacy notice comes from the catalog entry of the version named, for that
// language only; the config shows it only where it is set; the form cannot send one.
func TestNoticeURLComesFromTheCatalogOnly(t *testing.T) {
	c := testCatalog()
	c.Processing.Versions[1].Texts[0].NoticeURL = "https://example.com/privacy" // en; "it" has none
	f := newFixture(t, func(c *Config) { c.ConfirmationTTL = time.Hour }, withConsent(c))

	en := consentForm()
	en["processingConsentVersion"] = "2026-12/en"
	assertAccepted(t, f.post(PathRequests, en, nil))
	// Another address: the intake keeps one open request per address, so the same one would be accepted and not stored.
	it := consentForm()
	it["email"] = "grace@example.com"
	assertAccepted(t, f.post(PathRequests, it, nil)) // 2026-12/it
	recs := map[string]string{}
	for _, s := range f.list() {
		recs[s.Spec.Consent.Processing.Version] = s.Spec.Consent.Processing.NoticeURL
	}
	if recs["2026-12/en"] != "https://example.com/privacy" || recs["2026-12/it"] != "" || len(recs) != 2 {
		t.Fatalf("%v", recs)
	}

	w := f.get(PathConfig)
	var got struct {
		Consent struct {
			Processing struct {
				Texts []map[string]any `json:"texts"`
			} `json:"processing"`
			Newsletter struct {
				Texts []map[string]any `json:"texts"`
			} `json:"newsletter"`
		} `json:"consent"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	for _, tx := range got.Consent.Processing.Texts {
		u, has := tx["noticeUrl"]
		if (tx["language"] == "en") != has || (has && u != "https://example.com/privacy") {
			t.Errorf("%v", tx)
		}
	}
	for _, tx := range got.Consent.Newsletter.Texts {
		if _, has := tx["noticeUrl"]; has {
			t.Errorf("newsletter text with an address: %v", tx)
		}
	}

	// The form sends nothing new: such a field is an unknown key, refused like any other.
	bad := consentForm()
	bad["noticeUrl"] = "https://example.invalid/mine"
	if w := f.post(PathRequests, bad, nil); w.Code != http.StatusBadRequest || strings.Contains(w.Body.String(), "code") {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	bad = consentForm()
	bad["consentNoticeUrl"] = "https://example.invalid/mine"
	if w := f.post(PathRequests, bad, nil); w.Code != http.StatusBadRequest {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
}

// The text of a record is the catalog's: a form that sends one is an unknown key, refused like any other, and nothing is filed.
func TestFormCannotSendTheRecordedText(t *testing.T) {
	f := newFixture(t, withConsent(testCatalog()))
	for _, key := range []string{"text", "processingConsentText", "consentText"} {
		bad := consentForm()
		bad[key] = "EXAMPLE text of my own"
		if w := f.post(PathRequests, bad, nil); w.Code != http.StatusBadRequest {
			t.Fatalf("%s: %d %s", key, w.Code, w.Body.String())
		}
	}
	if n := len(f.list()); n != 0 {
		t.Fatalf("%d submissions filed", n)
	}
}
