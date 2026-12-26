package accessrequest

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm/hubspot"
	"github.com/krateo-platformops/identity-lifecycle/internal/consent"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/option"
)

// The texts are EXAMPLES for tests, not consent wording.
func consentCatalog() *consent.Catalog {
	return &consent.Catalog{
		DefaultLanguage: "en",
		Processing: consent.Purpose{Kind: consent.KindConsent, Current: "2026-12", Versions: []consent.Version{
			{Name: "2026-12", Texts: []consent.Text{{Language: "en", Text: "EXAMPLE processing text"}}},
		}},
		Newsletter: consent.Purpose{Current: "2026-12", Versions: []consent.Version{
			{Name: "2026-12", Texts: []consent.Text{{Language: "en", Text: "EXAMPLE newsletter text"}}},
		}},
	}
}

func withCatalog(c *consent.Catalog) harnessOpt {
	return func(o *option.AccessRequestOptions) { o.Consent = c }
}

// consentRecordWithText is consentRecord with the text of each tick kept in the record, as a request that holds one (put there by hand).
func consentRecordWithText(c *consent.Catalog, newsletter bool) *accessrequestv1alpha1.Consent {
	rec := consentRecord(c, newsletter)
	rec.Processing.Text = "EXAMPLE processing text"
	if newsletter {
		rec.Newsletter.Text = "EXAMPLE newsletter text"
	}
	return rec
}

// consentRecord is the record of a request filed before its text was kept: the version and the fingerprint, no text (consentRecordWithText has it).
func consentRecord(c *consent.Catalog, newsletter bool) *accessrequestv1alpha1.Consent {
	now := time.Now()
	p, _ := c.RecordProcessing("2026-12/en", now)
	rec := &accessrequestv1alpha1.Consent{Processing: *p}
	rec.Processing.Text = ""
	if newsletter {
		rec.Newsletter, _ = c.Record(consent.Newsletter, "2026-12/en", now)
		rec.Newsletter.Text = ""
	}
	return rec
}

func TestCopySendsTheRecordedTexts(t *testing.T) {
	cat := consentCatalog()
	cr := newRequest("ada")
	cr.Spec.Consent = consentRecord(cat, true)
	h := newHarness(t, cr, nil, withCatalog(cat))
	h.reconcile()
	body := string(h.hs.Body(hsForm))
	if h.hs.Calls(hsForm) != 1 || !strings.Contains(body, "EXAMPLE processing text") || !strings.Contains(body, "EXAMPLE newsletter text") {
		t.Fatalf("%d %s", h.hs.Calls(hsForm), body)
	}
	if strings.Contains(body, "I agree to the processing of my data.") || strings.Contains(body, "Send me news.") {
		t.Fatalf("the configured texts were sent for a request that recorded its own: %s", body)
	}
	if st := h.get().Status.CRM; st == nil || st.CopyAttemptedAt == nil {
		t.Fatalf("a copy that was sent has its attempt time stored first: %+v", st)
	}
}

func TestCopyIsHeldWhenTheTextNoLongerMatchesItsFingerprint(t *testing.T) {
	cat := consentCatalog()
	cr := newRequest("ada")
	cr.Spec.Consent = consentRecord(cat, false)
	cat.Processing.Versions[0].Texts[0].Text = "EXAMPLE processing text, edited later"
	h := newHarness(t, cr, nil, withCatalog(cat))
	h.reconcile()
	got := h.get()
	c := got.GetCondition(accessrequestv1alpha1.TypeCRMSynced)
	if h.hs.Calls(hsForm) != 0 || got.Status.CRM == nil || got.Status.CRM.Failures == 0 || got.Status.CRM.CopiedAt != nil ||
		!strings.Contains(c.Message, "fingerprint") || strings.Contains(c.Message, "edited") {
		t.Fatalf("calls %d crm %+v cond %+v", h.hs.Calls(hsForm), got.Status.CRM, c)
	}
	if got.Status.CRM.CopyAttemptedAt != nil {
		t.Fatalf("a copy that was held before any send counts as attempted: %+v", got.Status.CRM)
	}
	// The request itself is not blocked.
	h.decide(accessrequestv1alpha1.DecisionApproved, true)
	h.reconcile()
	if h.get().Status.Phase != accessrequestv1alpha1.PhaseEmailQueued {
		t.Fatalf("a held copy blocked the request: %q", h.get().Status.Phase)
	}
}

func TestCopyIsHeldWhenTheVersionIsGone(t *testing.T) {
	cat := consentCatalog()
	cr := newRequest("ada")
	cr.Spec.Consent = consentRecord(cat, false)
	cr.Spec.Consent.Processing.Text = "" // a record without a text of its own depends on the catalog
	cr.Spec.Consent.Processing.Version = "2019-01/en"
	h := newHarness(t, cr, nil, withCatalog(cat))
	h.reconcile()
	if c := h.get().GetCondition(accessrequestv1alpha1.TypeCRMSynced); h.hs.Calls(hsForm) != 0 || !strings.Contains(c.Message, "not in the catalog") {
		t.Fatalf("calls %d cond %+v", h.hs.Calls(hsForm), c)
	}
	if st := h.get().Status.CRM; st != nil && st.CopyAttemptedAt != nil {
		t.Fatalf("a copy held because its text is not in the catalog counts as attempted: %+v", st)
	}
}

func TestRequestWithoutARecordStaysDecidableAndUsesTheConfiguredText(t *testing.T) {
	h := newHarness(t, newRequest("ada"), nil, withCatalog(consentCatalog()))
	h.reconcile()
	if body := string(h.hs.Body(hsForm)); h.hs.Calls(hsForm) != 1 || !strings.Contains(body, "I agree to the processing of my data.") {
		t.Fatalf("%s", body)
	}
	h.decide(accessrequestv1alpha1.DecisionApproved, true)
	h.reconcile()
	if h.get().Status.Phase != accessrequestv1alpha1.PhaseEmailQueued {
		t.Fatalf("phase %q", h.get().Status.Phase)
	}
}

func TestCopyHeldWhenTheCatalogIsMissing(t *testing.T) {
	cat := consentCatalog()
	cr := newRequest("ada")
	cr.Spec.Consent = consentRecord(cat, false)
	cr.Spec.Consent.Processing.Text = "" // a record without a text of its own depends on the catalog
	h := newHarness(t, cr, nil)          // consent versions turned off again
	h.hs.Force(hsForm, 0)
	h.reconcile()
	if c := h.get().GetCondition(accessrequestv1alpha1.TypeCRMSynced); h.hs.Calls(hsForm) != 0 || !strings.Contains(c.Message, "not configured") {
		t.Fatalf("calls %d cond %+v", h.hs.Calls(hsForm), c)
	}
	if st := h.get().Status.CRM; st != nil && st.CopyAttemptedAt != nil {
		t.Fatalf("a copy held because the catalog is missing counts as attempted: %+v", st)
	}
}

func TestFilingCopiesTheRecordUnchanged(t *testing.T) {
	h := newSubHarness(t)
	sub, _ := h.sub()
	cat := consentCatalog()
	sub.Spec.ConsentNewsletter = true
	sub.Spec.Consent = consentRecordWithText(cat, true)
	if err := h.kube.Update(context.Background(), sub); err != nil {
		t.Fatal(err)
	}
	token := h.emailed()
	if got := h.submit(token, "ada"); got != accessrequestv1alpha1.ResultFiled {
		t.Fatalf("submit: %s", got)
	}
	ar, ok := h.request()
	same := func(a, b *accessrequestv1alpha1.ConsentRecord) bool {
		return a != nil && b != nil && a.Version == b.Version && a.SHA256 == b.SHA256 && a.Text == b.Text && a.At.Equal(&b.At)
	}
	if !ok || ar.Spec.Consent == nil || !same(&ar.Spec.Consent.Processing.ConsentRecord, &sub.Spec.Consent.Processing.ConsentRecord) ||
		!same(ar.Spec.Consent.Newsletter, sub.Spec.Consent.Newsletter) {
		t.Fatalf("%+v", ar.Spec.Consent)
	}
}

// The address of the privacy notice is the form's business: nothing of it goes to the CRM, in any
// write (the copy and the outcome update).
func TestNoticeURLIsNeverSentToTheCRM(t *testing.T) {
	cat := consentCatalog()
	cr := newRequest("ada")
	cr.Spec.Consent = consentRecord(cat, true)
	cr.Spec.Consent.Processing.NoticeURL = "https://example.com/privacy-notice-marker"
	h := newHarness(t, cr, nil, withCatalog(cat))
	h.reconcile()
	h.decide(accessrequestv1alpha1.DecisionApproved, true)
	h.reconcile()
	if h.hs.Calls(hsForm) != 1 {
		t.Fatalf("the copy was not sent: %d", h.hs.Calls(hsForm))
	}
	for _, k := range []string{hsForm, hsContact, hsLook} {
		if strings.Contains(string(h.hs.Body(k)), "privacy-notice-marker") {
			t.Fatalf("the notice address reached the CRM in %v: %s", k, h.hs.Body(k))
		}
	}
}

// A request whose first tick was a notice is copied with NO legal part at all (the form never says the person consented, never carries the
// notice text, and has no newsletter answer: that is a step of its own); the control (kind consent) says it.
func TestCopyOfANoticeNeverClaimsConsent(t *testing.T) {
	cat := consentCatalog()
	cat.Processing.Kind = consent.KindNotice
	cr := newRequest("ada")
	cr.Spec.Consent = consentRecord(cat, true)
	if cr.Spec.Consent.Processing.Kind != consent.KindNotice {
		t.Fatalf("the record does not carry the kind: %+v", cr.Spec.Consent.Processing)
	}
	h := newHarness(t, cr, nil, withCatalog(cat))
	h.reconcile()
	body := string(h.hs.Body(hsForm))
	if h.hs.Calls(hsForm) != 1 || strings.Contains(body, "consentToProcess") || strings.Contains(body, "legalConsentOptions") ||
		strings.Contains(body, "EXAMPLE processing text") || strings.Contains(body, "EXAMPLE newsletter text") {
		t.Fatalf("%d %s", h.hs.Calls(hsForm), body)
	}
	// The control: the same request with a consent says it.
	cat2 := consentCatalog()
	cr2 := newRequest("grace")
	cr2.Spec.Consent = consentRecord(cat2, true)
	h2 := newHarness(t, cr2, nil, withCatalog(cat2))
	h2.reconcile()
	if b := string(h2.hs.Body(hsForm)); !strings.Contains(b, `"consentToProcess":true`) || !strings.Contains(b, "EXAMPLE newsletter text") {
		t.Fatalf("the control does not claim consent: %s", b)
	}
}

// A notice needs no text and no subscription type to be copied: the form has no legal part.
func TestCopyOfANoticeNeedsNoTextAndNoType(t *testing.T) {
	cat := consentCatalog()
	cat.Processing.Kind = consent.KindNotice
	cr := newRequest("ada")
	cr.Spec.Consent = consentRecord(cat, false)
	tok := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tok, []byte(hubspotToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	noType := func(o *option.AccessRequestOptions) {
		o.CRM = hubspot.NewProvider(hubspot.Config{PortalID: "146", FormGUID: "form-guid", FormsBaseURL: o.CRM.CopyAddress(), APIBaseURL: o.CRM.OutcomeAddress()}, tok)
	}
	h := newHarness(t, cr, nil, withCatalog(cat), noType)
	h.reconcile()
	got := h.get()
	if h.hs.Calls(hsForm) != 1 || got.Status.CRM == nil || got.Status.CRM.Failures != 0 || got.Status.CRM.CopiedAt == nil {
		t.Fatalf("calls %d crm %+v", h.hs.Calls(hsForm), got.Status.CRM)
	}
}

// The record's own text is the text when the catalog no longer has the version: the copy is sent, with exactly the recorded text.
func TestCopyIsSentWithTheRecordsOwnTextWhenTheVersionIsGone(t *testing.T) {
	cat := consentCatalog()
	cr := newRequest("ada")
	cr.Spec.Consent = consentRecordWithText(cat, true)
	// the versions are gone from the catalog that is configured now; another one is offered
	now := consentCatalog()
	now.Processing = consent.Purpose{Kind: consent.KindConsent, Current: "2027-01", Versions: []consent.Version{
		{Name: "2027-01", Texts: []consent.Text{{Language: "en", Text: "EXAMPLE processing text, 2027"}}}}}
	now.Newsletter = consent.Purpose{Current: "2027-01", Versions: []consent.Version{
		{Name: "2027-01", Texts: []consent.Text{{Language: "en", Text: "EXAMPLE newsletter text, 2027"}}}}}
	h := newHarness(t, cr, nil, withCatalog(now))
	h.reconcile()
	body := string(h.hs.Body(hsForm))
	if h.hs.Calls(hsForm) != 1 || !strings.Contains(body, "EXAMPLE processing text") || !strings.Contains(body, "EXAMPLE newsletter text") ||
		strings.Contains(body, "2027") {
		t.Fatalf("calls %d body %s", h.hs.Calls(hsForm), body)
	}
	if c := h.get().GetCondition(accessrequestv1alpha1.TypeCRMSynced); strings.Contains(c.Message, "not in the catalog") {
		t.Fatalf("a request that carries its text was held: %+v", c)
	}
	// The request keeps its record, text included, through the writes the controller makes (a decision, the email).
	h.decide(accessrequestv1alpha1.DecisionApproved, true)
	h.reconcile()
	got := h.get().Spec.Consent
	if got == nil || got.Processing.Text != "EXAMPLE processing text" || got.Newsletter == nil || got.Newsletter.Text != "EXAMPLE newsletter text" {
		t.Fatalf("the record lost its text: %+v", got)
	}
	if h.get().Status.Phase != accessrequestv1alpha1.PhaseEmailQueued {
		t.Fatalf("phase %q", h.get().Status.Phase)
	}
}

// Counter-check: a text in the record that does not have the recorded fingerprint is never sent, whatever the catalog says.
func TestCopyIsHeldWhenTheRecordsOwnTextIsChanged(t *testing.T) {
	cat := consentCatalog()
	cr := newRequest("ada")
	cr.Spec.Consent = consentRecordWithText(cat, false)
	cr.Spec.Consent.Processing.Text = "EXAMPLE processing text, changed"
	cr.Spec.Consent.Processing.Version = "2019-01/en" // the version is gone as well: the record's text is all there is
	h := newHarness(t, cr, nil, withCatalog(cat))
	h.reconcile()
	c := h.get().GetCondition(accessrequestv1alpha1.TypeCRMSynced)
	if h.hs.Calls(hsForm) != 0 || !strings.Contains(c.Message, "recorded with the request") || strings.Contains(c.Message, "changed") {
		t.Fatalf("calls %d cond %+v", h.hs.Calls(hsForm), c)
	}
}

// A request whose copy is held asks the CRM nothing, of any kind: the texts are checked before the look-up that precedes the copy.
func TestHeldCopyAsksTheCRMNothing(t *testing.T) {
	held := map[string]struct {
		build func(cat *consent.Catalog) (*accessrequestv1alpha1.Consent, *consent.Catalog)
		says  string
	}{
		"a version that is gone, with no text in the record": {
			func(cat *consent.Catalog) (*accessrequestv1alpha1.Consent, *consent.Catalog) {
				rec := consentRecord(cat, false)
				rec.Processing.Version = "2019-01/en"
				return rec, cat
			}, "not in the catalog"},
		"a text that does not match its SHA-256": {
			func(cat *consent.Catalog) (*accessrequestv1alpha1.Consent, *consent.Catalog) {
				rec := consentRecordWithText(cat, false)
				rec.Processing.Text = "EXAMPLE processing text, changed"
				return rec, cat
			}, "recorded with the request"},
		"a catalog that is not configured": {
			func(cat *consent.Catalog) (*accessrequestv1alpha1.Consent, *consent.Catalog) {
				return consentRecord(cat, false), nil
			}, "not configured"},
	}
	for name, tc := range held {
		t.Run(name, func(t *testing.T) {
			cat := consentCatalog()
			cr := newRequest("ada")
			var use *consent.Catalog
			cr.Spec.Consent, use = tc.build(cat)
			var opts []harnessOpt
			if use != nil {
				opts = append(opts, withCatalog(use))
			}
			h := newHarness(t, cr, nil, opts...)
			h.reconcile()
			c := h.get().GetCondition(accessrequestv1alpha1.TypeCRMSynced)
			if n := h.hs.Total(); n != 0 || !strings.Contains(c.Message, tc.says) || !strings.Contains(c.Message, "the CRM copy is held") {
				t.Fatalf("calls of any kind %d, condition %+v", n, c)
			}
			if st := h.get().Status.CRM; st == nil || st.Failures == 0 || st.NextAttemptAt == nil || st.CopyAttemptedAt != nil || st.ContactBeforeCopy != "" {
				t.Fatalf("the held look-up is retried on the usual pace and is no attempt: %+v", st)
			}
		})
	}
}

// The same for a request that records no text while the provider has none configured: the copy cannot be formed, so the CRM is asked nothing.
func TestHeldCopyWithoutARecordAsksTheCRMNothing(t *testing.T) {
	tok := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tok, []byte(hubspotToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	noText := func(o *option.AccessRequestOptions) {
		o.CRM = hubspot.NewProvider(hubspot.Config{PortalID: "146", FormGUID: "form-guid", FormsBaseURL: o.CRM.CopyAddress(), APIBaseURL: o.CRM.OutcomeAddress()}, tok)
	}
	h := newHarness(t, newRequest("ada"), nil, noText)
	h.reconcile()
	c := h.get().GetCondition(accessrequestv1alpha1.TypeCRMSynced)
	if n := h.hs.Total(); n != 0 || !strings.Contains(c.Message, "no processing consent text") {
		t.Fatalf("calls of any kind %d, condition %+v", n, c)
	}
	if st := h.get().Status.CRM; st == nil || st.Failures == 0 || st.CopyAttemptedAt != nil || st.ContactBeforeCopy != "" {
		t.Fatalf("held, retried on the usual pace, and no attempt: %+v", st)
	}
}

// Control: a matching text is looked up once and then copied; and a copy that was held goes on as soon as its text can be resolved again.
func TestLookUpAndCopyFollowOnceTheTextResolves(t *testing.T) {
	cat := consentCatalog()
	cr := newRequest("ada")
	cr.Spec.Consent = consentRecord(cat, false)
	good := consentCatalog()
	h := newHarness(t, cr, nil, withCatalog(good))
	h.reconcile()
	if h.hs.Calls(hsLook) != 1 || h.hs.Calls(hsForm) != 1 {
		t.Fatalf("a matching text: look-ups %d, forms %d", h.hs.Calls(hsLook), h.hs.Calls(hsForm))
	}

	cat2 := consentCatalog()
	cr2 := newRequest("grace")
	cr2.Spec.Consent = consentRecord(cat2, false)
	cat2.Processing.Versions[0].Texts[0].Text = "EXAMPLE processing text, edited later"
	h2 := newHarness(t, cr2, nil, withCatalog(cat2))
	h2.reconcile()
	if h2.hs.Total() != 0 {
		t.Fatalf("held: %d calls", h2.hs.Total())
	}
	cat2.Processing.Versions[0].Texts[0].Text = "EXAMPLE processing text"
	h2.advance(time.Hour)
	h2.reconcile()
	if h2.hs.Calls(hsLook) != 1 || h2.hs.Calls(hsForm) != 1 {
		t.Fatalf("once the text resolves: look-ups %d, forms %d", h2.hs.Calls(hsLook), h2.hs.Calls(hsForm))
	}
}
