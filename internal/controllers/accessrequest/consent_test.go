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

func consentRecord(c *consent.Catalog, newsletter bool) *accessrequestv1alpha1.Consent {
	now := time.Now()
	p, _ := c.RecordProcessing("2026-12/en", now)
	rec := &accessrequestv1alpha1.Consent{Processing: *p}
	if newsletter {
		rec.Newsletter, _ = c.Record(consent.Newsletter, "2026-12/en", now)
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
	h := newHarness(t, cr, nil) // consent versions turned off again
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
	sub.Spec.Consent = consentRecord(cat, true)
	if err := h.kube.Update(context.Background(), sub); err != nil {
		t.Fatal(err)
	}
	token := h.emailed()
	if got := h.submit(token, "ada"); got != accessrequestv1alpha1.ResultFiled {
		t.Fatalf("submit: %s", got)
	}
	ar, ok := h.request()
	same := func(a, b *accessrequestv1alpha1.ConsentRecord) bool {
		return a != nil && b != nil && a.Version == b.Version && a.SHA256 == b.SHA256 && a.At.Equal(&b.At)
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

// A request whose first tick was a notice is copied without ever saying that the person consented to the processing, and the notice
// text is never sent as a consent text; the control (kind consent) says it.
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
	if h.hs.Calls(hsForm) != 1 || strings.Contains(body, `"consentToProcess":true`) || !strings.Contains(body, "EXAMPLE processing text") {
		t.Fatalf("%d %s", h.hs.Calls(hsForm), body)
	}
	// The control: the same request with a consent says it.
	cat2 := consentCatalog()
	cr2 := newRequest("grace")
	cr2.Spec.Consent = consentRecord(cat2, true)
	h2 := newHarness(t, cr2, nil, withCatalog(cat2))
	h2.reconcile()
	if b := string(h2.hs.Body(hsForm)); !strings.Contains(b, `"consentToProcess":true`) {
		t.Fatalf("the control does not claim consent: %s", b)
	}
}

// A notice whose copy cannot be formed is not lost silently: nothing is sent, no write is recorded, and the condition says which
// setting is missing.
func TestCopyOfANoticeThatCannotBeFormedSaysWhy(t *testing.T) {
	cat := consentCatalog()
	cat.Processing.Kind = consent.KindNotice
	cr := newRequest("ada")
	cr.Spec.Consent = consentRecord(cat, false)
	tok := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tok, []byte(hubspotToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The same stand-in, but no newsletter subscription type is configured.
	noType := func(o *option.AccessRequestOptions) {
		o.CRM = hubspot.NewProvider(hubspot.Config{
			PortalID: "146", FormGUID: "form-guid", FormsBaseURL: o.CRM.CopyAddress(), APIBaseURL: o.CRM.OutcomeAddress(),
			ProcessingConsentText: "I agree to the processing of my data.",
		}, tok)
	}
	h := newHarness(t, cr, nil, withCatalog(cat), noType)
	h.reconcile()
	got := h.get()
	c := got.GetCondition(accessrequestv1alpha1.TypeCRMSynced)
	if h.hs.Calls(hsForm) != 0 || got.Status.CRM == nil || got.Status.CRM.Failures == 0 || got.Status.CRM.CopiedAt != nil ||
		!strings.Contains(c.Message, "newsletterSubscriptionTypeId") {
		t.Fatalf("calls %d crm %+v cond %+v", h.hs.Calls(hsForm), got.Status.CRM, c)
	}
	// A copy that cannot be formed is no attempt: the time a cleanup reads as "a contact may have been created" is not stored, and no
	// call of any kind reached the CRM for the form.
	if got.Status.CRM.CopyAttemptedAt != nil {
		t.Fatalf("a copy that cannot be formed counts as attempted: %+v", got.Status.CRM)
	}
	// The look-up before the copy ran once and its answer is stored: a held copy does not repeat it at each retry.
	if got.Status.CRM.ContactBeforeCopy != accessrequestv1alpha1.CRMContactAbsent {
		t.Fatalf("the look-up's answer is not stored: %+v", got.Status.CRM)
	}
}
