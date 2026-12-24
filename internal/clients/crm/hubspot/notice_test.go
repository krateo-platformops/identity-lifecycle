package hubspot

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm"
)

const (
	noticeText     = "EXAMPLE notice text that was read"
	newsletterText = "EXAMPLE newsletter text"
	typeID         = int64(77)
)

// Both forms a copy of a notice may take, as the measurement may choose either.
var noticeForms = map[string]noticeForm{"legitimate-interest": noticeAsLegitimateInterest, "no-legal-part": noticeWithoutLegalPart}

func noticeClient(f noticeForm, cfg Config) *Client {
	c := New(cfg)
	c.notice = f
	return c
}

// anywhere reports whether the key holds the value anywhere in the decoded JSON.
func anywhere(v any, key string, want any) bool {
	switch t := v.(type) {
	case map[string]any:
		for k, x := range t {
			if k == key && x == want {
				return true
			}
			if anywhere(x, key, want) {
				return true
			}
		}
	case []any:
		for _, x := range t {
			if anywhere(x, key, want) {
				return true
			}
		}
	}
	return false
}

// HARD RULE: for a first tick that was a notice, no body of any kind contains consentToProcess true, and the notice text is never
// sent as a consent text (the text of the consent part). Held for both forms, with and without the newsletter, ticked or not, with
// the person's processing tick true or false, with the text recorded or configured, and with and without a subscription type. A case
// that cannot form a body must say why, as a copy error that sent nothing.
func TestNoticeBodiesNeverClaimConsent(t *testing.T) {
	for name, form := range noticeForms {
		for _, typ := range []int64{0, typeID} {
			for _, tick := range []bool{false, true} {
				for _, processing := range []bool{false, true} {
					for _, recorded := range []bool{false, true} {
						cfg := Config{NewsletterSubscriptionTypeID: typ, NewsletterConsentText: newsletterText}
						sub := Submission{Email: "a@example.invalid", ProcessingKind: ProcessingNotice, ConsentProcessing: processing, ConsentNewsletter: tick}
						if recorded {
							sub.ProcessingConsentText = noticeText
						} else {
							cfg.ProcessingConsentText = noticeText
						}
						body, err := noticeClient(form, cfg).SubmissionBody(sub, time.Now())
						if err != nil {
							var ce *crm.CopyError
							if !errors.As(err, &ce) || ce.Reason == "" {
								t.Fatalf("%s: a refusal must be a copy error that says why: %v", name, err)
							}
							continue
						}
						var m map[string]any
						if err := json.Unmarshal(body, &m); err != nil {
							t.Fatal(err)
						}
						label := name
						if anywhere(m, "consentToProcess", true) || strings.Contains(string(body), `"consentToProcess":true`) {
							t.Fatalf("%s (type %d tick %v processing %v): the body claims consent to process: %s", label, typ, tick, processing, body)
						}
						if lo, ok := m["legalConsentOptions"].(map[string]any); ok {
							if c, ok := lo["consent"].(map[string]any); ok && c["text"] == noticeText {
								t.Fatalf("%s: the notice text is sent as a consent text: %s", label, body)
							}
						}
					}
				}
			}
		}
	}
}

// The control of the rule: a first tick that was a consent still says consentToProcess true, so the test above could fail.
func TestConsentBodyStillClaimsConsent(t *testing.T) {
	c := New(Config{ProcessingConsentText: "EXAMPLE consent text"})
	body, err := c.SubmissionBody(Submission{Email: "a@example.invalid", ConsentProcessing: true, ProcessingKind: "consent"}, time.Now())
	if err != nil || !strings.Contains(string(body), `"consentToProcess":true`) || strings.Contains(string(body), "legitimateInterest") {
		t.Fatalf("%v %s", err, body)
	}
}

// Outcome A: the notice goes in a legitimateInterest part that carries the notice text; the newsletter answer, if any, in a consent
// part whose consentToProcess is false.
func TestNoticeAsLegitimateInterest(t *testing.T) {
	c := noticeClient(noticeAsLegitimateInterest, Config{NewsletterSubscriptionTypeID: typeID, NewsletterConsentText: newsletterText})
	body, err := c.SubmissionBody(Submission{Email: "a@example.invalid", ProcessingKind: ProcessingNotice, ProcessingConsentText: noticeText, ConsentNewsletter: true}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var m struct {
		Legal struct {
			LI struct {
				Value      bool   `json:"value"`
				TypeID     int64  `json:"subscriptionTypeId"`
				LegalBasis string `json:"legalBasis"`
				Text       string `json:"text"`
			} `json:"legitimateInterest"`
			Consent struct {
				ToProcess bool   `json:"consentToProcess"`
				Text      string `json:"text"`
				Comms     []struct {
					Value bool   `json:"value"`
					Text  string `json:"text"`
				} `json:"communications"`
			} `json:"consent"`
		} `json:"legalConsentOptions"`
	}
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatal(err)
	}
	li := m.Legal.LI
	if !li.Value || li.TypeID != typeID || li.LegalBasis != "LEAD" || li.Text != noticeText {
		t.Fatalf("legitimateInterest: %+v", li)
	}
	if m.Legal.Consent.ToProcess || len(m.Legal.Consent.Comms) != 1 || !m.Legal.Consent.Comms[0].Value || m.Legal.Consent.Comms[0].Text != newsletterText {
		t.Fatalf("consent part: %+v", m.Legal.Consent)
	}
	// Without a subscription type the legal basis has nothing to hang on: held, and the reason names the key.
	_, err = noticeClient(noticeAsLegitimateInterest, Config{ProcessingConsentText: noticeText}).SubmissionBody(Submission{Email: "a@example.invalid", ProcessingKind: ProcessingNotice}, time.Now())
	var ce *crm.CopyError
	if !errors.As(err, &ce) || !strings.Contains(ce.Reason, "newsletterSubscriptionTypeId") {
		t.Fatalf("a notice without a subscription type must say which key is missing: %v", err)
	}
}

// Outcome B: no legal part about the first tick; the newsletter answer, if any, alone; and the legal basis set on the contact after
// the form was accepted, by address.
func TestNoticeWithoutLegalPart(t *testing.T) {
	c := noticeClient(noticeWithoutLegalPart, Config{ProcessingConsentText: noticeText})
	body, err := c.SubmissionBody(Submission{Email: "a@example.invalid", ProcessingKind: ProcessingNotice}, time.Now())
	if err != nil || strings.Contains(string(body), "legalConsentOptions") || strings.Contains(string(body), noticeText) {
		t.Fatalf("%v %s", err, body)
	}
	c = noticeClient(noticeWithoutLegalPart, Config{ProcessingConsentText: noticeText, NewsletterSubscriptionTypeID: typeID, NewsletterConsentText: newsletterText})
	body, err = c.SubmissionBody(Submission{Email: "a@example.invalid", ProcessingKind: ProcessingNotice, ConsentNewsletter: true}, time.Now())
	if err != nil || !strings.Contains(string(body), `"consentToProcess":false`) || strings.Contains(string(body), "legitimateInterest") {
		t.Fatalf("%v %s", err, body)
	}

}

// Outcome B at the provider: the copy is ONE call (the form), whatever HubSpot does with the contact afterwards, so a contact that is
// not there yet cannot make the form go twice; the legal basis is written with the outcome update, and only to a contact this request's
// copy created.
func TestNoticeWithoutLegalPartWritesTheBasisWithTheOutcome(t *testing.T) {
	r := crm.Request{Email: "a@example.invalid", Username: "u", ProcessingKind: ProcessingNotice, ProcessingConsentText: noticeText}
	newP := func(f *fake) *Provider {
		p := NewProviderOn(f, Config{ProcessingConsentText: noticeText}, tokenFile(t, "TOKEN"))
		p.notice = noticeWithoutLegalPart
		return p
	}
	// The copy: exactly the form, and nothing else, even though the contact would not be found yet.
	f := &fake{updateErr: errors.New("not found"), findErr: errors.New("not found")}
	p := newP(f)
	for i := 0; i < 10; i++ {
		if _, err := p.CopyRequest(context.Background(), r); err != nil {
			t.Fatal(err)
		}
	}
	if got := strings.Join(f.calls, ","); got != strings.Repeat("submit,", 9)+"submit" {
		t.Fatalf("a copy made calls other than the form: %s", got)
	}
	// The outcome: the basis only when the answer stored before the copy is "absent".
	for answer, want := range map[string]bool{crm.ContactAbsent: true, crm.ContactPresent: false, "": false} {
		f := &fake{}
		if _, err := newP(f).RecordOutcome(context.Background(), r, crm.Outcome{Access: crm.AccessApproved, ContactBeforeCopy: answer}); err != nil {
			t.Fatal(err)
		}
		if _, has := f.updated[PropertyLegalBasis]; has != want || (want && f.updated[PropertyLegalBasis] != legalBasisLeadValue) {
			t.Fatalf("answer %q: legal basis written = %v, want %v (%v)", answer, has, want, f.updated)
		}
	}
	// A request whose first tick was a consent never gets it (control).
	f = &fake{}
	rc := r
	rc.ProcessingKind = "consent"
	if _, err := newP(f).RecordOutcome(context.Background(), rc, crm.Outcome{Access: crm.AccessApproved, ContactBeforeCopy: crm.ContactAbsent}); err != nil {
		t.Fatal(err)
	}
	if _, has := f.updated[PropertyLegalBasis]; has {
		t.Fatalf("a consent got a legal basis: %v", f.updated)
	}
}

// Outcome A writes no legal basis with the outcome (control for the test above).
func TestNoticeAsLegitimateInterestWritesNoBasisWithTheOutcome(t *testing.T) {
	f := &fake{}
	p := NewProviderOn(f, Config{ProcessingConsentText: noticeText, NewsletterSubscriptionTypeID: typeID}, tokenFile(t, "TOKEN"))
	p.notice = noticeAsLegitimateInterest
	r := crm.Request{Email: "a@example.invalid", Username: "u", ProcessingKind: ProcessingNotice, ProcessingConsentText: noticeText}
	if _, err := p.RecordOutcome(context.Background(), r, crm.Outcome{Access: crm.AccessApproved, ContactBeforeCopy: crm.ContactAbsent}); err != nil {
		t.Fatal(err)
	}
	if _, has := f.updated[PropertyLegalBasis]; has {
		t.Fatalf("%v", f.updated)
	}
}

// CanCopy forms the legal part without any call, and says why a copy cannot be made.
func TestCanCopyAnswersWithoutACall(t *testing.T) {
	f := &fake{}
	p := NewProviderOn(f, Config{NewsletterSubscriptionTypeID: typeID}, tokenFile(t, "TOKEN"))
	p.notice = noticeAsLegitimateInterest
	var ce *crm.CopyError
	if err := p.CanCopy(crm.Request{Email: "a@example.invalid", ProcessingKind: ProcessingNotice}); !errors.As(err, &ce) || !strings.Contains(ce.Reason, "no notice text") {
		t.Fatalf("%v", err)
	}
	if err := p.CanCopy(crm.Request{Email: "a@example.invalid", ProcessingKind: "consent", ConsentProcessing: true}); !errors.As(err, &ce) || !strings.Contains(ce.Reason, "no processing consent text") {
		t.Fatalf("the case of a request that records no text must be held too: %v", err)
	}
	if err := p.CanCopy(crm.Request{Email: "a@example.invalid", ProcessingKind: ProcessingNotice, ProcessingConsentText: noticeText}); err != nil {
		t.Fatal(err)
	}
	if len(f.calls) != 0 {
		t.Fatalf("CanCopy called HubSpot: %v", f.calls)
	}
}

// Without any text form A does not send a notice, and the reason says so; form B does not send the text, so it needs none.
func TestNoticeWithoutTextIsHeldByFormAAndSaysSo(t *testing.T) {
	_, err := noticeClient(noticeAsLegitimateInterest, Config{NewsletterSubscriptionTypeID: typeID}).SubmissionBody(Submission{Email: "a@example.invalid", ProcessingKind: ProcessingNotice}, time.Now())
	var ce *crm.CopyError
	if !errors.As(err, &ce) || !strings.Contains(ce.Reason, "no notice text") {
		t.Fatalf("%v", err)
	}
	if _, err := noticeClient(noticeWithoutLegalPart, Config{}).SubmissionBody(Submission{Email: "a@example.invalid", ProcessingKind: ProcessingNotice}, time.Now()); err != nil {
		t.Fatalf("form B needs no text: %v", err)
	}
}
