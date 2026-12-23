package hubspot

import (
	"errors"
)

// legalConsent forms the legal part of the Forms API submission: the one place that decides what
// the copy tells HubSpot about the first tick and the newsletter tick.
//
// A request whose first tick was a notice that was read is not copied: reporting
// consentToProcess:true for it would say the person consented. What a copy may say for a notice
// has not been measured, so the copy is refused here (the chart's render refuses the combination
// too).
func (c *Client) legalConsent(s Submission) (consent, error) {
	if s.ProcessingKind == "notice" {
		return consent{}, errors.New("hubspot: the first tick of this request is a notice that was read, not a consent: it is not copied as a consent to process")
	}
	processingText := firstNonEmpty(s.ProcessingConsentText, c.cfg.ProcessingConsentText)
	if processingText == "" {
		return consent{}, errors.New("hubspot: no processing consent text: the request records none (filed before consent versions) and accessRequest.crm.hubspot.processingConsentText is empty")
	}
	out := consent{ConsentToProcess: s.ConsentProcessing, Text: processingText}
	if c.cfg.NewsletterSubscriptionTypeID != 0 {
		text := firstNonEmpty(s.NewsletterConsentText, c.cfg.NewsletterConsentText)
		// A refusal needs no text to be recorded; sending an empty one is what HubSpot may reject.
		if text != "" || s.ConsentNewsletter {
			out.Communications = []communication{{
				Value: s.ConsentNewsletter, SubscriptionTypeID: c.cfg.NewsletterSubscriptionTypeID, Text: text,
			}}
		}
	}
	return out, nil
}
