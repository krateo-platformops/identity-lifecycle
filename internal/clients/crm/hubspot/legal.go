package hubspot

import (
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm"
)

// ProcessingNotice is the kind of a first tick that confirms a text was read (see crm.Request.ProcessingKind).
const ProcessingNotice = "notice"

// Legal basis of the newsletter status update (the 2026-09 status API's name for "the person ticked it, shown a notice").
const LegalBasisConsentWithNotice = "CONSENT_WITH_NOTICE"

// PropertyLegalBasis is the contact property that holds the legal basis; LegalBasisLeadValue is its value for "a text that was read, for a
// lead" (one of the property's options, read from the account's definition in the test account).
const (
	PropertyLegalBasis  = "hs_legal_basis"
	legalBasisLeadValue = "Legitimate interest – prospect/lead"
)

// legalPart forms the legal part of the Forms API submission: the one place that decides what the copy tells HubSpot about the
// first tick and the newsletter tick.
//
// A request whose first tick was a NOTICE has NO legal part at all: HubSpot accepts a submission without one and records no consent
// (MEASURED in the HubSpot test account); a consent part with consentToProcess false is refused with 400, ticked or not; a
// legitimateInterest part subscribes people without any tick. The newsletter tick of a notice is NOT in the form: it is a step of its own
// after the copy (SetNewsletter). The legal basis of the contact is set with the outcome update, only on a contact this request created.
//
// HARD RULE: a request whose first tick was a notice is never sent as a consent to process: no body for it contains
// consentToProcess true, and the notice text is never sent in the form. TestNoticeBodiesNeverClaimConsent holds it.
func (c *Client) legalPart(s Submission) (*legalOptions, error) {
	return legalPartOf(c.cfg, s)
}

// legalPartOf is legalPart for a configuration; the provider's CanCopy asks it without a client.
func legalPartOf(cfg Config, s Submission) (*legalOptions, error) {
	if s.ProcessingKind == ProcessingNotice {
		return nil, nil
	}
	processingText := firstNonEmpty(s.ProcessingConsentText, cfg.ProcessingConsentText)
	if processingText == "" {
		return nil, &crm.CopyError{Reason: "no processing consent text: the request records none (filed before consent versions) and accessRequest.crm.hubspot.processingConsentText is empty"}
	}
	out := consent{ConsentToProcess: s.ConsentProcessing, Text: processingText}
	if cfg.NewsletterSubscriptionTypeID != 0 {
		text := firstNonEmpty(s.NewsletterConsentText, cfg.NewsletterConsentText)
		// A refusal needs no text to be recorded; sending an empty one is what HubSpot may reject.
		if text != "" || s.ConsentNewsletter {
			out.Communications = []communication{{
				Value: s.ConsentNewsletter, SubscriptionTypeID: cfg.NewsletterSubscriptionTypeID, Text: text,
			}}
		}
	}
	return &legalOptions{Consent: &out}, nil
}
