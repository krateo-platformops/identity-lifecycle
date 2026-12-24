package hubspot

import (
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm"
)

// ProcessingNotice is the kind of a first tick that confirms a text was read (see crm.Request.ProcessingKind).
const ProcessingNotice = "notice"

// legalPart forms the legal part of the Forms API submission: the one place that decides what the copy tells HubSpot about the
// first tick and the newsletter tick.
//
// HARD RULE: a request whose first tick was a notice is never sent as a consent to process: no body for it contains
// consentToProcess true, and the notice text is never sent as a consent text. TestNoticeBodiesNeverClaimConsent holds it for every
// form below.
func (c *Client) legalPart(s Submission) (*legalOptions, error) {
	if s.ProcessingKind == ProcessingNotice {
		return c.notice.legal(c, s)
	}
	processingText := firstNonEmpty(s.ProcessingConsentText, c.cfg.ProcessingConsentText)
	if processingText == "" {
		return nil, &crm.CopyError{Reason: "no processing consent text: the request records none (filed before consent versions) and accessRequest.crm.hubspot.processingConsentText is empty"}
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
	return &legalOptions{Consent: &out}, nil
}

// A noticeForm is the way a copy says "the person read this text" to HubSpot, in two parts: the legal part of the form's body, and
// the properties set on the contact after the form was accepted. THIS IS THE ONE PLACE where the accepted form is chosen: the
// measurement in the HubSpot test account says which of the two below HubSpot accepts, activeNotice is changed to it, and the other
// is deleted before the branch is joined.
type noticeForm struct {
	// legal is the legal part of the body (nil: no legalConsentOptions at all).
	legal func(c *Client, s Submission) (*legalOptions, error)
	// after are the contact properties set once the form was accepted (nil: nothing more is written).
	after func(s Submission) map[string]string
}

// activeNotice is the form a copy of a notice uses.
var activeNotice = noticeAsLegitimateInterest

// noticeAsLegitimateInterest (outcome A): a legitimateInterest part that carries the notice text, never consentToProcess true. A
// newsletter answer, when one is configured and given, goes in a consent part whose consentToProcess is false.
var noticeAsLegitimateInterest = noticeForm{
	legal: func(c *Client, s Submission) (*legalOptions, error) {
		text := firstNonEmpty(s.ProcessingConsentText, c.cfg.ProcessingConsentText)
		if text == "" {
			return nil, &crm.CopyError{Reason: "no notice text to copy: the request records none and accessRequest.crm.hubspot.processingConsentText is empty; the copy of a notice is held"}
		}
		if c.cfg.NewsletterSubscriptionTypeID == 0 {
			return nil, &crm.CopyError{Reason: "a notice cannot be copied without accessRequest.crm.hubspot.newsletterSubscriptionTypeId: HubSpot ties the legal basis to a subscription type; the copy of a notice is held"}
		}
		return &legalOptions{
			LegitimateInterest: &legitimateInterest{Value: true, SubscriptionTypeID: c.cfg.NewsletterSubscriptionTypeID, LegalBasis: legalBasisLead, Text: text},
			Consent:            newsletterOnly(c, s),
		}, nil
	},
}

// noticeWithoutLegalPart (outcome B): no legal part about the first tick at all, and the legal basis set on the contact after the
// form was accepted. A newsletter answer still goes in a consent part with consentToProcess false.
var noticeWithoutLegalPart = noticeForm{
	legal: func(c *Client, s Submission) (*legalOptions, error) {
		if firstNonEmpty(s.ProcessingConsentText, c.cfg.ProcessingConsentText) == "" {
			return nil, &crm.CopyError{Reason: "no notice text to copy: the request records none and accessRequest.crm.hubspot.processingConsentText is empty; the copy of a notice is held"}
		}
		if n := newsletterOnly(c, s); n != nil {
			return &legalOptions{Consent: n}, nil
		}
		return nil, nil
	},
	after: func(Submission) map[string]string {
		return map[string]string{PropertyLegalBasis: legalBasisLeadValue}
	},
}

// Legal basis: the property of a contact and its value for "a text that was read for a lead". legalBasisLead is the Forms API's name
// of it, legalBasisLeadValue the property's value (the measurement in the HubSpot test account confirms the exact strings).
const (
	PropertyLegalBasis  = "hs_legal_basis"
	legalBasisLead      = "LEAD"
	legalBasisLeadValue = "Legitimate interest – prospect/lead"
)

// newsletterOnly is the consent part of a notice: only the newsletter answer, and consentToProcess false always. Nil when no
// newsletter is configured or there is nothing to say (a refusal without a text needs no part).
func newsletterOnly(c *Client, s Submission) *consent {
	if c.cfg.NewsletterSubscriptionTypeID == 0 {
		return nil
	}
	text := firstNonEmpty(s.NewsletterConsentText, c.cfg.NewsletterConsentText)
	if text == "" && !s.ConsentNewsletter {
		return nil
	}
	return &consent{
		ConsentToProcess: false,
		Text:             text,
		Communications:   []communication{{Value: s.ConsentNewsletter, SubscriptionTypeID: c.cfg.NewsletterSubscriptionTypeID, Text: text}},
	}
}
