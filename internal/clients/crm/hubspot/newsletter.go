package hubspot

import (
	"context"
	"net/http"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm"
	"github.com/krateo-platformops/plumbing/kubeutil/errortext"
)

var _ crm.NewsletterProvider = (*Provider)(nil)

// The rights of the private-app token that the newsletter step needs besides the contacts rights.
const (
	rightStatusRead  = "communication_preferences.read"
	rightStatusWrite = "communication_preferences.write"
)

// NewsletterStepNeeded implements crm.NewsletterProvider: the first tick was a notice (its form carries no newsletter answer), the person
// ticked the newsletter, and a subscription type is configured.
func (p *Provider) NewsletterStepNeeded(r crm.Request) bool {
	return r.ProcessingKind == ProcessingNotice && r.ConsentNewsletter && p.cfg.NewsletterSubscriptionTypeID != 0
}

// CanSetNewsletter implements crm.NewsletterProvider: the explanation, the newsletter text the person ticked, is there.
func (p *Provider) CanSetNewsletter(r crm.Request) error {
	if firstNonEmpty(r.NewsletterConsentText, p.cfg.NewsletterConsentText) == "" {
		return &crm.CopyError{Reason: "no newsletter text to record with the subscription: the request records none and accessRequest.crm.hubspot.newsletterConsentText is empty; the newsletter step is held"}
	}
	return nil
}

// NewsletterAddress implements crm.NewsletterProvider.
func (p *Provider) NewsletterAddress() string { return p.gw.APIAddress() }

// SetNewsletter implements crm.NewsletterProvider. It READS the status of the subscription type first, every time, so that an attempt
// that was interrupted after the write (or whose answer was lost) finds the subscription and sends nothing again:
//
//	SUBSCRIBED                     nothing to send                         NewsletterAlready
//	NO_ENTRY or NOT_SPECIFIED      POST the subscription                   NewsletterSet
//	UNSUBSCRIBED                   never sent: the person's own choice     NewsletterLeftAlone
//	anything unclear, any error    nothing sent, an error (retried)
//
// A 403 (the token lacks a right) is a *crm.MissingRightError that names the right and never the server's words.
func (p *Provider) SetNewsletter(ctx context.Context, r crm.Request) (string, crm.Write, error) {
	if !p.NewsletterStepNeeded(r) {
		return "", crm.Write{}, errortext.New("hubspot: the request has no newsletter step")
	}
	return p.subscribe(ctx, r)
}

// subscribe is the read-then-set of SetNewsletter, without the check that the request has a newsletter step (the sequence that makes a
// contact again subscribes a person whose form carried no legal part, whatever the first tick meant).
func (p *Provider) subscribe(ctx context.Context, r crm.Request) (string, crm.Write, error) {
	text := firstNonEmpty(r.NewsletterConsentText, p.cfg.NewsletterConsentText)
	if text == "" {
		return "", crm.Write{}, &crm.CopyError{Reason: "no newsletter text to record with the subscription"}
	}
	tok, err := p.token()
	if err != nil {
		return "", crm.Write{}, err
	}
	sub, rw, err := p.gw.Subscribed(ctx, tok, r.Email, p.cfg.NewsletterSubscriptionTypeID)
	if err != nil {
		if rw.Status == http.StatusForbidden {
			return "", crm.Write{}, &crm.MissingRightError{Right: rightStatusRead}
		}
		return "", crm.Write{}, err
	}
	switch {
	case sub.Subscribed || sub.Status == "SUBSCRIBED":
		return crm.NewsletterAlready, crm.Write{}, nil
	case sub.Status == "UNSUBSCRIBED":
		return crm.NewsletterLeftAlone, crm.Write{}, nil
	case sub.Status == "NO_ENTRY" || sub.Status == "NOT_SPECIFIED":
	default:
		return "", crm.Write{}, &crm.UnclearError{Reason: "the subscription type has a status this code does not know"}
	}
	w, err := p.gw.SetSubscription(ctx, tok, r.Email, p.cfg.NewsletterSubscriptionTypeID, text)
	if err != nil {
		if w.Status == http.StatusForbidden {
			return "", w, &crm.MissingRightError{Right: rightStatusWrite}
		}
		return "", w, err
	}
	return crm.NewsletterSet, w, nil
}
