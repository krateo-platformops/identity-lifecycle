package hubspot

import (
	"context"
	"errors"
	"net/http"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm"
)

var _ crm.Recreater = (*Provider)(nil)

// PropertyMarketableStatus is the read-only contact property that says whether HubSpot counts the contact as a marketing contact
// (only those get marketing mail). MEASURED in the test account: a contact made by a form submission is true, one made by the API false.
const PropertyMarketableStatus = "hs_marketable_status"

// RecreateReady implements crm.Recreater.
func (p *Provider) RecreateReady() error {
	if p.cfg.NewsletterSubscriptionTypeID == 0 {
		return errors.New("hubspot: no newsletter subscription type is configured")
	}
	if _, err := p.token(); err != nil {
		return err
	}
	return nil
}

// RecreateLook implements crm.Recreater: what Look answers, except that the access value "rejected" (the marker this request's own refusal
// wrote on the contact) does not make the contact busy. A contact that is approved or active, has a lifecycle stage that is not ours, or has
// a deal is more than ours (SubscriberAdopted).
func (p *Provider) RecreateLook(ctx context.Context, id string) (string, error) {
	return p.look(ctx, id, RemovalErase, true)
}

// ContactByID implements crm.Recreater.
func (p *Provider) ContactByID(ctx context.Context, id string) (*crm.RecreateContact, error) {
	tok, err := p.token()
	if err != nil {
		return nil, err
	}
	ct, _, err := p.gw.FindContact(ctx, tok, ContactRef{ID: id})
	return recreateContact(ct), err
}

// ContactByAddress implements crm.Recreater.
func (p *Provider) ContactByAddress(ctx context.Context, r crm.Request) (*crm.RecreateContact, error) {
	tok, err := p.token()
	if err != nil {
		return nil, err
	}
	ct, _, err := p.gw.FindContact(ctx, tok, ContactRef{Email: r.Email})
	if ct != nil && ct.Archived {
		return nil, err // an address is never found in the recycle bin; defensive
	}
	return recreateContact(ct), err
}

func recreateContact(ct *Contact) *crm.RecreateContact {
	if ct == nil {
		return nil
	}
	return &crm.RecreateContact{ID: ct.ID, CreatedAt: ct.CreatedAt, Archived: ct.Archived}
}

// SubscriptionOf implements crm.Recreater.
func (p *Provider) SubscriptionOf(ctx context.Context, r crm.Request) (string, error) {
	tok, err := p.token()
	if err != nil {
		return "", err
	}
	if p.cfg.NewsletterSubscriptionTypeID == 0 {
		return "", &crm.UnclearError{Reason: "no newsletter subscription type is configured"}
	}
	sub, _, err := p.gw.Subscribed(ctx, tok, r.Email, p.cfg.NewsletterSubscriptionTypeID)
	if err != nil {
		return "", err
	}
	switch {
	case sub.Subscribed || sub.Status == "SUBSCRIBED":
		return crm.SubscriptionSubscribed, nil
	case sub.Status == "UNSUBSCRIBED":
		return crm.SubscriptionUnsubscribed, nil
	case sub.Status == "NO_ENTRY" || sub.Status == "NOT_SPECIFIED":
		return crm.SubscriptionNone, nil
	}
	return "", &crm.UnclearError{Reason: "the subscription type has a status this code does not know"}
}

// EraseContact implements crm.Recreater.
func (p *Provider) EraseContact(ctx context.Context, id string) error {
	tok, err := p.token()
	if err != nil {
		return err
	}
	return p.erase(ctx, tok, id)
}

// MakeAgain implements crm.Recreater: the form with the first name, last name and address only. It has no legal part (the first tick is
// taken as a notice, which sends none): the subscription is a step of its own, as measured.
func (p *Provider) MakeAgain(ctx context.Context, r crm.Request) error {
	w, err := p.gw.SubmitForm(ctx, Submission{Email: r.Email, FirstName: r.FirstName, LastName: r.LastName, ProcessingKind: ProcessingNotice})
	if err != nil && w.Status >= 400 && w.Status < 500 && w.Status != http.StatusTooManyRequests && w.Status != http.StatusRequestTimeout {
		return &crm.FormRefusedError{Status: w.Status}
	}
	return err
}

// Subscribe implements crm.Recreater.
func (p *Provider) Subscribe(ctx context.Context, r crm.Request) (string, error) {
	res, _, err := p.subscribe(ctx, r)
	return res, err
}

// Marketing implements crm.Recreater: the property is read with the product key; a failed read is "unknown".
func (p *Provider) Marketing(ctx context.Context, id string) string {
	tok, err := p.token()
	if err != nil {
		return "unknown"
	}
	sg, ok := p.gw.(SubscriberGateway)
	if !ok {
		return "unknown"
	}
	ct, _, err := sg.ReadContact(ctx, tok, ContactRef{ID: id}, []string{PropertyMarketableStatus})
	if err != nil || ct == nil {
		return "unknown"
	}
	switch ct.Props[PropertyMarketableStatus] {
	case "true":
		return "true"
	case "false":
		return "false"
	}
	return "unknown"
}
