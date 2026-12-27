package hubspot

import (
	"context"
	"strconv"
	"strings"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm"
	"github.com/krateo-platformops/plumbing/kubeutil/errortext"
)

// Newsletter subscribers kept after a refusal. A contact that the copy created (or that is watched already) and that holds the newsletter
// subscription is not removed at the retention cleanup: it stays for the newsletter. The standard fields the form wrote are emptied where
// nobody changed them since, and the controller keeps a small object with the contact's id; once a day it asks this provider (Look), and
// when the person has unsubscribed it asks for the removal (Remove).

var _ crm.SubscriberKeeper = (*Provider)(nil)

// standardFields are the properties the form wrote that a kept subscriber's contact does not need: the notice promises the name and the
// address only.
var standardFields = []string{PropertyCompany, PropertyCountry, PropertyPhone}

// subscriberProps is what a look reads of the contact.
var subscriberProps = []string{PropertyEmail, PropertyLifecycleStage, PropertyDealCount, PropertyEmailOptOut, PropertyAccess}

// ownStages are the lifecycle stages of a contact that is only ours: nothing beyond a lead. Any other value, a custom stage included,
// means somebody works with the contact: when in doubt nothing is removed.
var ownStages = map[string]bool{"": true, "subscriber": true, "lead": true}

func sameValue(a, b string) bool {
	return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
}

// keepSubscriber is the cleanup of a contact that stays for the newsletter: our own properties are emptied, and so is each of company,
// country and phone that still holds what this request sent (a value somebody changed since is theirs and stays). Name and address stay.
// A gateway that cannot read properties empties only our own and the result is cleared: such a contact is not watched.
func (p *Provider) keepSubscriber(ctx context.Context, tok string, r crm.Request, ct *Contact) (string, error) {
	props := map[string]string{}
	for _, name := range p.cfg.ClearedProperties() {
		props[name] = ""
	}
	sg, ok := p.gw.(SubscriberGateway)
	if ok {
		cur, _, err := sg.ReadContact(ctx, tok, ContactRef{ID: ct.ID}, standardFields)
		if err != nil {
			return "", err
		}
		if cur == nil {
			return crm.ResultNotFound, nil
		}
		sent := map[string]string{PropertyCompany: r.Company, PropertyCountry: r.Country, PropertyPhone: r.Phone}
		for _, name := range standardFields {
			if sent[name] != "" && sameValue(cur.Props[name], sent[name]) {
				props[name] = ""
			}
		}
	}
	if _, err := p.gw.UpdateContact(ctx, tok, ContactRef{ID: ct.ID}, props); err != nil {
		return "", err
	}
	if !ok {
		return crm.ResultCleared, nil
	}
	return crm.ResultKeptSubscriber, nil
}

// RemovalFor implements crm.SubscriberKeeper.
func (p *Provider) RemovalFor(decision string) string { return p.removalFor(decision) }

// SubscriberAddress implements crm.SubscriberKeeper.
func (p *Provider) SubscriberAddress() string { return p.gw.APIAddress() }

// ContactID implements crm.SubscriberKeeper.
func (p *Provider) ContactID(ctx context.Context, r crm.Request) (string, error) {
	tok, err := p.token()
	if err != nil {
		return "", err
	}
	ct, _, err := p.gw.FindContact(ctx, tok, contactRef(r))
	if err != nil || ct == nil || ct.Archived {
		return "", err
	}
	return ct.ID, nil
}

func (p *Provider) read(ctx context.Context, tok, id string) (*Contact, error) {
	sg, ok := p.gw.(SubscriberGateway)
	if !ok {
		return nil, errortext.New("hubspot: the gateway cannot read contact properties")
	}
	ct, _, err := sg.ReadContact(ctx, tok, ContactRef{ID: id}, subscriberProps)
	return ct, err
}

// guard says whether the contact is more than ours (adopted) or busy, from what it carries. Order matters: an approved request ends the
// watching for good, whatever else; a request being handled (its outcome is on the contact) only postpones.
func guard(ct *Contact) string { return guardWith(ct, false) }

// guardWith is guard, where ownRejection says that the access value "rejected" is this request's own marker (written by its refusal) and
// does not stop anything: the erase-and-make-again sequence runs after that very write.
func guardWith(ct *Contact, ownRejection bool) string {
	access := ct.Props[PropertyAccess]
	if ownRejection && access == crm.AccessRejected {
		access = ""
	}
	if access == crm.AccessApproved || access == crm.AccessActive {
		return crm.SubscriberAdopted
	}
	if !ownStages[strings.ToLower(strings.TrimSpace(ct.Props[PropertyLifecycleStage]))] {
		return crm.SubscriberAdopted
	}
	if n, err := strconv.Atoi(strings.TrimSpace(ct.Props[PropertyDealCount])); err == nil && n > 0 {
		return crm.SubscriberAdopted
	}
	if access != "" {
		return crm.SubscriberBusy
	}
	return ""
}

// Look implements crm.SubscriberKeeper.
func (p *Provider) Look(ctx context.Context, id, removal string) (string, error) {
	return p.look(ctx, id, removal, false)
}

func (p *Provider) look(ctx context.Context, id, removal string, ownRejection bool) (string, error) {
	tok, err := p.token()
	if err != nil {
		return "", err
	}
	ct, err := p.read(ctx, tok, id)
	if err != nil {
		return "", err
	}
	switch {
	case ct == nil:
		return crm.SubscriberGone, nil
	case ct.Archived && removal != RemovalErase:
		return crm.SubscriberGone, nil // the archive is the removal this setting asks for
	}
	if g := guardWith(ct, ownRejection); g != "" {
		return g, nil
	}
	typeID := p.cfg.NewsletterSubscriptionTypeID
	email := ct.Props[PropertyEmail]
	if typeID == 0 || email == "" {
		return "", &crm.UnclearError{Reason: "no newsletter type or no address to read the subscription of"}
	}
	if strings.EqualFold(strings.TrimSpace(ct.Props[PropertyEmailOptOut]), "true") {
		return crm.SubscriberUnsubscribed, nil
	}
	sub, _, err := p.gw.Subscribed(ctx, tok, email, typeID)
	if err != nil {
		return "", err
	}
	switch {
	case sub.Subscribed:
		return crm.SubscriberSubscribed, nil
	case sub.Status == "UNSUBSCRIBED":
		return crm.SubscriberUnsubscribed, nil
	}
	// NOT_SPECIFIED or no entry for a person who was subscribed: not what an unsubscribe looks like. Nothing is removed on it.
	return "", &crm.UnclearError{Reason: "the subscription is neither subscribed nor unsubscribed"}
}

// Remove implements crm.SubscriberKeeper. The guard is read again just before: a contact that became more than ours between the look and
// now is left.
func (p *Provider) Remove(ctx context.Context, id, removal string) (string, error) {
	tok, err := p.token()
	if err != nil {
		return "", err
	}
	ct, err := p.read(ctx, tok, id)
	if err != nil {
		return "", err
	}
	if ct == nil {
		return crm.SubscriberGone, nil
	}
	if g := guard(ct); g != "" {
		return g, nil
	}
	if removal != RemovalErase && removal != RemovalArchive {
		return "", &crm.UnclearError{Reason: "no removal to apply"}
	}
	if ct.Archived {
		if removal != RemovalErase {
			return crm.SubscriberGone, nil
		}
		if err := p.erase(ctx, tok, ct.ID); err != nil {
			return "", err
		}
		return crm.ResultErased, nil
	}
	if removal == RemovalErase {
		if err := p.erase(ctx, tok, ct.ID); err != nil {
			return "", err
		}
		return crm.ResultErased, nil
	}
	if _, err := p.gw.ArchiveContact(ctx, tok, ct.ID); err != nil {
		return "", err
	}
	return crm.ResultArchived, nil
}
