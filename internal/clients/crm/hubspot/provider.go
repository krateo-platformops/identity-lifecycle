package hubspot

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm"
)

// Name is the provider's name in the values (accessRequest.crm.provider).
const Name = "hubspot"

// A Provider is HubSpot as a crm.Provider.
type Provider struct {
	cfg Config
	// tokenFile is the private-app token, mounted from its Secret: read on use, never logged,
	// recorded or written to a status.
	tokenFile string
	gw        Gateway
	// notice is how a copy of a notice is formed (activeNotice; the tests set the other form).
	notice noticeForm
}

var _ crm.Provider = (*Provider)(nil)

// NewProvider returns the HubSpot provider on the HTTP client.
func NewProvider(cfg Config, tokenFile string) *Provider {
	return NewProviderOn(New(cfg), cfg, tokenFile)
}

// NewProviderOn returns the provider on a Gateway (the tests' fake).
func NewProviderOn(gw Gateway, cfg Config, tokenFile string) *Provider {
	return &Provider{cfg: cfg, tokenFile: tokenFile, gw: gw, notice: activeNotice}
}

// FromEnv builds the provider from the controller's settings (IDENTITY_LIFECYCLE_AR_CRM_HUBSPOT_*)
// and names the required ones left empty.
func FromEnv(e crm.Env) (crm.Provider, []string) {
	k := e.Prefix + "CRM_HUBSPOT_"
	cfg := Config{
		PortalID:                         e.String(k+"PORTAL_ID", ""),
		FormGUID:                         e.String(k+"FORM_GUID", ""),
		FormsBaseURL:                     e.String(k+"FORMS_URL", ""),
		APIBaseURL:                       e.String(k+"API_URL", DefaultAPIBaseURL),
		ProcessingConsentText:            e.String(k+"PROCESSING_CONSENT_TEXT", ""),
		NewsletterSubscriptionTypeID:     int64(e.Int(k+"NEWSLETTER_SUBSCRIPTION_TYPE_ID", 0)),
		NewsletterConsentText:            e.String(k+"NEWSLETTER_CONSENT_TEXT", ""),
		FormUsernameProperty:             e.String(k+"FORM_USERNAME_PROPERTY", ""),
		NewsletterConsentVersionProperty: e.String(k+"NEWSLETTER_CONSENT_VERSION_PROPERTY", ""),
		AfterRejection:                   e.String(k+"CONTACT_REMOVAL_AFTER_REJECTION", RemovalArchive),
		AfterApproval:                    e.String(k+"CONTACT_REMOVAL_AFTER_APPROVAL", RemovalArchive),
		PageURI:                          e.String(k+"PAGE_URI", ""),
		PageName:                         e.String(k+"PAGE_NAME", ""),
	}
	tokenFile := e.String(k+"TOKEN_FILE", "")
	var missing []string
	// With consent versions on (the catalog file is set) the texts come from the catalog; the configured
	// one is then only the fallback for requests filed before, so it is no longer required.
	needText := e.String(e.Prefix+"CONSENT_FILE", "") == ""
	for _, r := range []struct {
		key, val string
		need     bool
	}{
		{"CRM_HUBSPOT_PORTAL_ID", cfg.PortalID, true}, {"CRM_HUBSPOT_FORM_GUID", cfg.FormGUID, true}, {"CRM_HUBSPOT_FORMS_URL", cfg.FormsBaseURL, true},
		{"CRM_HUBSPOT_PROCESSING_CONSENT_TEXT", cfg.ProcessingConsentText, needText}, {"CRM_HUBSPOT_TOKEN_FILE", tokenFile, true},
	} {
		if r.val == "" && r.need {
			missing = append(missing, r.key)
		}
	}
	for _, r := range []struct{ key, val string }{
		{"CRM_HUBSPOT_CONTACT_REMOVAL_AFTER_REJECTION", cfg.AfterRejection}, {"CRM_HUBSPOT_CONTACT_REMOVAL_AFTER_APPROVAL", cfg.AfterApproval},
	} {
		if r.val != RemovalKeep && r.val != RemovalArchive && r.val != RemovalErase {
			missing = append(missing, r.key+" (keep, archive or erase)")
		}
	}
	return NewProvider(cfg, tokenFile), missing
}

// Name implements crm.Provider.
func (p *Provider) Name() string { return Name }

// WriteTimeout implements crm.Provider: the most calls one operation makes, each at the client's longest.
func (p *Provider) WriteTimeout() time.Duration { return MaxCallsPerOperation * CallTimeout }

// CopyAddress implements crm.Provider.
func (p *Provider) CopyAddress() string { return p.gw.FormsAddress() }

// OutcomeAddress implements crm.Provider.
func (p *Provider) OutcomeAddress() string { return p.gw.APIAddress() }

// CleanupAddress implements crm.Provider.
func (p *Provider) CleanupAddress() string { return p.gw.APIAddress() }

// CopyRequest implements crm.Provider: the Forms API submission, from which HubSpot creates or
// updates the contact.
func (p *Provider) CopyRequest(ctx context.Context, r crm.Request) (crm.Write, error) {
	sub := Submission{
		Email: r.Email, FirstName: r.FirstName, LastName: r.LastName, Company: r.Company,
		Country: r.Country, Phone: r.Phone, Username: r.Username, UseCase: r.UseCase,
		ConsentProcessing: r.ConsentProcessing, ConsentNewsletter: r.ConsentNewsletter,
		ProcessingConsentText: r.ProcessingConsentText, NewsletterConsentText: r.NewsletterConsentText,
		ProcessingKind: r.ProcessingKind,
	}
	w, err := p.gw.SubmitForm(ctx, sub)
	if err != nil || sub.ProcessingKind != ProcessingNotice || p.notice.after == nil {
		return w, err
	}
	// A notice whose form does not carry its legal basis: the basis is set on the contact now that the form was accepted. The contact
	// may not be there yet (HubSpot makes it a moment after the form): then the copy is retried, the form is accepted again and the
	// basis tried again, and the condition says so.
	props := p.notice.after(sub)
	if len(props) == 0 {
		return w, nil
	}
	tok, terr := p.token()
	if terr != nil {
		return w, &crm.CopyError{Reason: "the notice was copied but the legal basis cannot be set on the contact: the private-app token is unreadable; the copy is retried", Sent: true}
	}
	uw, uerr := p.gw.UpdateContact(ctx, tok, ContactRef{Email: r.Email}, props)
	if uerr != nil {
		return uw, &crm.CopyError{Reason: "the notice was copied but its legal basis is not set on the contact yet (the contact may not exist yet); the copy is retried", Sent: true}
	}
	return uw, nil
}

// ContactBeforeCopy implements crm.Provider: a live contact for the address, found by the address (a contact in the recycle bin
// cannot be found that way).
func (p *Provider) ContactBeforeCopy(ctx context.Context, r crm.Request) (bool, error) {
	tok, err := p.token()
	if err != nil {
		return false, err
	}
	ct, _, err := p.gw.FindContact(ctx, tok, contactRef(r))
	if err != nil {
		return false, err
	}
	return ct != nil, nil
}

// removalFor is what is done to a contact the copy created, for the request's decision. A decision that cannot be read clearly keeps
// the contact. A later case (a request that expires undecided, which follows the rejection) is one more line here.
func (p *Provider) removalFor(decision string) string {
	pick := func(v string) string {
		if v == "" {
			return RemovalArchive
		}
		return v
	}
	switch decision {
	case crm.DecisionRejected:
		return pick(p.cfg.AfterRejection)
	case crm.DecisionApproved:
		return pick(p.cfg.AfterApproval)
	}
	return RemovalKeep
}

// RecordOutcome implements crm.Provider: krateo_demo_access and krateo_demo_username on the
// contact, and krateo_demo_decided_at as epoch milliseconds (a HubSpot datetime property).
func (p *Provider) RecordOutcome(ctx context.Context, r crm.Request, o crm.Outcome) (crm.Write, error) {
	token, err := p.token()
	if err != nil {
		return crm.Write{}, err
	}
	props := map[string]string{PropertyAccess: o.Access, PropertyUsername: r.Username}
	if p.cfg.NewsletterConsentVersionProperty != "" && r.NewsletterConsentVersion != "" {
		props[p.cfg.NewsletterConsentVersionProperty] = r.NewsletterConsentVersion
	}
	if o.DecidedAt != nil {
		props[PropertyDecidedAt] = strconv.FormatInt(o.DecidedAt.UnixMilli(), 10)
	}
	return p.gw.UpdateContact(ctx, token, contactRef(r), props)
}

// Cleanup implements crm.Provider, in this order:
//
//  1. the contact is found NOW, by id when the request carries one (it came from HubSpot) or when an
//     earlier attempt of this cleanup found and stored it (Origin.ContactID), else by email
//     (idProperty=email). None found: done, notfound; with "erase" and no stored id, notfoundrecoverable
//     (a contact archived by hand cannot be found by address and may still be restorable). A contact found
//     by id in the recycle bin is erased under the same rules, or left there.
//  2. what is done depends on the request's decision (AfterRejection, AfterApproval; none read clearly: keep). A contact this
//     request's own form submission CREATED (a portal request, the copy sent, the CRM held no contact for the address just before
//     the copy [stored then; for an archive a copy sent before that answer was stored is judged by the date alone], and the
//     contact's createdate is not before the copy's time, the controller's own clock taken before the call) and that is not
//     subscribed to the newsletter is ARCHIVED (HubSpot's recycle bin, restorable for 90 days; never the GDPR purge), or with
//     "erase" deleted permanently, by id, under exactly the same rules; with "keep" it is kept like the contacts under 3.
//  3. any other contact (one that existed before, whose address the form merged into; one subscribed
//     to the newsletter; one whose creation cannot be shown) is KEPT and only the properties the
//     controller wrote are CLEARED: the krateo_demo_* ones, and the form's username property when
//     one is configured.
func (p *Provider) Cleanup(ctx context.Context, r crm.Request, o crm.Origin) (string, error) {
	tok, err := p.token()
	if err != nil {
		return "", err
	}
	mode := p.removalFor(o.Decision)
	erase := mode == RemovalErase
	ref := contactRef(r)
	if o.ContactID != "" {
		ref = ContactRef{ID: o.ContactID} // an earlier attempt found it: by the number, not by the address again
	}
	ct, _, err := p.gw.FindContact(ctx, tok, ref)
	if err != nil {
		return "", err
	}
	if ct == nil {
		if erase && o.ContactID == "" {
			// Not found by address; a contact someone archived by hand cannot be found that way: it may still be restorable.
			return crm.ResultNotFoundRecoverable, nil
		}
		return crm.ResultNotFound, nil
	}
	// The id is stored before anything is changed.
	if o.Found != nil {
		if err := o.Found(ctx, ct.ID); err != nil {
			return "", err
		}
	}
	// The contact is ours when the copy created it: the date rule (HubSpot's clock against ours, too weak alone) and the answer stored
	// BEFORE the copy. A permanent removal needs that answer to be "absent"; an archive also accepts a copy that was sent before the
	// answer was stored (no answer).
	proven := o.ContactBeforeCopy == crm.ContactAbsent || (!erase && o.ContactBeforeCopy == "")
	byUs := mode != RemovalKeep && proven && o.Portal && o.CopiedAt != nil && !ct.CreatedAt.IsZero() && !ct.CreatedAt.Before(*o.CopiedAt)
	subscribed := false
	if byUs {
		if id := p.cfg.NewsletterSubscriptionTypeID; id != 0 {
			// Removed only after a clear "not subscribed" for exactly this type: any other answer is an error and
			// nothing is removed. (Without a subscription type the check is not made.)
			sub, _, err := p.gw.Subscribed(ctx, tok, r.Email, id)
			if err != nil {
				return "", err
			}
			subscribed = sub.Subscribed
		}
	}
	if ct.Archived {
		// In the recycle bin already (found by the stored id): nothing is cleared there. Under the same rules, erase takes it out
		// for good; archive has nothing left to do.
		switch {
		case !byUs || subscribed:
			return crm.ResultNotFoundRecoverable, nil
		case erase:
			if err := p.erase(ctx, tok, ct.ID); err != nil {
				return "", err
			}
			return crm.ResultErased, nil
		default:
			return crm.ResultArchived, nil
		}
	}
	if byUs && !subscribed {
		if erase {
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
	props := map[string]string{}
	for _, name := range p.cfg.ClearedProperties() {
		props[name] = ""
	}
	if _, err := p.gw.UpdateContact(ctx, tok, ContactRef{ID: ct.ID}, props); err != nil {
		return "", err
	}
	return crm.ResultCleared, nil
}

// erase deletes the contact permanently. The result is "erased" only after HubSpot's 204, or after a 404 when a new look by id finds the
// contact neither live nor in the recycle bin. A 404 for a contact that is still there (HubSpot may not erase one that is archived) is
// not an erasure: it is an error that says what a person has to do, and the request stays.
func (p *Provider) erase(ctx context.Context, tok, id string) error {
	w, err := p.gw.EraseContact(ctx, tok, id)
	if err != nil {
		return err
	}
	if w.Status != http.StatusNotFound {
		return nil
	}
	ct, _, err := p.gw.FindContact(ctx, tok, ContactRef{ID: id})
	if err != nil {
		return err
	}
	switch {
	case ct == nil:
		return nil // gone everywhere: done
	case ct.Archived:
		return &crm.ActionError{Needed: "HubSpot answered the permanent delete with 404 although the contact is still in its recycle bin: restore the contact in HubSpot, the next attempt erases it"}
	default:
		return &crm.ActionError{Needed: "HubSpot answered the permanent delete with 404 although the contact is still there: check the account's rights for permanent deletion"}
	}
}

func contactRef(r crm.Request) ContactRef {
	if r.InboundContactID != "" {
		return ContactRef{ID: r.InboundContactID}
	}
	return ContactRef{Email: r.Email}
}

// token reads the private-app token from its mounted file. Its value is returned to the caller
// only; errors name the file, never the value.
func (p *Provider) token() (string, error) {
	if p.tokenFile == "" {
		return "", errors.New("hubspot: not configured")
	}
	raw, err := os.ReadFile(p.tokenFile)
	tok := strings.TrimSpace(string(raw))
	if err != nil || tok == "" {
		return "", fmt.Errorf("hubspot: the private-app token file %s is unreadable or empty", p.tokenFile)
	}
	return tok, nil
}
