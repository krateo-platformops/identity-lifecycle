package hubspot

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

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
}

var _ crm.Provider = (*Provider)(nil)

// NewProvider returns the HubSpot provider on the HTTP client.
func NewProvider(cfg Config, tokenFile string) *Provider {
	return NewProviderOn(New(cfg), cfg, tokenFile)
}

// NewProviderOn returns the provider on a Gateway (the tests' fake).
func NewProviderOn(gw Gateway, cfg Config, tokenFile string) *Provider {
	return &Provider{cfg: cfg, tokenFile: tokenFile, gw: gw}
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
	return NewProvider(cfg, tokenFile), missing
}

// Name implements crm.Provider.
func (p *Provider) Name() string { return Name }

// CopyAddress implements crm.Provider.
func (p *Provider) CopyAddress() string { return p.gw.FormsAddress() }

// OutcomeAddress implements crm.Provider.
func (p *Provider) OutcomeAddress() string { return p.gw.APIAddress() }

// CleanupAddress implements crm.Provider.
func (p *Provider) CleanupAddress() string { return p.gw.APIAddress() }

// CopyRequest implements crm.Provider: the Forms API submission, from which HubSpot creates or
// updates the contact.
func (p *Provider) CopyRequest(ctx context.Context, r crm.Request) (crm.Write, error) {
	return p.gw.SubmitForm(ctx, Submission{
		Email: r.Email, FirstName: r.FirstName, LastName: r.LastName, Company: r.Company,
		Country: r.Country, Phone: r.Phone, Username: r.Username, UseCase: r.UseCase,
		ConsentProcessing: r.ConsentProcessing, ConsentNewsletter: r.ConsentNewsletter,
		ProcessingConsentText: r.ProcessingConsentText, NewsletterConsentText: r.NewsletterConsentText,
		ProcessingKind: r.ProcessingKind,
	})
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
//  1. the contact is found NOW, by id when the request carries one (it came from HubSpot), else by
//     email (idProperty=email). None found: done, notfound.
//  2. a contact this request's own form submission CREATED (a portal request, the copy sent, and the
//     contact's createdate is not before the copy's time, the controller's own clock taken before
//     the call) and that is not subscribed to the newsletter is ARCHIVED (HubSpot's recycle bin,
//     restorable for 90 days; never the GDPR purge).
//  3. any other contact (one that existed before, whose address the form merged into; one subscribed
//     to the newsletter; one whose creation cannot be shown) is KEPT and only the properties the
//     controller wrote are CLEARED: the krateo_demo_* ones, and the form's username property when
//     one is configured.
func (p *Provider) Cleanup(ctx context.Context, r crm.Request, o crm.Origin) (string, error) {
	tok, err := p.token()
	if err != nil {
		return "", err
	}
	ct, _, err := p.gw.FindContact(ctx, tok, contactRef(r))
	if err != nil {
		return "", err
	}
	if ct == nil {
		return crm.ResultNotFound, nil
	}
	byUs := o.Portal && o.CopiedAt != nil && !ct.CreatedAt.IsZero() && !ct.CreatedAt.Before(*o.CopiedAt)
	// A contact kept because of its newsletter subscription keeps the id of the text it consented to:
	// there the id is the proof, and the contact outlives the request.
	keepsProof := false
	if byUs {
		subscribed := false
		if id := p.cfg.NewsletterSubscriptionTypeID; id != 0 {
			if subscribed, _, err = p.gw.Subscribed(ctx, tok, r.Email, id); err != nil {
				return "", err
			}
		}
		if !subscribed {
			if _, err := p.gw.ArchiveContact(ctx, tok, ct.ID); err != nil {
				return "", err
			}
			return crm.ResultArchived, nil
		}
		keepsProof = true
	}
	props := map[string]string{}
	for _, name := range p.cfg.ClearedProperties() {
		if keepsProof && name == p.cfg.NewsletterConsentVersionProperty {
			continue
		}
		props[name] = ""
	}
	if _, err := p.gw.UpdateContact(ctx, tok, ContactRef{ID: ct.ID}, props); err != nil {
		return "", err
	}
	return crm.ResultCleared, nil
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
