package hubspot

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm"
	"github.com/krateo-platformops/plumbing/kubeutil/errortext"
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
		AfterRejection:                   e.String(k+"CONTACT_REMOVAL_AFTER_REJECTION", RemovalArchive),
		AfterApproval:                    e.String(k+"CONTACT_REMOVAL_AFTER_APPROVAL", RemovalArchive),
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
	// A contact is erased for good only after its subscription to the one newsletter type has been checked: erase needs the id.
	if cfg.NewsletterSubscriptionTypeID == 0 && (cfg.AfterRejection == RemovalErase || cfg.AfterApproval == RemovalErase) {
		missing = append(missing, "CRM_HUBSPOT_NEWSLETTER_SUBSCRIPTION_TYPE_ID (required with contact removal erase: set the id of the subscription type, or use archive)")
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
	return p.gw.SubmitForm(ctx, submissionOf(r))
}

func submissionOf(r crm.Request) Submission {
	return Submission{
		Email: r.Email, FirstName: r.FirstName, LastName: r.LastName, Company: r.Company,
		Country: r.Country, Phone: r.Phone, Username: r.Username, UseCase: r.UseCase,
		ConsentProcessing: r.ConsentProcessing, ConsentNewsletter: r.ConsentNewsletter,
		ProcessingConsentText: r.ProcessingConsentText, NewsletterConsentText: r.NewsletterConsentText,
		ProcessingKind: r.ProcessingKind,
	}
}

// CanCopy implements crm.Provider: the legal part of the form can be formed, with no call to HubSpot.
func (p *Provider) CanCopy(r crm.Request) error {
	_, err := legalPartOf(p.cfg, submissionOf(r))
	return err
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
	// The legal basis of a notice (its form carries no legal part): only on a contact this request's copy created. A contact that
	// was there before may hold another basis ("customer"); no answer is taken as that.
	if r.ProcessingKind == ProcessingNotice && o.ContactBeforeCopy == crm.ContactAbsent {
		props[PropertyLegalBasis] = legalBasisLeadValue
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
	// The date rule compares to the whole second: the controller stores the time in seconds, and HubSpot's createdate is the submission's own
	// time in milliseconds, so a copy time with a finer part would put the contact a fraction of a second "before" the copy.
	byUs := mode != RemovalKeep && proven && o.Portal && o.CopiedAt != nil && !ct.CreatedAt.IsZero() && !ct.CreatedAt.Before(o.CopiedAt.Truncate(time.Second))
	subscribed := false
	// A contact that existed before is treated like one the copy created when it is watched already: a request refused earlier kept it
	// for the newsletter, and the same person asked again. Only for a request that was refused, and only when the setting removes contacts.
	watched := false
	if !byUs && mode != RemovalKeep && o.Watched != nil && o.Watched(ctx, ct.ID) {
		watched = true
	}
	if byUs || watched {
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
	if (byUs || watched) && subscribed && mode != RemovalKeep && !ct.Archived {
		if erase && o.CanRecreate {
			return crm.ResultMakeAgain, nil // the controller runs the sequence: erase it and make it again with only a name and the address
		}
		return p.keepSubscriber(ctx, tok, r, ct)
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
		return "", errortext.New("hubspot: not configured")
	}
	raw, err := os.ReadFile(p.tokenFile)
	tok := strings.TrimSpace(string(raw))
	if err != nil || tok == "" {
		return "", fmt.Errorf("hubspot: the private-app token file %s is unreadable or empty", p.tokenFile)
	}
	return tok, nil
}
