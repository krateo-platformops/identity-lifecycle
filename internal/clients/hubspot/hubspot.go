// Package hubspot is the HubSpot client of the AccessRequest controller: the
// Forms API v3 submission that copies a portal request into HubSpot, and the
// CRM v3 contact update that mirrors the request's state onto the contact.
//
// Krateo is the source of truth; HubSpot is a copy. No value this client
// handles is logged by it, and its errors carry the status code only, never
// a response body (which can echo personal data) nor the token.
package hubspot

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Defaults: the Forms API host of the EU data centre, and the CRM API host
// (one for every data centre).
const (
	DefaultFormsBaseURL = "https://api-eu1.hsforms.com"
	DefaultAPIBaseURL   = "https://api.hubapi.com"
)

// Contact properties the controller writes.
const (
	PropertyAccess    = "krateo_demo_access"
	PropertyDecidedAt = "krateo_demo_decided_at"
	// PropertyUsername is set on the contact with the decision (never on the
	// form: the forms carry no username, it is chosen on the confirmation
	// page).
	PropertyUsername = "krateo_demo_username"
	PropertyUseCase  = "krateo_demo_use_case"
)

// contactsObjectType is the Forms API objectTypeId of a contact field.
const contactsObjectType = "0-1"

// Config configures the client.
type Config struct {
	// PortalID is the HubSpot account (portal) id.
	PortalID string
	// FormGUID is the form the portal requests are submitted to.
	FormGUID string
	// FormsBaseURL is the Forms API host (DefaultFormsBaseURL when empty).
	FormsBaseURL string
	// APIBaseURL is the CRM API host (DefaultAPIBaseURL when empty).
	APIBaseURL string

	// ProcessingConsentText is the consent-to-process text the form shows,
	// sent with every submission (HubSpot requires it with the consent).
	ProcessingConsentText string
	// NewsletterSubscriptionTypeID is the subscription type of the
	// newsletter consent; 0 sends no communication consent.
	NewsletterSubscriptionTypeID int64
	// NewsletterConsentText is the newsletter checkbox text.
	NewsletterConsentText string

	// PageURI and PageName are the submission's context: the request page.
	PageURI  string
	PageName string
}

// A Write is the write a call sent: the HTTP method, and the status HubSpot
// answered (0 when it did not answer). The zero Write means nothing was sent.
type Write struct {
	Method string
	Status int
}

// Sent reports whether the write reached the wire.
func (w Write) Sent() bool { return w.Method != "" }

// A Submission is a request's copy for the Forms API.
type Submission struct {
	Email, FirstName, LastName, Company, Country, Phone string
	Username, UseCase                                   string
	ConsentProcessing, ConsentNewsletter                bool
}

// A ContactRef addresses a contact: by id when known, else by email.
type ContactRef struct {
	ID    string
	Email string
}

// A Gateway is what the controller needs of HubSpot.
type Gateway interface {
	// SubmitForm submits the request to the configured form. Done only on 200.
	SubmitForm(ctx context.Context, s Submission) (Write, error)
	// UpdateContact sets the properties on the contact. Done only on 200.
	UpdateContact(ctx context.Context, token string, ref ContactRef, props map[string]string) (Write, error)
	// FormsAddress and APIAddress are the endpoints, for the audit records.
	FormsAddress() string
	APIAddress() string
}

// A Client is the Gateway on HubSpot's HTTP APIs.
type Client struct {
	cfg  Config
	http *http.Client
}

var _ Gateway = (*Client)(nil)

// New returns a Client.
func New(cfg Config) *Client {
	if cfg.FormsBaseURL == "" {
		cfg.FormsBaseURL = DefaultFormsBaseURL
	}
	if cfg.APIBaseURL == "" {
		cfg.APIBaseURL = DefaultAPIBaseURL
	}
	cfg.FormsBaseURL = strings.TrimSuffix(cfg.FormsBaseURL, "/")
	cfg.APIBaseURL = strings.TrimSuffix(cfg.APIBaseURL, "/")
	return &Client{cfg: cfg, http: &http.Client{Timeout: 20 * time.Second}}
}

// FormsAddress implements Gateway.
func (c *Client) FormsAddress() string { return c.cfg.FormsBaseURL }

// APIAddress implements Gateway.
func (c *Client) APIAddress() string { return c.cfg.APIBaseURL }

type field struct {
	ObjectTypeID string `json:"objectTypeId"`
	Name         string `json:"name"`
	Value        string `json:"value"`
}

type communication struct {
	Value              bool   `json:"value"`
	SubscriptionTypeID int64  `json:"subscriptionTypeId"`
	Text               string `json:"text"`
}

type consent struct {
	ConsentToProcess bool            `json:"consentToProcess"`
	Text             string          `json:"text"`
	Communications   []communication `json:"communications,omitempty"`
}

type submission struct {
	SubmittedAt         string            `json:"submittedAt,omitempty"`
	Fields              []field           `json:"fields"`
	Context             map[string]string `json:"context,omitempty"`
	LegalConsentOptions struct {
		Consent consent `json:"consent"`
	} `json:"legalConsentOptions"`
}

// SubmissionBody is the Forms API v3 body for s (exported for the tests).
func (c *Client) SubmissionBody(s Submission, now time.Time) ([]byte, error) {
	b := submission{SubmittedAt: fmt.Sprintf("%d", now.UnixMilli())}
	add := func(name, value string) {
		if value != "" {
			b.Fields = append(b.Fields, field{ObjectTypeID: contactsObjectType, Name: name, Value: value})
		}
	}
	add("email", s.Email)
	add("firstname", s.FirstName)
	add("lastname", s.LastName)
	add("company", s.Company)
	add("country", s.Country)
	add("phone", s.Phone)
	add(PropertyUseCase, s.UseCase)

	ctx := map[string]string{}
	if c.cfg.PageURI != "" {
		ctx["pageUri"] = c.cfg.PageURI
	}
	if c.cfg.PageName != "" {
		ctx["pageName"] = c.cfg.PageName
	}
	if len(ctx) > 0 {
		b.Context = ctx
	}
	b.LegalConsentOptions.Consent = consent{ConsentToProcess: s.ConsentProcessing, Text: c.cfg.ProcessingConsentText}
	if c.cfg.NewsletterSubscriptionTypeID != 0 {
		b.LegalConsentOptions.Consent.Communications = []communication{{
			Value: s.ConsentNewsletter, SubscriptionTypeID: c.cfg.NewsletterSubscriptionTypeID, Text: c.cfg.NewsletterConsentText,
		}}
	}
	return json.Marshal(b)
}

// SubmitForm implements Gateway.
//
//	POST {forms}/submissions/v3/integration/submit/{portalId}/{formGuid}   -> 200
func (c *Client) SubmitForm(ctx context.Context, s Submission) (Write, error) {
	if c.cfg.PortalID == "" || c.cfg.FormGUID == "" {
		return Write{}, errors.New("hubspot: no portal id or form guid configured")
	}
	body, err := c.SubmissionBody(s, time.Now())
	if err != nil {
		return Write{}, err
	}
	uri := fmt.Sprintf("%s/submissions/v3/integration/submit/%s/%s",
		c.cfg.FormsBaseURL, url.PathEscape(c.cfg.PortalID), url.PathEscape(c.cfg.FormGUID))
	return c.send(ctx, http.MethodPost, uri, "", body, http.StatusOK, "submit form")
}

// UpdateContact implements Gateway.
//
//	PATCH {api}/crm/v3/objects/contacts/{id}                  -> 200
//	PATCH {api}/crm/v3/objects/contacts/{email}?idProperty=email
func (c *Client) UpdateContact(ctx context.Context, token string, ref ContactRef, props map[string]string) (Write, error) {
	if token == "" {
		return Write{}, errors.New("hubspot: no private-app token")
	}
	var uri string
	switch {
	case ref.ID != "":
		uri = fmt.Sprintf("%s/crm/v3/objects/contacts/%s", c.cfg.APIBaseURL, url.PathEscape(ref.ID))
	case ref.Email != "":
		uri = fmt.Sprintf("%s/crm/v3/objects/contacts/%s?idProperty=email", c.cfg.APIBaseURL, url.PathEscape(ref.Email))
	default:
		return Write{}, errors.New("hubspot: no contact id or email")
	}
	body, err := json.Marshal(map[string]any{"properties": props})
	if err != nil {
		return Write{}, err
	}
	return c.send(ctx, http.MethodPatch, uri, token, body, http.StatusOK, "update contact")
}

func (c *Client) send(ctx context.Context, method, uri, token string, body []byte, want int, what string) (Write, error) {
	req, err := http.NewRequestWithContext(ctx, method, uri, bytes.NewReader(body))
	if err != nil {
		return Write{}, fmt.Errorf("hubspot: %s: cannot build the request", what)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	w := Write{Method: method}
	res, err := c.http.Do(req)
	if err != nil {
		// A transport error names the URL, which may hold an email: keep
		// the error class only.
		var uerr *url.Error
		if errors.As(err, &uerr) {
			err = uerr.Err
		}
		return w, fmt.Errorf("hubspot: %s: %w", what, err)
	}
	defer res.Body.Close()
	w.Status = res.StatusCode
	if res.StatusCode != want {
		return w, fmt.Errorf("hubspot: %s: unexpected status %d", what, res.StatusCode)
	}
	return w, nil
}
