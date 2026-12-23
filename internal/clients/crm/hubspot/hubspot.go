// Package hubspot is the HubSpot provider of the CRM copy (package crm): the Forms API v3
// submission that copies a portal request into HubSpot, the CRM v3 contact update that mirrors the
// request's state onto the contact, and the retention cleanup of the contact. Client is the HTTP
// side (a Gateway); Provider is the crm.Provider on it.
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
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/httpx"
)

// DefaultAPIBaseURL is the CRM API host (one for every data centre). The Forms API host has no
// default: it depends on the data region of the account.
const DefaultAPIBaseURL = "https://api.hubapi.com"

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
	// FormsBaseURL is the Forms API host (required: the host of the account's data region).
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
	// NewsletterConsentVersionProperty is the contact property the outcome update writes the id of
	// the newsletter text the person consented to in (consent versions). The contact outlives the
	// request, so this is where the proof of that consent stays. Empty: nothing is written. A cleanup
	// that keeps the contact because of its newsletter subscription leaves it (it is the proof);
	// every other kept contact has it cleared with the other properties.
	NewsletterConsentVersionProperty string

	// FormUsernameProperty is the contact property the form's username field is mapped to (a form
	// may require one). When set, the submission carries the request's username in it and a
	// cleanup that keeps the contact clears it too; empty sends and clears nothing extra.
	FormUsernameProperty string

	// PageURI and PageName are the submission's context: the request page.
	PageURI  string
	PageName string
}

// A Write is the write a call sent: the HTTP method, and the status HubSpot answered (0 when it did
// not answer). The zero Write means nothing was sent.
type Write = crm.Write

// A Submission is a request's copy for the Forms API.
type Submission struct {
	Email, FirstName, LastName, Company, Country, Phone string
	Username, UseCase                                   string
	ConsentProcessing, ConsentNewsletter                bool
	// ProcessingConsentText and NewsletterConsentText are the texts the person consented to, when
	// the request records them; empty, the configured texts are sent.
	ProcessingConsentText, NewsletterConsentText string
	// ProcessingKind is what the first tick meant (see crm.Request.ProcessingKind).
	ProcessingKind string
}

// A ContactRef addresses a contact: by id when known, else by email.
type ContactRef struct {
	ID    string
	Email string
}

// A Contact is what the cleanup needs to know of a contact.
type Contact struct {
	ID string
	// CreatedAt is HubSpot's createdate; the zero time when it is absent or unreadable.
	CreatedAt time.Time
}

// ClearedProperties are the contact properties the controller writes, so the ones a cleanup
// that keeps the contact empties.
var ClearedProperties = []string{PropertyAccess, PropertyDecidedAt, PropertyUsername, PropertyUseCase}

// ClearedProperties are the properties a cleanup that keeps the contact empties: the package's
// ClearedProperties, plus the form's username property when one is configured.
func (c Config) ClearedProperties() []string {
	out := append([]string(nil), ClearedProperties...)
	if p := c.NewsletterConsentVersionProperty; p != "" {
		out = append(out, p)
	}
	if p := c.FormUsernameProperty; p != "" {
		for _, q := range out {
			if q == p {
				return out
			}
		}
		out = append(out, p)
	}
	return out
}

// A Gateway is what the controller needs of HubSpot.
type Gateway interface {
	// SubmitForm submits the request to the configured form. Done only on 200.
	SubmitForm(ctx context.Context, s Submission) (Write, error)
	// UpdateContact sets the properties on the contact. Done only on 200.
	UpdateContact(ctx context.Context, token string, ref ContactRef, props map[string]string) (Write, error)
	// FindContact reads a contact (its id and creation time), by id or by email; nil when HubSpot
	// has none (404).
	FindContact(ctx context.Context, token string, ref ContactRef) (*Contact, Write, error)
	// Subscribed reports whether the email holds the subscription type (SUBSCRIBED) in HubSpot's
	// Communication Preferences. No status record for the email (404) is not subscribed.
	Subscribed(ctx context.Context, token, email string, subscriptionTypeID int64) (bool, Write, error)
	// ArchiveContact archives the contact by id: HubSpot's normal archive (the recycle bin,
	// restorable for 90 days), never the GDPR purge. A contact already gone is done.
	ArchiveContact(ctx context.Context, token, id string) (Write, error)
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
	if cfg.APIBaseURL == "" {
		cfg.APIBaseURL = DefaultAPIBaseURL
	}
	cfg.FormsBaseURL = strings.TrimSuffix(cfg.FormsBaseURL, "/")
	cfg.APIBaseURL = strings.TrimSuffix(cfg.APIBaseURL, "/")
	return &Client{cfg: cfg, http: &http.Client{Timeout: 20 * time.Second, CheckRedirect: httpx.NoRedirect}}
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
	if c.cfg.FormUsernameProperty != "" {
		add(c.cfg.FormUsernameProperty, s.Username)
	}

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
	legal, err := c.legalConsent(s)
	if err != nil {
		return nil, err
	}
	b.LegalConsentOptions.Consent = legal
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

// FindContact implements Gateway.
//
//	GET {api}/crm/v3/objects/contacts/{id}?properties=createdate                   -> 200 | 404
//	GET {api}/crm/v3/objects/contacts/{email}?idProperty=email&properties=createdate
func (c *Client) FindContact(ctx context.Context, token string, ref ContactRef) (*Contact, Write, error) {
	if token == "" {
		return nil, Write{}, errors.New("hubspot: no private-app token")
	}
	var uri string
	switch {
	case ref.ID != "":
		uri = fmt.Sprintf("%s/crm/v3/objects/contacts/%s?properties=createdate", c.cfg.APIBaseURL, url.PathEscape(ref.ID))
	case ref.Email != "":
		uri = fmt.Sprintf("%s/crm/v3/objects/contacts/%s?idProperty=email&properties=createdate", c.cfg.APIBaseURL, url.PathEscape(ref.Email))
	default:
		return nil, Write{}, errors.New("hubspot: no contact id or email")
	}
	w, body, err := c.get(ctx, uri, token, "find contact", http.StatusOK, http.StatusNotFound)
	if err != nil {
		return nil, w, err
	}
	if w.Status == http.StatusNotFound {
		return nil, w, nil
	}
	var out struct {
		ID         string `json:"id"`
		Properties struct {
			CreateDate string `json:"createdate"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(body, &out); err != nil || out.ID == "" {
		return nil, w, errors.New("hubspot: find contact: unreadable answer")
	}
	ct := &Contact{ID: out.ID}
	if t, err := time.Parse(time.RFC3339, out.Properties.CreateDate); err == nil {
		ct.CreatedAt = t
	}
	return ct, w, nil
}

// Subscribed implements Gateway.
//
//	GET {api}/communication-preferences/v3/status/email/{email}   -> 200 | 404
func (c *Client) Subscribed(ctx context.Context, token, email string, subscriptionTypeID int64) (bool, Write, error) {
	if token == "" {
		return false, Write{}, errors.New("hubspot: no private-app token")
	}
	uri := fmt.Sprintf("%s/communication-preferences/v3/status/email/%s", c.cfg.APIBaseURL, url.PathEscape(email))
	w, body, err := c.get(ctx, uri, token, "read communication preferences", http.StatusOK, http.StatusNotFound)
	if err != nil {
		return false, w, err
	}
	if w.Status == http.StatusNotFound {
		return false, w, nil
	}
	var out struct {
		SubscriptionStatuses []struct {
			ID     json.Number `json:"id"`
			Status string      `json:"status"`
		} `json:"subscriptionStatuses"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return false, w, errors.New("hubspot: read communication preferences: unreadable answer")
	}
	want := fmt.Sprintf("%d", subscriptionTypeID)
	for _, st := range out.SubscriptionStatuses {
		if st.ID.String() == want && st.Status == "SUBSCRIBED" {
			return true, w, nil
		}
	}
	return false, w, nil
}

// ArchiveContact implements Gateway.
//
//	DELETE {api}/crm/v3/objects/contacts/{id}   -> 204 (404: already gone)
func (c *Client) ArchiveContact(ctx context.Context, token, id string) (Write, error) {
	if token == "" {
		return Write{}, errors.New("hubspot: no private-app token")
	}
	if id == "" {
		return Write{}, errors.New("hubspot: no contact id")
	}
	uri := fmt.Sprintf("%s/crm/v3/objects/contacts/%s", c.cfg.APIBaseURL, url.PathEscape(id))
	w, err := c.send(ctx, http.MethodDelete, uri, token, nil, http.StatusNoContent, "archive contact")
	if err != nil && w.Status == http.StatusNotFound {
		return w, nil
	}
	return w, err
}

// get sends a GET and returns its body when the status is one of the wanted ones.
func (c *Client) get(ctx context.Context, uri, token, what string, want ...int) (Write, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	if err != nil {
		return Write{}, nil, fmt.Errorf("hubspot: %s: cannot build the request", what)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	w := Write{Method: http.MethodGet}
	res, err := c.http.Do(req)
	if err != nil {
		var uerr *url.Error
		if errors.As(err, &uerr) {
			err = uerr.Err
		}
		return w, nil, fmt.Errorf("hubspot: %s: %w", what, err)
	}
	defer res.Body.Close()
	w.Status = res.StatusCode
	for _, s := range want {
		if res.StatusCode == s {
			b, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
			if err != nil {
				return w, nil, fmt.Errorf("hubspot: %s: unreadable answer", what)
			}
			return w, b, nil
		}
	}
	return w, nil, fmt.Errorf("hubspot: %s: unexpected status %d", what, res.StatusCode)
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
