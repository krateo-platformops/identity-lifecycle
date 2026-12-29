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
	"github.com/krateo-platformops/plumbing/kubeutil/errortext"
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

// The values of Config.AfterRejection and Config.AfterApproval.
const (
	// RemovalKeep leaves the contact: only the properties the controller wrote are cleared.
	RemovalKeep = "keep"

	// RemovalArchive archives the contacts the copy created (HubSpot's recycle bin, restorable for
	// 90 days). The default.
	RemovalArchive = "archive"
	// RemovalErase deletes them permanently (HubSpot's GDPR delete): not restorable.
	RemovalErase = "erase"
)

// CallTimeout is the longest one HTTP call to HubSpot can take; the client gives up after it.
const CallTimeout = 20 * time.Second

// MaxCallsPerOperation is the most HTTP calls one write or look-up of the provider makes (the contact look-up asks twice: live, then
// archived).
const MaxCallsPerOperation = 2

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
	// request, so this is where the proof of that consent stays. Empty: nothing is written. It is
	// written only with a newsletter consent, never cleared by a cleanup that keeps the contact
	// (whatever the reason it is kept, and not in ClearedProperties), and it goes with a contact
	// that is archived or erased.
	NewsletterConsentVersionProperty string

	// FormUsernameProperty is the contact property the form's username field is mapped to (a form
	// may require one). When set, the submission carries the request's username in it and a
	// cleanup that keeps the contact clears it too; empty sends and clears nothing extra.
	FormUsernameProperty string

	// AfterRejection and AfterApproval are what a cleanup does to a contact this request's copy created, by the request's settled decision:
	// RemovalKeep, RemovalArchive (also when empty) or RemovalErase. A contact the cleanup keeps is never touched by archive or erase.
	AfterRejection, AfterApproval string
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
	// Archived is true for a contact found only in HubSpot's recycle bin (archived, still restorable): found by id, never by address.
	Archived bool
	// Props holds the properties ReadContact asked for (empty ones too).
	Props map[string]string
}

// The standard contact properties the newsletter subscribers' clean-up and watching read.
const (
	PropertyEmail          = "email"
	PropertyCompany        = "company"
	PropertyCountry        = "country"
	PropertyPhone          = "phone"
	PropertyLifecycleStage = "lifecyclestage"
	PropertyDealCount      = "num_associated_deals"
	PropertyEmailOptOut    = "hs_email_optout"
)

// A SubscriberGateway is the part of the Gateway that reads the properties of a contact; only the watching of newsletter subscribers
// needs it.
type SubscriberGateway interface {
	// ReadContact is FindContact with the properties named (a contact in the recycle bin is found by id as in FindContact).
	ReadContact(ctx context.Context, token string, ref ContactRef, props []string) (*Contact, Write, error)
}

// ClearedProperties are the contact properties the controller writes, so the ones a cleanup
// that keeps the contact empties.
var ClearedProperties = []string{PropertyAccess, PropertyDecidedAt, PropertyUsername, PropertyUseCase}

// ClearedProperties are the properties a cleanup that keeps the contact empties: the package's
// ClearedProperties, plus the form's username property when one is configured.
func (c Config) ClearedProperties() []string {
	out := append([]string(nil), ClearedProperties...)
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
	// has none (404). By id, a contact that is not live but archived is found too (Contact.Archived):
	// HubSpot cannot look an archived contact up by address.
	FindContact(ctx context.Context, token string, ref ContactRef) (*Contact, Write, error)
	// Subscribed reads the subscription type's status of the address (Communication Preferences 2026-09, by
	// email). Only a clear answer returns without an error; anything else is a *crm.UnclearError (or a
	// transport error) and means "do not remove".
	Subscribed(ctx context.Context, token, email string, subscriptionTypeID int64) (Subscription, Write, error)
	// ArchiveContact archives the contact by id: HubSpot's normal archive (the recycle bin,
	// restorable for 90 days), never the GDPR purge. A contact already gone is done.
	ArchiveContact(ctx context.Context, token, id string) (Write, error)
	// EraseContact permanently deletes the contact by id (HubSpot's GDPR delete). Always by id,
	// never by email: HubSpot puts an address without a matching contact on a block list. A
	// contact already gone is done.
	EraseContact(ctx context.Context, token, id string) (Write, error)
	// SetSubscription subscribes the address to the subscription type, with the legal basis CONSENT_WITH_NOTICE and the explanation
	// (Communication Preferences 2026-09, POST by email). Done only on 200. The caller has read the status first.
	SetSubscription(ctx context.Context, token, email string, subscriptionTypeID int64, explanation string) (Write, error)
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
	return &Client{cfg: cfg, http: &http.Client{Timeout: CallTimeout, CheckRedirect: httpx.NoRedirect}}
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
	SubmittedAt         string        `json:"submittedAt,omitempty"`
	Fields              []field       `json:"fields"`
	LegalConsentOptions *legalOptions `json:"legalConsentOptions,omitempty"`
}

// legalOptions is the legal part of the body. Only a consent request has one (see legal.go).
type legalOptions struct {
	Consent *consent `json:"consent,omitempty"`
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

	legal, err := c.legalPart(s)
	if err != nil {
		return nil, err
	}
	b.LegalConsentOptions = legal
	return json.Marshal(b)
}

// SubmitForm implements Gateway.
//
//	POST {forms}/submissions/v3/integration/submit/{portalId}/{formGuid}   -> 200
func (c *Client) SubmitForm(ctx context.Context, s Submission) (Write, error) {
	if c.cfg.PortalID == "" || c.cfg.FormGUID == "" {
		return Write{}, errortext.New("hubspot: no portal id or form guid configured")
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
		return Write{}, errortext.New("hubspot: no private-app token")
	}
	var uri string
	switch {
	case ref.ID != "":
		uri = fmt.Sprintf("%s/crm/v3/objects/contacts/%s", c.cfg.APIBaseURL, url.PathEscape(ref.ID))
	case ref.Email != "":
		uri = fmt.Sprintf("%s/crm/v3/objects/contacts/%s?idProperty=email", c.cfg.APIBaseURL, url.PathEscape(ref.Email))
	default:
		return Write{}, errortext.New("hubspot: no contact id or email")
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
	return c.readContact(ctx, token, ref, nil)
}

var _ SubscriberGateway = (*Client)(nil)

// ReadContact implements SubscriberGateway.
func (c *Client) ReadContact(ctx context.Context, token string, ref ContactRef, props []string) (*Contact, Write, error) {
	return c.readContact(ctx, token, ref, props)
}

func (c *Client) readContact(ctx context.Context, token string, ref ContactRef, extra []string) (*Contact, Write, error) {
	if token == "" {
		return nil, Write{}, errortext.New("hubspot: no private-app token")
	}
	var uri string
	names := "createdate"
	for _, n := range extra {
		names += "," + url.QueryEscape(n)
	}
	switch {
	case ref.ID != "":
		uri = fmt.Sprintf("%s/crm/v3/objects/contacts/%s?properties=%s", c.cfg.APIBaseURL, url.PathEscape(ref.ID), names)
	case ref.Email != "":
		uri = fmt.Sprintf("%s/crm/v3/objects/contacts/%s?idProperty=email&properties=%s", c.cfg.APIBaseURL, url.PathEscape(ref.Email), names)
	default:
		return nil, Write{}, errortext.New("hubspot: no contact id or email")
	}
	w, body, err := c.get(ctx, uri, token, "find contact", http.StatusOK, http.StatusNotFound)
	if err != nil {
		return nil, w, err
	}
	archived := false
	if w.Status == http.StatusNotFound {
		if ref.ID == "" {
			return nil, w, nil
		}
		// By id only: the same contact in the recycle bin.
		w, body, err = c.get(ctx, uri+"&archived=true", token, "find archived contact", http.StatusOK, http.StatusNotFound)
		if err != nil {
			return nil, w, err
		}
		if w.Status == http.StatusNotFound {
			return nil, w, nil
		}
		archived = true
	}
	var out struct {
		ID         string         `json:"id"`
		Properties map[string]any `json:"properties"`
	}
	if err := json.Unmarshal(body, &out); err != nil || out.ID == "" {
		return nil, w, errortext.New("hubspot: find contact: unreadable answer")
	}
	ct := &Contact{ID: out.ID, Archived: archived}
	if s, ok := out.Properties["createdate"].(string); ok {
		if t, err := time.Parse(time.RFC3339, s); err == nil {
			ct.CreatedAt = t
		}
	}
	if len(extra) > 0 {
		ct.Props = map[string]string{}
		for _, n := range extra {
			switch v := out.Properties[n].(type) {
			case string:
				ct.Props[n] = v
			case nil:
				ct.Props[n] = ""
			default:
				ct.Props[n] = fmt.Sprint(v)
			}
		}
	}
	return ct, w, nil
}

// A Subscription is a CLEAR answer of the communication-preferences API for one subscription type of an address.
type Subscription struct {
	// Subscribed is true for SUBSCRIBED, false for NOT_SPECIFIED and UNSUBSCRIBED.
	Subscribed bool
	// Status is the status HubSpot named; LegalBasis is the legal basis it recorded with it (empty when it names none).
	Status, LegalBasis string
}

// StatusesPath is the communication-preferences endpoint the subscription check reads (dated version 2026-09).
const StatusesPath = "/communication-preferences/2026-09/statuses/"

// flexID reads an id that HubSpot writes as a number or as a string.
type flexID string

func (f *flexID) UnmarshalJSON(b []byte) error {
	var n json.Number
	if err := json.Unmarshal(b, &n); err == nil {
		*f = flexID(n.String())
		return nil
	}
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	*f = flexID(s)
	return nil
}

// The one error HubSpot answers (status COMPLETE, HTTP 200) for an address that has no subscription entry at all, as measured: the category
// OBJECT_NOT_FOUND and no subCategory. Any other error, or one with a subCategory, stays unclear.
const noEntryCategory = "OBJECT_NOT_FOUND"

// noEntryAnswer: exactly one error, exactly the measured category with no subCategory, and no entry of any type.
func noEntryAnswer(numErrors, entries int, errs []struct {
	Category    string `json:"category"`
	SubCategory any    `json:"subCategory"`
}) bool {
	if numErrors != 1 || len(errs) != 1 || entries != 0 || errs[0].Category != noEntryCategory {
		return false
	}
	sub := errs[0].SubCategory
	return sub == nil || sub == ""
}

func unclear(format string, a ...any) error {
	return &crm.UnclearError{Reason: fmt.Sprintf(format, a...)}
}

// Subscribed implements Gateway.
//
//	GET {api}/communication-preferences/2026-09/statuses/{email}?channel=EMAIL   -> 200
//
// Only a clear answer is an answer: the type is listed with SUBSCRIBED, or with NOT_SPECIFIED or UNSUBSCRIBED. Everything
// else (404, 403, any other status, an unreadable answer, an answer that is not COMPLETE, an empty list, the type missing
// from the list, a status this code does not know) is an UnclearError: never "not subscribed" by default.
func (c *Client) Subscribed(ctx context.Context, token, email string, subscriptionTypeID int64) (Subscription, Write, error) {
	if token == "" {
		return Subscription{}, Write{}, errortext.New("hubspot: no private-app token")
	}
	uri := fmt.Sprintf("%s%s%s?channel=EMAIL", c.cfg.APIBaseURL, StatusesPath, url.PathEscape(email))
	w, body, err := c.get(ctx, uri, token, "read communication preferences", http.StatusOK)
	if err != nil {
		if w.Status != 0 {
			return Subscription{}, w, unclear("the subscription status was refused (status %d)", w.Status)
		}
		return Subscription{}, w, err
	}
	var out struct {
		Status    string `json:"status"`
		NumErrors int    `json:"numErrors"`
		Errors    []struct {
			Category    string `json:"category"`
			SubCategory any    `json:"subCategory"`
		} `json:"errors"`
		Results []struct {
			SubscriptionID flexID `json:"subscriptionId"`
			Status         string `json:"status"`
			LegalBasis     string `json:"legalBasis"`
		} `json:"results"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return Subscription{}, w, unclear("the subscription status is unreadable")
	}
	if out.Status != "COMPLETE" {
		return Subscription{}, w, unclear("the subscription status answer is not complete")
	}
	// Every entry of the type counts (an entry may exist per business unit, and nothing says the type appears once): one
	// SUBSCRIBED is subscribed whatever the others say; otherwise one entry that is not clearly "no" is unclear; only entries that
	// are all NOT_SPECIFIED or UNSUBSCRIBED are "not subscribed".
	want := fmt.Sprintf("%d", subscriptionTypeID)
	var clear *Subscription
	unknown, seen := false, false
	for _, r := range out.Results {
		if string(r.SubscriptionID) != want {
			continue
		}
		seen = true
		switch r.Status {
		case "SUBSCRIBED":
			return Subscription{Subscribed: true, Status: r.Status, LegalBasis: r.LegalBasis}, w, nil
		case "NOT_SPECIFIED", "UNSUBSCRIBED":
			// UNSUBSCRIBED wins over NOT_SPECIFIED whatever their order: it is the person's own choice, and the newsletter step
			// must never write over it.
			if clear == nil || r.Status == "UNSUBSCRIBED" {
				clear = &Subscription{Status: r.Status, LegalBasis: r.LegalBasis}
			}
		default:
			unknown = true
		}
	}
	if noEntryAnswer(out.NumErrors, len(out.Results), out.Errors) {
		// HubSpot's own way to say that the address has no entry for any type: nothing was ever answered, so it is not subscribed.
		return Subscription{Status: "NO_ENTRY"}, w, nil
	}
	switch {
	case out.NumErrors > 0 || len(out.Errors) > 0:
		return Subscription{}, w, unclear("the subscription status answer reports errors")
	case !seen:
		return Subscription{}, w, unclear("the subscription type is not in the answer")
	case unknown:
		return Subscription{}, w, unclear("the subscription type has a status this code does not know")
	}
	return *clear, w, nil
}

// SetSubscription implements Gateway.
//
//	POST {api}/communication-preferences/2026-09/statuses/{email}   -> 200
func (c *Client) SetSubscription(ctx context.Context, token, email string, subscriptionTypeID int64, explanation string) (Write, error) {
	if token == "" {
		return Write{}, errortext.New("hubspot: no private-app token")
	}
	body, err := json.Marshal(map[string]any{
		"channel": "EMAIL", "subscriptionId": subscriptionTypeID, "statusState": "SUBSCRIBED",
		"legalBasis": LegalBasisConsentWithNotice, "legalBasisExplanation": explanation,
	})
	if err != nil {
		return Write{}, err
	}
	uri := fmt.Sprintf("%s%s%s", c.cfg.APIBaseURL, StatusesPath, url.PathEscape(email))
	return c.send(ctx, http.MethodPost, uri, token, body, http.StatusOK, "set subscription")
}

// ArchiveContact implements Gateway.
//
//	DELETE {api}/crm/v3/objects/contacts/{id}   -> 204 (404: already gone)
func (c *Client) ArchiveContact(ctx context.Context, token, id string) (Write, error) {
	if token == "" {
		return Write{}, errortext.New("hubspot: no private-app token")
	}
	if id == "" {
		return Write{}, errortext.New("hubspot: no contact id")
	}
	uri := fmt.Sprintf("%s/crm/v3/objects/contacts/%s", c.cfg.APIBaseURL, url.PathEscape(id))
	w, err := c.send(ctx, http.MethodDelete, uri, token, nil, http.StatusNoContent, "archive contact")
	if err != nil && w.Status == http.StatusNotFound {
		return w, nil
	}
	return w, err
}

// ErasePath is the permanent-delete endpoint of the contacts API.
const ErasePath = "/crm/v3/objects/contacts/gdpr-delete"

// EraseContact implements Gateway.
//
//	POST {api}/crm/v3/objects/contacts/gdpr-delete   {"objectId": "<id>"}   -> 204 (404: already gone)
//
// The body carries objectId only: never idProperty, so that no address can reach the endpoint.
func (c *Client) EraseContact(ctx context.Context, token, id string) (Write, error) {
	if token == "" {
		return Write{}, errortext.New("hubspot: no private-app token")
	}
	if id == "" {
		return Write{}, errortext.New("hubspot: no contact id")
	}
	// A HubSpot object id is numeric. Anything else (an email address, above all) is refused before it
	// can reach an endpoint that puts an unmatched address on a block list.
	for _, r := range id {
		if r < '0' || r > '9' {
			return Write{}, errortext.New("hubspot: erase contact: the contact id is not numeric")
		}
	}
	body, err := json.Marshal(struct {
		ObjectID string `json:"objectId"`
	}{id})
	if err != nil {
		return Write{}, errortext.New("hubspot: erase contact: cannot build the request")
	}
	w, err := c.send(ctx, http.MethodPost, c.cfg.APIBaseURL+ErasePath, token, body, http.StatusNoContent, "erase contact")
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
