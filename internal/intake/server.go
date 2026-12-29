// Package intake is the public access-request intake. It validates the
// form's static rules and files an AccessRequestSubmission in one namespace;
// on the confirmation page it files AccessRequestConfirmations (a username
// check, or the final submit) and holds the request until the controller has
// answered it. Its ServiceAccount may create submissions, and create, get and
// delete confirmations, there: nothing else. It never reads a submission and
// never calls authn or the identity provider, so its answers reveal nothing
// about who exists: every valid, duplicate or honeypot form gets the same 202
// body, and a name's answer reaches only the holder of a live link.
//
//	POST /request-access/api/v1/requests          the portal form (same-origin JSON)
//	POST /request-access/api/v1/hubspot           the HubSpot workflow webhook (signed)
//	POST /request-access/api/v1/username-checks   check a username (the link's token)
//	POST /request-access/api/v1/confirmations     submit the chosen username
//	POST /request-access/api/v1/resend            email the confirmation link again (always 202)
//	GET  /request-access/api/v1/config            the confirmation link's lifetime, and the consent texts offered (not secret)
//	GET  /request-access/api/v1/openapi.json      the OpenAPI document of the routes above (openapi.json)
//
// No CORS headers are ever sent: a cross-origin browser request fails its
// preflight.
package intake

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/consent"
	"github.com/krateo-platformops/identity-lifecycle/internal/naming"
	"github.com/krateo-platformops/identity-lifecycle/internal/openapi"
	"golang.org/x/time/rate"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// Routes.
const (
	PathRequests = "/request-access/api/v1/requests"
	PathHubSpot  = "/request-access/api/v1/hubspot"
	PathChecks   = "/request-access/api/v1/username-checks"
	PathSubmit   = "/request-access/api/v1/confirmations"
	PathResend   = "/request-access/api/v1/resend"
	PathConfig   = "/request-access/api/v1/config"
	PathOpenAPI  = "/request-access/api/v1/openapi.json"
	PathHealth   = "/healthz"
)

// The bodies of the answers. Their fields are in openapi.json, and a test compares the two.

// statusAnswer says only that a form was received.
type statusAnswer struct {
	Status string `json:"status"`
}

// errorAnswer is a refusal with nothing but its sentence.
type errorAnswer struct {
	Error string `json:"error"`
}

// invalidAnswer names the fields that are not valid; Rule is the username rule that is broken.
type invalidAnswer struct {
	Error  string   `json:"error"`
	Fields []string `json:"fields"`
	Rule   string   `json:"rule,omitempty"`
}

// consentAnswer is the refusal of a consent version.
type consentAnswer struct {
	Error  string   `json:"error"`
	Code   string   `json:"code"`
	Fields []string `json:"fields"`
}

// linkAnswer answers a username check or a submit; Username only with the status filed.
type linkAnswer struct {
	Status   string  `json:"status"`
	Username *string `json:"username,omitempty"`
}

func line(v any) []byte {
	b, _ := json.Marshal(v)
	return append(b, '\n')
}

// The response bodies. Accepted is the same bytes for every accepted, duplicate
// or honeypot submission.
var (
	bodyAccepted     = line(statusAnswer{"received"})
	bodyTooLarge     = line(errorAnswer{"request too large"})
	bodyUnsupported  = line(errorAnswer{"unsupported media type"})
	bodyMethod       = line(errorAnswer{"method not allowed"})
	bodyRateLimited  = line(errorAnswer{"too many requests"})
	bodyUnavailable  = line(errorAnswer{"temporarily unavailable"})
	bodyUnauthorized = line(errorAnswer{"unauthorized"})
	bodyNotFound     = line(errorAnswer{"not found"})
)

// A Kube is the intake's API client: its ServiceAccount may create
// submissions and create, get and delete confirmations, nothing else.
type Kube interface {
	Create(ctx context.Context, obj client.Object, opts ...client.CreateOption) error
	Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error
	Delete(ctx context.Context, obj client.Object, opts ...client.DeleteOption) error
}

// Config configures the Server.
type Config struct {
	// Namespace the AccessRequests are created in.
	Namespace string
	// MaxBodyBytes caps a request body.
	MaxBodyBytes int64
	// RatePerMinute and Burst size the per-client token bucket.
	RatePerMinute float64
	Burst         int
	// GlobalRatePerMinute and GlobalBurst size one bucket shared by every
	// client, on top of the per-client ones: the filing rate a botnet can
	// reach whatever its addresses.
	GlobalRatePerMinute float64
	GlobalBurst         int
	// HubSpotRatePerMinute and HubSpotBurst size the HubSpot webhook's own
	// bucket, one for every sender: HubSpot's workflow senders share egress
	// addresses, so a per-client bucket would mean nothing, and the forms'
	// buckets must not be drained by (or drain) the webhook.
	HubSpotRatePerMinute float64
	HubSpotBurst         int
	// PageRatePerMinute and PageBurst size the per-client bucket of the
	// confirmation page's checks and submits, PageGlobal* their shared one.
	PageRatePerMinute       float64
	PageBurst               int
	PageGlobalRatePerMinute float64
	PageGlobalBurst         int
	// HoldTimeout is how long a check or a submit waits for the
	// controller's answer (then retry); HoldInterval how often it re-reads
	// its ticket; MaxHolds how many a pod holds at once (then 503).
	HoldTimeout  time.Duration
	HoldInterval time.Duration
	// ExpiredFloor is the least time an expired answer takes (0: the default).
	ExpiredFloor time.Duration
	MaxHolds     int
	// ResendRatePerMinute and ResendBurst size the per-client bucket of the
	// resend route, ResendGlobalRatePerMinute its own shared one (burst equal
	// to the rate), so a resend flood cannot 429 username checks.
	ResendRatePerMinute       float64
	ResendBurst               int
	ResendGlobalRatePerMinute float64
	// ResendDisabled retracts the resend route (404, like any unknown route)
	// and reports resend unavailable on the config route.
	ResendDisabled bool
	// ResendInterval is the controller's least time between two resends of
	// one request, served on the config route (the controller enforces it).
	// ResendFloor is the least time any resend answer takes, so timing says
	// nothing about the address.
	ResendInterval time.Duration
	ResendFloor    time.Duration
	// ConfirmationTTL is the confirmation link's lifetime, the controller's
	// own confirmation.ttl, served by the config route (0: the route is 404).
	ConfirmationTTL time.Duration
	// TokenChecksPerMinute and TokenBurst size a per-token bucket on the
	// checks: best effort (per replica); the controller's persisted budget
	// is the real gate.
	TokenChecksPerMinute float64
	TokenBurst           int
	// TrustedProxies are the CIDRs whose X-Forwarded-For is believed.
	TrustedProxies []*net.IPNet
	// Rules are the static username rules.
	Rules UsernameRules
	// Version is the program's version, served as the OpenAPI document's info.version.
	Version string

	// HubSpotSecret returns the HubSpot app's client secret (the webhook's
	// signing secret); nil, or an empty secret, disables the webhook route.
	HubSpotSecret func() ([]byte, error)
	// Verifier checks the webhook's signature.
	Verifier Verifier
	// Consent is the catalog of consent texts. Nil: consent versions are off, the config route and
	// every form are exactly as before; set, a form must name the version it showed (consent.go).
	Consent *consent.Catalog
}

// A Server is the intake's HTTP handler.
type Server struct {
	cfg           Config
	kube          Kube
	form          bucketPair // the forms
	page          bucketPair // checks and submits
	hubspotBucket bucketPair // the HubSpot webhook, as a whole
	token         *limiter   // per token, on the checks
	resendPair    bucketPair // resends
	cfgBuckets    bucketPair // the config route
	docBuckets    bucketPair // the OpenAPI document, its own buckets: reading it takes nothing from the others
	document      []byte
	endpoints     map[string]endpoint // by path: what ServeHTTP routes
	holds         chan struct{}
	metrics       *Metrics
	log           func(msg string, kv ...any)
	warn          func(msg string, kv ...any)
	now           func() time.Time
}

// SetWarn sets the WARN-level logger (the info logger when unset).
func (s *Server) SetWarn(f func(msg string, kv ...any)) { s.warn = f }

// A bucketPair is a per-client bucket and the global one behind it. A nil
// client bucket means the route is limited only as a whole.
type bucketPair struct {
	client *limiter
	global *rate.Limiter
}

func newPair(perMinute float64, burst int, globalPerMinute float64, globalBurst int) bucketPair {
	return bucketPair{client: newLimiter(perMinute, burst), global: rate.NewLimiter(rate.Limit(globalPerMinute/60), globalBurst)}
}

func orDefault[T int | float64](v, d T) T {
	if v <= 0 {
		return d
	}
	return v
}

// New returns the intake handler.
func New(cfg Config, kube Kube, log func(msg string, kv ...any)) *Server {
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = 16 << 10
	}
	if cfg.RatePerMinute <= 0 {
		cfg.RatePerMinute = 10
	}
	if cfg.Burst <= 0 {
		cfg.Burst = 5
	}
	// The shared bucket is at least ten clients' worth: one client at its
	// own limit can never exhaust it for everyone.
	cfg.GlobalRatePerMinute = orDefault(cfg.GlobalRatePerMinute, 100)
	cfg.GlobalBurst = orDefault(cfg.GlobalBurst, 50)
	cfg.HubSpotRatePerMinute = orDefault(cfg.HubSpotRatePerMinute, 60)
	cfg.HubSpotBurst = orDefault(cfg.HubSpotBurst, 30)
	cfg.PageRatePerMinute = orDefault(cfg.PageRatePerMinute, 30)
	cfg.PageBurst = orDefault(cfg.PageBurst, 10)
	cfg.PageGlobalRatePerMinute = orDefault(cfg.PageGlobalRatePerMinute, 120)
	cfg.PageGlobalBurst = orDefault(cfg.PageGlobalBurst, 60)
	if cfg.HoldTimeout <= 0 {
		cfg.HoldTimeout = DefaultHoldTimeout
	}
	if cfg.ExpiredFloor <= 0 {
		cfg.ExpiredFloor = DefaultExpiredFloor
	}
	if cfg.HoldInterval <= 0 {
		cfg.HoldInterval = DefaultHoldInterval
	}
	cfg.MaxHolds = orDefault(cfg.MaxHolds, DefaultMaxHolds)
	cfg.ResendRatePerMinute = orDefault(cfg.ResendRatePerMinute, DefaultResendRatePerMinute)
	cfg.ResendBurst = orDefault(cfg.ResendBurst, DefaultResendBurst)
	cfg.ResendGlobalRatePerMinute = orDefault(cfg.ResendGlobalRatePerMinute, DefaultResendGlobalRatePerMinute)
	if cfg.ResendInterval <= 0 {
		cfg.ResendInterval = DefaultResendInterval
	}
	if cfg.ResendFloor <= 0 {
		cfg.ResendFloor = DefaultResendFloor
	}
	cfg.TokenChecksPerMinute = orDefault(cfg.TokenChecksPerMinute, 10)
	cfg.TokenBurst = orDefault(cfg.TokenBurst, 10)
	if cfg.Rules == nil {
		cfg.Rules = DefaultUsernameRules
	}
	if log == nil {
		log = func(string, ...any) {}
	}
	page := newPair(cfg.PageRatePerMinute, cfg.PageBurst, cfg.PageGlobalRatePerMinute, cfg.PageGlobalBurst)
	s := &Server{
		cfg: cfg, kube: kube,
		form:          newPair(cfg.RatePerMinute, cfg.Burst, cfg.GlobalRatePerMinute, cfg.GlobalBurst),
		page:          page,
		resendPair:    newPair(cfg.ResendRatePerMinute, cfg.ResendBurst, cfg.ResendGlobalRatePerMinute, int(cfg.ResendGlobalRatePerMinute)),
		cfgBuckets:    newPair(configRatePerMinute, configBurst, configGlobalRatePerMinute, configGlobalBurst),
		hubspotBucket: bucketPair{global: rate.NewLimiter(rate.Limit(cfg.HubSpotRatePerMinute/60), cfg.HubSpotBurst)},
		token:         newLimiter(cfg.TokenChecksPerMinute, cfg.TokenBurst),
		holds:         make(chan struct{}, cfg.MaxHolds),
		metrics:       NewMetrics(), log: log, now: time.Now,
		docBuckets: newPair(configRatePerMinute, configBurst, configGlobalRatePerMinute, configGlobalBurst),
		document:   openapi.WithVersion(document, cfg.Version),
	}
	s.endpoints = s.routes()
	return s
}

// Metrics are the intake's counters, served by Handler on the metrics port.
func (s *Server) Metrics() *Metrics { return s.metrics }

// route is the metrics label of a path.
func route(path string) string {
	switch path {
	case PathRequests:
		return "portal"
	case PathHubSpot:
		return "hubspot"
	case PathResend:
		return "resend"
	case PathConfig:
		return "config"
	case PathOpenAPI:
		return "openapi"
	case PathChecks:
		return "check"
	case PathSubmit:
		return "submit"
	case PathHealth:
		return "health"
	}
	return "other"
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")

	e, ok := s.endpoints[r.URL.Path]
	if !ok {
		s.reply(w, http.StatusNotFound, bodyNotFound)
		return
	}
	e.serve(w, r)
}

// An endpoint is one route: the only method it takes, and its handler, which refuses the others.
type endpoint struct {
	method string
	serve  http.HandlerFunc
}

// routes is every path the intake answers. openapi.json describes those under /request-access/api/,
// and a test reads this table to compare the two.
func (s *Server) routes() map[string]endpoint {
	post := func(b bucketPair, next func(http.ResponseWriter, *http.Request, []byte)) endpoint {
		return endpoint{http.MethodPost, func(w http.ResponseWriter, r *http.Request) { s.guard(w, r, b, next) }}
	}
	// only answers 404, as an unknown path does, while the route is off.
	only := func(on func() bool, e endpoint) endpoint {
		serve := e.serve
		e.serve = func(w http.ResponseWriter, r *http.Request) {
			if !on() {
				s.reply(w, http.StatusNotFound, bodyNotFound)
				return
			}
			serve(w, r)
		}
		return e
	}
	return map[string]endpoint{
		PathHealth:   {http.MethodGet, s.health},
		PathRequests: post(s.form, s.portal),
		PathChecks:   post(s.page, s.check),
		PathSubmit:   post(s.page, s.submit),
		PathResend:   only(func() bool { return !s.cfg.ResendDisabled }, post(s.resendPair, s.resend)),
		PathConfig:   {http.MethodGet, s.config},
		PathHubSpot:  only(s.webhookEnabled, post(s.hubspotBucket, s.hubspot)),
		PathOpenAPI:  {http.MethodGet, s.openAPI},
	}
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.reply(w, http.StatusMethodNotAllowed, bodyMethod)
		return
	}
	s.reply(w, http.StatusOK, line(statusAnswer{"ok"}))
}

func (s *Server) webhookEnabled() bool {
	if s.cfg.HubSpotSecret == nil {
		return false
	}
	sec, err := s.cfg.HubSpotSecret()
	return err == nil && len(sec) > 0
}

// guard applies what every route shares: POST only, JSON only, the route's
// per-client and global rate limits, and the body cap. It hands the handler
// the body.
func (s *Server) guard(w http.ResponseWriter, r *http.Request, b bucketPair, next func(http.ResponseWriter, *http.Request, []byte)) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		s.reply(w, http.StatusMethodNotAllowed, bodyMethod)
		return
	}
	if !s.limitedPass(w, r, b) {
		return
	}
	ct := strings.ToLower(strings.TrimSpace(strings.SplitN(r.Header.Get("Content-Type"), ";", 2)[0]))
	if ct != "application/json" {
		s.reply(w, http.StatusUnsupportedMediaType, bodyUnsupported)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, s.cfg.MaxBodyBytes))
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			s.reply(w, http.StatusRequestEntityTooLarge, bodyTooLarge)
			return
		}
		s.invalid(w, []string{"body"})
		return
	}
	next(w, r, body)
}

// limitedPass applies a route's per-client and global buckets; false means
// the 429 is already written.
func (s *Server) limitedPass(w http.ResponseWriter, r *http.Request, b bucketPair) bool {
	if b.client != nil && !b.client.allow(clientKey(r, s.cfg.TrustedProxies)) {
		w.Header().Set("Retry-After", "60")
		s.metrics.limited.WithLabelValues(route(r.URL.Path), "client").Inc()
		s.reply(w, http.StatusTooManyRequests, bodyRateLimited)
		return false
	}
	// The global bucket is drawn only by a request that passed its own
	// client's: one client cannot drain it for everyone.
	if !b.global.Allow() {
		w.Header().Set("Retry-After", "60")
		s.metrics.limited.WithLabelValues(route(r.URL.Path), "global").Inc()
		s.reply(w, http.StatusTooManyRequests, bodyRateLimited)
		return false
	}
	return true
}

// portalRequest is the portal form's JSON body.
type portalRequest struct {
	FirstName         string `json:"firstName"`
	LastName          string `json:"lastName"`
	Email             string `json:"email"`
	Company           string `json:"company"`
	Country           string `json:"country"`
	Phone             string `json:"phone"`
	UseCase           string `json:"useCase"`
	ConsentProcessing bool   `json:"consentProcessing"`
	ConsentNewsletter bool   `json:"consentNewsletter"`
	// The version ids of the texts shown (consent versions on): see consent.go.
	ProcessingConsentVersion string `json:"processingConsentVersion"`
	NewsletterConsentVersion string `json:"newsletterConsentVersion"`
	// Website is the honeypot: hidden on the form, filled only by bots.
	Website string `json:"website"`
}

func (s *Server) portal(w http.ResponseWriter, r *http.Request, body []byte) {
	var in portalRequest
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil || dec.More() {
		s.invalid(w, []string{"body"})
		return
	}
	if in.Website != "" {
		s.log("Intake: honeypot filled; nothing created", "route", "portal")
		s.reply(w, http.StatusAccepted, bodyAccepted)
		return
	}
	f := Fields{
		FirstName: in.FirstName, LastName: in.LastName, Email: in.Email, Company: in.Company,
		Country: in.Country, Phone: in.Phone, UseCase: in.UseCase,
		ConsentProcessing: in.ConsentProcessing, ConsentNewsletter: in.ConsentNewsletter,
	}
	f.ProcessingConsentVersion, f.NewsletterConsentVersion = in.ProcessingConsentVersion, in.NewsletterConsentVersion
	if s.cfg.Consent == nil && (f.ProcessingConsentVersion != "" || f.NewsletterConsentVersion != "") {
		// Consent versions are off: the form knows no such key, as before.
		s.invalid(w, []string{"body"})
		return
	}
	if bad := Validate(&f, false); len(bad) > 0 {
		s.invalid(w, bad)
		return
	}
	if !s.proveConsent(w, &f, false) {
		return
	}
	s.file(r.Context(), w, f, accessrequestv1alpha1.SourcePortal, "portal")
}

// The HubSpot workflow webhook body: the workflow's "Send a webhook" action
// with "Customize request body", one key per property, as flat JSON. Values
// are strings (a property value) or, for a static value, a boolean or
// number. Keys not listed are ignored.
const (
	hsContactID  = "hs_object_id"
	hsFirstName  = "firstname"
	hsLastName   = "lastname"
	hsEmail      = "email"
	hsCompany    = "company"
	hsCountry    = "country"
	hsPhone      = "phone"
	hsUseCase    = "krateo_demo_use_case"
	hsConsent    = "consent_processing"
	hsNewsletter = "consent_newsletter"
	// The version ids of the texts the contact was shown (consent versions on).
	hsConsentVersion    = "consent_processing_version"
	hsNewsletterVersion = "consent_newsletter_version"
)

func (s *Server) hubspot(w http.ResponseWriter, r *http.Request, body []byte) {
	// The signature is checked before the body is parsed.
	secret, err := s.cfg.HubSpotSecret()
	if err != nil || len(secret) == 0 {
		s.reply(w, http.StatusNotFound, bodyNotFound)
		return
	}
	if err := s.cfg.Verifier.Verify(r, body, secret); err != nil {
		s.log("Intake: HubSpot webhook refused", "reason", err.Error())
		s.reply(w, http.StatusUnauthorized, bodyUnauthorized)
		return
	}

	raw := map[string]json.RawMessage{}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := dec.Decode(&raw); err != nil || dec.More() {
		s.invalid(w, []string{"body"})
		return
	}
	str := func(k string) string {
		v, ok := raw[k]
		if !ok {
			return ""
		}
		var x any
		d := json.NewDecoder(bytes.NewReader(v))
		d.UseNumber()
		if d.Decode(&x) != nil {
			return ""
		}
		switch t := x.(type) {
		case string:
			return t
		case json.Number:
			return t.String()
		case bool:
			return strconv.FormatBool(t)
		}
		return ""
	}
	truthy := func(k string) bool {
		switch strings.ToLower(strings.TrimSpace(str(k))) {
		case "true", "yes", "1", "on":
			return true
		}
		return false
	}
	f := Fields{
		FirstName: str(hsFirstName), LastName: str(hsLastName), Email: str(hsEmail), Company: str(hsCompany),
		Country: str(hsCountry), Phone: str(hsPhone), UseCase: str(hsUseCase),
		ConsentProcessing: truthy(hsConsent), ConsentNewsletter: truthy(hsNewsletter),
		HubSpotContactID:         str(hsContactID),
		ProcessingConsentVersion: str(hsConsentVersion), NewsletterConsentVersion: str(hsNewsletterVersion),
	}
	if bad := Validate(&f, true); len(bad) > 0 {
		s.invalid(w, bad)
		return
	}
	if !s.proveConsent(w, &f, true) {
		return
	}
	s.file(r.Context(), w, f, accessrequestv1alpha1.SourceAgentiko, "hubspot")
}

// RequestName is the AccessRequest's name for an email (naming.RequestName).
func RequestName(email string) string { return naming.RequestName(email) }

// file creates the AccessRequest. A duplicate (one per email) gets the same
// 202 as a new request; a full namespace (the ResourceQuota on
// accessrequests) or an apiserver failure gets 503.
func (s *Server) file(ctx context.Context, w http.ResponseWriter, f Fields, source, route string) {
	// An unconfirmed submission: the controller emails the confirmation
	// link, and files the AccessRequest only once the link is opened.
	ar := &accessrequestv1alpha1.AccessRequestSubmission{
		ObjectMeta: metav1.ObjectMeta{Name: naming.SubmissionName(f.Email), Namespace: s.cfg.Namespace},
		Spec: accessrequestv1alpha1.AccessRequestSubmissionSpec{
			FirstName: f.FirstName, LastName: f.LastName, Email: f.Email, Company: f.Company,
			Country: f.Country, Phone: f.Phone, UseCase: f.UseCase,
			ConsentProcessing: f.ConsentProcessing, ConsentNewsletter: f.ConsentNewsletter, Consent: f.Consent,
			Source: source, HubSpotContactID: f.HubSpotContactID,
		},
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	err := s.kube.Create(ctx, ar)
	switch {
	case err == nil:
		s.metrics.filed.WithLabelValues(route).Inc()
		s.log("Intake: request filed", "route", route)
		s.reply(w, http.StatusAccepted, bodyAccepted)
	case kerrors.IsAlreadyExists(err):
		s.log("Intake: duplicate request; nothing changed", "route", route)
		s.reply(w, http.StatusAccepted, bodyAccepted)
	case quotaRefusal(err) == reasonCap:
		// Visible: a WARN line, krateo_accessrequest_intake_unavailable_total
		// {reason="cap"}, and the controller's Event on the ResourceQuota.
		s.metrics.unavailable.WithLabelValues(route, reasonCap).Inc()
		s.logWarn("Intake: the request cap is reached; requests are refused with 503", "route", route)
		s.reply(w, http.StatusServiceUnavailable, bodyUnavailable)
	case quotaRefusal(err) == reasonQuotaPending:
		s.metrics.unavailable.WithLabelValues(route, reasonQuotaPending).Inc()
		s.logWarn(quotaPendingWarning, "route", route)
		s.reply(w, http.StatusServiceUnavailable, bodyUnavailable)
	default:
		// The apiserver's text may echo the request: log the class only.
		s.metrics.unavailable.WithLabelValues(route, "apiserver").Inc()
		s.logWarn("Intake: cannot file the request", "route", route, "status", statusCode(err))
		s.reply(w, http.StatusServiceUnavailable, bodyUnavailable)
	}
}

// The reasons a ResourceQuota refuses a create, as krateo_accessrequest_intake_unavailable_total
// labels them.
const (
	// reasonCap: the quota is full.
	reasonCap = "cap"
	// reasonQuotaPending: the quota controller has not yet computed the quota's usage, so the
	// apiserver refuses every create the quota counts. It follows the install (or a new quota)
	// and lasts up to the quota controller's resync period (5 minutes by default).
	reasonQuotaPending = "quota-pending"
)

const quotaPendingWarning = "Intake: a ResourceQuota's usage is not computed yet (just installed?); creates are refused with 503 until it is"

// quotaRefusal is the reason a ResourceQuota refused a create, or "" when it did not. The
// apiserver's quota admission has two refusals, both 403 and told apart by their text only:
// "exceeded quota: ..." and "status unknown for quota: ...".
func quotaRefusal(err error) string {
	if !kerrors.IsForbidden(err) {
		return ""
	}
	switch msg := err.Error(); {
	case strings.Contains(msg, "exceeded quota"):
		return reasonCap
	case strings.Contains(msg, "status unknown for quota"):
		return reasonQuotaPending
	}
	return ""
}

func statusCode(err error) int32 {
	var st kerrors.APIStatus
	if errors.As(err, &st) {
		return st.Status().Code
	}
	return 0
}

func (s *Server) invalid(w http.ResponseWriter, fields []string) {
	s.reply(w, http.StatusBadRequest, line(invalidAnswer{Error: "invalid request", Fields: fields}))
}

func (s *Server) logWarn(msg string, kv ...any) {
	if s.warn != nil {
		s.warn(msg, kv...)
		return
	}
	s.log(msg, kv...)
}

func (s *Server) reply(w http.ResponseWriter, code int, body []byte) {
	w.WriteHeader(code)
	_, _ = w.Write(body)
}
