// Package intake is the public access-request intake: the only way an
// AccessRequest is filed. It validates the request's static rules and creates
// the AccessRequest (decision Pending) in one namespace, with a ServiceAccount
// that may only create accessrequests there. It never reads cluster state, so
// its answers reveal nothing about who exists: every valid, duplicate or
// honeypot submission gets the same 202 body.
//
//	POST /request-access/api/v1/requests   the portal form (same-origin JSON)
//	POST /request-access/api/v1/hubspot    the HubSpot workflow webhook (signed)
//
// No CORS headers are ever sent: a cross-origin browser request fails its
// preflight.
package intake

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/naming"
	"golang.org/x/time/rate"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// Routes.
const (
	PathRequests = "/request-access/api/v1/requests"
	PathHubSpot  = "/request-access/api/v1/hubspot"
	PathConfirm  = "/request-access/api/v1/confirm"
	PathHealth   = "/healthz"
)

// The response bodies. Accepted is the same bytes for every accepted, duplicate
// or honeypot submission.
var (
	bodyAccepted     = []byte(`{"status":"received"}` + "\n")
	bodyTooLarge     = []byte(`{"error":"request too large"}` + "\n")
	bodyUnsupported  = []byte(`{"error":"unsupported media type"}` + "\n")
	bodyMethod       = []byte(`{"error":"method not allowed"}` + "\n")
	bodyRateLimited  = []byte(`{"error":"too many requests"}` + "\n")
	bodyUnavailable  = []byte(`{"error":"temporarily unavailable"}` + "\n")
	bodyUnauthorized = []byte(`{"error":"unauthorized"}` + "\n")
	bodyNotFound     = []byte(`{"error":"not found"}` + "\n")
)

// A Creator creates the AccessRequest: a client allowed nothing but that.
type Creator interface {
	Create(ctx context.Context, obj client.Object, opts ...client.CreateOption) error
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
	// TrustedProxies are the CIDRs whose X-Forwarded-For is believed.
	TrustedProxies []*net.IPNet
	// Rules are the static username rules.
	Rules UsernameRules

	// HubSpotSecret returns the HubSpot app's client secret (the webhook's
	// signing secret); nil, or an empty secret, disables the webhook route.
	HubSpotSecret func() ([]byte, error)
	// Verifier checks the webhook's signature.
	Verifier Verifier
}

// A Server is the intake's HTTP handler.
type Server struct {
	cfg     Config
	create  Creator
	lim     *limiter
	global  *rate.Limiter
	metrics *Metrics
	log     func(msg string, kv ...any)
	warn    func(msg string, kv ...any)
}

// SetWarn sets the WARN-level logger (the info logger when unset).
func (s *Server) SetWarn(f func(msg string, kv ...any)) { s.warn = f }

// New returns the intake handler.
func New(cfg Config, create Creator, log func(msg string, kv ...any)) *Server {
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = 16 << 10
	}
	if cfg.RatePerMinute <= 0 {
		cfg.RatePerMinute = 10
	}
	if cfg.Burst <= 0 {
		cfg.Burst = 5
	}
	if cfg.GlobalRatePerMinute <= 0 {
		cfg.GlobalRatePerMinute = 10
	}
	if cfg.GlobalBurst <= 0 {
		cfg.GlobalBurst = 20
	}
	if cfg.Rules == nil {
		cfg.Rules = DefaultUsernameRules
	}
	if log == nil {
		log = func(string, ...any) {}
	}
	return &Server{
		cfg: cfg, create: create, lim: newLimiter(cfg.RatePerMinute, cfg.Burst),
		global:  rate.NewLimiter(rate.Limit(cfg.GlobalRatePerMinute/60), cfg.GlobalBurst),
		metrics: NewMetrics(), log: log,
	}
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
	case PathConfirm:
		return "confirm"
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

	switch r.URL.Path {
	case PathHealth:
		if r.Method != http.MethodGet {
			s.reply(w, http.StatusMethodNotAllowed, bodyMethod)
			return
		}
		s.reply(w, http.StatusOK, []byte(`{"status":"ok"}`+"\n"))
	case PathRequests:
		s.guard(w, r, s.portal)
	case PathConfirm:
		s.guard(w, r, s.confirm)
	case PathHubSpot:
		if !s.webhookEnabled() {
			s.reply(w, http.StatusNotFound, bodyNotFound)
			return
		}
		s.guard(w, r, s.hubspot)
	default:
		s.reply(w, http.StatusNotFound, bodyNotFound)
	}
}

func (s *Server) webhookEnabled() bool {
	if s.cfg.HubSpotSecret == nil {
		return false
	}
	sec, err := s.cfg.HubSpotSecret()
	return err == nil && len(sec) > 0
}

// guard applies what both routes share: POST only, JSON only, the per-client
// rate limit, and the body cap. It hands the handler the body.
func (s *Server) guard(w http.ResponseWriter, r *http.Request, next func(http.ResponseWriter, *http.Request, []byte)) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		s.reply(w, http.StatusMethodNotAllowed, bodyMethod)
		return
	}
	if !s.lim.allow(clientKey(r, s.cfg.TrustedProxies)) {
		w.Header().Set("Retry-After", "60")
		s.metrics.limited.WithLabelValues(route(r.URL.Path), "client").Inc()
		s.reply(w, http.StatusTooManyRequests, bodyRateLimited)
		return
	}
	// The global bucket is drawn only by a request that passed its own
	// client's: one client cannot drain it for everyone.
	if !s.global.Allow() {
		w.Header().Set("Retry-After", "60")
		s.metrics.limited.WithLabelValues(route(r.URL.Path), "global").Inc()
		s.reply(w, http.StatusTooManyRequests, bodyRateLimited)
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

// portalRequest is the portal form's JSON body.
type portalRequest struct {
	FirstName         string `json:"firstName"`
	LastName          string `json:"lastName"`
	Email             string `json:"email"`
	Company           string `json:"company"`
	Country           string `json:"country"`
	Phone             string `json:"phone"`
	Username          string `json:"username"`
	UseCase           string `json:"useCase"`
	ConsentProcessing bool   `json:"consentProcessing"`
	ConsentNewsletter bool   `json:"consentNewsletter"`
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
		Country: in.Country, Phone: in.Phone, Username: in.Username, UseCase: in.UseCase,
		ConsentProcessing: in.ConsentProcessing, ConsentNewsletter: in.ConsentNewsletter,
	}
	if bad := Validate(&f, s.cfg.Rules, false); len(bad) > 0 {
		s.invalid(w, bad)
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
	hsUsername   = "krateo_demo_username"
	hsUseCase    = "krateo_demo_use_case"
	hsConsent    = "consent_processing"
	hsNewsletter = "consent_newsletter"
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
		Country: str(hsCountry), Phone: str(hsPhone), Username: str(hsUsername), UseCase: str(hsUseCase),
		ConsentProcessing: truthy(hsConsent), ConsentNewsletter: truthy(hsNewsletter),
		HubSpotContactID: str(hsContactID),
	}
	if bad := Validate(&f, s.cfg.Rules, true); len(bad) > 0 {
		s.invalid(w, bad)
		return
	}
	s.file(r.Context(), w, f, accessrequestv1alpha1.SourceAgentiko, "hubspot")
}

// confirmRequest is the confirmation page's body: the submission and the
// token, both from the link's fragment.
type confirmRequest struct {
	Submission string `json:"submission"`
	Token      string `json:"token"`
}

var (
	submissionNamePattern = regexp.MustCompile(`^` + naming.SubmissionPrefix + `[0-9a-f]{32}$`)
	tokenPattern          = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
)

// confirm files a confirmation: the submission's name and the SHA-256 of the
// presented token, never the token. The answer is the same 202 whether the
// token is right or wrong, and for a replay (AlreadyExists): the controller
// decides, and nothing is learned from the answer.
func (s *Server) confirm(w http.ResponseWriter, r *http.Request, body []byte) {
	var in confirmRequest
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil || dec.More() {
		s.invalid(w, []string{"body"})
		return
	}
	var bad []string
	if !submissionNamePattern.MatchString(in.Submission) {
		bad = append(bad, "submission")
	}
	if !tokenPattern.MatchString(in.Token) {
		bad = append(bad, "token")
	}
	if len(bad) > 0 {
		s.invalid(w, bad)
		return
	}
	sum := sha256.Sum256([]byte(in.Token))
	c := &accessrequestv1alpha1.AccessRequestConfirmation{
		ObjectMeta: metav1.ObjectMeta{Name: in.Submission, Namespace: s.cfg.Namespace},
		Spec:       accessrequestv1alpha1.AccessRequestConfirmationSpec{TokenHash: hex.EncodeToString(sum[:])},
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	err := s.create.Create(ctx, c)
	switch {
	case err == nil, kerrors.IsAlreadyExists(err):
		s.reply(w, http.StatusAccepted, bodyAccepted)
	case quotaRefusal(err) == reasonCap:
		s.metrics.unavailable.WithLabelValues("confirm", reasonCap).Inc()
		s.logWarn("Intake: the confirmation cap is reached; confirmations are refused with 503")
		s.reply(w, http.StatusServiceUnavailable, bodyUnavailable)
	case quotaRefusal(err) == reasonQuotaPending:
		s.metrics.unavailable.WithLabelValues("confirm", reasonQuotaPending).Inc()
		s.logWarn(quotaPendingWarning)
		s.reply(w, http.StatusServiceUnavailable, bodyUnavailable)
	default:
		s.metrics.unavailable.WithLabelValues("confirm", "apiserver").Inc()
		s.logWarn("Intake: cannot file the confirmation", "status", statusCode(err))
		s.reply(w, http.StatusServiceUnavailable, bodyUnavailable)
	}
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
			Country: f.Country, Phone: f.Phone, Username: f.Username, UseCase: f.UseCase,
			ConsentProcessing: f.ConsentProcessing, ConsentNewsletter: f.ConsentNewsletter,
			Source: source, HubSpotContactID: f.HubSpotContactID,
		},
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	err := s.create.Create(ctx, ar)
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
	b, _ := json.Marshal(struct {
		Error  string   `json:"error"`
		Fields []string `json:"fields"`
	}{"invalid request", fields})
	s.reply(w, http.StatusBadRequest, append(b, '\n'))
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
