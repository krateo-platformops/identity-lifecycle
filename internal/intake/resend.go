package intake

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/consent"
	"github.com/krateo-platformops/identity-lifecycle/internal/naming"
)

// Resend and config defaults.
const (
	DefaultResendRatePerMinute = 2
	DefaultResendBurst         = 2
	// DefaultResendGlobalRatePerMinute is the resend route's own shared bucket (burst equal to it),
	// at least ten clients' worth of the per-client one.
	DefaultResendGlobalRatePerMinute = 20
	DefaultResendInterval            = time.Minute
	// DefaultResendFloor is the least time a resend takes, answered or dropped.
	DefaultResendFloor = 300 * time.Millisecond
	// The config route's per-client and global buckets (global at least ten clients' worth).
	configRatePerMinute       = 60
	configBurst               = 20
	configGlobalRatePerMinute = 600
	configGlobalBurst         = 200
)

// configBody is the config route's answer, built per request from the configured values.
type configBody struct {
	ConfirmationTTLSeconds int64 `json:"confirmationTtlSeconds"`
	// ResendEnabled is false when the resend route is retracted; ResendIntervalSeconds is then omitted.
	ResendEnabled         bool  `json:"resendEnabled"`
	ResendIntervalSeconds int64 `json:"resendIntervalSeconds,omitempty"`
	// Consent is the consent texts offered now; absent when consent versions are off.
	Consent *consent.View `json:"consent,omitempty"`
}

// config answers GET /request-access/api/v1/config: the settings the public
// pages need to tell the requester the truth. It is not a secret and carries
// nothing about any request. The confirmation lifetime is the controller's
// own confirmation.ttl (the chart passes the one value to both); a pod not
// told it answers 404 rather than guess.
func (s *Server) config(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		s.reply(w, http.StatusMethodNotAllowed, bodyMethod)
		return
	}
	if !s.limitedPass(w, r, s.cfgBuckets) {
		return
	}
	if s.cfg.ConfirmationTTL <= 0 {
		s.reply(w, http.StatusNotFound, bodyNotFound)
		return
	}
	body := configBody{ConfirmationTTLSeconds: int64(s.cfg.ConfirmationTTL / time.Second), ResendEnabled: !s.cfg.ResendDisabled}
	if s.cfg.Consent != nil {
		body.Consent = s.cfg.Consent.View()
	}
	if body.ResendEnabled {
		body.ResendIntervalSeconds = int64(s.cfg.ResendInterval / time.Second)
	}
	b, _ := json.Marshal(body)
	s.reply(w, http.StatusOK, append(b, '\n'))
}

// resendRequest is the resend's body.
type resendRequest struct {
	Email string `json:"email"`
}

// resend asks for a pending request's confirmation email to be sent again.
//
// The intake never reads a submission, so it cannot know whether the address
// has one: it files a resend ticket for the submission the address names
// (naming.SubmissionName) and answers 202 with the one accepted body, always.
// The controller acts on the ticket only for a submission still awaiting
// confirmation (resend.go in the controller) and drops it otherwise. What the
// requester can observe (status, body, and, by the floor, timing) is the same
// for a pending request and a confirmed or missing one: nothing says which. Only the per-client limit (429), a
// malformed address (400) and an unavailable apiserver or a full quota (503)
// differ, and none depends on the address's state. There is no per-address
// state here: the controller's persisted interval and budget on the
// submission are the only per-address gate, and a resend it drops is dropped
// after the same filing and the same answer.
func (s *Server) resend(w http.ResponseWriter, r *http.Request, body []byte) {
	start := time.Now()
	var in resendRequest
	if !decodeStrict(body, &in) {
		s.invalid(w, []string{"body"})
		return
	}
	f := Fields{Email: in.Email}
	addr := trimLower(f.Email)
	if !email(addr) {
		s.invalid(w, []string{"email"})
		return
	}
	ticket, err := newTicket()
	if err != nil {
		s.metrics.unavailable.WithLabelValues("resend", "apiserver").Inc()
		s.padTo(r.Context(), start, s.cfg.ResendFloor)
		s.reply(w, http.StatusServiceUnavailable, bodyUnavailable)
		return
	}
	c := &accessrequestv1alpha1.AccessRequestConfirmation{
		ObjectMeta: metav1.ObjectMeta{Name: ticket, Namespace: s.cfg.Namespace},
		Spec:       accessrequestv1alpha1.AccessRequestConfirmationSpec{Submission: naming.SubmissionName(addr), Resend: true},
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	switch err := s.kube.Create(ctx, c); {
	case err == nil:
	case quotaRefusal(err) == reasonCap:
		s.metrics.unavailable.WithLabelValues("resend", reasonCap).Inc()
		s.logWarn("Intake: the confirmation cap is reached; resends are refused with 503")
		s.padTo(r.Context(), start, s.cfg.ResendFloor)
		s.reply(w, http.StatusServiceUnavailable, bodyUnavailable)
		return
	case quotaRefusal(err) == reasonQuotaPending:
		s.metrics.unavailable.WithLabelValues("resend", reasonQuotaPending).Inc()
		s.logWarn(quotaPendingWarning, "route", "resend")
		s.padTo(r.Context(), start, s.cfg.ResendFloor)
		s.reply(w, http.StatusServiceUnavailable, bodyUnavailable)
		return
	default:
		s.metrics.unavailable.WithLabelValues("resend", "apiserver").Inc()
		s.logWarn("Intake: cannot file the resend", "status", statusCode(err))
		s.padTo(r.Context(), start, s.cfg.ResendFloor)
		s.reply(w, http.StatusServiceUnavailable, bodyUnavailable)
		return
	}
	s.log("Intake: resend filed", "route", "resend")
	s.padTo(r.Context(), start, s.cfg.ResendFloor)
	s.reply(w, http.StatusAccepted, bodyAccepted)
}
