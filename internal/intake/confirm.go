package intake

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"time"

	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/naming"
)

// The confirmation page. The emailed link carries the submission's name and
// a one-time token in its fragment; the page posts them, with a username, to
// check it or to submit it. Each post is an AccessRequestConfirmation under a
// random ticket name, holding only the token's SHA-256; the controller
// answers it, and the page polls the ticket with the same token. The intake
// never learns whether a token is valid: a ticket's answer is read back only
// for a token whose hash the ticket holds (compared in constant time), and
// an unknown ticket or a wrong token get the same Expired answer.

// TicketPrefix starts every confirmation's (ticket's) name.
const TicketPrefix = "c-"

var (
	submissionNamePattern = regexp.MustCompile(`^` + naming.SubmissionPrefix + `[0-9a-f]{32}$`)
	tokenPattern          = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	ticketPattern         = regexp.MustCompile(`^` + TicketPrefix + `[0-9a-f]{32}$`)
)

// The answers of the results route (status), one per controller result.
const (
	StatusPending     = "pending"
	StatusAvailable   = "available"
	StatusUnavailable = "unavailable"
	StatusLimit       = "limit"
	StatusExpired     = "expired"
	StatusRetry       = "retry"
	StatusFiled       = "filed"
)

var statusOf = map[string]string{
	accessrequestv1alpha1.ResultAvailable:   StatusAvailable,
	accessrequestv1alpha1.ResultUnavailable: StatusUnavailable,
	accessrequestv1alpha1.ResultLimit:       StatusLimit,
	accessrequestv1alpha1.ResultExpired:     StatusExpired,
	accessrequestv1alpha1.ResultRetry:       StatusRetry,
	accessrequestv1alpha1.ResultFiled:       StatusFiled,
}

// linkRequest is a check's or a submit's body: the link's submission and
// token, and the username.
type linkRequest struct {
	Submission string `json:"submission"`
	Token      string `json:"token"`
	Username   string `json:"username"`
}

// resultRequest is the results route's body.
type resultRequest struct {
	Ticket string `json:"ticket"`
	Token  string `json:"token"`
}

func decodeStrict(body []byte, v any) bool {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	return dec.Decode(v) == nil && !dec.More()
}

func tokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func (s *Server) check(w http.ResponseWriter, r *http.Request, body []byte) {
	s.fileConfirmation(w, r, body, false)
}

func (s *Server) submit(w http.ResponseWriter, r *http.Request, body []byte) {
	s.fileConfirmation(w, r, body, true)
}

// fileConfirmation files a check (final false) or a submit, and answers its
// ticket. A username that breaks the static rules is a 400 naming the field,
// and nothing is filed: the rules are public, and cost no check.
func (s *Server) fileConfirmation(w http.ResponseWriter, r *http.Request, body []byte, final bool) {
	rt := route(r.URL.Path)
	var in linkRequest
	if !decodeStrict(body, &in) {
		s.invalid(w, []string{"body"})
		return
	}
	in.Username = strings.TrimSpace(in.Username)
	var bad []string
	if !submissionNamePattern.MatchString(in.Submission) {
		bad = append(bad, "submission")
	}
	if !tokenPattern.MatchString(in.Token) {
		bad = append(bad, "token")
	}
	if s.cfg.Rules.Check(in.Username) != nil {
		bad = append(bad, "username")
	}
	if len(bad) > 0 {
		s.invalid(w, bad)
		return
	}
	hash := tokenHash(in.Token)
	if !final && !s.token.allow(hash) {
		w.Header().Set("Retry-After", "60")
		s.metrics.limited.WithLabelValues(rt, "token").Inc()
		s.reply(w, http.StatusTooManyRequests, bodyRateLimited)
		return
	}
	ticket, err := newTicket()
	if err != nil {
		s.metrics.unavailable.WithLabelValues(rt, "apiserver").Inc()
		s.reply(w, http.StatusServiceUnavailable, bodyUnavailable)
		return
	}
	c := &accessrequestv1alpha1.AccessRequestConfirmation{
		ObjectMeta: metav1.ObjectMeta{Name: ticket, Namespace: s.cfg.Namespace},
		Spec: accessrequestv1alpha1.AccessRequestConfirmationSpec{
			Submission: in.Submission, TokenHash: hash, Username: in.Username, Final: final,
		},
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	switch err := s.kube.Create(ctx, c); {
	case err == nil:
		b, _ := json.Marshal(map[string]string{"ticket": ticket})
		s.reply(w, http.StatusAccepted, append(b, '\n'))
	case quotaRefusal(err) == reasonCap:
		s.metrics.unavailable.WithLabelValues(rt, reasonCap).Inc()
		s.logWarn("Intake: the confirmation cap is reached; checks and submits are refused with 503", "route", rt)
		s.reply(w, http.StatusServiceUnavailable, bodyUnavailable)
	case quotaRefusal(err) == reasonQuotaPending:
		s.metrics.unavailable.WithLabelValues(rt, reasonQuotaPending).Inc()
		s.logWarn(quotaPendingWarning, "route", rt)
		s.reply(w, http.StatusServiceUnavailable, bodyUnavailable)
	default:
		s.metrics.unavailable.WithLabelValues(rt, "apiserver").Inc()
		s.logWarn("Intake: cannot file the confirmation", "route", rt, "status", statusCode(err))
		s.reply(w, http.StatusServiceUnavailable, bodyUnavailable)
	}
}

// result answers a ticket for the holder of its token. An unknown ticket and
// a wrong token are the same Expired. A final answer is read once: the
// ticket is deleted after it is served (the controller deletes an unread one
// after a short while).
func (s *Server) result(w http.ResponseWriter, r *http.Request, body []byte) {
	var in resultRequest
	if !decodeStrict(body, &in) {
		s.invalid(w, []string{"body"})
		return
	}
	var bad []string
	if !ticketPattern.MatchString(in.Ticket) {
		bad = append(bad, "ticket")
	}
	if !tokenPattern.MatchString(in.Token) {
		bad = append(bad, "token")
	}
	if len(bad) > 0 {
		s.invalid(w, bad)
		return
	}
	hash := tokenHash(in.Token)
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	c := &accessrequestv1alpha1.AccessRequestConfirmation{}
	err := s.kube.Get(ctx, client.ObjectKey{Namespace: s.cfg.Namespace, Name: in.Ticket}, c)
	switch {
	case kerrors.IsNotFound(err):
		// Compared anyway: an unknown ticket costs what a known one does.
		subtle.ConstantTimeCompare([]byte(hash), []byte(strings.Repeat("0", len(hash))))
		s.answer(w, StatusExpired)
		return
	case err != nil:
		s.metrics.unavailable.WithLabelValues("result", "apiserver").Inc()
		s.logWarn("Intake: cannot read a ticket", "status", statusCode(err))
		s.reply(w, http.StatusServiceUnavailable, bodyUnavailable)
		return
	}
	if subtle.ConstantTimeCompare([]byte(hash), []byte(c.Spec.TokenHash)) != 1 {
		s.answer(w, StatusExpired)
		return
	}
	st, ok := statusOf[c.Status.Result]
	if !ok {
		s.answer(w, StatusPending)
		return
	}
	s.answer(w, st)
	// Read once. A failed delete is left to the controller's TTL.
	uid := c.UID
	if err := s.kube.Delete(ctx, c, client.Preconditions{UID: &uid}); err != nil && !kerrors.IsNotFound(err) {
		s.log("Intake: an answered ticket was not deleted; the controller's TTL will", "status", statusCode(err))
	}
}

func (s *Server) answer(w http.ResponseWriter, status string) {
	b, _ := json.Marshal(map[string]string{"status": status})
	s.reply(w, http.StatusOK, append(b, '\n'))
}

// newTicket is a random ticket name: 128 bits, unguessable.
func newTicket() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return TicketPrefix + hex.EncodeToString(b), nil
}
