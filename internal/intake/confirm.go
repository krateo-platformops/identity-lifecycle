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
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/naming"
)

// The confirmation page. The emailed link carries the submission's name and
// a one-time token in its fragment; the page posts them, with a username, to
// check it (username-checks) or to submit it (confirmations): two routes, so
// that no flag on one request can file a request by mistake.
//
// Each post is an AccessRequestConfirmation under a random ticket name,
// holding only the token's SHA-256. The controller answers it; the intake
// HOLDS the post until it is answered, re-reading its own ticket by name (no
// list, no watch), then answers 200 {status} and deletes the ticket. A post
// unanswered by the deadline is 200 {status: "retry"}, its ticket left to the
// controller's TTL. Holds are bounded per pod (MaxHolds) on top of the rate
// limits, so held requests cannot pile up.
//
// The intake never learns whether a token is valid: a dead link is the
// controller's Expired. The ticket is deleted only after a read whose token
// hash matches the ticket's (compared in constant time).

// TicketPrefix starts every confirmation's (ticket's) name.
const TicketPrefix = "c-"

var (
	submissionNamePattern = regexp.MustCompile(`^` + naming.SubmissionPrefix + `[0-9a-f]{32}$`)
	tokenPattern          = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
)

// The answers of the confirmation page's routes (status), one per controller
// result, and retry for an answer not given in time.
const (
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

// Hold defaults.
const (
	DefaultHoldTimeout  = 5 * time.Second
	DefaultHoldInterval = 200 * time.Millisecond
	// DefaultExpiredFloor is the least time an expired answer takes.
	DefaultExpiredFloor = time.Second
	DefaultMaxHolds     = 64
)

// linkRequest is a check's or a submit's body: the link's submission and
// token, and the username.
type linkRequest struct {
	Submission string `json:"submission"`
	Token      string `json:"token"`
	Username   string `json:"username"`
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

// fileConfirmation files a check (final false) or a submit and answers it.
// A username that breaks the static rules is a 400 naming the field and the
// rule, and nothing is filed: the rules are public, and cost no check.
func (s *Server) fileConfirmation(w http.ResponseWriter, r *http.Request, body []byte, final bool) {
	start := time.Now()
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
	if len(bad) > 0 {
		s.invalid(w, bad)
		return
	}
	if rule := s.cfg.Rules.Rule(in.Username); rule != "" {
		b, _ := json.Marshal(map[string]any{"error": "invalid request", "fields": []string{"username"}, "rule": rule})
		s.reply(w, http.StatusBadRequest, append(b, '\n'))
		return
	}
	hash := tokenHash(in.Token)
	// Checks and final submits share the link's bucket: a final submit
	// answered unavailable is an answer about a name too.
	if !s.token.allow(hash) {
		w.Header().Set("Retry-After", "60")
		s.metrics.limited.WithLabelValues(rt, "token").Inc()
		s.reply(w, http.StatusTooManyRequests, bodyRateLimited)
		return
	}
	// A hold slot before anything is filed: a pod holds at most MaxHolds.
	select {
	case s.holds <- struct{}{}:
		defer func() { <-s.holds }()
	default:
		s.metrics.unavailable.WithLabelValues(rt, "holds").Inc()
		s.logWarn("Intake: every hold slot is taken; checks and submits are refused with 503", "route", rt)
		s.reply(w, http.StatusServiceUnavailable, bodyUnavailable)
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
	case quotaRefusal(err) == reasonCap:
		s.metrics.unavailable.WithLabelValues(rt, reasonCap).Inc()
		s.logWarn("Intake: the confirmation cap is reached; checks and submits are refused with 503", "route", rt)
		s.reply(w, http.StatusServiceUnavailable, bodyUnavailable)
		return
	case quotaRefusal(err) == reasonQuotaPending:
		s.metrics.unavailable.WithLabelValues(rt, reasonQuotaPending).Inc()
		s.logWarn(quotaPendingWarning, "route", rt)
		s.reply(w, http.StatusServiceUnavailable, bodyUnavailable)
		return
	default:
		s.metrics.unavailable.WithLabelValues(rt, "apiserver").Inc()
		s.logWarn("Intake: cannot file the confirmation", "route", rt, "status", statusCode(err))
		s.reply(w, http.StatusServiceUnavailable, bodyUnavailable)
		return
	}

	status, username, settled := s.hold(r.Context(), ticket, hash)
	if !settled {
		// The holder is gone (deadline or client) before reading an answer:
		// delete the ticket this request created, so abandoned holds cannot
		// pile up against the confirmations cap. Pinned to its UID: it can
		// only ever delete this ticket.
		s.dropTicket(ticket, c.UID)
	}
	if status == StatusExpired {
		// Every expired answer takes at least ExpiredFloor from the request's
		// start, so its timing does not tell an unknown link from a wrong token.
		s.padTo(r.Context(), start, s.cfg.ExpiredFloor)
	}
	out := map[string]string{"status": status}
	if status == StatusFiled {
		out["username"] = username
	}
	b, _ := json.Marshal(out)
	s.reply(w, http.StatusOK, append(b, '\n'))
}

// hold re-reads the ticket by name until it is answered or HoldTimeout (or
// the client) ends the wait. An answered ticket is settled: its answer read
// for this token, then the ticket deleted. Unanswered, the answer is retry.
// settled reports that the ticket was read to an answer (and so deleted, or
// already gone); false means the wait ended first and the ticket is the
// caller's to delete.
func (s *Server) hold(ctx context.Context, ticket, hash string) (status, username string, settled bool) {
	ctx, cancel := context.WithTimeout(ctx, s.cfg.HoldTimeout)
	defer cancel()
	tick := time.NewTicker(s.cfg.HoldInterval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			s.metrics.holdTimeouts.Inc()
			return StatusRetry, "", false
		case <-tick.C:
		}
		st, user, done := s.settle(ctx, ticket, hash)
		if done {
			return st, user, true
		}
	}
}

// dropTicket deletes a ticket this request created and did not settle. It
// runs on its own context: the request's may already be done.
func (s *Server) dropTicket(ticket string, uid types.UID) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c := &accessrequestv1alpha1.AccessRequestConfirmation{ObjectMeta: metav1.ObjectMeta{Name: ticket, Namespace: s.cfg.Namespace}}
	if err := s.kube.Delete(ctx, c, client.Preconditions{UID: &uid}); err != nil && !kerrors.IsNotFound(err) {
		s.log("Intake: an abandoned ticket was not deleted; the controller's TTL will", "status", statusCode(err))
	}
}

// padTo waits until floor has passed since start (or the client is gone).
func (s *Server) padTo(ctx context.Context, start time.Time, floor time.Duration) {
	if d := floor - time.Since(start); d > 0 {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-t.C:
		case <-ctx.Done():
		}
	}
}

// settle reads the ticket for the holder of the token whose hash is given.
// done is false while it is unanswered (or unreadable). A ticket is deleted
// only after a read whose hash matches its own, in constant time: a wrong
// token deletes nothing, and reads as expired.
func (s *Server) settle(ctx context.Context, ticket, hash string) (status, username string, done bool) {
	rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	c := &accessrequestv1alpha1.AccessRequestConfirmation{}
	if err := s.kube.Get(rctx, client.ObjectKey{Namespace: s.cfg.Namespace, Name: ticket}, c); err != nil {
		if kerrors.IsNotFound(err) {
			return StatusExpired, "", true
		}
		return "", "", false
	}
	if subtle.ConstantTimeCompare([]byte(hash), []byte(c.Spec.TokenHash)) != 1 {
		return StatusExpired, "", true
	}
	st, ok := statusOf[c.Status.Result]
	if !ok {
		return "", "", false
	}
	uid := c.UID
	if err := s.kube.Delete(rctx, c, client.Preconditions{UID: &uid}); err != nil && !kerrors.IsNotFound(err) {
		s.log("Intake: an answered ticket was not deleted; the controller's TTL will", "status", statusCode(err))
	}
	return st, c.Spec.Username, true
}

// newTicket is a random ticket name: 128 bits, unguessable.
func newTicket() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return TicketPrefix + hex.EncodeToString(b), nil
}
