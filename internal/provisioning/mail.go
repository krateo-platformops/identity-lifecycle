package provisioning

import (
	"context"
	"strconv"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
)

// SendMail asks the identity provider to mail the user the link that completes the
// actions of mail, which the caller chooses. No error means accepted, not delivered.
// Keycloak records no event for a mail an administrator triggers: its answer is the
// only failure signal.
func (s *Steps) SendMail(ctx context.Context, r Request, userID string, mail idp.ActionsEmail) (idp.Write, error) {
	w, err := s.Gateway.ExecuteActionsEmail(ctx, userID, mail)
	Emit(ctx, s.Audit, r, Record{Action: ActionActionsEmail, Verb: "put", Address: s.Address,
		Success: BodyEmailQueued, Failure: BodyEmailFailed, Write: w, Err: err})
	return w, err
}

// Why a mail was not accepted, beside http_<status>.
const (
	// MailNoAnswer: the request was sent and nothing came back (a transport error or a
	// timeout).
	MailNoAnswer = "no_answer"
	// MailNotSent: it failed before the wire (no token, say).
	MailNotSent = "not_sent"
)

// MailFailureReason classifies a mail the identity provider did not accept.
func MailFailureReason(w idp.Write) string {
	switch {
	case !w.Sent():
		return MailNotSent
	case w.Status == 0:
		return MailNoAnswer
	}
	return "http_" + strconv.Itoa(w.Status)
}
