package accessrequest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/krateo-platformops/audit"
	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/mail"
)

const (
	reasonRejectionEmailSent   plumbingevent.Reason = "RejectionEmailSent"
	reasonRejectionEmailFailed plumbingevent.Reason = "RejectionEmailFailed"
	actionRejectionEmail       plumbingevent.Action = "SendRejectionEmail"

	auditActionRejectionEmail = "email.rejection"
)

func init() {
	bodies[auditActionRejectionEmail] = [2]string{"rejection email sent", "rejection email failed"}
}

// rejectionBody is the email to the requester: fixed copy, and, only when
// includeReason, the decider's reason. The reason is the one variable
// content: it goes through html/template (escaped) in the HTML part and
// verbatim in the text/plain part; it is never markup.
func rejectionBody(reason string, includeReason bool) (string, mail.Body, error) {
	n := repeatNotice{
		Title: "Your access request was not approved",
		Lead:  "We reviewed your access request for Krateo and it was not approved.",
		Foot:  "If you did not make this request, you can ignore this email: nothing was created.",
	}
	reason = strings.TrimSpace(reason)
	if includeReason && reason != "" {
		n.Reason = reason
	}
	var h bytes.Buffer
	if err := repeatHTML.Execute(&h, n); err != nil {
		return "", mail.Body{}, fmt.Errorf("cannot render the rejection email: %w", err)
	}
	var t strings.Builder
	t.WriteString("Hello,\n\n" + n.Lead + "\n\n")
	if n.Reason != "" {
		t.WriteString("Reason given by the reviewer:\n" + n.Reason + "\n\n")
	}
	t.WriteString(n.Foot + "\n")
	return "Your Krateo access request was not approved", mail.Body{
		Text:   t.String(),
		HTML:   h.String(),
		Inline: []mail.Inline{{ID: logoCID, ContentType: "image/png", Data: logoPNG}},
	}, nil
}

// sendRejection emails the requester once. The send is claimed first
// (status.rejectionNotifiedAt, persisted): a crash after the claim can lose
// the email, never repeat it; a failed send releases the claim, so the
// retry with backoff sends.
func (e *external) sendRejection(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest) error {
	ctx, end := e.span(ctx, "accessrequest.rejection_email")
	defer end()

	at := metav1.Time{Time: e.now()}
	if err := e.persist(ctx, cr, func(st *accessrequestv1alpha1.AccessRequestStatus) { st.RejectionNotifiedAt = &at }); err != nil {
		return fmt.Errorf("cannot record the rejection email: %w", err)
	}
	subject, body, err := rejectionBody(cr.Spec.RejectReason, e.opts.Rejection.IncludeReason)
	var w mail.Write
	if err == nil {
		w, err = e.mailer.Send(ctx, cr.Spec.Email, subject, body)
	}
	e.emitRejectionMail(ctx, cr, w, err)
	if err != nil {
		_ = e.persist(ctx, cr, func(st *accessrequestv1alpha1.AccessRequestStatus) { st.RejectionNotifiedAt = nil })
		stage := "send"
		var me *mail.Error
		if errors.As(err, &me) {
			stage = me.Stage
		}
		e.rec.Event(cr, plumbingevent.Warning(reasonRejectionEmailFailed, actionRejectionEmail,
			fmt.Errorf("the rejection email failed at %s; retried with backoff", stage)))
		return fmt.Errorf("cannot send the rejection email: %w", err)
	}
	e.rec.Event(cr, plumbingevent.Normal(reasonRejectionEmailSent, actionRejectionEmail, "the rejection email was accepted for sending"))
	return nil
}

func (e *external) emitRejectionMail(ctx context.Context, cr *accessrequestv1alpha1.AccessRequest, w mail.Write, err error) {
	outcome := audit.OutcomeSuccess
	if err != nil || !w.Sent {
		outcome = audit.OutcomeFailure
	}
	gvk := accessrequestv1alpha1.AccessRequestGroupVersionKind
	e.audit.Emit(ctx, audit.Event{
		Message:       body(auditActionRejectionEmail, outcome),
		AffectedUser:  cr.Spec.Username,
		ServerAddress: e.mailer.Address(),
		Cause: audit.CauseRef{
			Group: gvk.Group, Version: gvk.Version, Resource: accessrequestv1alpha1.AccessRequestResource,
			Namespace: cr.Namespace, Name: cr.Name, UID: string(cr.UID), Generation: cr.Generation,
		},
		Action:  auditActionRejectionEmail,
		Verb:    "create",
		Outcome: outcome,
	})
}
