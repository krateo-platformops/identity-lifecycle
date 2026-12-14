package accessrequest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"html/template"
	"net/url"
	"strings"
	"time"

	kerrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/mail"
	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"
)

// Repeat submissions: a submission for an address that already has an
// AccessRequest. The submission is always deleted and never files a second
// request. Unless the notice is off, the address's owner gets one short email
// saying where they stand, so that a person who already has access, and
// forgot, learns it. The requester's own answer is unchanged: the intake
// answers every submission alike, and the email goes to the address, never to
// whoever typed it, so nothing here tells a requester whether an address is
// known.
//
// What the email says follows the request's phase:
//   - the user exists or is being created (Approved, UserCreated, EmailQueued,
//     Onboarded): "you already have an account", with the sign-in link and the
//     realm's forgot-password link;
//   - no decision yet (Pending, AwaitingPriorTrialChoice, Conflict): "your
//     request is already being reviewed", with the portal home only;
//   - Rejected: nothing. A rejection is an administrator's decision and no
//     rejection email exists in this controller; repeating it to whoever
//     re-files would be a new behaviour, so the submission is dropped as before.
//
// The rate limit is the annotation AnnotationRepeatNotice on the AccessRequest
// (RFC 3339 time of the last notice): at most one email per address per
// window, and it survives a restart. The annotation is claimed before the
// send, so a crash or a failed status write can lose a notice but never repeat
// one.

// DefaultRepeatNoticeWindow is the minimum time between two notices to one address.
const DefaultRepeatNoticeWindow = 24 * time.Hour

// Event reasons and audit action of the notice.
const (
	reasonRepeatNoticeSent   plumbingevent.Reason = "RepeatRequestEmailSent"
	reasonRepeatNoticeFailed plumbingevent.Reason = "RepeatRequestEmailFailed"
	actionRepeatNotice       plumbingevent.Action = "NotifyRepeat"

	auditActionRepeatEmail = "email.repeat-request"
)

type repeatKind int

const (
	repeatNone repeatKind = iota
	repeatAccount
	repeatReview
)

func repeatKindOf(ar *accessrequestv1alpha1.AccessRequest) repeatKind {
	if ar.Spec.Decision == accessrequestv1alpha1.DecisionRejected {
		return repeatNone
	}
	switch ar.Status.Phase {
	case accessrequestv1alpha1.PhaseRejected:
		return repeatNone
	case accessrequestv1alpha1.PhaseApproved, accessrequestv1alpha1.PhaseUserCreated,
		accessrequestv1alpha1.PhaseEmailQueued, accessrequestv1alpha1.PhaseOnboarded:
		return repeatAccount
	default:
		return repeatReview
	}
}

// portalURLOf is the origin of the confirmation page: the portal's home.
func portalURLOf(linkBaseURL string) string {
	u, err := url.Parse(linkBaseURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host + "/"
}

// ResetPasswordURL is the realm's forgot-password entry point on its login
// page, from the realm issuer (the public URL, as in ID tokens) and a client
// of the realm.
func ResetPasswordURL(issuer, clientID string) string {
	if issuer == "" || clientID == "" {
		return ""
	}
	return strings.TrimRight(issuer, "/") + "/login-actions/reset-credentials?client_id=" + url.QueryEscape(clientID)
}

// repeatRequest handles a submission whose address already has a request.
func (r *SubmissionReconciler) repeatRequest(ctx context.Context, log logging.Logger,
	sub *accessrequestv1alpha1.AccessRequestSubmission, ar *accessrequestv1alpha1.AccessRequest) (reconcile.Result, error) {
	kind := repeatKindOf(ar)
	switch {
	case r.opts.DisableRepeatNotice:
		log.Info("A request exists for the address; submission deleted without an email (repeat notice off)")
	case kind == repeatNone:
		log.Info("A request exists for the address; submission deleted without an email")
	default:
		sent, err := r.noticeOnce(ctx, sub, ar, kind)
		if err != nil {
			return reconcile.Result{}, err
		}
		if sent {
			log.Info("A request exists for the address; submission deleted after one notice email")
		} else {
			log.Info("A request exists for the address; submission deleted without an email (notice already sent in the window)")
		}
	}
	return reconcile.Result{}, r.discard(ctx, sub)
}

// noticeOnce claims the window on the request, then sends. It reports whether
// an email was sent.
func (r *SubmissionReconciler) noticeOnce(ctx context.Context, sub *accessrequestv1alpha1.AccessRequestSubmission,
	ar *accessrequestv1alpha1.AccessRequest, kind repeatKind) (bool, error) {
	now := r.now()
	claimed := false
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		if limited(ar, now, r.opts.RepeatNoticeWindow) {
			return nil
		}
		if ar.Annotations == nil {
			ar.Annotations = map[string]string{}
		}
		ar.Annotations[accessrequestv1alpha1.AnnotationRepeatNotice] = now.UTC().Format(time.RFC3339)
		err := r.kube.Update(ctx, ar)
		if kerrors.IsConflict(err) {
			fresh := &accessrequestv1alpha1.AccessRequest{}
			if gerr := r.reader.Get(ctx, client.ObjectKeyFromObject(ar), fresh); gerr != nil {
				return gerr
			}
			*ar = *fresh
			return err
		}
		claimed = err == nil
		return err
	})
	if err != nil {
		return false, fmt.Errorf("cannot record the repeat notice: %w", err)
	}
	if !claimed {
		return false, nil
	}

	subject, body, err := r.repeatBody(kind)
	if err == nil {
		var w mail.Write
		w, err = r.mail.Send(ctx, sub.Spec.Email, subject, body)
		r.emitEmailAction(ctx, sub, w, err, auditActionRepeatEmail)
	}
	if err != nil {
		// Release the window so the retry (with backoff) can send.
		_ = retry.RetryOnConflict(retry.DefaultRetry, func() error {
			fresh := &accessrequestv1alpha1.AccessRequest{}
			if gerr := r.reader.Get(ctx, client.ObjectKeyFromObject(ar), fresh); gerr != nil {
				return gerr
			}
			delete(fresh.Annotations, accessrequestv1alpha1.AnnotationRepeatNotice)
			return r.kube.Update(ctx, fresh)
		})
		stage := "send"
		var me *mail.Error
		if errors.As(err, &me) {
			stage = me.Stage
		}
		r.rec.Event(sub, plumbingevent.Warning(reasonRepeatNoticeFailed, actionRepeatNotice,
			fmt.Errorf("the repeat-request email failed at %s; retried with backoff", stage)))
		return false, fmt.Errorf("cannot send the repeat-request email: %w", err)
	}
	r.rec.Event(sub, plumbingevent.Normal(reasonRepeatNoticeSent, actionRepeatNotice,
		"the repeat-request email was accepted for sending"))
	return true, nil
}

// limited reports whether a notice was recorded on the request inside the window.
func limited(ar *accessrequestv1alpha1.AccessRequest, now time.Time, window time.Duration) bool {
	v, ok := ar.Annotations[accessrequestv1alpha1.AnnotationRepeatNotice]
	if !ok {
		return false
	}
	at, err := time.Parse(time.RFC3339, v)
	if err != nil {
		// An unreadable stamp must not turn the limit off.
		return true
	}
	return now.Sub(at) < window
}

func (r *SubmissionReconciler) repeatBody(kind repeatKind) (string, mail.Body, error) {
	n := repeatNotice{Portal: r.opts.PortalURL}
	var subject string
	switch kind {
	case repeatAccount:
		subject = "You already have a Krateo account"
		n.Title = "You already have an account"
		n.Lead = "We received a new access request for this address, but an account already exists for it."
		n.Links = []repeatLink{{"Sign in", r.opts.PortalURL}}
		if r.opts.ResetPasswordURL != "" {
			n.Links = append(n.Links, repeatLink{"Forgot your password? Reset it", r.opts.ResetPasswordURL})
		}
		n.Foot = "If you did not make this request, you can ignore this email: nothing was changed."
	default:
		subject = "Your Krateo request is already being reviewed"
		n.Title = "Your request is already being reviewed"
		n.Lead = "We received a new access request for this address, but one is already being reviewed. There is nothing more to do: you will get an email when there is a decision."
		if r.opts.PortalURL != "" {
			n.Links = []repeatLink{{"Open the portal", r.opts.PortalURL}}
		}
		n.Foot = "If you did not make this request, you can ignore this email: nothing was changed."
	}
	var h bytes.Buffer
	if err := repeatHTML.Execute(&h, n); err != nil {
		return "", mail.Body{}, fmt.Errorf("cannot render the repeat-request email: %w", err)
	}
	var t strings.Builder
	t.WriteString("Hello,\n\n" + n.Lead + "\n\n")
	for _, l := range n.Links {
		t.WriteString(l.Label + ": " + l.URL + "\n")
	}
	if len(n.Links) > 0 {
		t.WriteString("\n")
	}
	t.WriteString(n.Foot + "\n")
	return subject, mail.Body{
		Text:   t.String(),
		HTML:   h.String(),
		Inline: []mail.Inline{{ID: logoCID, ContentType: "image/png", Data: logoPNG}},
	}, nil
}

type repeatLink struct{ Label, URL string }

// repeatNotice is the whole variable content of the email: configured URLs and
// fixed copy. Nothing the requester typed reaches it.
type repeatNotice struct {
	Title, Lead, Foot, Portal string
	Links                     []repeatLink
}

var repeatHTML = template.Must(template.New("repeat").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light only">
<meta name="supported-color-schemes" content="light">
<title>{{.Title}}</title>
</head>
<body style="margin:0;padding:0;background-color:#F7F6FB;color-scheme:light only">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" bgcolor="#F7F6FB" style="background-color:#F7F6FB">
<tr><td align="center" style="padding:40px 16px">
<table role="presentation" width="520" cellpadding="0" cellspacing="0" border="0" style="width:100%;max-width:520px;border-collapse:separate;border-spacing:0">
<tr><td style="background-color:#FFFFFF;border:1px solid #E5E2F0;border-radius:12px;overflow:hidden">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="border-collapse:collapse">
<tr><td bgcolor="#9E00FF" height="64" style="height:64px;padding:0 32px;background-color:#9E00FF;background-image:linear-gradient(90deg,#9E00FF,#2213CF)">
<img src="cid:` + logoCID + `" alt="Krateo PlatformOps" width="117" height="24" style="display:block;border:0;height:24px;width:117px;color:#FFFFFF;font-family:Arial,sans-serif;font-size:14px">
</td></tr>
<tr><td style="padding:28px 32px 32px;font-family:Inter,Roboto,'Helvetica Neue',Arial,sans-serif;color:#141414">
<h1 style="margin:0 0 16px;font-family:Syne,'Helvetica Neue',Arial,sans-serif;font-size:22px;line-height:26px;font-weight:700;letter-spacing:-0.01em;color:#141414">{{.Title}}</h1>
<p style="margin:0 0 12px;font-size:15px;line-height:24px;color:#141414">Hello,</p>
<p style="margin:0 0 24px;font-size:15px;line-height:24px;color:#141414">{{.Lead}}</p>
{{range .Links}}<p style="margin:0 0 12px;font-size:14px;line-height:20px"><a href="{{.URL}}" style="color:#8700DB;font-weight:600">{{.Label}}</a></p>
{{end}}<div style="height:1px;line-height:1px;font-size:1px;background-color:#E5E2F0;margin:12px 0 16px">&nbsp;</div>
<p style="margin:0;font-size:13px;line-height:20px;color:#5E5873">{{.Foot}}</p>
</td></tr>
</table>
</td></tr>
</table>
<p style="margin:16px 0 0;text-align:center;font-family:Inter,Roboto,'Helvetica Neue',Arial,sans-serif;font-size:12px;line-height:20px;color:#5E5873">Sent by Krateo PlatformOps</p>
</td></tr>
</table>
</body>
</html>
`))
