package accessrequest

import (
	"bytes"
	_ "embed"
	"fmt"
	"html/template"
	"time"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/mail"
)

// logoPNG is the white Krateo wordmark, a PNG (many mail clients block SVG)
// rendered at 2x its 24px display height. hack/gen-email-logo.sh regenerates
// it from a pinned source.
//
//go:embed emailassets/logo.png
var logoPNG []byte

// logoCID is the Content-ID the HTML names the logo by. The logo travels in
// the message (multipart/related), so the email loads nothing remote: no
// image fetch, no tracking.
const logoCID = "krateo-logo"

// confirmationText is the plain-text body: the source of truth for the copy.
func confirmationText(ttl, link string) string {
	return fmt.Sprintf("Hello,\n\nwe received a request for a Krateo account for this address.\n"+
		"To confirm it and choose your username, open this link within %s:\n\n%s\n\n"+
		"After you confirm, an administrator reviews your request; if it's approved, you'll get an email to set "+
		"your password and sign in.\n\nIf you did not ask for an account, ignore this email: nothing is created, "+
		"and the request expires.\n", ttl, link)
}

// The HTML mirrors the text: light only, literal inline styles and tables
// (mail clients drop <style> blocks and most modern layout), a solid
// background-color under the gradient for clients that ignore gradients.
// ttl and link are the only variable content, escaped by html/template; the
// link is in the button's href and shown as text.
var confirmationHTML = template.Must(template.New("confirmation").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light only">
<meta name="supported-color-schemes" content="light">
<title>Confirm your account request</title>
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
<h1 style="margin:0 0 16px;font-family:Syne,'Helvetica Neue',Arial,sans-serif;font-size:22px;line-height:26px;font-weight:700;letter-spacing:-0.01em;color:#141414">Confirm your account request</h1>
<p style="margin:0 0 12px;font-size:15px;line-height:24px;color:#141414">Hello,</p>
<p style="margin:0 0 24px;font-size:15px;line-height:24px;color:#141414">We received a request for a Krateo account for this address. To confirm it and choose your username, use this button within {{.TTL}}.</p>
<table role="presentation" cellpadding="0" cellspacing="0" border="0">
<tr><td bgcolor="#9E00FF" style="border-radius:4px;background-color:#9E00FF"><a href="{{.Link}}" style="display:inline-block;padding:6px 20px;border-radius:4px;background-color:#9E00FF;color:#FFFFFF;text-decoration:none;font-family:Inter,Roboto,'Helvetica Neue',Arial,sans-serif;font-size:14px;line-height:20px;font-weight:600">Confirm and choose a username</a></td></tr>
</table>
<p style="margin:16px 0 0;font-size:13px;line-height:20px;color:#5E5873">If the button does not work, open this link:</p>
<p style="margin:0 0 16px;font-size:13px;line-height:20px;color:#5E5873;word-break:break-all"><a href="{{.Link}}" style="color:#8700DB">{{.Link}}</a></p>
<p style="margin:0 0 24px;font-size:13px;line-height:20px;color:#5E5873">After you confirm, an administrator reviews your request; if it's approved, you'll get an email to set your password and sign in.</p>
<div style="height:1px;line-height:1px;font-size:1px;background-color:#E5E2F0;margin:0 0 16px">&nbsp;</div>
<p style="margin:0;font-size:13px;line-height:20px;color:#5E5873">If you did not ask for an account, ignore this email: nothing is created, and the request expires.</p>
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

// confirmationBody is the confirmation email: the text and the branded HTML.
func confirmationBody(ttl time.Duration, link string) (mail.Body, error) {
	var h bytes.Buffer
	if err := confirmationHTML.Execute(&h, struct{ TTL, Link string }{ttlText(ttl), link}); err != nil {
		return mail.Body{}, fmt.Errorf("cannot render the confirmation email: %w", err)
	}
	return mail.Body{
		Text:   confirmationText(ttlText(ttl), link),
		HTML:   h.String(),
		Inline: []mail.Inline{{ID: logoCID, ContentType: "image/png", Data: logoPNG}},
	}, nil
}
