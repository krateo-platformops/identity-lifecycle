// Package mail sends the access-request confirmation email: the controller's
// own sender (Keycloak can mail only its users, and an unconfirmed requester
// is not one).
//
// Two modes:
//   - xoauth2 (the default): Microsoft 365 SMTP AUTH XOAUTH2. A
//     client_credentials token from the Entra app (tenant, client id, the
//     client secret read from a mounted file on every send), scope
//     https://outlook.office365.com/.default, then STARTTLS and
//     AUTH XOAUTH2 base64("user=<mailbox>\x01auth=Bearer <token>\x01\x01").
//   - plain: no TLS, no AUTH: a test SMTP sink only (Mailpit).
//
// Nothing the client handles (the token, the link, the address) is logged by
// it, and its errors carry an SMTP code or a closed literal only.
package mail

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/smtp"
	"net/textproto"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Modes.
const (
	ModeXOAUTH2 = "xoauth2"
	ModePlain   = "plain"
)

// DefaultScope is Exchange Online's SMTP scope for client_credentials.
const DefaultScope = "https://outlook.office365.com/.default"

// Config configures the sender.
type Config struct {
	Mode string // ModeXOAUTH2 (default) or ModePlain
	Host string // smtp.office365.com
	Port int    // 587
	// Mailbox is the sending mailbox (the XOAUTH2 user and the From address).
	Mailbox  string
	FromName string

	// XOAUTH2: the Entra app.
	TenantID         string
	ClientID         string
	ClientSecretFile string
	// TokenURL overrides https://login.microsoftonline.com/<tenant>/oauth2/v2.0/token (tests).
	TokenURL string
	Scope    string
	// TLSConfig overrides the STARTTLS config (tests).
	TLSConfig *tls.Config

	Timeout time.Duration
}

// A Write is what a send did, for its audit record: Sent once a message was
// handed to the server (DATA accepted), and the server's last reply code.
type Write struct {
	Sent bool
	Code int
}

// A Body is the content of a message. Text is always sent, as text/plain. With
// HTML, the message is multipart/alternative (text first, HTML last, the part
// clients prefer); the Inline images the HTML names by cid: are sent with it
// in a multipart/related, so they render with no remote fetch.
type Body struct {
	Text   string
	HTML   string
	Inline []Inline
}

// An Inline is an image the HTML refers to as src="cid:<ID>".
type Inline struct {
	ID          string // the Content-ID, without angle brackets
	ContentType string // image/png
	Data        []byte
}

// A Sender sends one message.
type Sender interface {
	Send(ctx context.Context, to, subject string, body Body) (Write, error)
	// Address is the SMTP endpoint, host:port (the record's server.address).
	Address() string
}

// A Client is the Sender over SMTP.
type Client struct {
	cfg  Config
	http *http.Client
}

var _ Sender = (*Client)(nil)

// New returns a Client.
func New(cfg Config) *Client {
	if cfg.Mode == "" {
		cfg.Mode = ModeXOAUTH2
	}
	if cfg.Port == 0 {
		cfg.Port = 587
	}
	if cfg.Scope == "" {
		cfg.Scope = DefaultScope
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 30 * time.Second
	}
	return &Client{cfg: cfg, http: &http.Client{Timeout: cfg.Timeout}}
}

// Address implements Sender.
func (c *Client) Address() string { return net.JoinHostPort(c.cfg.Host, strconv.Itoa(c.cfg.Port)) }

// An Error is a failed send: the stage and, when the server answered, its code.
type Error struct {
	Stage string // token, connect, starttls, auth, mail, rcpt, data, quit
	Code  int
}

func (e *Error) Error() string {
	if e.Code != 0 {
		return fmt.Sprintf("mail: %s failed (SMTP %d)", e.Stage, e.Code)
	}
	return fmt.Sprintf("mail: %s failed", e.Stage)
}

// Send implements Sender.
func (c *Client) Send(ctx context.Context, to, subject string, body Body) (Write, error) {
	var auth smtp.Auth
	if c.cfg.Mode == ModeXOAUTH2 {
		tok, err := c.token(ctx)
		if err != nil {
			return Write{}, err
		}
		auth = xoauth2{user: c.cfg.Mailbox, token: tok}
	}
	ctx, cancel := context.WithTimeout(ctx, c.cfg.Timeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", c.Address())
	if err != nil {
		return Write{}, &Error{Stage: "connect"}
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	sc, err := smtp.NewClient(conn, c.cfg.Host)
	if err != nil {
		conn.Close()
		return Write{}, &Error{Stage: "connect", Code: code(err)}
	}
	defer sc.Close()
	if c.cfg.Mode == ModeXOAUTH2 {
		tc := c.cfg.TLSConfig
		if tc == nil {
			tc = &tls.Config{ServerName: c.cfg.Host, MinVersion: tls.VersionTLS12}
		}
		if err := sc.StartTLS(tc); err != nil {
			return Write{}, &Error{Stage: "starttls", Code: code(err)}
		}
		if err := sc.Auth(auth); err != nil {
			return Write{}, &Error{Stage: "auth", Code: code(err)}
		}
	}
	if err := sc.Mail(c.cfg.Mailbox); err != nil {
		return Write{}, &Error{Stage: "mail", Code: code(err)}
	}
	if err := sc.Rcpt(to); err != nil {
		return Write{}, &Error{Stage: "rcpt", Code: code(err)}
	}
	wc, err := sc.Data()
	if err != nil {
		return Write{}, &Error{Stage: "data", Code: code(err)}
	}
	if _, err := wc.Write(c.message(to, subject, body)); err != nil {
		return Write{}, &Error{Stage: "data"}
	}
	if err := wc.Close(); err != nil {
		return Write{}, &Error{Stage: "data", Code: code(err)}
	}
	w := Write{Sent: true, Code: 250}
	_ = sc.Quit()
	return w, nil
}

// message is the RFC 5322 message: plain UTF-8 text, or with an HTML body
// multipart/alternative holding the text and the HTML (and its inline images
// in a multipart/related).
func (c *Client) message(to, subject string, body Body) []byte {
	var b bytes.Buffer
	from := c.cfg.Mailbox
	if c.cfg.FromName != "" {
		from = mime.QEncoding.Encode("utf-8", c.cfg.FromName) + " <" + c.cfg.Mailbox + ">"
	}
	id := make([]byte, 12)
	_, _ = rand.Read(id)
	domain := c.cfg.Mailbox[strings.LastIndex(c.cfg.Mailbox, "@")+1:]
	h := textproto.MIMEHeader{}
	h.Set("From", from)
	h.Set("To", to)
	h.Set("Subject", mime.QEncoding.Encode("utf-8", subject))
	h.Set("Date", time.Now().UTC().Format(time.RFC1123Z))
	h.Set("Message-ID", "<"+hex.EncodeToString(id)+"@"+domain+">")
	h.Set("MIME-Version", "1.0")
	altBoundary := "alt-" + hex.EncodeToString(id[:6])
	relBoundary := "rel-" + hex.EncodeToString(id[6:])
	if body.HTML == "" {
		h.Set("Content-Type", "text/plain; charset=utf-8")
		h.Set("Content-Transfer-Encoding", "8bit")
	} else {
		h.Set("Content-Type", "multipart/alternative; boundary=\""+altBoundary+"\"")
	}
	h.Set("Auto-Submitted", "auto-generated")
	for _, k := range []string{"From", "To", "Subject", "Date", "Message-ID", "MIME-Version", "Content-Type", "Content-Transfer-Encoding", "Auto-Submitted"} {
		if v := h.Get(k); v != "" {
			b.WriteString(k + ": " + v + "\r\n")
		}
	}
	b.WriteString("\r\n")
	if body.HTML == "" {
		b.WriteString(crlf(body.Text))
		b.WriteString("\r\n")
		return b.Bytes()
	}
	b.WriteString("This is a multi-part message in MIME format.\r\n")
	// The plain text part: as it always was.
	// Quoted-printable, not 8bit: it is valid whatever the server advertises
	// (this client does not negotiate BODY=8BITMIME); it decodes to the same text.
	b.WriteString("--" + altBoundary + "\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n")
	writeQP(&b, body.Text)
	b.WriteString("--" + altBoundary + "\r\n")
	htmlPart := func() {
		b.WriteString("Content-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n")
		writeQP(&b, body.HTML)
	}
	if len(body.Inline) == 0 {
		htmlPart()
	} else {
		b.WriteString("Content-Type: multipart/related; type=\"text/html\"; boundary=\"" + relBoundary + "\"\r\n\r\n")
		b.WriteString("--" + relBoundary + "\r\n")
		htmlPart()
		for _, in := range body.Inline {
			b.WriteString("--" + relBoundary + "\r\n")
			b.WriteString("Content-Type: " + in.ContentType + "\r\nContent-Transfer-Encoding: base64\r\n")
			b.WriteString("Content-ID: <" + in.ID + ">\r\nContent-Disposition: inline\r\n\r\n")
			enc := base64.StdEncoding.EncodeToString(in.Data)
			for len(enc) > 76 {
				b.WriteString(enc[:76] + "\r\n")
				enc = enc[76:]
			}
			b.WriteString(enc + "\r\n")
		}
		b.WriteString("--" + relBoundary + "--\r\n")
	}
	b.WriteString("--" + altBoundary + "--\r\n")
	return b.Bytes()
}

// writeQP writes s quoted-printable (76-column lines, CRLF), then a CRLF that
// belongs to the boundary line, not to the text.
func writeQP(b *bytes.Buffer, s string) {
	qp := quotedprintable.NewWriter(b)
	_, _ = qp.Write([]byte(crlf(s)))
	_ = qp.Close()
	b.WriteString("\r\n")
}

// crlf is s with CRLF line ends.
func crlf(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\n", "\r\n")
}

// token is the client_credentials access token for SMTP.
func (c *Client) token(ctx context.Context) (string, error) {
	secret, err := os.ReadFile(c.cfg.ClientSecretFile)
	if err != nil || len(bytes.TrimSpace(secret)) == 0 {
		return "", &Error{Stage: "token"}
	}
	uri := c.cfg.TokenURL
	if uri == "" {
		uri = "https://login.microsoftonline.com/" + url.PathEscape(c.cfg.TenantID) + "/oauth2/v2.0/token"
	}
	form := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {c.cfg.ClientID},
		"client_secret": {string(bytes.TrimSpace(secret))},
		"scope":         {c.cfg.Scope},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, uri, strings.NewReader(form.Encode()))
	if err != nil {
		return "", &Error{Stage: "token"}
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := c.http.Do(req)
	if err != nil {
		return "", &Error{Stage: "token"}
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(res.Body, 64<<10))
	if res.StatusCode != http.StatusOK {
		return "", &Error{Stage: "token", Code: res.StatusCode}
	}
	var out struct {
		AccessToken string `json:"access_token"`
	}
	if json.Unmarshal(raw, &out) != nil || out.AccessToken == "" {
		return "", &Error{Stage: "token"}
	}
	return out.AccessToken, nil
}

// xoauth2 is SMTP AUTH XOAUTH2 (net/smtp refuses to send credentials over an
// unencrypted connection to anything but localhost: STARTTLS comes first).
type xoauth2 struct{ user, token string }

func (a xoauth2) Start(info *smtp.ServerInfo) (string, []byte, error) {
	if !info.TLS {
		return "", nil, errors.New("mail: XOAUTH2 needs TLS")
	}
	return "XOAUTH2", []byte("user=" + a.user + "\x01auth=Bearer " + a.token + "\x01\x01"), nil
}

func (a xoauth2) Next(_ []byte, more bool) ([]byte, error) {
	if more {
		// The server's error challenge: answer empty to receive the final reply.
		return []byte{}, nil
	}
	return nil, nil
}

// code is the SMTP reply code an error carries (0 when none).
func code(err error) int {
	var te *textproto.Error
	if errors.As(err, &te) {
		return te.Code
	}
	return 0
}
