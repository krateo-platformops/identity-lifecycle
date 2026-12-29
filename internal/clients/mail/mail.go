// Package mail sends the access-request confirmation email: the controller's
// own sender (Keycloak can mail only its users, and an unconfirmed requester
// is not one).
//
// The sender is provider-neutral: no host, token endpoint or scope is built
// in. Three modes:
//   - xoauth2 (the default): SMTP AUTH XOAUTH2 with the access token of any
//     OAuth2 client-credentials endpoint (TokenURL, client id, the client
//     secret read from a mounted file on every send, Scope), over TLS, as
//     AUTH XOAUTH2 base64("user=<user>\x01auth=Bearer <token>\x01\x01").
//   - basic: SMTP AUTH with a user and a password (the file), PLAIN or LOGIN
//     as the server offers, over TLS only: credentials are never sent on a
//     connection that is not encrypted.
//   - plain: no TLS, no AUTH: a test SMTP sink only.
//
// TLS (xoauth2 and basic) is STARTTLS (the default) or implicit TLS.
//
// Nothing the client handles (the token, the link, the address) is logged by
// it, and its errors carry an SMTP code or a closed literal only.
package mail

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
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

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/httpx"
	"github.com/krateo-platformops/plumbing/kubeutil/errortext"
)

// Modes.
const (
	ModeXOAUTH2 = "xoauth2"
	ModeBasic   = "basic"
	ModePlain   = "plain"
)

// TLS modes of the connection (xoauth2 and basic; plain has none).
const (
	TLSStartTLS = "starttls"
	TLSImplicit = "implicit"
)

// Config configures the sender.
type Config struct {
	Mode string // ModeXOAUTH2 (default), ModeBasic or ModePlain
	Host string // required: the SMTP server
	Port int    // 587
	// TLS is TLSStartTLS (default) or TLSImplicit; ignored by ModePlain.
	TLS string
	// Mailbox is the sending mailbox (the From address).
	Mailbox string
	// Username is the SMTP user (xoauth2 and basic); the mailbox when empty.
	Username string
	FromName string

	// ClientID is the OAuth2 client (xoauth2).
	ClientID string
	// SecretFile holds the secret, read on every send: the OAuth2 client
	// secret (xoauth2) or the SMTP password (basic).
	SecretFile string
	// TokenURL and Scope are the OAuth2 client-credentials endpoint and scope
	// (xoauth2): both required, nothing is derived.
	TokenURL string
	Scope    string
	// CAFile is a PEM bundle of private CAs, trusted IN ADDITION to the system roots for the SMTP
	// connection and for the token endpoint, and re-read on every send (a rotated bundle is
	// followed with no restart). Verification is never skipped: with no bundle the system roots
	// alone are used.
	CAFile string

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
	cfg Config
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
	if cfg.TLS == "" {
		cfg.TLS = TLSStartTLS
	}
	if cfg.Username == "" {
		cfg.Username = cfg.Mailbox
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 30 * time.Second
	}
	return &Client{cfg: cfg}
}

// Missing names the settings the mode requires that are empty (the
// IDENTITY_LIFECYCLE_AR_ names without their prefix, as the controller's env
// check reports them); empty for a complete configuration.
func (c Config) Missing() []string {
	var m []string
	for _, r := range []struct{ key, val string }{{"SMTP_HOST", c.Host}, {"SMTP_MAILBOX", c.Mailbox}} {
		if r.val == "" {
			m = append(m, r.key)
		}
	}
	switch c.Mode {
	case "", ModeXOAUTH2:
		for _, r := range []struct{ key, val string }{{"SMTP_CLIENT_ID", c.ClientID}, {"SMTP_SECRET_FILE", c.SecretFile},
			{"SMTP_TOKEN_URL", c.TokenURL}, {"SMTP_TOKEN_SCOPE", c.Scope}} {
			if r.val == "" {
				m = append(m, r.key)
			}
		}
	case ModeBasic:
		if c.SecretFile == "" {
			m = append(m, "SMTP_SECRET_FILE")
		}
	}
	return m
}

// Invalid is "" for a known mode and TLS mode, else what is wrong.
func (c Config) Invalid() string {
	switch c.Mode {
	case "", ModeXOAUTH2, ModeBasic, ModePlain:
	default:
		return fmt.Sprintf("SMTP_MODE must be %s, %s or %s", ModeXOAUTH2, ModeBasic, ModePlain)
	}
	switch c.TLS {
	case "", TLSStartTLS, TLSImplicit:
	default:
		return fmt.Sprintf("SMTP_TLS must be %s or %s", TLSStartTLS, TLSImplicit)
	}
	// implicit TLS is never a default: asking for it with a mode that has no TLS would silently send in clear.
	if c.Mode == ModePlain && c.TLS == TLSImplicit {
		return "SMTP_TLS is implicit but SMTP_MODE is plain, which has no TLS: use xoauth2 or basic, or drop SMTP_TLS"
	}
	// A CA bundle only means something for a mode that has TLS: with plain it would be ignored, and the
	// operator who set it believes the connection is verified when it is not.
	if c.Mode == ModePlain && c.CAFile != "" {
		return "SMTP_CA_FILE is set but SMTP_MODE is plain, which has no TLS: use xoauth2 or basic, or drop SMTP_CA_FILE"
	}
	// The client secret is posted to the token endpoint: only over https.
	if c.TokenURL != "" && !strings.HasPrefix(c.TokenURL, "https://") {
		return "SMTP_TOKEN_URL must be an https:// URL (the client secret is posted to it)"
	}
	return ""
}

// Address implements Sender.
func (c *Client) Address() string { return net.JoinHostPort(c.cfg.Host, strconv.Itoa(c.cfg.Port)) }

// An Error is a failed send: the stage and, when the server answered, its code.
type Error struct {
	Stage string // token, connect, starttls, auth, mail, rcpt, data, quit
	Code  int
	Hint  string // what may be behind it, for the operator; never a value
}

// HintSecretSpace is the hint on a refused sign-in when the secret begins or ends with white space: allowed (a password
// may), but more often a slip of the copy.
const HintSecretSpace = "the secret begins or ends with white space, which is sent as part of it"

func (e *Error) Error() string {
	msg := fmt.Sprintf("mail: %s failed", e.Stage)
	if e.Code != 0 {
		msg += fmt.Sprintf(" (SMTP %d)", e.Code)
	}
	if e.Hint != "" {
		msg += ": " + e.Hint
	}
	return msg
}

// Send implements Sender.
func (c *Client) Send(ctx context.Context, to, subject string, body Body) (Write, error) {
	w, err := c.send(ctx, to, subject, body)
	var me *Error
	if errors.As(err, &me) && (me.Stage == "token" || me.Stage == "auth") && c.cfg.Mode != ModePlain {
		if s, serr := c.secret(); serr == nil && strings.TrimSpace(s) != s {
			me.Hint = HintSecretSpace
		}
	}
	return w, err
}

func (c *Client) send(ctx context.Context, to, subject string, body Body) (Write, error) {
	var auth smtp.Auth
	switch c.cfg.Mode {
	case ModeXOAUTH2:
		tok, err := c.token(ctx)
		if err != nil {
			return Write{}, err
		}
		auth = xoauth2{user: c.cfg.Username, token: tok}
	case ModeBasic:
		pw, err := c.secret()
		if err != nil {
			return Write{}, &Error{Stage: "auth"}
		}
		auth = &basicAuth{user: c.cfg.Username, password: pw}
	}
	ctx, cancel := context.WithTimeout(ctx, c.cfg.Timeout)
	defer cancel()
	secure := c.cfg.Mode != ModePlain
	var tc *tls.Config
	if secure {
		roots, err := c.roots()
		if err != nil {
			return Write{}, &Error{Stage: "starttls"}
		}
		tc = &tls.Config{ServerName: c.cfg.Host, RootCAs: roots, MinVersion: tls.VersionTLS12}
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", c.Address())
	if err != nil {
		return Write{}, &Error{Stage: "connect"}
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if secure && c.cfg.TLS == TLSImplicit {
		tconn := tls.Client(conn, tc)
		if err := tconn.HandshakeContext(ctx); err != nil {
			conn.Close()
			return Write{}, &Error{Stage: "starttls"}
		}
		conn = tconn
	}
	sc, err := smtp.NewClient(conn, c.cfg.Host)
	if err != nil {
		conn.Close()
		return Write{}, &Error{Stage: "connect", Code: code(err)}
	}
	defer sc.Close()
	if secure {
		if c.cfg.TLS != TLSImplicit {
			if err := sc.StartTLS(tc); err != nil {
				return Write{}, &Error{Stage: "starttls", Code: code(err)}
			}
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

// roots is the system roots plus the CA bundle file (read now: a rotated bundle is followed). A bundle that is
// unreadable or holds no certificate is an error, never a silent fallback to the system roots alone.
func (c *Client) roots() (*x509.CertPool, error) {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if c.cfg.CAFile == "" {
		return pool, nil
	}
	pem, err := os.ReadFile(c.cfg.CAFile)
	if err != nil || !pool.AppendCertsFromPEM(bytes.TrimSpace(pem)) {
		return nil, errortext.New("mail: CA bundle unusable")
	}
	return pool, nil
}

// secret is the secret file's content (read on every send, never logged).
func (c *Client) secret() (string, error) {
	raw, err := os.ReadFile(c.cfg.SecretFile)
	// Only the line ending a file editor or `echo` leaves is removed: a password may begin or end with a space.
	val := string(bytes.TrimRight(raw, "\r\n"))
	if err != nil || len(bytes.TrimSpace(raw)) == 0 {
		return "", errortext.New("mail: no secret")
	}
	return val, nil
}

// tokenTransport is the default transport (so HTTPS_PROXY and NO_PROXY are honoured, as in every other client of the
// controller) with only the trust changed: the system roots plus the configured bundle, TLS 1.2 or later.
func tokenTransport(roots *x509.CertPool) *http.Transport {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	return tr
}

// token is the client_credentials access token for SMTP.
func (c *Client) token(ctx context.Context) (string, error) {
	secret, err := c.secret()
	if err != nil || c.cfg.TokenURL == "" || c.cfg.Scope == "" || !strings.HasPrefix(c.cfg.TokenURL, "https://") {
		return "", &Error{Stage: "token"}
	}
	form := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {c.cfg.ClientID},
		"client_secret": {secret},
		"scope":         {c.cfg.Scope},
	}
	roots, err := c.roots()
	if err != nil {
		return "", &Error{Stage: "token"}
	}
	hc := &http.Client{
		Timeout:   c.cfg.Timeout,
		Transport: tokenTransport(roots),
		// A token endpoint never redirects: Go would re-send the POST body, the client secret, to the new address (possibly
		// over http) on a 307 or 308. A 3xx is a token-stage error carrying its code.
		CheckRedirect: httpx.NoRedirect,
	}
	defer hc.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", &Error{Stage: "token"}
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := hc.Do(req)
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
		return "", nil, errortext.New("mail: XOAUTH2 needs TLS")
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

// basicAuth is SMTP AUTH with a user and a password: PLAIN, or LOGIN when the
// server offers no PLAIN (chosen from the AUTH extension). It refuses to start
// on a connection that is not encrypted, whatever the host: the password never
// goes out in clear.
type basicAuth struct {
	user, password string
	login          bool
	step           int
}

func (a *basicAuth) Start(info *smtp.ServerInfo) (string, []byte, error) {
	if !info.TLS {
		return "", nil, errortext.New("mail: basic auth needs TLS")
	}
	offered := map[string]bool{}
	for _, m := range info.Auth {
		offered[strings.ToUpper(m)] = true
	}
	switch {
	case offered["PLAIN"]:
		return "PLAIN", []byte("\x00" + a.user + "\x00" + a.password), nil
	case offered["LOGIN"]:
		a.login = true
		return "LOGIN", nil, nil
	}
	return "", nil, errortext.New("mail: the server offers neither AUTH PLAIN nor LOGIN")
}

func (a *basicAuth) Next(_ []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	if !a.login {
		return nil, errortext.New("mail: unexpected server challenge")
	}
	switch a.step {
	case 0:
		a.step++
		return []byte(a.user), nil
	case 1:
		a.step++
		return []byte(a.password), nil
	}
	return nil, errortext.New("mail: unexpected server challenge")
}

// code is the SMTP reply code an error carries (0 when none).
func code(err error) int {
	var te *textproto.Error
	if errors.As(err, &te) {
		return te.Code
	}
	return 0
}
