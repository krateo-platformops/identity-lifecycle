package mail

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"io"
	"math/big"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeSMTP is a minimal SMTP server: STARTTLS and AUTH XOAUTH2 when tls is
// set, plain otherwise. It records what it received.
type fakeSMTP struct {
	t    *testing.T
	ln   net.Listener
	tls  *tls.Config
	mu   sync.Mutex
	auth string
	from string
	rcpt string
	data string
	// rejectAuth answers 535 to AUTH.
	rejectAuth bool
}

func selfSigned(t *testing.T) *tls.Config {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"localhost"}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
}

func newFakeSMTP(t *testing.T, withTLS bool) *fakeSMTP {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeSMTP{t: t, ln: ln}
	if withTLS {
		f.tls = selfSigned(t)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
	return f
}

func (f *fakeSMTP) port() int { return f.ln.Addr().(*net.TCPAddr).Port }

func (f *fakeSMTP) serve(c net.Conn) {
	defer c.Close()
	r, w := bufio.NewReader(c), bufio.NewWriter(c)
	say := func(s string) { w.WriteString(s + "\r\n"); w.Flush() }
	say("220 fake ESMTP")
	tlsOn := false
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		up := strings.ToUpper(line)
		switch {
		case strings.HasPrefix(up, "EHLO"):
			if f.tls != nil && !tlsOn {
				say("250-fake\r\n250 STARTTLS")
			} else if f.tls != nil {
				say("250-fake\r\n250 AUTH XOAUTH2")
			} else {
				say("250 fake")
			}
		case up == "STARTTLS":
			say("220 go ahead")
			tc := tls.Server(c, f.tls)
			if err := tc.Handshake(); err != nil {
				return
			}
			c, tlsOn = tc, true
			r, w = bufio.NewReader(tc), bufio.NewWriter(tc)
		case strings.HasPrefix(up, "AUTH XOAUTH2 "):
			raw, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(line[len("AUTH XOAUTH2 "):]))
			f.mu.Lock()
			f.auth = string(raw)
			reject := f.rejectAuth
			f.mu.Unlock()
			if reject {
				say("535 5.7.3 Authentication unsuccessful")
				continue
			}
			say("235 2.7.0 Authentication successful")
		case strings.HasPrefix(up, "MAIL FROM:"):
			f.mu.Lock()
			f.from = line[len("MAIL FROM:"):]
			f.mu.Unlock()
			say("250 ok")
		case strings.HasPrefix(up, "RCPT TO:"):
			f.mu.Lock()
			f.rcpt = line[len("RCPT TO:"):]
			f.mu.Unlock()
			say("250 ok")
		case up == "DATA":
			say("354 go")
			var b strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				b.WriteString(strings.TrimPrefix(l, ".")) // dot-unstuffing: a leading dot was doubled
			}
			f.mu.Lock()
			f.data = b.String()
			f.mu.Unlock()
			say("250 queued")
		case up == "QUIT":
			say("221 bye")
			return
		default:
			say("502 unknown")
		}
	}
}

var fixtureSecret = strings.Join([]string{"entra", "client", "secret", "fixture"}, "-")

func secretFile(t *testing.T) string {
	p := filepath.Join(t.TempDir(), "clientSecret")
	if err := os.WriteFile(p, []byte(fixtureSecret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func tokenServer(t *testing.T, code int) (*httptest.Server, *[]string) {
	var forms []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		forms = append(forms, r.PostForm.Encode())
		if code != 200 {
			w.WriteHeader(code)
			return
		}
		_, _ = w.Write([]byte(`{"access_token":"ms-access-token-fixture","token_type":"Bearer","expires_in":3599}`))
	}))
	t.Cleanup(srv.Close)
	return srv, &forms
}

func TestSendXOAUTH2(t *testing.T) {
	smtpd := newFakeSMTP(t, true)
	tok, forms := tokenServer(t, 200)
	c := New(Config{Host: "localhost", Port: smtpd.port(), Mailbox: "noreply@example.com", FromName: "Krateo",
		TenantID: "tenant", ClientID: "app-id", ClientSecretFile: secretFile(t), TokenURL: tok.URL,
		TLSConfig: &tls.Config{InsecureSkipVerify: true}}) //nolint:gosec // the test's own self-signed server
	w, err := c.Send(context.Background(), "ada@example.com", "Confirm your request", Body{Text: "Open https://cmp.example.com/x#t=abc\nThanks"})
	if err != nil || !w.Sent || w.Code != 250 {
		t.Fatalf("send: %v %+v", err, w)
	}
	if len(*forms) != 1 || !strings.Contains((*forms)[0], "grant_type=client_credentials") ||
		!strings.Contains((*forms)[0], "scope=https%3A%2F%2Foutlook.office365.com%2F.default") ||
		!strings.Contains((*forms)[0], "client_id=app-id") || !strings.Contains((*forms)[0], "client_secret="+fixtureSecret) {
		t.Fatalf("token request %v", *forms)
	}
	if smtpd.auth != "user=noreply@example.com\x01auth=Bearer ms-access-token-fixture\x01\x01" {
		t.Fatalf("XOAUTH2 payload %q", smtpd.auth)
	}
	if !strings.Contains(smtpd.from, "noreply@example.com") || !strings.Contains(smtpd.rcpt, "ada@example.com") {
		t.Fatalf("envelope %q -> %q", smtpd.from, smtpd.rcpt)
	}
	for _, want := range []string{"To: ada@example.com\r\n", "Subject: Confirm your request\r\n", "Content-Type: text/plain; charset=utf-8\r\n",
		"Auto-Submitted: auto-generated\r\n", "Open https://cmp.example.com/x#t=abc\r\nThanks\r\n"} {
		if !strings.Contains(smtpd.data, want) {
			t.Fatalf("message lacks %q:\n%s", want, smtpd.data)
		}
	}
}

func TestSendPlainForTheSink(t *testing.T) {
	smtpd := newFakeSMTP(t, false)
	c := New(Config{Mode: ModePlain, Host: "127.0.0.1", Port: smtpd.port(), Mailbox: "noreply@example.com"})
	if w, err := c.Send(context.Background(), "ada@example.com", "s", Body{Text: "b"}); err != nil || !w.Sent {
		t.Fatalf("plain send: %v %+v", err, w)
	}
	if smtpd.auth != "" {
		t.Fatal("plain mode authenticates nothing")
	}
}

func TestSendFailures(t *testing.T) {
	t.Run("token endpoint refuses", func(t *testing.T) {
		tok, _ := tokenServer(t, 401)
		c := New(Config{Host: "localhost", Port: 1, Mailbox: "n@example.com", ClientSecretFile: secretFile(t), TokenURL: tok.URL})
		_, err := c.Send(context.Background(), "a@example.com", "s", Body{Text: "b"})
		if e, ok := err.(*Error); !ok || e.Stage != "token" || e.Code != 401 || strings.Contains(err.Error(), fixtureSecret) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("no secret file", func(t *testing.T) {
		c := New(Config{Host: "localhost", Port: 1, Mailbox: "n@example.com", ClientSecretFile: filepath.Join(t.TempDir(), "absent")})
		if _, err := c.Send(context.Background(), "a@example.com", "s", Body{Text: "b"}); err == nil || err.(*Error).Stage != "token" {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("auth refused", func(t *testing.T) {
		smtpd := newFakeSMTP(t, true)
		smtpd.rejectAuth = true
		tok, _ := tokenServer(t, 200)
		c := New(Config{Host: "localhost", Port: smtpd.port(), Mailbox: "n@example.com", ClientSecretFile: secretFile(t),
			TokenURL: tok.URL, TLSConfig: &tls.Config{InsecureSkipVerify: true}}) //nolint:gosec // test server
		w, err := c.Send(context.Background(), "a@example.com", "s", Body{Text: "b"})
		if e, ok := err.(*Error); !ok || e.Stage != "auth" || e.Code != 535 || w.Sent {
			t.Fatalf("got %v %+v", err, w)
		}
		if strings.Contains(err.Error(), "ms-access-token") {
			t.Fatal("the token reached the error")
		}
	})
	t.Run("server down", func(t *testing.T) {
		ln, _ := net.Listen("tcp", "127.0.0.1:0")
		port := ln.Addr().(*net.TCPAddr).Port
		ln.Close()
		c := New(Config{Mode: ModePlain, Host: "127.0.0.1", Port: port, Mailbox: "n@example.com", Timeout: 2 * time.Second})
		if w, err := c.Send(context.Background(), "a@example.com", "s", Body{Text: "b"}); err == nil || err.(*Error).Stage != "connect" || w.Sent {
			t.Fatalf("got %v", err)
		}
		if got := c.Address(); got != "127.0.0.1:"+strconv.Itoa(port) {
			t.Fatalf("address %s", got)
		}
	})
}

func TestMessageMultipart(t *testing.T) {
	c := New(Config{Host: "localhost", Mailbox: "noreply@example.com"})
	text := "Hello,\n\nline with ünïcode\nlast\n"
	html := "<p>" + strings.Repeat("long ", 400) + "é</p>\n<p>two</p>\n"
	png := []byte("\x89PNG-fixture\x00\x01\x02" + strings.Repeat("x", 200))

	// No HTML: the message is exactly the plain text one.
	plain := string(c.message("a@example.com", "s", Body{Text: text}))
	if !strings.Contains(plain, "Content-Type: text/plain; charset=utf-8\r\n") || strings.Contains(plain, "multipart") {
		t.Fatalf("plain message:\n%s", plain)
	}

	raw := c.message("a@example.com", "s", Body{Text: text, HTML: html, Inline: []Inline{{ID: "logo", ContentType: "image/png", Data: png}}})
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	mt, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	if err != nil || mt != "multipart/alternative" {
		t.Fatalf("top type %q %v", mt, err)
	}
	if msg.Header.Get("Content-Transfer-Encoding") != "" || msg.Header.Get("MIME-Version") != "1.0" {
		t.Fatalf("headers %v", msg.Header)
	}
	alt := multipart.NewReader(msg.Body, params["boundary"])
	p1, err := alt.NextPart()
	if err != nil {
		t.Fatal(err)
	}
	if ct := p1.Header.Get("Content-Type"); ct != "text/plain; charset=utf-8" || !strings.Contains(string(raw), "Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n") {
		t.Fatalf("part 1 %v", p1.Header)
	}
	got1, _ := io.ReadAll(p1)
	if string(got1) != strings.ReplaceAll(text, "\n", "\r\n") {
		t.Fatalf("text part %q", got1)
	}
	p2, err := alt.NextPart()
	if err != nil {
		t.Fatal(err)
	}
	rt, rparams, err := mime.ParseMediaType(p2.Header.Get("Content-Type"))
	if err != nil || rt != "multipart/related" || rparams["type"] != "text/html" {
		t.Fatalf("part 2 %v %v", p2.Header, err)
	}
	rel := multipart.NewReader(p2, rparams["boundary"])
	h, err := rel.NextPart()
	if err != nil {
		t.Fatal(err)
	}
	if h.Header.Get("Content-Type") != "text/html; charset=utf-8" || !strings.Contains(string(raw), "Content-Transfer-Encoding: quoted-printable\r\n") {
		t.Fatalf("html part %v", h.Header)
	}
	hb, _ := io.ReadAll(h) // net/mail decodes quoted-printable itself
	if string(hb) != strings.ReplaceAll(html, "\n", "\r\n") {
		t.Fatalf("html part %q", hb)
	}
	img, err := rel.NextPart()
	if err != nil {
		t.Fatal(err)
	}
	if img.Header.Get("Content-ID") != "<logo>" || img.Header.Get("Content-Type") != "image/png" || img.Header.Get("Content-Disposition") != "inline" {
		t.Fatalf("image part %v", img.Header)
	}
	ib, _ := io.ReadAll(base64.NewDecoder(base64.StdEncoding, newlineStripper{img}))
	if !bytes.Equal(ib, png) {
		t.Fatalf("image bytes differ")
	}
	if _, err := rel.NextPart(); err != io.EOF {
		t.Fatalf("want two related parts, got %v", err)
	}
	if _, err := alt.NextPart(); err != io.EOF {
		t.Fatalf("want exactly two alternatives, got %v", err)
	}
	// Every line, encoded bodies included, is CRLF-terminated and at most 76
	// characters (the quoted-printable and base64 limit).
	if bytes.Count(raw, []byte("\n")) != bytes.Count(raw, []byte("\r\n")) {
		t.Fatal("a line is not CRLF-terminated")
	}
	if !bytes.HasSuffix(raw, []byte("\r\n")) {
		t.Fatal("the message does not end with CRLF")
	}
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\r\n"), "\r\n") {
		if len(line) > 76 && !strings.HasPrefix(line, "Content-Type:") { // headers may be longer, to 998
			t.Fatalf("line of %d characters: %q", len(line), line)
		}
	}

	// HTML without images: alternative holds text and html directly.
	raw = c.message("a@example.com", "s", Body{Text: text, HTML: html})
	if strings.Contains(string(raw), "multipart/related") || !strings.Contains(string(raw), "Content-Type: text/html; charset=utf-8\r\n") {
		t.Fatalf("html only:\n%s", raw)
	}
}

// newlineStripper drops CR and LF, so base64 decoding sees one run.
type newlineStripper struct{ r io.Reader }

func (n newlineStripper) Read(p []byte) (int, error) {
	k, err := n.r.Read(p)
	out := p[:0]
	for _, c := range p[:k] {
		if c != '\r' && c != '\n' {
			out = append(out, c)
		}
	}
	return len(out), err
}

// A line starting with a dot is dot-stuffed on the wire and arrives intact,
// in the text part and in the quoted-printable HTML part.
func TestSendDotStuffing(t *testing.T) {
	smtpd := newFakeSMTP(t, false)
	c := New(Config{Mode: ModePlain, Host: "127.0.0.1", Port: smtpd.port(), Mailbox: "noreply@example.com"})
	text := "first\n.text-dot\n..two\nlast\n"
	html := "<p>a</p>\n.html-dot\n<p>b</p>\n"
	if _, err := c.Send(context.Background(), "ada@example.com", "s", Body{Text: text, HTML: html}); err != nil {
		t.Fatal(err)
	}
	msg, err := mail.ReadMessage(strings.NewReader(smtpd.data))
	if err != nil {
		t.Fatal(err)
	}
	_, params, _ := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	mr := multipart.NewReader(msg.Body, params["boundary"])
	for _, want := range []string{text, html} {
		p, err := mr.NextPart()
		if err != nil {
			t.Fatal(err)
		}
		got, _ := io.ReadAll(p)
		if string(got) != strings.ReplaceAll(want, "\n", "\r\n") {
			t.Fatalf("part %q, want %q", got, want)
		}
	}
}
