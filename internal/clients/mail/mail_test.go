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
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"net/smtp"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeSMTP is a minimal SMTP server: STARTTLS and AUTH XOAUTH2 when tls is
// set, plain otherwise. It records what it received.
type fakeSMTP struct {
	t     *testing.T
	ln    net.Listener
	tls   *tls.Config
	caPEM []byte
	mu    sync.Mutex
	auth  string
	from  string
	rcpt  string
	data  string
	// rejectAuth answers 535 to AUTH.
	rejectAuth bool
	// rejectRcpt answers 550 to RCPT TO and repeats the recipient's address in the text, as many servers do.
	rejectRcpt bool
	// mechs is the AUTH line after TLS (default XOAUTH2); noStartTLS withholds STARTTLS;
	// implicit serves TLS from the first byte.
	mechs      string
	noStartTLS bool
	implicit   atomic.Bool
	// clearAuth is set when an AUTH command arrived on a connection that was not encrypted.
	clearAuth bool
	// creds are the decoded PLAIN or LOGIN credentials received, "user:password".
	creds string
}

// testCA is a private CA that issues the test servers' certificates.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func newTestCA(t *testing.T) *testCA {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test private CA"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return &testCA{cert: cert, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

// server is a TLS server config whose certificate the CA issued for the given names (DNS names, or IPs).
func (ca *testCA) server(t *testing.T, names ...string) *tls.Config {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: names[0]},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			tpl.IPAddresses = append(tpl.IPAddresses, ip)
		} else {
			tpl.DNSNames = append(tpl.DNSNames, n)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
}

// trustFile writes a CA bundle trusting the given servers' CAs: a *fakeSMTP (its private CA), a *httptest.Server
// (its own certificate, the test server's trust anchor) or raw PEM. There is no way to skip verification.
func trustFile(t *testing.T, parts ...any) string {
	var b []byte
	for _, p := range parts {
		switch v := p.(type) {
		case *fakeSMTP:
			b = append(b, v.caPEM...)
		case *httptest.Server:
			b = append(b, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: v.Certificate().Raw})...)
		case []byte:
			b = append(b, v...)
		}
	}
	f := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(f, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

func newFakeSMTP(t *testing.T, withTLS bool) *fakeSMTP {
	return newFakeSMTPFor(t, withTLS, "localhost", "127.0.0.1")
}

// newFakeSMTPFor serves a certificate for the given names.
func newFakeSMTPFor(t *testing.T, withTLS bool, names ...string) *fakeSMTP {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeSMTP{t: t, ln: ln}
	if withTLS {
		ca := newTestCA(t)
		f.tls, f.caPEM = ca.server(t, names...), ca.pem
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
	tlsOn := false
	if f.implicit.Load() {
		tc := tls.Server(c, f.tls)
		if err := tc.Handshake(); err != nil {
			return
		}
		c, tlsOn = tc, true
		r, w = bufio.NewReader(tc), bufio.NewWriter(tc)
		say = func(s string) { w.WriteString(s + "\r\n"); w.Flush() }
	}
	say("220 fake ESMTP")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		up := strings.ToUpper(line)
		switch {
		case strings.HasPrefix(up, "EHLO"):
			mechs := f.mechs
			if mechs == "" {
				mechs = "XOAUTH2"
			}
			if f.tls != nil && !tlsOn && !f.noStartTLS {
				say("250-fake\r\n250 STARTTLS")
			} else if f.tls != nil && tlsOn {
				say("250-fake\r\n250 AUTH " + mechs)
			} else {
				say("250 fake")
			}
		case up == "STARTTLS" && f.noStartTLS:
			say("502 5.5.1 STARTTLS not offered")
		case up == "STARTTLS":
			say("220 go ahead")
			tc := tls.Server(c, f.tls)
			if err := tc.Handshake(); err != nil {
				return
			}
			c, tlsOn = tc, true
			r, w = bufio.NewReader(tc), bufio.NewWriter(tc)
		case strings.HasPrefix(up, "AUTH ") && !strings.HasPrefix(up, "AUTH XOAUTH2 "):
			if !tlsOn {
				f.mu.Lock()
				f.clearAuth = true
				f.mu.Unlock()
			}
			var user, pass string
			switch {
			case strings.HasPrefix(up, "AUTH PLAIN"):
				raw, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(line[len("AUTH PLAIN"):]))
				parts := strings.Split(string(raw), "\x00")
				if len(parts) == 3 {
					user, pass = parts[1], parts[2]
				}
			case up == "AUTH LOGIN":
				say("334 " + base64.StdEncoding.EncodeToString([]byte("Username:")))
				u, _ := r.ReadString('\n')
				ub, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(u))
				say("334 " + base64.StdEncoding.EncodeToString([]byte("Password:")))
				pl, _ := r.ReadString('\n')
				pb, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(pl))
				user, pass = string(ub), string(pb)
			}
			f.mu.Lock()
			f.creds = user + ":" + pass
			reject := f.rejectAuth
			f.mu.Unlock()
			if reject {
				say("535 5.7.8 Authentication credentials invalid")
				continue
			}
			say("235 2.7.0 Authentication successful")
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
			reject := f.rejectRcpt
			f.mu.Unlock()
			if reject {
				say("550 5.1.1 " + strings.TrimSpace(line[len("RCPT TO:"):]) + " unknown")
				continue
			}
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

const testScope = "https://mail.example.com/.default"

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
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
		ClientID: "app-id", SecretFile: secretFile(t), TokenURL: tok.URL, Scope: testScope,
		CAFile: trustFile(t, smtpd, tok)})
	w, err := c.Send(context.Background(), "ada@example.com", "Confirm your request", Body{Text: "Open https://cmp.example.com/x#t=abc\nThanks"})
	if err != nil || !w.Sent || w.Code != 250 {
		t.Fatalf("send: %v %+v", err, w)
	}
	if len(*forms) != 1 || !strings.Contains((*forms)[0], "grant_type=client_credentials") ||
		!strings.Contains((*forms)[0], "scope=https%3A%2F%2Fmail.example.com%2F.default") ||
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
		c := New(Config{Host: "localhost", Port: 1, Mailbox: "n@example.com", SecretFile: secretFile(t), TokenURL: tok.URL, Scope: testScope, CAFile: trustFile(t, tok)})
		_, err := c.Send(context.Background(), "a@example.com", "s", Body{Text: "b"})
		if e, ok := err.(*Error); !ok || e.Stage != "token" || e.Code != 401 || strings.Contains(err.Error(), fixtureSecret) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("no secret file", func(t *testing.T) {
		c := New(Config{Host: "localhost", Port: 1, Mailbox: "n@example.com", SecretFile: filepath.Join(t.TempDir(), "absent")})
		if _, err := c.Send(context.Background(), "a@example.com", "s", Body{Text: "b"}); err == nil || err.(*Error).Stage != "token" {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("auth refused", func(t *testing.T) {
		smtpd := newFakeSMTP(t, true)
		smtpd.rejectAuth = true
		tok, _ := tokenServer(t, 200)
		c := New(Config{Host: "localhost", Port: smtpd.port(), Mailbox: "n@example.com", SecretFile: secretFile(t),
			TokenURL: tok.URL, Scope: testScope, CAFile: trustFile(t, smtpd, tok)})
		w, err := c.Send(context.Background(), "a@example.com", "s", Body{Text: "b"})
		if e, ok := err.(*Error); !ok || e.Stage != "auth" || e.Code != 535 || w.Sent {
			t.Fatalf("got %v %+v", err, w)
		}
		if strings.Contains(err.Error(), "ms-access-token") {
			t.Fatal("the token reached the error")
		}
	})
	t.Run("recipient refused: the address is not in the error", func(t *testing.T) {
		smtpd := newFakeSMTP(t, true)
		smtpd.rejectRcpt = true
		tok, _ := tokenServer(t, 200)
		c := New(Config{Host: "localhost", Port: smtpd.port(), Mailbox: "n@example.com", SecretFile: secretFile(t),
			TokenURL: tok.URL, Scope: testScope, CAFile: trustFile(t, smtpd, tok)})
		w, err := c.Send(context.Background(), "ada@example.test", "s", Body{Text: "b"})
		if e, ok := err.(*Error); !ok || e.Stage != "rcpt" || e.Code != 550 || w.Sent {
			t.Fatalf("got %v %+v", err, w)
		}
		if strings.Contains(err.Error(), "ada") || strings.Contains(err.Error(), "example.test") || strings.Contains(fmt.Sprintf("%+v %#v", err, err), "ada@") {
			t.Fatalf("the recipient's address reached the error: %v", err)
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

// secretWith is a secret file holding the given text.
func secretWith(t *testing.T, text string) string {
	p := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(p, []byte(text+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

var fixturePassword = strings.Join([]string{"smtp", "password", "fixture"}, "-")

func TestSendBasic(t *testing.T) {
	for _, tc := range []struct {
		name, mechs string
	}{{"PLAIN", "PLAIN LOGIN"}, {"LOGIN when the server offers no PLAIN", "LOGIN"}} {
		for _, mode := range []string{TLSStartTLS, TLSImplicit} {
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				smtpd := newFakeSMTP(t, true)
				smtpd.mechs = tc.mechs
				smtpd.implicit.Store(mode == TLSImplicit)
				c := New(Config{Mode: ModeBasic, TLS: mode, Host: "localhost", Port: smtpd.port(), Mailbox: "noreply@example.com",
					Username: "smtp-user", SecretFile: secretWith(t, fixturePassword), CAFile: trustFile(t, smtpd)})
				w, err := c.Send(context.Background(), "ada@example.com", "s", Body{Text: "b"})
				if err != nil || !w.Sent {
					t.Fatalf("send: %v %+v", err, w)
				}
				if smtpd.creds != "smtp-user:"+fixturePassword || smtpd.clearAuth {
					t.Fatalf("credentials %q, in clear %v", smtpd.creds, smtpd.clearAuth)
				}
			})
		}
	}
	t.Run("the user defaults to the mailbox", func(t *testing.T) {
		smtpd := newFakeSMTP(t, true)
		smtpd.mechs = "PLAIN"
		c := New(Config{Mode: ModeBasic, Host: "localhost", Port: smtpd.port(), Mailbox: "noreply@example.com", SecretFile: secretWith(t, fixturePassword), CAFile: trustFile(t, smtpd)})
		if _, err := c.Send(context.Background(), "ada@example.com", "s", Body{Text: "b"}); err != nil || smtpd.creds != "noreply@example.com:"+fixturePassword {
			t.Fatalf("%v %q", err, smtpd.creds)
		}
	})
	t.Run("a wrong password is an auth error with the code and no secret", func(t *testing.T) {
		smtpd := newFakeSMTP(t, true)
		smtpd.mechs, smtpd.rejectAuth = "PLAIN", true
		c := New(Config{Mode: ModeBasic, Host: "localhost", Port: smtpd.port(), Mailbox: "n@example.com", SecretFile: secretWith(t, fixturePassword), CAFile: trustFile(t, smtpd)})
		_, err := c.Send(context.Background(), "a@example.com", "s", Body{Text: "b"})
		if e, ok := err.(*Error); !ok || e.Stage != "auth" || e.Code != 535 || strings.Contains(err.Error(), fixturePassword) {
			t.Fatalf("got %v", err)
		}
	})
}

// Credentials are never sent on a connection that is not encrypted: a server that offers no STARTTLS gets none.
func TestCredentialsNeverWithoutTLS(t *testing.T) {
	for _, mode := range []string{ModeBasic, ModeXOAUTH2} {
		t.Run(mode, func(t *testing.T) {
			smtpd := newFakeSMTP(t, true)
			smtpd.noStartTLS = true
			smtpd.mechs = "PLAIN LOGIN XOAUTH2"
			tok, forms := tokenServer(t, 200)
			c := New(Config{Mode: mode, Host: "localhost", Port: smtpd.port(), Mailbox: "n@example.com", ClientID: "app",
				SecretFile: secretWith(t, fixturePassword), TokenURL: tok.URL, Scope: testScope, CAFile: trustFile(t, smtpd, tok)})
			w, err := c.Send(context.Background(), "a@example.com", "s", Body{Text: "b"})
			if e, ok := err.(*Error); !ok || e.Stage != "starttls" || w.Sent {
				t.Fatalf("got %v %+v", err, w)
			}
			if smtpd.clearAuth || smtpd.creds != "" || smtpd.auth != "" {
				t.Fatalf("credentials reached a server with no TLS: %q %q", smtpd.creds, smtpd.auth)
			}
			_ = forms
		})
	}
	t.Run("the auth itself refuses an unencrypted connection, localhost included", func(t *testing.T) {
		if _, _, err := (&basicAuth{user: "u", password: "p"}).Start(&smtp.ServerInfo{Name: "localhost", TLS: false, Auth: []string{"PLAIN"}}); err == nil {
			t.Fatal("basic auth started without TLS")
		}
		if _, _, err := (xoauth2{user: "u", token: "t"}).Start(&smtp.ServerInfo{Name: "localhost", TLS: false}); err == nil {
			t.Fatal("xoauth2 started without TLS")
		}
	})
	t.Run("plain mode authenticates nothing, even when the server offers AUTH", func(t *testing.T) {
		smtpd := newFakeSMTP(t, false)
		c := New(Config{Mode: ModePlain, Host: "127.0.0.1", Port: smtpd.port(), Mailbox: "n@example.com", SecretFile: secretWith(t, fixturePassword)})
		if _, err := c.Send(context.Background(), "a@example.com", "s", Body{Text: "b"}); err != nil || smtpd.creds != "" || smtpd.auth != "" {
			t.Fatalf("%v %q %q", err, smtpd.creds, smtpd.auth)
		}
	})
}

func TestSendXOAUTH2ImplicitTLSAndUsername(t *testing.T) {
	smtpd := newFakeSMTP(t, true)
	smtpd.implicit.Store(true)
	tok, forms := tokenServer(t, 200)
	c := New(Config{TLS: TLSImplicit, Host: "localhost", Port: smtpd.port(), Mailbox: "noreply@example.com", Username: "svc-mailer",
		ClientID: "app-id", SecretFile: secretFile(t), TokenURL: tok.URL, Scope: "api://mail/.default", CAFile: trustFile(t, smtpd, tok)})
	if w, err := c.Send(context.Background(), "ada@example.com", "s", Body{Text: "b"}); err != nil || !w.Sent {
		t.Fatalf("send: %v %+v", err, w)
	}
	if len(*forms) != 1 || !strings.Contains((*forms)[0], "scope=api%3A%2F%2Fmail%2F.default") {
		t.Fatalf("the configured scope is sent: %v", *forms)
	}
	if smtpd.auth != "user=svc-mailer\x01auth=Bearer ms-access-token-fixture\x01\x01" {
		t.Fatalf("XOAUTH2 payload %q", smtpd.auth)
	}
}

// The token endpoint is the configured one: nothing is derived, and an empty URL or scope never reaches the network.
func TestTokenEndpointIsTheConfiguredOne(t *testing.T) {
	var paths []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		_, _ = w.Write([]byte(`{"access_token":"t"}`))
	}))
	t.Cleanup(srv.Close)
	smtpd := newFakeSMTP(t, true)
	c := New(Config{Host: "localhost", Port: smtpd.port(), Mailbox: "n@example.com", ClientID: "a", SecretFile: secretFile(t),
		TokenURL: srv.URL + "/idp/custom/token", Scope: testScope, CAFile: trustFile(t, smtpd, srv)})
	if _, err := c.Send(context.Background(), "a@example.com", "s", Body{Text: "b"}); err != nil || len(paths) != 1 || paths[0] != "/idp/custom/token" {
		t.Fatalf("%v %v", err, paths)
	}
	for name, cfg := range map[string]Config{
		"no token url": {Host: "localhost", Port: 1, Mailbox: "n@example.com", SecretFile: secretFile(t), Scope: testScope},
		"no scope":     {Host: "localhost", Port: 1, Mailbox: "n@example.com", SecretFile: secretFile(t), TokenURL: srv.URL, CAFile: trustFile(t, srv)},
	} {
		paths = nil
		if _, err := New(cfg).Send(context.Background(), "a@example.com", "s", Body{Text: "b"}); err == nil || err.(*Error).Stage != "token" || len(paths) != 0 {
			t.Fatalf("%s: %v %v", name, err, paths)
		}
	}
}

func TestConfigMissingAndInvalid(t *testing.T) {
	join := func(c Config) string { return strings.Join(c.Missing(), ",") }
	if got := join(Config{}); got != "SMTP_HOST,SMTP_MAILBOX,SMTP_CLIENT_ID,SMTP_SECRET_FILE,SMTP_TOKEN_URL,SMTP_TOKEN_SCOPE" {
		t.Fatalf("xoauth2 (the default mode): %s", got)
	}
	if got := join(Config{Mode: ModeBasic, Host: "h", Mailbox: "m"}); got != "SMTP_SECRET_FILE" {
		t.Fatalf("basic: %s", got)
	}
	if got := join(Config{Mode: ModePlain, Host: "h", Mailbox: "m"}); got != "" {
		t.Fatalf("plain: %s", got)
	}
	if got := join(Config{Host: "h", Mailbox: "m", ClientID: "c", SecretFile: "/s", TokenURL: "https://idp.example.com/t", Scope: "x"}); got != "" {
		t.Fatalf("complete xoauth2: %s", got)
	}
	if (Config{Mode: "kerberos"}).Invalid() == "" || (Config{TLS: "ssl"}).Invalid() == "" || (Config{Mode: ModeBasic, TLS: TLSImplicit}).Invalid() != "" {
		t.Fatal("unknown mode or TLS mode must be invalid, known ones valid")
	}
}

// The client secret is posted to the token endpoint: an http:// URL is refused before anything is sent, and the config is invalid.
func TestTokenURLMustBeHTTPS(t *testing.T) {
	var hit bool
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit = true }))
	t.Cleanup(plain.Close)
	c := New(Config{Host: "localhost", Port: 1, Mailbox: "n@example.com", ClientID: "a", SecretFile: secretFile(t), TokenURL: plain.URL, Scope: testScope})
	if _, err := c.Send(context.Background(), "a@example.com", "s", Body{Text: "b"}); err == nil || err.(*Error).Stage != "token" || hit {
		t.Fatalf("an http token URL must be refused before any request: %v hit=%v", err, hit)
	}
	if got := (Config{TokenURL: "http://idp.example.com/t"}).Invalid(); !strings.Contains(got, "https") {
		t.Fatalf("Invalid on an http token URL: %q", got)
	}
	if got := (Config{TokenURL: "https://idp.example.com/t"}).Invalid(); got != "" {
		t.Fatalf("Invalid on an https token URL: %q", got)
	}
}

// implicit TLS is never a default: with a mode that has no TLS it is refused, not silently ignored.
func TestImplicitTLSWithPlainIsInvalid(t *testing.T) {
	if got := (Config{Mode: ModePlain, TLS: TLSImplicit}).Invalid(); !strings.Contains(got, "implicit") {
		t.Fatalf("plain with implicit: %q", got)
	}
	for _, c := range []Config{{Mode: ModePlain, TLS: TLSStartTLS}, {Mode: ModePlain}, {Mode: ModeBasic, TLS: TLSImplicit}, {Mode: ModeXOAUTH2, TLS: TLSImplicit}} {
		if got := c.Invalid(); got != "" {
			t.Fatalf("%+v must be valid: %q", c, got)
		}
	}
}

// A private CA (accessRequest.smtp.caBundle) is trusted, verification is never skipped.
func TestPrivateCAIsVerified(t *testing.T) {
	send := func(smtpd *fakeSMTP, ca string, host string) error {
		c := New(Config{Mode: ModeBasic, Host: host, Port: smtpd.port(), Mailbox: "n@example.com", SecretFile: secretWith(t, fixturePassword), CAFile: ca})
		_, err := c.Send(context.Background(), "a@example.com", "s", Body{Text: "b"})
		return err
	}
	t.Run("a server certificate issued by the bundle's CA is accepted", func(t *testing.T) {
		smtpd := newFakeSMTP(t, true)
		smtpd.mechs = "PLAIN"
		if err := send(smtpd, trustFile(t, smtpd), "localhost"); err != nil || smtpd.creds != "n@example.com:"+fixturePassword {
			t.Fatalf("%v %q", err, smtpd.creds)
		}
	})
	t.Run("the same server without the bundle is refused, and no credential is sent", func(t *testing.T) {
		smtpd := newFakeSMTP(t, true)
		smtpd.mechs = "PLAIN"
		err := send(smtpd, "", "localhost")
		if e, ok := err.(*Error); !ok || e.Stage != "starttls" || smtpd.creds != "" {
			t.Fatalf("%v %q", err, smtpd.creds)
		}
	})
	t.Run("implicit TLS is verified the same way", func(t *testing.T) {
		smtpd := newFakeSMTP(t, true)
		smtpd.mechs = "PLAIN"
		smtpd.implicit.Store(true)
		c := New(Config{Mode: ModeBasic, TLS: TLSImplicit, Host: "localhost", Port: smtpd.port(), Mailbox: "n@example.com", SecretFile: secretWith(t, fixturePassword)})
		if _, err := c.Send(context.Background(), "a@example.com", "s", Body{Text: "b"}); err == nil || smtpd.creds != "" {
			t.Fatalf("implicit TLS without the bundle must be refused: %v", err)
		}
		c = New(Config{Mode: ModeBasic, TLS: TLSImplicit, Host: "localhost", Port: smtpd.port(), Mailbox: "n@example.com", SecretFile: secretWith(t, fixturePassword), CAFile: trustFile(t, smtpd)})
		if _, err := c.Send(context.Background(), "a@example.com", "s", Body{Text: "b"}); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("a wrong host name is refused even with the bundle", func(t *testing.T) {
		smtpd := newFakeSMTPFor(t, true, "relay.other.example.com")
		smtpd.mechs = "PLAIN"
		err := send(smtpd, trustFile(t, smtpd), "localhost")
		if e, ok := err.(*Error); !ok || e.Stage != "starttls" || smtpd.creds != "" {
			t.Fatalf("%v %q", err, smtpd.creds)
		}
	})
	t.Run("a CA that did not issue the certificate is refused", func(t *testing.T) {
		smtpd := newFakeSMTP(t, true)
		other := newFakeSMTP(t, true)
		if err := send(smtpd, trustFile(t, other), "localhost"); err == nil || smtpd.creds != "" {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("a bundle that is missing or holds no certificate is an error, never a fallback", func(t *testing.T) {
		smtpd := newFakeSMTP(t, true)
		for _, ca := range []string{filepath.Join(t.TempDir(), "absent"), trustFile(t, []byte("not a certificate"))} {
			if err := send(smtpd, ca, "localhost"); err == nil || smtpd.creds != "" {
				t.Fatalf("%s: %v", ca, err)
			}
		}
	})
	t.Run("a rotated bundle is followed with no restart", func(t *testing.T) {
		smtpd := newFakeSMTP(t, true)
		smtpd.mechs = "PLAIN"
		other := newFakeSMTP(t, true)
		file := trustFile(t, other)
		c := New(Config{Mode: ModeBasic, Host: "localhost", Port: smtpd.port(), Mailbox: "n@example.com", SecretFile: secretWith(t, fixturePassword), CAFile: file})
		if _, err := c.Send(context.Background(), "a@example.com", "s", Body{Text: "b"}); err == nil {
			t.Fatal("the old bundle must not trust this server")
		}
		if err := os.WriteFile(file, smtpd.caPEM, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Send(context.Background(), "a@example.com", "s", Body{Text: "b"}); err != nil {
			t.Fatalf("after the rotation: %v", err)
		}
	})
	t.Run("the token endpoint is verified against the same bundle", func(t *testing.T) {
		smtpd := newFakeSMTP(t, true)
		tok, _ := tokenServer(t, 200)
		cfg := Config{Host: "localhost", Port: smtpd.port(), Mailbox: "n@example.com", ClientID: "a", SecretFile: secretFile(t), TokenURL: tok.URL, Scope: testScope}
		if _, err := New(cfg).Send(context.Background(), "a@example.com", "s", Body{Text: "b"}); err == nil || err.(*Error).Stage != "token" {
			t.Fatalf("without the bundle the token endpoint is refused: %v", err)
		}
		cfg.CAFile = trustFile(t, smtpd, tok)
		if _, err := New(cfg).Send(context.Background(), "a@example.com", "s", Body{Text: "b"}); err != nil {
			t.Fatalf("with the bundle: %v", err)
		}
	})
}

// secretFileRaw writes the exact bytes given.
func secretFileRaw(t *testing.T, raw string) string {
	p := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(p, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// Only the trailing line ending is removed from the secret: a password may begin or end with a space.
func TestSecretKeepsSurroundingSpaces(t *testing.T) {
	for _, tc := range []struct{ name, raw, want string }{
		{"leading and trailing space, trailing newline", "  pa ss  \n", "  pa ss  "},
		{"trailing CRLF", "pw\r\n", "pw"},
		{"no newline", " pw ", " pw "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := (&Client{cfg: Config{SecretFile: secretFileRaw(t, tc.raw)}}).secret()
			if err != nil || got != tc.want {
				t.Fatalf("secret %q, %v; want %q", got, err, tc.want)
			}
		})
	}
	for _, raw := range []string{"", "\n", " \r\n\t \n"} {
		if _, err := (&Client{cfg: Config{SecretFile: secretFileRaw(t, raw)}}).secret(); err == nil {
			t.Fatalf("a blank secret file %q must be an error", raw)
		}
	}
}

// The secret reaches the token endpoint byte for byte (spaces kept, the newline removed).
func TestTokenRequestCarriesSecretUnchanged(t *testing.T) {
	tok, forms := tokenServer(t, 200)
	c := New(Config{ClientID: "app-id", SecretFile: secretFileRaw(t, " sp ace \n"), TokenURL: tok.URL, Scope: testScope, CAFile: trustFile(t, tok)})
	if _, err := c.token(context.Background()); err != nil {
		t.Fatal(err)
	}
	got, _ := url.ParseQuery((*forms)[0])
	if got.Get("client_secret") != " sp ace " {
		t.Fatalf("client_secret %q", got.Get("client_secret"))
	}
}

// A redirect from the token endpoint is not followed: the client secret must not be sent to another address.
func TestTokenRedirectIsNotFollowed(t *testing.T) {
	for _, code := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect, http.StatusFound} {
		var hits atomic.Int32
		other := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
		t.Cleanup(other.Close)
		tok := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, other.URL, code)
		}))
		t.Cleanup(tok.Close)
		c := New(Config{ClientID: "app-id", SecretFile: secretFile(t), TokenURL: tok.URL, Scope: testScope, CAFile: trustFile(t, tok, other)})
		_, err := c.token(context.Background())
		var me *Error
		if !errors.As(err, &me) || me.Stage != "token" || me.Code != code {
			t.Fatalf("%d: want a token-stage error with the code, got %v", code, err)
		}
		if hits.Load() != 0 {
			t.Fatalf("%d: the redirect target received %d requests", code, hits.Load())
		}
	}
}

// The token request goes through the proxy of the environment (HTTPS_PROXY), as the default transport does. Go reads the
// proxy environment once per process, so the request runs in a child process started with it set.
func TestTokenHonoursProxyEnvironment(t *testing.T) {
	if os.Getenv("MAIL_PROXY_CHILD") == "1" {
		c := New(Config{ClientID: "app-id", SecretFile: os.Getenv("MAIL_PROXY_SECRET"), TokenURL: "https://idp.example.com/token", Scope: testScope, Timeout: 5 * time.Second})
		_, _ = c.token(context.Background())
		return
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	seen := make(chan string, 4)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				line, _ := bufio.NewReader(conn).ReadString('\n')
				seen <- strings.TrimSpace(line)
				_, _ = conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
			}()
		}
	}()
	cmd := exec.Command(os.Args[0], "-test.run=^TestTokenHonoursProxyEnvironment$")
	cmd.Env = append(os.Environ(), "MAIL_PROXY_CHILD=1", "MAIL_PROXY_SECRET="+secretFile(t),
		"HTTPS_PROXY=http://"+ln.Addr().String(), "https_proxy=http://"+ln.Addr().String(), "NO_PROXY=", "no_proxy=")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("child: %v\n%s", err, out)
	}
	select {
	case line := <-seen:
		if line != "CONNECT idp.example.com:443 HTTP/1.1" {
			t.Fatalf("the proxy saw %q", line)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the token request did not go through HTTPS_PROXY")
	}
}

// A refused sign-in says when the secret has white space around it; without any, or at another stage, it does not.
func TestRefusedSignInHintsAtWhiteSpaceAroundTheSecret(t *testing.T) {
	send := func(raw string, tokenStatus int) error {
		tok, _ := tokenServer(t, tokenStatus)
		c := New(Config{Host: "localhost", Port: 1, Mailbox: "n@example.com", SecretFile: secretFileRaw(t, raw), TokenURL: tok.URL,
			Scope: testScope, CAFile: trustFile(t, newFakeSMTP(t, true), tok)})
		_, err := c.Send(context.Background(), "a@example.com", "s", Body{Text: "b"})
		return err
	}
	for name, c := range map[string]struct {
		raw    string
		status int
		stage  string
		hint   string
	}{
		"a space in front":       {" " + fixtureSecret, 401, "token", HintSecretSpace},
		"a space at the end":     {fixtureSecret + " \n", 401, "token", HintSecretSpace},
		"only the line ending":   {fixtureSecret + "\n", 401, "token", ""},
		"another stage, no hint": {" " + fixtureSecret, 200, "connect", ""},
	} {
		t.Run(name, func(t *testing.T) {
			err := send(c.raw, c.status)
			e, ok := err.(*Error)
			if !ok || e.Stage != c.stage || e.Hint != c.hint {
				t.Fatalf("got %#v, want stage %q and hint %q", err, c.stage, c.hint)
			}
			if strings.Contains(err.Error(), fixtureSecret) {
				t.Fatal("the error carries the secret")
			}
		})
	}
}
