package mail

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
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
				b.WriteString(l)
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
	w, err := c.Send(context.Background(), "ada@example.com", "Confirm your request", "Open https://cmp.example.com/x#t=abc\nThanks")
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
	if w, err := c.Send(context.Background(), "ada@example.com", "s", "b"); err != nil || !w.Sent {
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
		_, err := c.Send(context.Background(), "a@example.com", "s", "b")
		if e, ok := err.(*Error); !ok || e.Stage != "token" || e.Code != 401 || strings.Contains(err.Error(), fixtureSecret) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("no secret file", func(t *testing.T) {
		c := New(Config{Host: "localhost", Port: 1, Mailbox: "n@example.com", ClientSecretFile: filepath.Join(t.TempDir(), "absent")})
		if _, err := c.Send(context.Background(), "a@example.com", "s", "b"); err == nil || err.(*Error).Stage != "token" {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("auth refused", func(t *testing.T) {
		smtpd := newFakeSMTP(t, true)
		smtpd.rejectAuth = true
		tok, _ := tokenServer(t, 200)
		c := New(Config{Host: "localhost", Port: smtpd.port(), Mailbox: "n@example.com", ClientSecretFile: secretFile(t),
			TokenURL: tok.URL, TLSConfig: &tls.Config{InsecureSkipVerify: true}}) //nolint:gosec // test server
		w, err := c.Send(context.Background(), "a@example.com", "s", "b")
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
		if w, err := c.Send(context.Background(), "a@example.com", "s", "b"); err == nil || err.(*Error).Stage != "connect" || w.Sent {
			t.Fatalf("got %v", err)
		}
		if got := c.Address(); got != "127.0.0.1:"+strconv.Itoa(port) {
			t.Fatalf("address %s", got)
		}
	})
}
