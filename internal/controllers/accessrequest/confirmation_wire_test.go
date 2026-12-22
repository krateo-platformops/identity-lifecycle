package accessrequest

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"html"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/mail"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	mailclient "github.com/krateo-platformops/identity-lifecycle/internal/clients/mail"
)

// smtpSink is an in-process SMTP server (EHLO, MAIL, RCPT, DATA, QUIT) that
// returns the DATA it received, after dot-unstuffing.
func smtpSink(t *testing.T) (port int, data <-chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	ch := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		say := func(s string) { _, _ = c.Write([]byte(s + "\r\n")) }
		say("220 sink ESMTP")
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			switch up := strings.ToUpper(strings.TrimSpace(line)); {
			case strings.HasPrefix(up, "EHLO"), strings.HasPrefix(up, "MAIL FROM:"), strings.HasPrefix(up, "RCPT TO:"):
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
					b.WriteString(strings.TrimPrefix(l, "."))
				}
				ch <- b.String()
				say("250 queued")
			case up == "QUIT":
				say("221 bye")
				return
			}
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, ch
}

// The real confirmation message, sent by the real client to an SMTP server,
// is what the structure says it is, as received on the wire.
func TestConfirmationOnTheWire(t *testing.T) {
	port, got := smtpSink(t)
	link := "https://cmp.example.com/request-access/confirm#s=sub-0123456789abcdef&t=0123456789abcdefghijklmnopqrstuvwxyzABCDEFG"
	body, err := confirmationBody(24*time.Hour, link)
	if err != nil {
		t.Fatal(err)
	}
	c := mailclient.New(mailclient.Config{Mode: mailclient.ModePlain, Host: "127.0.0.1", Port: port, Mailbox: "noreply@example.com", FromName: "Krateo"})
	if _, err := c.Send(context.Background(), "ada@example.com", "Confirm your Krateo account request", body); err != nil {
		t.Fatal(err)
	}
	var raw string
	select {
	case raw = <-got:
	case <-time.After(10 * time.Second):
		t.Fatal("no message received")
	}

	// Lines: CRLF only; the encoded bodies are at most 76 characters.
	if bytes.Count([]byte(raw), []byte("\n")) != strings.Count(raw, "\r\n") {
		t.Fatal("a line is not CRLF-terminated")
	}
	for _, l := range strings.Split(strings.TrimSuffix(raw, "\r\n"), "\r\n") {
		if len(l) > 76 && !strings.HasPrefix(l, "Content-Type:") {
			t.Fatalf("line of %d characters: %q", len(l), l)
		}
	}

	msg, err := mail.ReadMessage(strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	mt, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	if err != nil || mt != "multipart/alternative" {
		t.Fatalf("content type %q %v", mt, err)
	}
	alt := multipart.NewReader(msg.Body, params["boundary"])

	// 1: text/plain, decoded byte-identical to today's body.
	p1, err := alt.NextPart()
	if err != nil {
		t.Fatal(err)
	}
	if ct := p1.Header.Get("Content-Type"); ct != "text/plain; charset=utf-8" {
		t.Fatalf("part 1 type %q", ct)
	}
	text, _ := io.ReadAll(p1)
	want := confirmationText("24 hours", link)
	if string(text) != strings.ReplaceAll(want, "\n", "\r\n") {
		t.Fatalf("text part differs:\n%q", text)
	}

	// 2: multipart/related: text/html (quoted-printable) and the cid PNG (base64).
	p2, err := alt.NextPart()
	if err != nil {
		t.Fatal(err)
	}
	rt, rp, err := mime.ParseMediaType(p2.Header.Get("Content-Type"))
	if err != nil || rt != "multipart/related" {
		t.Fatalf("part 2 type %q %v", rt, err)
	}
	rel := multipart.NewReader(p2, rp["boundary"])
	hp, err := rel.NextPart()
	if err != nil {
		t.Fatal(err)
	}
	if hp.Header.Get("Content-Type") != "text/html; charset=utf-8" {
		t.Fatalf("html type %q", hp.Header.Get("Content-Type"))
	}
	htmlBytes, _ := io.ReadAll(hp) // decoded from quoted-printable by the reader
	h := string(htmlBytes)
	ip, err := rel.NextPart()
	if err != nil {
		t.Fatal(err)
	}
	if ip.Header.Get("Content-ID") != "<krateo-logo>" || ip.Header.Get("Content-Type") != "image/png" {
		t.Fatalf("image headers %v", ip.Header)
	}
	enc, _ := io.ReadAll(ip)
	img, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(string(enc), "\r\n", ""))
	if err != nil || !bytes.Equal(img, logoPNG) {
		t.Fatalf("image bytes differ (%v)", err)
	}
	if _, err := rel.NextPart(); err != io.EOF {
		t.Fatalf("related has more than two parts: %v", err)
	}
	if _, err := alt.NextPart(); err != io.EOF {
		t.Fatalf("alternative has more than two parts: %v", err)
	}
	if !strings.Contains(raw, "Content-Transfer-Encoding: quoted-printable") || !strings.Contains(raw, "Content-Transfer-Encoding: base64") ||
		strings.Contains(raw, "8bit") {
		t.Fatal("transfer encodings")
	}

	// The link is in the href and in the text; no other URL.
	hrefs := regexp.MustCompile(`href="([^"]*)"`).FindAllStringSubmatch(h, -1)
	if len(hrefs) != 2 {
		t.Fatalf("hrefs %v", hrefs)
	}
	for _, m := range hrefs {
		if html.UnescapeString(m[1]) != link {
			t.Fatalf("href %q", m[1])
		}
	}
	if !strings.Contains(h, ">"+html.EscapeString(link)+"</a>") {
		t.Fatal("the link is not shown as text")
	}
	for _, u := range regexp.MustCompile(`https?://[^\s"'<>]*`).FindAllString(h, -1) {
		if html.UnescapeString(u) != link {
			t.Fatalf("unexpected URL %q", u)
		}
	}
	t.Log("message bytes on the wire: " + strconv.Itoa(len(raw)))
}
