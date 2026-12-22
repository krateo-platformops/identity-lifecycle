package accessrequest

import (
	"html"
	"regexp"
	"strings"
	"testing"
	"time"
)

const goodLink = "https://cmp.example.com/request-access/confirm#s=abc&t=tok_en-123"

func TestConfirmationTextUnchanged(t *testing.T) {
	b, err := confirmationBody(24*time.Hour, goodLink)
	if err != nil {
		t.Fatal(err)
	}
	want := "Hello,\n\nwe received a request for a Krateo account for this address.\n" +
		"To confirm it and choose your username, open this link within 24 hours:\n\n" + goodLink + "\n\n" +
		"After you confirm, an administrator reviews your request; if it's approved, you'll get an email to set " +
		"your password and sign in.\n\nIf you did not ask for an account, ignore this email: nothing is created, " +
		"and the request expires.\n"
	if b.Text != want {
		t.Fatalf("text body changed:\n%q", b.Text)
	}
}

func TestConfirmationHTML(t *testing.T) {
	b, err := confirmationBody(24*time.Hour, goodLink)
	if err != nil {
		t.Fatal(err)
	}
	escaped := "https://cmp.example.com/request-access/confirm#s=abc&amp;t=tok_en-123"
	if n := strings.Count(b.HTML, `href="`+escaped+`"`); n != 2 {
		t.Fatalf("link in href %d times, want 2", n)
	}
	if !strings.Contains(b.HTML, ">"+escaped+"</a>") {
		t.Fatal("the link is not shown as text")
	}
	for _, want := range []string{"within 24 hours", "Confirm your account request", "Confirm and choose a username",
		"Sent by Krateo PlatformOps", "#F7F6FB", "#E5E2F0", "#9E00FF", "#2213CF", "src=\"cid:krateo-logo\""} {
		if !strings.Contains(b.HTML, want) {
			t.Errorf("HTML lacks %q", want)
		}
	}
	// The only external URL is the link; nothing remote loads.
	urls := regexp.MustCompile(`https?://[^\s"'<>]*`).FindAllString(b.HTML, -1)
	for _, u := range urls {
		if u != escaped {
			t.Errorf("unexpected URL %q", u)
		}
	}
	for _, bad := range []string{"<script", "<link", "@import", "url(", "<style", "http-equiv"} {
		if strings.Contains(b.HTML, bad) {
			t.Errorf("HTML contains %q", bad)
		}
	}
	if len(b.Inline) != 1 || b.Inline[0].ID != "krateo-logo" || b.Inline[0].ContentType != "image/png" ||
		!strings.HasPrefix(string(b.Inline[0].Data), "\x89PNG") || len(b.Inline[0].Data) > 16<<10 {
		t.Fatalf("inline logo %+v", b.Inline)
	}
}

// A hostile link base (the one attacker-influenced input is whatever the
// operator configured, and the submission name in the fragment) cannot break
// out of the attribute or the markup.
func TestConfirmationHTMLEscapes(t *testing.T) {
	hostile := `https://x.example/"><script>alert(1)</script>'#s=a&t=b`
	b, err := confirmationBody(90*time.Minute, hostile)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.HTML, "<script") {
		t.Fatalf("link broke out:\n%s", b.HTML)
	}
	for _, m := range regexp.MustCompile(`href="([^"]*)"`).FindAllStringSubmatch(b.HTML, -1) {
		if strings.ContainsAny(m[1], "<>'") {
			t.Fatalf("href %q carries markup", m[1])
		}
	}
	// Unescaped, every href is one value without a quote, and the visible
	// text is exactly the link given.
	hrefs := regexp.MustCompile(`href="([^"]*)"`).FindAllStringSubmatch(b.HTML, -1)
	if len(hrefs) != 2 || html.UnescapeString(hrefs[0][1]) != html.UnescapeString(hrefs[1][1]) ||
		strings.ContainsAny(html.UnescapeString(hrefs[0][1]), `"'<> `) {
		t.Fatalf("hrefs %v", hrefs)
	}
	if !strings.Contains(b.HTML, ">"+html.EscapeString(hostile)+"</a>") {
		t.Fatal("the visible text is not the escaped link")
	}
	if !strings.Contains(b.HTML, "within 1h30m0s") {
		t.Fatal("the TTL text is missing")
	}
}
