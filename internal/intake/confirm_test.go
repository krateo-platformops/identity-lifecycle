package intake

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"sigs.k8s.io/controller-runtime/pkg/client"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/naming"
)

// Tokens are made at run time: a literal one reads as a secret to the scan.
func testToken(c byte) string {
	return strings.Repeat(string(c), 20) + "_-" + strings.Repeat(string(c), 21)
}

var testSub = naming.SubmissionName("ada@example.com")

func linkBody(token, username string) map[string]string {
	return map[string]string{"submission": testSub, "token": token, "username": username}
}

func (f *fixture) ticket(w *httptest.ResponseRecorder) string {
	f.t.Helper()
	if w.Code != http.StatusAccepted {
		f.t.Fatalf("want 202, got %d %s", w.Code, w.Body.String())
	}
	var out map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || !ticketPattern.MatchString(out["ticket"]) || len(out) != 1 {
		f.t.Fatalf("want {ticket}, got %s", w.Body.String())
	}
	return out["ticket"]
}

func (f *fixture) confirmation(ticket string) (*accessrequestv1alpha1.AccessRequestConfirmation, bool) {
	c := &accessrequestv1alpha1.AccessRequestConfirmation{}
	err := f.kube.Get(context.Background(), client.ObjectKey{Namespace: testNS, Name: ticket}, c)
	return c, err == nil
}

func (f *fixture) answerTicket(ticket, result string) {
	f.t.Helper()
	c, ok := f.confirmation(ticket)
	if !ok {
		f.t.Fatal("no confirmation")
	}
	c.Status.Result = result
	if err := f.kube.Status().Update(context.Background(), c); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) status(ticket, token string) (int, string) {
	f.t.Helper()
	w := f.post(PathResults, map[string]string{"ticket": ticket, "token": token}, nil)
	assertNoCORS(f.t, w)
	return w.Code, w.Body.String()
}

// A check and a submit each file one confirmation under a random ticket:
// the submission, the token's SHA-256 (never the token), the username.
func TestCheckAndSubmitFileATicket(t *testing.T) {
	f := newFixture(t)
	tok := testToken('A')
	for _, c := range []struct {
		path  string
		final bool
	}{{PathChecks, false}, {PathSubmit, true}} {
		w := f.post(c.path, linkBody(tok, " ada "), nil)
		assertNoCORS(t, w)
		ticket := f.ticket(w)
		conf, ok := f.confirmation(ticket)
		if !ok {
			t.Fatalf("%s: no confirmation under the ticket", c.path)
		}
		if conf.Spec.Submission != testSub || conf.Spec.TokenHash != tokenHash(tok) || conf.Spec.Username != "ada" || conf.Spec.Final != c.final {
			t.Fatalf("%s: spec %+v", c.path, conf.Spec)
		}
		raw, _ := json.Marshal(conf)
		if bytes.Contains(raw, []byte(tok)) {
			t.Fatalf("%s: the token itself was stored", c.path)
		}
	}
	a := f.ticket(f.post(PathChecks, linkBody(tok, "ada"), nil))
	b := f.ticket(f.post(PathChecks, linkBody(tok, "ada"), nil))
	if a == b {
		t.Fatal("two checks, one ticket")
	}
}

// A username that breaks the static rules is a 400 naming the field, and
// nothing is filed (the rules are public; they cost no check). So is a
// malformed link.
func TestCheckRefusesWhatTheRulesRefuse(t *testing.T) {
	f := newFixture(t)
	tok := testToken('B')
	for _, name := range []string{"Admin", "kube-system", "admin", "ab", strings.Repeat("a", 57), "a_b", "krateo:x", ""} {
		for _, path := range []string{PathChecks, PathSubmit} {
			w := f.post(path, linkBody(tok, name), nil)
			if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `"username"`) {
				t.Fatalf("%s %q: want 400 naming username, got %d %s", path, name, w.Code, w.Body.String())
			}
		}
	}
	for name, body := range map[string]any{
		"submission": map[string]string{"submission": "ar-x", "token": tok, "username": "ada"},
		"token":      map[string]string{"submission": testSub, "token": "short", "username": "ada"},
		"body":       `{"submission":"x","token":"y","username":"ada","extra":1}`,
	} {
		w := f.post(PathChecks, body, nil)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `"`+name+`"`) {
			t.Fatalf("%s: want 400 naming it, got %d %s", name, w.Code, w.Body.String())
		}
	}
	l := &accessrequestv1alpha1.AccessRequestConfirmationList{}
	_ = f.kube.List(context.Background(), l)
	if len(l.Items) != 0 {
		t.Fatalf("a refused check filed %d confirmation(s)", len(l.Items))
	}
}

// The results route answers a ticket for the holder of its token only: an
// unknown ticket and a wrong token are the same Expired, byte for byte. A
// final answer is read once.
func TestResultsAnswerTheTokenHolderOnce(t *testing.T) {
	f := newFixture(t)
	tok := testToken('C')
	ticket := f.ticket(f.post(PathChecks, linkBody(tok, "ada"), nil))

	code, pending := f.status(ticket, tok)
	if code != http.StatusOK || pending != `{"status":"pending"}`+"\n" {
		t.Fatalf("unanswered: got %d %s", code, pending)
	}
	if _, ok := f.confirmation(ticket); !ok {
		t.Fatal("a pending ticket must stay")
	}
	_, unknown := f.status(TicketPrefix+strings.Repeat("0", 32), tok)
	_, wrong := f.status(ticket, testToken('D'))
	if unknown != `{"status":"expired"}`+"\n" || wrong != unknown {
		t.Fatalf("unknown ticket %q and wrong token %q must be the same expired", unknown, wrong)
	}

	f.answerTicket(ticket, accessrequestv1alpha1.ResultAvailable)
	if _, wrong := f.status(ticket, testToken('D')); wrong != unknown {
		t.Fatal("an answered ticket with a wrong token must still be expired")
	}
	if _, ok := f.confirmation(ticket); !ok {
		t.Fatal("a wrong token's read must not delete the ticket")
	}
	if _, got := f.status(ticket, tok); got != `{"status":"available"}`+"\n" {
		t.Fatalf("want available, got %s", got)
	}
	if _, ok := f.confirmation(ticket); ok {
		t.Fatal("an answered ticket is deleted once read")
	}
	if _, again := f.status(ticket, tok); again != unknown {
		t.Fatalf("a second read: want expired, got %s", again)
	}
}

// Every controller result maps to one closed-set status.
func TestResultsMapEveryResult(t *testing.T) {
	for result, want := range map[string]string{
		accessrequestv1alpha1.ResultAvailable:   StatusAvailable,
		accessrequestv1alpha1.ResultUnavailable: StatusUnavailable,
		accessrequestv1alpha1.ResultLimit:       StatusLimit,
		accessrequestv1alpha1.ResultExpired:     StatusExpired,
		accessrequestv1alpha1.ResultRetry:       StatusRetry,
		accessrequestv1alpha1.ResultFiled:       StatusFiled,
	} {
		f := newFixture(t)
		tok := testToken('E')
		ticket := f.ticket(f.post(PathSubmit, linkBody(tok, "ada"), nil))
		f.answerTicket(ticket, result)
		if _, got := f.status(ticket, tok); got != `{"status":"`+want+`"}`+"\n" {
			t.Fatalf("%s: want %s, got %s", result, want, got)
		}
	}
}

// The per-token bucket limits one link's checks (best effort; the
// controller's budget is the gate); another link, and the final submit, are
// not limited by it.
func TestChecksArePerTokenLimited(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.TokenChecksPerMinute, c.TokenBurst = 1, 3 })
	tok := testToken('F')
	for i := 0; i < 3; i++ {
		f.ticket(f.post(PathChecks, linkBody(tok, "ada"), nil))
	}
	if w := f.post(PathChecks, linkBody(tok, "ada"), nil); w.Code != http.StatusTooManyRequests {
		t.Fatalf("the 4th check of one token: want 429, got %d", w.Code)
	}
	f.ticket(f.post(PathChecks, linkBody(testToken('G'), "ada"), nil))
	f.ticket(f.post(PathSubmit, linkBody(tok, "ada"), nil))
}

// The page's routes, the polls and the forms draw separate buckets: polling
// never spends a client's checks, nor its form filings.
func TestPageAndPollBucketsAreSeparate(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.PageRatePerMinute, c.PageBurst = 1, 2 })
	tok := testToken('H')
	ticket := f.ticket(f.post(PathChecks, linkBody(tok, "ada"), nil))
	for i := 0; i < 20; i++ {
		if code, _ := f.status(ticket, tok); code != http.StatusOK {
			t.Fatalf("poll %d: got %d", i, code)
		}
	}
	f.ticket(f.post(PathChecks, linkBody(tok, "ada"), nil))
	if w := f.post(PathChecks, linkBody(tok, "ada"), nil); w.Code != http.StatusTooManyRequests {
		t.Fatalf("past the page burst: want 429, got %d", w.Code)
	}
	assertAccepted(t, f.post(PathRequests, validPortal(), nil))
}
