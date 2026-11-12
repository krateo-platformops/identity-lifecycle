package intake

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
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

func answering(result string) func(*accessrequestv1alpha1.AccessRequestConfirmation) string {
	return func(*accessrequestv1alpha1.AccessRequestConfirmation) string { return result }
}

func (f *fixture) confirmations() []accessrequestv1alpha1.AccessRequestConfirmation {
	l := &accessrequestv1alpha1.AccessRequestConfirmationList{}
	_ = f.kube.List(context.Background(), l)
	return l.Items
}

// A check is held until the controller answers it, then answered 200
// {status} in one response, and its ticket deleted. The ticket holds the
// submission, the token's SHA-256 (never the token) and the username.
func TestCheckIsHeldUntilAnswered(t *testing.T) {
	f := newFixture(t)
	tok := testToken('A')
	var seen *accessrequestv1alpha1.AccessRequestConfirmation
	f.controller = func(c *accessrequestv1alpha1.AccessRequestConfirmation) string {
		seen = c
		return accessrequestv1alpha1.ResultAvailable
	}
	w := f.post(PathChecks, linkBody(tok, " ada "), nil)
	assertNoCORS(t, w)
	if w.Code != http.StatusOK || w.Body.String() != `{"status":"available"}`+"\n" {
		t.Fatalf("want 200 available, got %d %s", w.Code, w.Body.String())
	}
	if seen == nil || seen.Spec.Submission != testSub || seen.Spec.TokenHash != tokenHash(tok) || seen.Spec.Username != "ada" ||
		seen.Spec.Final || !strings.HasPrefix(seen.Name, TicketPrefix) || len(seen.Name) != len(TicketPrefix)+32 {
		t.Fatalf("ticket %+v", seen)
	}
	raw, _ := json.Marshal(seen)
	if bytes.Contains(raw, []byte(tok)) {
		t.Fatal("the token itself was stored")
	}
	if n := len(f.confirmations()); n != 0 {
		t.Fatalf("an answered ticket is deleted once read, %d left", n)
	}
}

// The final submit is its own route; Filed echoes the username, and only it.
func TestSubmitEchoesTheFiledUsername(t *testing.T) {
	f := newFixture(t)
	var final bool
	f.controller = func(c *accessrequestv1alpha1.AccessRequestConfirmation) string {
		final = c.Spec.Final
		return accessrequestv1alpha1.ResultFiled
	}
	w := f.post(PathSubmit, linkBody(testToken('B'), "ada"), nil)
	if w.Code != http.StatusOK || w.Body.String() != `{"status":"filed","username":"ada"}`+"\n" || !final {
		t.Fatalf("want 200 filed+username from a final ticket, got %d %s (final %v)", w.Code, w.Body.String(), final)
	}
	f.controller = answering(accessrequestv1alpha1.ResultUnavailable)
	if w := f.post(PathSubmit, linkBody(testToken('B'), "ada"), nil); strings.Contains(w.Body.String(), "username") {
		t.Fatalf("only filed echoes the name: %s", w.Body.String())
	}
}

// Every controller result maps to one closed-set status; only filed adds the username.
func TestEveryResultMaps(t *testing.T) {
	for result, want := range map[string]string{
		accessrequestv1alpha1.ResultAvailable:   `{"status":"available"}`,
		accessrequestv1alpha1.ResultUnavailable: `{"status":"unavailable"}`,
		accessrequestv1alpha1.ResultLimit:       `{"status":"limit"}`,
		accessrequestv1alpha1.ResultExpired:     `{"status":"expired"}`,
		accessrequestv1alpha1.ResultRetry:       `{"status":"retry"}`,
		accessrequestv1alpha1.ResultFiled:       `{"status":"filed","username":"ada"}`,
	} {
		f := newFixture(t)
		f.controller = answering(result)
		if got := f.post(PathSubmit, linkBody(testToken('C'), "ada"), nil).Body.String(); got != want+"\n" {
			t.Fatalf("%s: want %s, got %s", result, want, got)
		}
	}
}

// No answer by the deadline: 200 retry, and the ticket this request filed is
// deleted (an abandoned hold must not pile up against the cap).
func TestHoldDeadlineIsRetry(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.HoldTimeout = 150 * time.Millisecond })
	start := time.Now()
	w := f.post(PathChecks, linkBody(testToken('D'), "ada"), nil)
	if w.Code != http.StatusOK || w.Body.String() != `{"status":"retry"}`+"\n" {
		t.Fatalf("want 200 retry, got %d %s", w.Code, w.Body.String())
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("held %v past a 150ms deadline", d)
	}
	if n := len(f.confirmations()); n != 0 {
		t.Fatalf("the unanswered ticket is deleted by its holder, %d left", n)
	}
	if n := testutil.ToFloat64(f.srv.Metrics().holdTimeouts); n != 1 {
		t.Fatalf("hold timeouts %v, want 1", n)
	}
}

// Holds are bounded per pod: past MaxHolds a check is 503, and nothing filed.
func TestHoldsAreBounded(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.MaxHolds, c.HoldTimeout = 2, 400*time.Millisecond })
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); f.post(PathChecks, linkBody(testToken('E'), "ada"), nil) }()
	}
	deadline := time.Now().Add(time.Second)
	for len(f.srv.holds) < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	w := f.post(PathSubmit, linkBody(testToken('F'), "ada"), nil)
	if w.Code != http.StatusServiceUnavailable || !bytes.Equal(w.Body.Bytes(), bodyUnavailable) {
		t.Fatalf("a third hold: want 503, got %d %s", w.Code, w.Body.String())
	}
	if n := testutil.ToFloat64(f.srv.Metrics().unavailable.WithLabelValues("submit", "holds")); n != 1 {
		t.Fatalf("refused holds counted %v", n)
	}
	// While the two holds wait, only their two tickets exist: the refused
	// third one filed nothing.
	if n := len(f.confirmations()); n != 2 {
		t.Fatalf("the refused hold filed something: %d tickets", n)
	}
	wg.Wait()
	if n := len(f.confirmations()); n != 0 {
		t.Fatalf("the two expired holds left %d ticket(s)", n)
	}
}

// A ticket is deleted only after a read with the token whose hash it holds:
// a wrong token deletes nothing, and reads expired.
func TestSettleDeletesOnlyForTheTokenHolder(t *testing.T) {
	f := newFixture(t)
	c := &accessrequestv1alpha1.AccessRequestConfirmation{}
	c.Name, c.Namespace = TicketPrefix+strings.Repeat("ab", 16), testNS
	c.Spec = accessrequestv1alpha1.AccessRequestConfirmationSpec{Submission: testSub, TokenHash: tokenHash(testToken('G')), Username: "ada"}
	if err := f.kube.Create(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	c.Status.Result = accessrequestv1alpha1.ResultAvailable
	if err := f.kube.Status().Update(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if st, _, done := f.srv.settle(context.Background(), c.Name, tokenHash(testToken('H'))); !done || st != StatusExpired {
		t.Fatalf("a wrong token: want expired, got %s %v", st, done)
	}
	if f.deletes.Load() != 0 || len(f.confirmations()) != 1 {
		t.Fatal("a wrong token deleted the ticket")
	}
	if st, _, done := f.srv.settle(context.Background(), c.Name, tokenHash(testToken('G'))); !done || st != StatusAvailable {
		t.Fatalf("the token holder: got %s %v", st, done)
	}
	if len(f.confirmations()) != 0 {
		t.Fatal("the holder's read deletes it")
	}
}

// A username that breaks the rules is a 400 naming the field and the rule;
// nothing is filed and no check is spent. A malformed link is a 400 too.
func TestRefusedShapesNameTheRule(t *testing.T) {
	f := newFixture(t)
	f.controller = answering(accessrequestv1alpha1.ResultAvailable)
	tok := testToken('I')
	for name, rule := range map[string]string{
		"": "length", "ab": "length", strings.Repeat("a", 57): "length",
		"Ada": "charset", "a_b": "charset", "krateo:x": "charset",
		"ada-": "dns-label", "-ada": "dns-label",
		"admin": "reserved", "kube-system": "reserved", "system-x": "reserved",
	} {
		for _, path := range []string{PathChecks, PathSubmit} {
			w := f.post(path, linkBody(tok, name), nil)
			var out struct {
				Error  string   `json:"error"`
				Fields []string `json:"fields"`
				Rule   string   `json:"rule"`
			}
			_ = json.Unmarshal(w.Body.Bytes(), &out)
			if w.Code != http.StatusBadRequest || out.Error == "" || len(out.Fields) != 1 || out.Fields[0] != "username" || out.Rule != rule {
				t.Fatalf("%s %q: want 400 {error, fields:[username], rule:%s}, got %d %s", path, name, rule, w.Code, w.Body.String())
			}
		}
	}
	for field, body := range map[string]any{
		"submission": map[string]string{"submission": "ar-x", "token": tok, "username": "ada"},
		"token":      map[string]string{"submission": testSub, "token": "short", "username": "ada"},
		"body":       `{"submission":"x","token":"y","username":"ada","final":true}`,
	} {
		w := f.post(PathChecks, body, nil)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `"`+field+`"`) {
			t.Fatalf("%s: want 400 naming it, got %d %s", field, w.Code, w.Body.String())
		}
	}
	if n := len(f.confirmations()); n != 0 {
		t.Fatalf("a refused request filed %d ticket(s)", n)
	}
	if w := f.post("/request-access/api/v1/results", map[string]string{"ticket": "c-x", "token": tok}, nil); w.Code != http.StatusNotFound {
		t.Fatalf("no results route: want 404, got %d", w.Code)
	}
}

// The per-token bucket limits one link's checks (best effort; the
// controller's budget is the gate); another link, and the submit, are not
// limited by it.
func TestChecksArePerTokenLimited(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.TokenChecksPerMinute, c.TokenBurst = 1, 3 })
	f.controller = answering(accessrequestv1alpha1.ResultAvailable)
	tok := testToken('J')
	for i := 0; i < 3; i++ {
		if w := f.post(PathChecks, linkBody(tok, "ada"), nil); w.Code != http.StatusOK {
			t.Fatalf("check %d: %d", i, w.Code)
		}
	}
	if w := f.post(PathChecks, linkBody(tok, "ada"), nil); w.Code != http.StatusTooManyRequests {
		t.Fatalf("the 4th check of one token: want 429, got %d", w.Code)
	}
	if w := f.post(PathChecks, linkBody(testToken('K'), "ada"), nil); w.Code != http.StatusOK {
		t.Fatalf("another token: %d", w.Code)
	}
	if w := f.post(PathSubmit, linkBody(tok, "ada"), nil); w.Code != http.StatusTooManyRequests {
		t.Fatalf("a final submit draws the same link bucket: want 429, got %d", w.Code)
	}
}

// The page's routes and the forms draw separate buckets.
func TestPageBucketsAreSeparate(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.PageRatePerMinute, c.PageBurst = 1, 2 })
	f.controller = answering(accessrequestv1alpha1.ResultAvailable)
	tok := testToken('L')
	for i := 0; i < 2; i++ {
		if w := f.post(PathChecks, linkBody(tok, "ada"), nil); w.Code != http.StatusOK {
			t.Fatalf("check %d: %d", i, w.Code)
		}
	}
	if w := f.post(PathSubmit, linkBody(tok, "ada"), nil); w.Code != http.StatusTooManyRequests {
		t.Fatalf("past the page burst: want 429, got %d", w.Code)
	}
	assertAccepted(t, f.post(PathRequests, validPortal(), nil))
}

var _ = httptest.NewRecorder
var _ client.Object = (*accessrequestv1alpha1.AccessRequestConfirmation)(nil)

// A client that drops its connection while held leaves nothing behind: the
// ticket it filed is deleted by its own request, so dropped holds cannot fill
// the confirmations cap (second review, finding 1).
func TestAnAbandonedHoldDeletesItsTicket(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.HoldTimeout = 2 * time.Second })
	// No controller: nothing ever answers.
	b, _ := json.Marshal(linkBody(testToken('M'), "ada"))
	ctx, cancel := context.WithCancel(context.Background())
	r := httptest.NewRequest(http.MethodPost, PathChecks, bytes.NewReader(b)).WithContext(ctx)
	r.Header.Set("Content-Type", "application/json")
	r.RemoteAddr = "203.0.113.7:1234"
	done := make(chan struct{})
	go func() { f.srv.ServeHTTP(httptest.NewRecorder(), r); close(done) }()
	deadline := time.Now().Add(time.Second)
	for len(f.confirmations()) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if len(f.confirmations()) != 1 {
		t.Fatal("the check filed no ticket")
	}
	cancel() // the client goes away
	<-done
	if n := len(f.confirmations()); n != 0 {
		t.Fatalf("an abandoned hold left %d ticket(s)", n)
	}
}

// Many dropped holds never block a real check: each deletes its own ticket.
func TestDroppedHoldsDoNotBlockARealCheck(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.HoldTimeout = 40 * time.Millisecond })
	for i := 0; i < 50; i++ {
		f.post(PathChecks, linkBody(testToken('N'), "ada"), nil) // unanswered: deadline, then dropped
	}
	if n := len(f.confirmations()); n != 0 {
		t.Fatalf("%d tickets left behind by 50 expired holds", n)
	}
	f.controller = answering(accessrequestv1alpha1.ResultAvailable)
	f2 := f
	f2.srv.cfg.HoldTimeout = 2 * time.Second
	if w := f2.post(PathChecks, linkBody(testToken('O'), "ada"), nil); w.Code != http.StatusOK ||
		w.Body.String() != `{"status":"available"}`+"\n" {
		t.Fatalf("a real check after the dropped ones: %d %s", w.Code, w.Body.String())
	}
}

// An expired answer takes at least ExpiredFloor, so an unknown link and a
// wrong token answer in the same time (second review, finding 7); other
// answers are not padded.
func TestExpiredAnswersArePaddedToTheFloor(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.ExpiredFloor = 300 * time.Millisecond })
	f.controller = answering(accessrequestv1alpha1.ResultExpired)
	start := time.Now()
	if w := f.post(PathChecks, linkBody(testToken('P'), "ada"), nil); w.Body.String() != `{"status":"expired"}`+"\n" {
		t.Fatalf("want expired, got %s", w.Body.String())
	}
	if d := time.Since(start); d < 300*time.Millisecond {
		t.Fatalf("an expired answer came back in %v, under the 300ms floor", d)
	}
	f.controller = answering(accessrequestv1alpha1.ResultAvailable)
	start = time.Now()
	f.post(PathChecks, linkBody(testToken('Q'), "ada"), nil)
	if d := time.Since(start); d >= 300*time.Millisecond {
		t.Fatalf("an available answer was padded (%v)", d)
	}
}
