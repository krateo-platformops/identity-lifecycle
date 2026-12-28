package intake

// The intake's answers, row by row: status, headers, body, log lines and counters of every request
// below, as testdata/rows.golden has them. A change that must not change the public interface leaves
// this file and the golden file untouched. ROWS_UPDATE=1 writes the golden file.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	kerrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/naming"
)

func compareRows(t *testing.T, got string) {
	t.Helper()
	file := filepath.Join("testdata", "rows.golden")
	if os.Getenv("ROWS_UPDATE") != "" {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if got == string(want) {
		return
	}
	g, w := strings.Split(got, "\n"), strings.Split(string(want), "\n")
	row := ""
	for i := 0; i < len(g) && i < len(w); i++ {
		if strings.HasPrefix(w[i], "== ") {
			row = w[i]
		}
		if g[i] != w[i] {
			t.Fatalf("line %d, %s:\n got %s\nwant %s", i+1, row, g[i], w[i])
		}
	}
	t.Fatalf("%d lines, want %d", len(g), len(w))
}

type rows struct {
	t   *testing.T
	out strings.Builder
	n   int
}

type rowsFixture struct {
	*fixture
	mu    sync.Mutex
	lines []string
}

func (r *rows) open(mutate ...func(*Config)) *rowsFixture {
	f := &rowsFixture{fixture: newFixture(r.t, append([]func(*Config){func(c *Config) {
		c.ResendRatePerMinute, c.ResendBurst, c.ResendGlobalRatePerMinute = 600, 100, 600
		c.ResendFloor = time.Millisecond
	}}, mutate...)...)}
	logger := func(level string) func(string, ...any) {
		return func(msg string, kv ...any) {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.lines = append(f.lines, fmt.Sprintf("%s %q %v", level, msg, kv))
		}
	}
	f.srv.log = logger("log")
	f.srv.SetWarn(logger("warn"))
	return f
}

// send writes one row: the request's line, then the answer and what was logged and counted for it.
func (r *rows) send(name string, f *rowsFixture, method, path string, body []byte, header map[string]string) {
	r.t.Helper()
	r.n++
	req := httptest.NewRequest(method, "http://intake.test"+path, strings.NewReader(string(body)))
	for k, v := range header {
		req.Header.Set(k, v)
	}
	before := r.counters(f)
	f.mu.Lock()
	f.lines = nil
	f.mu.Unlock()
	w := httptest.NewRecorder()
	f.srv.ServeHTTP(w, req)
	fmt.Fprintf(&r.out, "== %s | %s %s\nstatus %d\n", name, method, path, w.Code)
	var keys []string
	for k := range w.Header() {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(&r.out, "header %s: %s\n", k, strings.Join(w.Header()[k], " | "))
	}
	fmt.Fprintf(&r.out, "body %q\n", w.Body.String())
	f.mu.Lock()
	for _, l := range f.lines {
		fmt.Fprintln(&r.out, l)
	}
	f.mu.Unlock()
	after := r.counters(f)
	var counted []string
	for k, v := range after {
		if v != before[k] {
			counted = append(counted, fmt.Sprintf("counter %s +%g", k, v-before[k]))
		}
	}
	sort.Strings(counted)
	for _, c := range counted {
		fmt.Fprintln(&r.out, c)
	}
}

func (r *rows) counters(f *rowsFixture) map[string]float64 {
	r.t.Helper()
	families, err := f.srv.metrics.reg.Gather()
	if err != nil {
		r.t.Fatal(err)
	}
	out := map[string]float64{}
	for _, family := range families {
		for _, m := range family.GetMetric() {
			var labels []string
			for _, l := range m.GetLabel() {
				labels = append(labels, l.GetName()+"="+l.GetValue())
			}
			out[family.GetName()+"{"+strings.Join(labels, ",")+"}"] = m.GetCounter().GetValue()
		}
	}
	return out
}

func rowsJSON(v any) []byte { b, _ := json.Marshal(v); return b }

func TestRows(t *testing.T) {
	r := &rows{t: t}
	json1 := map[string]string{"Content-Type": "application/json"}
	link := rowsJSON(map[string]any{"submission": naming.SubmissionPrefix + strings.Repeat("a", 32), "token": strings.Repeat("A", 43), "username": "ada-lovelace"})
	resend := rowsJSON(map[string]any{"email": "ada@example.com"})
	posts := []struct {
		path string
		body []byte
	}{{PathRequests, rowsJSON(validPortal())}, {PathHubSpot, rowsJSON(webhookBody())}, {PathChecks, link}, {PathSubmit, link}, {PathResend, resend}}

	full := func(c *Config) {
		c.ConfirmationTTL, c.Consent, c.HoldTimeout = time.Hour, testCatalog(), 300*time.Millisecond
	}
	off := func(c *Config) { c.HubSpotSecret, c.ResendDisabled, c.HoldTimeout = nil, true, 50*time.Millisecond }
	short := func(c *Config) { c.HoldTimeout = 50 * time.Millisecond }

	// Every path with every method, with everything on and with everything that can be off.
	paths := []string{PathRequests, PathHubSpot, PathChecks, PathSubmit, PathResend, PathConfig, PathHealth,
		"/", "/request-access", "/request-access/api/v1", "/request-access/api/v1/", "/request-access/api/v1/nothing",
		PathRequests + "/", PathConfig + "/", "/request-access/api/v1//requests", "/request-access/api/v1/x/../config", strings.ToUpper(PathConfig)}
	methods := []string{http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions}
	preflight := map[string]string{"Origin": "https://other.example.com", "Access-Control-Request-Method": "POST"}
	for _, c := range []struct {
		name   string
		config func(*Config)
	}{{"on", full}, {"off", off}} {
		for _, path := range paths {
			for _, method := range methods {
				var h map[string]string
				if method == http.MethodOptions {
					h = preflight
				}
				r.send(c.name, r.open(short, c.config), method, path, nil, h)
			}
		}
	}

	for _, p := range posts {
		signed := func(f *rowsFixture, body []byte) map[string]string {
			if p.path != PathHubSpot {
				return json1
			}
			h := f.signedV3(body, f.now)
			h["Content-Type"] = "application/json"
			return h
		}
		ok := func(name string, f *rowsFixture, body []byte) {
			r.send(name, f, http.MethodPost, p.path, body, signed(f, body))
		}
		// The answers of the route, and the order of the checks.
		ok("valid", r.open(short), p.body)
		ok("valid, consent on", r.open(short, full), p.body)
		ok("empty object", r.open(short), []byte("{}"))
		ok("not JSON", r.open(short), []byte("no"))
		ok("unknown field", r.open(short), []byte(`{"other":1}`))
		ok("two documents", r.open(short), append(append([]byte{}, p.body...), p.body...))
		ok("large", r.open(short, func(c *Config) { c.MaxBodyBytes = 8 }), p.body)
		for _, ct := range []string{"", "text/plain", "application/json; charset=utf-8", "APPLICATION/JSON"} {
			r.send("content type "+ct, r.open(short), http.MethodPost, p.path, p.body, map[string]string{"Content-Type": ct})
		}
		r.send("large and not JSON type", r.open(short, func(c *Config) { c.MaxBodyBytes = 8 }), http.MethodPost, p.path, p.body, map[string]string{"Content-Type": "text/plain"})
		drained := r.open(short, func(c *Config) {
			c.GlobalRatePerMinute, c.PageGlobalRatePerMinute, c.HubSpotRatePerMinute, c.ResendGlobalRatePerMinute = 1, 1, 1, 1
			c.GlobalBurst, c.PageGlobalBurst, c.HubSpotBurst, c.MaxBodyBytes = 1, 1, 1, 8
		})
		for _, name := range []string{"drain: first", "drain: second", "drain: third"} {
			r.send(name, drained, http.MethodPost, p.path, p.body, map[string]string{"Content-Type": "text/plain"})
		}
		r.send("drain: wrong method", drained, http.MethodPut, p.path, nil, nil)
		client := r.open(short, func(c *Config) {
			c.RatePerMinute, c.PageRatePerMinute, c.ResendRatePerMinute, c.Burst, c.PageBurst, c.ResendBurst = 1, 1, 1, 1, 1, 1
		})
		ok("per client: first", client, p.body)
		ok("per client: second", client, p.body)
		broken := r.open(short)
		broken.fail = errors.New("the API server is away")
		ok("API away", broken, p.body)
		for _, q := range []string{"exceeded quota: x", "status unknown for quota: x"} {
			f := r.open(short)
			f.fail = kerrors.NewForbidden(schema.GroupResource{Resource: "accessrequestsubmissions"}, "x", errors.New(q))
			ok("quota: "+q, f, p.body)
		}
		twice := r.open(short)
		ok("twice: first", twice, p.body)
		ok("twice: second", twice, p.body)
	}

	// The forms.
	bot := validPortal()
	bot["website"] = "x"
	r.send("website filled", r.open(), http.MethodPost, PathRequests, rowsJSON(bot), json1)
	f := r.open(full)
	f.srv.now = func() time.Time { return time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC) }
	r.send("consent form", f, http.MethodPost, PathRequests, rowsJSON(consentForm()), json1)
	stale := consentForm()
	stale["processingConsentVersion"], stale["newsletterConsentVersion"] = "2026-06/en", "none/en"
	r.send("consent: changed text", f, http.MethodPost, PathRequests, rowsJSON(stale), json1)
	noNews := testCatalog()
	noNews.Newsletter.Current = ""
	r.send("consent: not offered", r.open(func(c *Config) { c.Consent = noNews }), http.MethodPost, PathRequests, rowsJSON(consentForm()), json1)
	r.send("consent: version while off", r.open(), http.MethodPost, PathRequests, rowsJSON(consentForm()), json1)
	r.send("resend: bad address", r.open(), http.MethodPost, PathResend, []byte(`{"email":"no"}`), json1)
	r.send("webhook: unsigned", r.open(), http.MethodPost, PathHubSpot, rowsJSON(webhookBody()), json1)
	r.send("webhook: empty secret", r.open(func(c *Config) { c.HubSpotSecret = func() ([]byte, error) { return nil, nil } }), http.MethodPost, PathHubSpot, nil, json1)

	// The confirmation page: every result, the refusals of the shape, the token's bucket, the holds.
	for _, path := range []string{PathChecks, PathSubmit} {
		for _, result := range []string{"", accessrequestv1alpha1.ResultAvailable, accessrequestv1alpha1.ResultUnavailable,
			accessrequestv1alpha1.ResultLimit, accessrequestv1alpha1.ResultExpired, accessrequestv1alpha1.ResultRetry, accessrequestv1alpha1.ResultFiled} {
			f := r.open(func(c *Config) { c.HoldTimeout = 300 * time.Millisecond })
			f.controller = func(*accessrequestv1alpha1.AccessRequestConfirmation) string { return result }
			r.send("result "+result, f, http.MethodPost, path, link, json1)
		}
		for _, name := range []string{"A", "-ada", "ada_lovelace", "admin"} {
			b := rowsJSON(map[string]any{"submission": naming.SubmissionPrefix + strings.Repeat("a", 32), "token": strings.Repeat("A", 43), "username": name})
			r.send("username "+name, r.open(short), http.MethodPost, path, b, json1)
		}
		one := r.open(short, func(c *Config) { c.TokenChecksPerMinute, c.TokenBurst = 1, 1 })
		r.send("token: first", one, http.MethodPost, path, link, json1)
		r.send("token: second", one, http.MethodPost, path, link, json1)
		held := r.open(short, func(c *Config) { c.MaxHolds = 1 })
		held.srv.holds <- struct{}{}
		r.send("every hold taken", held, http.MethodPost, path, link, json1)
	}

	// The settings.
	r.send("config: ttl only", r.open(func(c *Config) { c.ConfirmationTTL = time.Hour }), http.MethodGet, PathConfig, nil, nil)
	r.send("config: resend off", r.open(func(c *Config) { c.ConfirmationTTL, c.ResendDisabled = time.Hour, true }), http.MethodGet, PathConfig, nil, nil)
	r.send("config: consent", r.open(full), http.MethodGet, PathConfig, nil, nil)
	r.send("config: no newsletter", r.open(func(c *Config) { c.ConfirmationTTL, c.Consent = time.Hour, noNews }), http.MethodGet, PathConfig, nil, nil)
	cfg := r.open(full)
	for i := 0; i <= configBurst+1; i++ {
		r.send(fmt.Sprintf("config: call %d", i), cfg, http.MethodGet, PathConfig, nil, nil)
	}

	if r.n < 400 {
		t.Fatalf("only %d rows", r.n)
	}
	t.Logf("%d rows", r.n)
	compareRows(t, r.out.String())
}
