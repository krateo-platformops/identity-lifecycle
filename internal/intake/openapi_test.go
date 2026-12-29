package intake

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/consent"
	"github.com/krateo-platformops/identity-lifecycle/internal/naming"
	"github.com/krateo-platformops/identity-lifecycle/internal/openapi"
	"github.com/krateo-platformops/identity-lifecycle/internal/openapi/openapitest"
)

// documented are the paths openapi.json has to describe.
const documented = "/request-access/api/"

func loadDocument(t *testing.T) *openapitest.Doc {
	t.Helper()
	d, err := openapitest.Load(document)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// routesOf reads the table ServeHTTP routes by.
func routesOf(s *Server) []string {
	var out []string
	for path, e := range s.endpoints {
		if strings.HasPrefix(path, documented) {
			out = append(out, e.method+" "+path)
		}
	}
	sort.Strings(out)
	return out
}

func none(t *testing.T, differences []string) {
	t.Helper()
	for _, d := range differences {
		t.Error(d)
	}
}

func TestOpenAPIRoutes(t *testing.T) {
	f := newFixture(t)
	routes := routesOf(f.srv)
	d := loadDocument(t)
	none(t, d.CompareRoutes(routes))

	// The method in the table is the only one the handler takes.
	for _, route := range routes {
		method, path, _ := strings.Cut(route, " ")
		for _, other := range []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete} {
			if other == method {
				continue
			}
			w := httptest.NewRecorder()
			f.srv.ServeHTTP(w, httptest.NewRequest(other, path, nil))
			if w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != method {
				t.Errorf("%s %s: %d, Allow %q", other, path, w.Code, w.Header().Get("Allow"))
			}
		}
	}

	// Controls: each way of differing is found.
	if got := d.CompareRoutes(nil); len(got) == 0 {
		t.Error("an empty list of routes passed")
	}
	if got := d.CompareRoutes(append(slices.Clone(routes), "GET /request-access/api/v1/more")); len(got) != 1 {
		t.Errorf("a route without an entry: %v", got)
	}
	changed := loadDocument(t)
	delete(changed.Paths(), PathResend)
	if got := changed.CompareRoutes(routes); len(got) != 1 {
		t.Errorf("a removed entry: %v", got)
	}
	changed = loadDocument(t)
	changed.Paths()["/request-access/api/v1/more"] = map[string]any{"get": map[string]any{}}
	if got := changed.CompareRoutes(routes); len(got) != 1 {
		t.Errorf("an entry without a route: %v", got)
	}
}

// crmProperties are the keys the webhook reads.
var crmProperties = []string{hsContactID, hsFirstName, hsLastName, hsEmail, hsCompany, hsCountry, hsPhone, hsUseCase,
	hsConsent, hsNewsletter, hsConsentVersion, hsNewsletterVersion}

func bindings() map[string]openapitest.Binding {
	return map[string]openapitest.Binding{
		// "website" is not part of the documented form.
		"AccessRequest":  {Type: portalRequest{}, Request: true, Undocumented: []string{"website"}},
		"CrmRequest":     {Properties: crmProperties, PropertyType: []string{"string", "boolean", "number"}},
		"LinkRequest":    {Type: linkRequest{}, Request: true},
		"ResendRequest":  {Type: resendRequest{}, Request: true},
		"Received":       {Type: statusAnswer{}},
		"Error":          {Type: errorAnswer{}},
		"InvalidRequest": {Type: invalidAnswer{}},
		"ConsentRefusal": {Type: consentAnswer{}},
		"LinkAnswer":     {Type: linkAnswer{}},
		"Config":         {Type: configBody{}},
		"ConsentTexts":   {Type: consent.View{}},
		"ConsentPurpose": {Type: consent.PurposeView{}},
		"ConsentText":    {Type: consent.TextView{}},
	}
}

func TestOpenAPITypes(t *testing.T) {
	d := loadDocument(t)
	none(t, d.CompareTypes(bindings()))

	statuses := []string{}
	for _, s := range statusOf {
		statuses = append(statuses, s)
	}
	codes := []string{}
	for c := range consent.Messages {
		codes = append(codes, c)
	}
	none(t, d.CompareEnums(map[string][]string{
		"Received.status":     {"received"},
		"InvalidRequest.rule": {naming.RuleLength, naming.RuleCharset, naming.RuleDNSLabel, naming.RuleReserved},
		"ConsentRefusal.code": codes,
		"LinkAnswer.status":   statuses,
	}))

	// Controls: a renamed field, a changed required list, a changed type and a changed enum are found.
	for name, change := range map[string]func(s map[string]any){
		"renamed": func(s map[string]any) {
			p := s["Config"].(map[string]any)["properties"].(map[string]any)
			p["resendAllowed"] = p["resendEnabled"]
			delete(p, "resendEnabled")
		},
		"required": func(s map[string]any) { s["Error"].(map[string]any)["required"] = []any{} },
		"type": func(s map[string]any) {
			s["Config"].(map[string]any)["properties"].(map[string]any)["resendEnabled"] = map[string]any{"type": "string"}
		},
	} {
		changed := loadDocument(t)
		change(changed.Schemas())
		if got := changed.CompareTypes(bindings()); len(got) == 0 {
			t.Errorf("%s: no difference found", name)
		}
	}
	changed := loadDocument(t)
	changed.Schemas()["LinkAnswer"].(map[string]any)["properties"].(map[string]any)["status"].(map[string]any)["enum"] = []any{"filed"}
	if got := changed.CompareEnums(map[string][]string{"LinkAnswer.status": statuses}); len(got) == 0 {
		t.Error("a changed enum: no difference found")
	}
}

// Which fields of a request are required is asked of the handler: a valid body without one of them
// is refused exactly when the document requires it.
func TestOpenAPIRequired(t *testing.T) {
	d := loadDocument(t)
	link := func() map[string]any {
		return map[string]any{"submission": naming.SubmissionPrefix + strings.Repeat("a", 32), "token": strings.Repeat("A", 43), "username": "ada-lovelace"}
	}
	crm := func() map[string]any {
		b := map[string]any{}
		raw, _ := json.Marshal(webhookBody())
		if err := json.Unmarshal(raw, &b); err != nil {
			t.Fatal(err)
		}
		return b
	}
	for _, c := range []struct {
		schema, path string
		body         func() map[string]any
		signed       bool
	}{
		{"AccessRequest", PathRequests, func() map[string]any { b := validPortal(); delete(b, "website"); return b }, false},
		{"CrmRequest", PathHubSpot, crm, true},
		{"LinkRequest", PathSubmit, link, false},
		{"ResendRequest", PathResend, func() map[string]any { return map[string]any{"email": "ada@example.com"} }, false},
	} {
		required := []string{}
		for _, r := range d.Schemas()[c.schema].(map[string]any)["required"].([]any) {
			required = append(required, r.(string))
		}
		send := func(b map[string]any) int {
			f := newFixture(t, func(cfg *Config) { cfg.ResendFloor = time.Millisecond; cfg.HoldTimeout = 20 * time.Millisecond })
			raw, _ := json.Marshal(b)
			var h map[string]string
			if c.signed {
				h = f.signedV3(raw, f.now)
			}
			return f.post(c.path, raw, h).Code
		}
		whole := c.body()
		if code := send(whole); code >= 300 {
			t.Fatalf("%s: the valid body is answered %d", c.schema, code)
		}
		raw, _ := json.Marshal(whole)
		if err := d.Check(c.schema, raw, false); err != nil {
			t.Errorf("%s: the valid body does not fit: %v", c.schema, err)
		}
		for _, r := range required {
			if _, ok := whole[r]; !ok {
				t.Errorf("%s: the test's valid body has no %s", c.schema, r)
			}
		}
		for field := range whole {
			b := c.body()
			delete(b, field)
			if refused := send(b) == http.StatusBadRequest; refused != slices.Contains(required, field) {
				t.Errorf("%s: without %s refused=%v, required=%v", c.schema, field, refused, !refused)
			}
		}
	}
}

// Every documented answer is one a handler gives, and it fits its schema.
func TestOpenAPIAnswers(t *testing.T) {
	d := loadDocument(t)
	seen := map[string]bool{}
	check := func(method, path string, want int, w *httptest.ResponseRecorder) {
		t.Helper()
		if w.Code != want {
			t.Errorf("%s %s: %d, want %d: %s", method, path, w.Code, want, w.Body)
			return
		}
		if err := d.CheckAnswer(method, path, w.Code, w.Header().Get("Content-Type"), w.Body.Bytes()); err != nil {
			t.Error(err)
			return
		}
		seen[method+" "+path+" "+strconv.Itoa(w.Code)] = true
	}
	open := func(mutate ...func(*Config)) *fixture {
		return newFixture(t, append([]func(*Config){func(c *Config) {
			c.ResendFloor = time.Millisecond
			c.ResendRatePerMinute, c.ResendBurst, c.ResendGlobalRatePerMinute = 600, 100, 600
			c.ConfirmationTTL = time.Hour
			c.Consent = testCatalog()
		}}, mutate...)...)
	}
	link := map[string]any{"submission": naming.SubmissionPrefix + strings.Repeat("a", 32), "token": strings.Repeat("A", 43), "username": "ada-lovelace"}
	resend := map[string]any{"email": "ada@example.com"}
	posts := []struct {
		path string
		body any
	}{{PathRequests, consentForm()}, {PathHubSpot, map[string]any{hsContactID: "1"}}, {PathChecks, link}, {PathSubmit, link}, {PathResend, resend}}

	// What every post route answers before it reads the body.
	small := open(func(c *Config) { c.MaxBodyBytes = 8 })
	drained := open(func(c *Config) {
		c.GlobalBurst, c.PageGlobalBurst, c.HubSpotBurst, c.ResendGlobalRatePerMinute = 1, 1, 1, 1
		c.GlobalRatePerMinute, c.PageGlobalRatePerMinute, c.HubSpotRatePerMinute = 1, 1, 1
	})
	for _, p := range posts {
		check("POST", p.path, 413, small.post(p.path, p.body, nil))
		check("POST", p.path, 415, small.post(p.path, p.body, map[string]string{"Content-Type": "text/plain"}))
		drained.post(p.path, p.body, nil)
		check("POST", p.path, 429, drained.post(p.path, p.body, nil))
	}

	// Forms: received, not valid, a consent text that is not the offered one, unavailable.
	f := open()
	check("POST", PathRequests, 202, f.post(PathRequests, consentForm(), nil))
	check("POST", PathRequests, 400, f.post(PathRequests, "{}", nil))
	stale := consentForm()
	stale["processingConsentVersion"] = "2026-06/en"
	check("POST", PathRequests, 409, f.post(PathRequests, stale, nil))

	signed := func(f *fixture, change func(map[string]any)) *httptest.ResponseRecorder {
		b := map[string]any{}
		raw, _ := json.Marshal(webhookBody())
		_ = json.Unmarshal(raw, &b)
		change(b)
		raw, _ = json.Marshal(b)
		return f.post(PathHubSpot, raw, f.signedV3(raw, f.now))
	}
	version := func(v string) func(map[string]any) {
		return func(b map[string]any) { b[hsConsentVersion] = v }
	}
	check("POST", PathHubSpot, 202, signed(f, version("2026-12/en")))
	check("POST", PathHubSpot, 409, signed(f, version("2026-06/en")))
	check("POST", PathHubSpot, 400, signed(f, func(b map[string]any) { delete(b, hsEmail) }))
	check("POST", PathHubSpot, 401, f.post(PathHubSpot, "{}", nil))
	check("POST", PathHubSpot, 404, signed(open(func(c *Config) { c.HubSpotSecret = nil }), version("2026-12/en")))

	check("POST", PathResend, 202, f.post(PathResend, resend, nil))
	check("POST", PathResend, 400, f.post(PathResend, map[string]any{"email": "no"}, nil))
	check("POST", PathResend, 404, open(func(c *Config) { c.ResendDisabled = true }).post(PathResend, resend, nil))

	broken := open()
	broken.fail = errors.New("the API server is away")
	check("POST", PathRequests, 503, broken.post(PathRequests, consentForm(), nil))
	check("POST", PathHubSpot, 503, signed(broken, version("2026-12/en")))
	for _, path := range []string{PathChecks, PathSubmit} {
		check("POST", path, 503, broken.post(path, link, nil))
	}
	check("POST", PathResend, 503, broken.post(PathResend, resend, nil))

	// The confirmation page: every status, and both shapes of a 400.
	results := []string{""} // unanswered: retry
	for r := range statusOf {
		results = append(results, r)
	}
	got := map[string]bool{}
	for _, result := range results {
		for _, path := range []string{PathChecks, PathSubmit} {
			f := open(func(c *Config) { c.HoldTimeout = 300 * time.Millisecond })
			f.controller = func(*accessrequestv1alpha1.AccessRequestConfirmation) string { return result }
			w := f.post(path, link, nil)
			check("POST", path, 200, w)
			var a linkAnswer
			_ = json.Unmarshal(w.Body.Bytes(), &a)
			got[a.Status] = true
			if (a.Username != nil) != (a.Status == StatusFiled) {
				t.Errorf("username with status %s: %s", a.Status, w.Body)
			}
		}
	}
	if len(got) != len(statusOf) {
		t.Errorf("statuses answered %v, want the %d of statusOf", got, len(statusOf))
	}
	for _, path := range []string{PathChecks, PathSubmit} {
		check("POST", path, 400, f.post(path, "{}", nil))
		rule := map[string]any{"submission": link["submission"], "token": link["token"], "username": "A"}
		w := f.post(path, rule, nil)
		check("POST", path, 400, w)
		if !bytes.Contains(w.Body.Bytes(), []byte(`"rule":`)) {
			t.Errorf("no rule named: %s", w.Body)
		}
	}

	// The two reads.
	check("GET", PathConfig, 200, f.get(PathConfig))
	check("GET", PathConfig, 404, open(func(c *Config) { c.ConfirmationTTL = 0 }).get(PathConfig))
	check("GET", PathOpenAPI, 200, f.get(PathOpenAPI))
	for _, path := range []string{PathConfig, PathOpenAPI} {
		var last *httptest.ResponseRecorder
		for i := 0; i <= configBurst; i++ {
			last = f.get(path)
		}
		check("GET", path, 429, last)
	}

	for _, r := range d.Responses() {
		if !seen[r] {
			t.Error("documented, and no handler answer was checked: " + r)
		}
	}
}

func TestOpenAPIServed(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.Version = "9.8.7" })
	w := f.get(PathOpenAPI)
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/json" || w.Header().Get("Cache-Control") != "public, max-age=300" ||
		w.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("%d %v", w.Code, w.Header())
	}
	assertNoCORS(t, w)
	var doc struct{ Info struct{ Version string } }
	if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil || doc.Info.Version != "9.8.7" {
		t.Fatalf("info.version %q: %v", doc.Info.Version, err)
	}
	if !bytes.Equal(w.Body.Bytes(), openapi.WithVersion(document, "9.8.7")) || bytes.Contains(w.Body.Bytes(), []byte(openapi.VersionPlaceholder)) {
		t.Fatal("not the file with the program's version")
	}
	// The other routes are not cached, and reading the document takes nothing from their buckets.
	drain := newFixture(t, func(c *Config) { c.ConfirmationTTL = time.Hour })
	for i := 0; i <= configBurst; i++ {
		drain.get(PathOpenAPI)
	}
	if c := drain.get(PathConfig); c.Code != http.StatusOK || c.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("config after the document: %d %q", c.Code, c.Header().Get("Cache-Control"))
	}
}

func TestOpenAPIWords(t *testing.T) {
	none(t, loadDocument(t).Forbidden())

	// Controls: the check finds what it looks for.
	for _, sentence := range []string{
		"Limited to a few calls.", "Five per minute.", "Wait before the next one.", "At most this long.", "Refused for bots.",
		"Answers whether the address exists.", "The name is derived from the address.", "Set by the installation.",
	} {
		d := loadDocument(t)
		d.Root()["info"].(map[string]any)["description"] = sentence
		if len(d.Forbidden()) == 0 {
			t.Errorf("not found: %q", sentence)
		}
	}
	d := loadDocument(t)
	d.Schemas()["ResendRequest"].(map[string]any)["maxLength"] = 5
	if len(d.Forbidden()) == 0 {
		t.Error("a bound was not found")
	}
	d = loadDocument(t)
	d.Root()["servers"] = []any{map[string]any{"url": "https://portal.example.com"}}
	if len(d.Forbidden()) == 0 {
		t.Error("a host was not found")
	}
}
