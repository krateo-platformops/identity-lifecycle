package intake

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/naming"
	"github.com/prometheus/client_golang/prometheus/testutil"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

const (
	testNS   = "krateo-access-requests"
	testBase = "https://cmp.example.com"
)

var testSecret = []byte("hubspot-app-secret-for-tests")

type fixture struct {
	t    *testing.T
	kube client.Client
	srv  *Server
	now  time.Time
	fail error // forced Create error
	// delay makes every Create take at least this long (a slow apiserver).
	delay time.Duration

	// controller, when set, answers each confirmation created (the
	// controller's result), as the controller would, shortly after.
	controller func(*accessrequestv1alpha1.AccessRequestConfirmation) string
	deletes    atomic.Int32
}

func (f *fixture) Create(ctx context.Context, obj client.Object, opts ...client.CreateOption) error {
	time.Sleep(f.delay)
	if f.fail != nil {
		return f.fail
	}
	if err := f.kube.Create(ctx, obj, opts...); err != nil {
		return err
	}
	if c, ok := obj.(*accessrequestv1alpha1.AccessRequestConfirmation); ok && f.controller != nil {
		answer := f.controller(c.DeepCopy())
		key := client.ObjectKeyFromObject(c)
		go func() {
			time.Sleep(30 * time.Millisecond)
			cur := &accessrequestv1alpha1.AccessRequestConfirmation{}
			if f.kube.Get(context.Background(), key, cur) == nil {
				cur.Status.Result = answer
				_ = f.kube.Status().Update(context.Background(), cur)
			}
		}()
	}
	return nil
}

func (f *fixture) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	return f.kube.Get(ctx, key, obj, opts...)
}

func (f *fixture) Delete(ctx context.Context, obj client.Object, opts ...client.DeleteOption) error {
	f.deletes.Add(1)
	return f.kube.Delete(ctx, obj, opts...)
}

func newFixture(t *testing.T, mutate ...func(*Config)) *fixture {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := accessrequestv1alpha1.SchemeBuilder.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, kube: fake.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&accessrequestv1alpha1.AccessRequestConfirmation{}).Build(), now: time.Now()}
	cfg := Config{
		Namespace:               testNS,
		RatePerMinute:           600,
		Burst:                   100,
		GlobalRatePerMinute:     600,
		GlobalBurst:             100,
		PageRatePerMinute:       600,
		PageBurst:               100,
		PageGlobalRatePerMinute: 600,
		PageGlobalBurst:         100,
		HoldTimeout:             2 * time.Second,
		HoldInterval:            10 * time.Millisecond,
		ExpiredFloor:            time.Millisecond, // tests that measure the floor set it
		TokenChecksPerMinute:    600,
		TokenBurst:              100,
		HubSpotSecret:           func() ([]byte, error) { return testSecret, nil },
		Verifier:                Verifier{PublicBaseURL: testBase, AllowV2: true, Now: func() time.Time { return f.now }},
	}
	for _, m := range mutate {
		m(&cfg)
	}
	f.srv = New(cfg, f, nil)
	return f
}

func validPortal() map[string]any {
	return map[string]any{
		"firstName": " Ada ", "lastName": "Lovelace", "email": "Ada@Example.com", "company": "Analytical Engines",
		"country": "gb", "phone": "+441234567890", "useCase": "evaluate\nthe platform",
		"consentProcessing": true, "consentNewsletter": true, "website": "",
	}
}

func (f *fixture) post(path string, body any, h map[string]string) *httptest.ResponseRecorder {
	f.t.Helper()
	var b []byte
	switch v := body.(type) {
	case []byte:
		b = v
	case string:
		b = []byte(v)
	default:
		b, _ = json.Marshal(v)
	}
	r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(b))
	r.Header.Set("Content-Type", "application/json")
	for k, v := range h {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	f.srv.ServeHTTP(w, r)
	return w
}

func (f *fixture) list() []accessrequestv1alpha1.AccessRequestSubmission {
	f.t.Helper()
	l := &accessrequestv1alpha1.AccessRequestSubmissionList{}
	if err := f.kube.List(context.Background(), l); err != nil {
		f.t.Fatal(err)
	}
	return l.Items
}

func assertAccepted(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	if w.Code != http.StatusAccepted || !bytes.Equal(w.Body.Bytes(), bodyAccepted) {
		t.Fatalf("want 202 %q, got %d %q", bodyAccepted, w.Code, w.Body.String())
	}
}

func assertNoCORS(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	for k := range w.Header() {
		if strings.HasPrefix(strings.ToLower(k), "access-control-") {
			t.Fatalf("a CORS header was sent: %s", k)
		}
	}
}

func TestPortalValidRequestIsFiled(t *testing.T) {
	f := newFixture(t)
	w := f.post(PathRequests, validPortal(), nil)
	assertAccepted(t, w)
	assertNoCORS(t, w)
	items := f.list()
	if len(items) != 1 {
		t.Fatalf("want 1 AccessRequest, got %d", len(items))
	}
	ar := items[0]
	if ar.Name != naming.SubmissionName("ada@example.com") || ar.Namespace != testNS {
		t.Fatalf("name %s/%s", ar.Namespace, ar.Name)
	}
	s := ar.Spec
	if s.FirstName != "Ada" || s.Email != "ada@example.com" || s.Country != "GB" ||
		s.Source != accessrequestv1alpha1.SourcePortal ||
		!s.ConsentProcessing || !s.ConsentNewsletter || s.Phone != "+441234567890" || s.HubSpotContactID != "" {
		t.Fatalf("spec %+v", s)
	}
	if len(ar.Annotations) != 0 || len(ar.Labels) != 0 {
		t.Fatalf("the intake sets no annotation or label (the decided-by stamp is server-side): %v %v", ar.Annotations, ar.Labels)
	}
}

func TestPortalNoEnumeration(t *testing.T) {
	f := newFixture(t)
	valid := f.post(PathRequests, validPortal(), nil)

	dup := validPortal()
	dup["email"] = "ADA@example.com" // the same address
	dup["company"] = "Changed"
	duplicate := f.post(PathRequests, dup, nil)

	hp := validPortal()
	hp["email"] = "bot@example.com"
	hp["website"] = "https://spam.example"
	honeypot := f.post(PathRequests, hp, nil)

	for name, w := range map[string]*httptest.ResponseRecorder{"valid": valid, "duplicate": duplicate, "honeypot": honeypot} {
		assertAccepted(t, w)
		if w.Body.String() != valid.Body.String() || len(w.Header()) != len(valid.Header()) {
			t.Fatalf("%s: the answer differs from a new request's", name)
		}
		for k, v := range valid.Header() {
			if strings.Join(w.Header()[k], ",") != strings.Join(v, ",") {
				t.Fatalf("%s: header %s differs", name, k)
			}
		}
	}
	items := f.list()
	if len(items) != 1 {
		t.Fatalf("duplicate and honeypot must create nothing: %d requests", len(items))
	}
	if items[0].Spec.Company != "Analytical Engines" {
		t.Fatal("a duplicate must change nothing")
	}
}

func TestPortalValidation(t *testing.T) {
	cases := map[string]struct {
		set  map[string]any
		del  []string
		want []string
	}{
		"bad email":                 {set: map[string]any{"email": "Ada <ada@example.com>"}, want: []string{"email"}},
		"email without domain":      {set: map[string]any{"email": "ada@"}, want: []string{"email"}},
		"unknown country":           {set: map[string]any{"country": "XX"}, want: []string{"country"}},
		"phone not E.164":           {set: map[string]any{"phone": "0039 123"}, want: []string{"phone"}},
		"a username (chosen later)": {set: map[string]any{"username": "ada"}, want: []string{"body"}},
		"no consent":                {set: map[string]any{"consentProcessing": false}, want: []string{"consentProcessing"}},
		"control character":         {set: map[string]any{"firstName": "A\u0000da"}, want: []string{"firstName"}},
		"company too long":          {set: map[string]any{"company": strings.Repeat("c", 201)}, want: []string{"company"}},
		"missing fields":            {del: []string{"lastName", "useCase"}, want: []string{"lastName", "useCase"}},
		"several, sorted":           {set: map[string]any{"phone": "1", "email": "x"}, want: []string{"email", "phone"}},
		"unknown field":             {set: map[string]any{"role": "admin"}, want: []string{"body"}},
		"wrong type":                {set: map[string]any{"consentProcessing": "yes"}, want: []string{"body"}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			body := validPortal()
			for k, v := range c.set {
				body[k] = v
			}
			for _, k := range c.del {
				delete(body, k)
			}
			w := f.post(PathRequests, body, nil)
			if w.Code != http.StatusBadRequest {
				t.Fatalf("want 400, got %d %s", w.Code, w.Body.String())
			}
			var got struct{ Fields []string }
			_ = json.Unmarshal(w.Body.Bytes(), &got)
			if strings.Join(got.Fields, ",") != strings.Join(c.want, ",") {
				t.Fatalf("fields %v, want %v", got.Fields, c.want)
			}
			if len(f.list()) != 0 {
				t.Fatal("an invalid request created an AccessRequest")
			}
		})
	}
	t.Run("malformed JSON", func(t *testing.T) {
		f := newFixture(t)
		if w := f.post(PathRequests, `{"firstName":`, nil); w.Code != http.StatusBadRequest {
			t.Fatalf("want 400, got %d", w.Code)
		}
		if w := f.post(PathRequests, `{} {}`, nil); w.Code != http.StatusBadRequest {
			t.Fatalf("trailing data: want 400, got %d", w.Code)
		}
	})
}

func TestResponseClasses(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.MaxBodyBytes = 1024 })

	r := httptest.NewRequest(http.MethodGet, PathRequests, nil)
	w := httptest.NewRecorder()
	f.srv.ServeHTTP(w, r)
	if w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != http.MethodPost {
		t.Fatalf("GET: want 405 Allow POST, got %d", w.Code)
	}

	r = httptest.NewRequest(http.MethodOptions, PathRequests, nil)
	r.Header.Set("Origin", "https://evil.example")
	r.Header.Set("Access-Control-Request-Method", "POST")
	w = httptest.NewRecorder()
	f.srv.ServeHTTP(w, r)
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("a CORS preflight must fail, got %d", w.Code)
	}
	assertNoCORS(t, w)

	r = httptest.NewRequest(http.MethodPost, PathRequests, strings.NewReader("firstName=a"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w = httptest.NewRecorder()
	f.srv.ServeHTTP(w, r)
	if w.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("a form post: want 415, got %d", w.Code)
	}

	big := validPortal()
	big["useCase"] = strings.Repeat("x", 2000)
	if w := f.post(PathRequests, big, nil); w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("over the body cap: want 413, got %d", w.Code)
	}

	r = httptest.NewRequest(http.MethodPost, "/other", nil)
	w = httptest.NewRecorder()
	f.srv.ServeHTTP(w, r)
	if w.Code != http.StatusNotFound {
		t.Fatalf("unknown path: want 404, got %d", w.Code)
	}
	if len(f.list()) != 0 {
		t.Fatal("nothing may be created")
	}
}

func TestQuotaAndApiserverFailuresAre503(t *testing.T) {
	gr := schema.GroupResource{Group: accessrequestv1alpha1.Group, Resource: "accessrequests"}
	for name, err := range map[string]error{
		"quota exceeded": kerrors.NewForbidden(gr, "ar-x", errString(`exceeded quota: access-requests, requested: count/accessrequests.identity.krateo.io=1`)),
		"apiserver down": kerrors.NewServiceUnavailable("etcd"),
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.fail = err
			w := f.post(PathRequests, validPortal(), nil)
			if w.Code != http.StatusServiceUnavailable || !bytes.Equal(w.Body.Bytes(), bodyUnavailable) {
				t.Fatalf("want 503, got %d %s", w.Code, w.Body.String())
			}
		})
	}
}

type errString string

func (e errString) Error() string { return string(e) }

func TestPerClientRateLimit(t *testing.T) {
	trusted, _ := parseCIDRs("10.0.0.0/8")
	f := newFixture(t, func(c *Config) { c.RatePerMinute, c.Burst, c.TrustedProxies = 1, 2, trusted })
	send := func(peer, xff string) int {
		body, _ := json.Marshal(validPortal())
		r := httptest.NewRequest(http.MethodPost, PathRequests, bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.RemoteAddr = net.JoinHostPort(peer, "4000")
		if xff != "" {
			r.Header.Set("X-Forwarded-For", xff)
		}
		w := httptest.NewRecorder()
		f.srv.ServeHTTP(w, r)
		return w.Code
	}
	// Through the trusted gateway: the client is the forwarded address.
	for i := 0; i < 2; i++ {
		if c := send("10.1.2.3", "198.51.100.7"); c != http.StatusAccepted {
			t.Fatalf("within the burst: got %d", c)
		}
	}
	if c := send("10.1.2.3", "198.51.100.7"); c != http.StatusTooManyRequests {
		t.Fatalf("over the burst: want 429, got %d", c)
	}
	// Another client behind the same gateway has its own bucket.
	if c := send("10.1.2.3", "198.51.100.8"); c != http.StatusAccepted {
		t.Fatalf("another client: got %d", c)
	}
	// An untrusted peer cannot choose its bucket with X-Forwarded-For.
	for i := 0; i < 2; i++ {
		send("203.0.113.9", "198.51.100."+strconv.Itoa(20+i))
	}
	if c := send("203.0.113.9", "198.51.100.99"); c != http.StatusTooManyRequests {
		t.Fatalf("a spoofed X-Forwarded-For escaped the limit: got %d", c)
	}
}

// --- the HubSpot webhook ----------------------------------------------------

func webhookBody() map[string]any {
	return map[string]any{
		"hs_object_id": json.Number("98765"), "firstname": "Grace", "lastname": "Hopper", "email": "grace@example.com",
		"company": "Navy", "country": "US", "phone": "",
		"krateo_demo_use_case": "compilers", "consent_processing": "true", "consent_newsletter": false,
		"submitted_at":        strconv.FormatInt(time.Now().Add(-time.Minute).UnixMilli(), 10),
		"some_other_property": "ignored",
	}
}

func (f *fixture) signedV3(body []byte, at time.Time) map[string]string {
	ts := strconv.FormatInt(at.UnixMilli(), 10)
	return map[string]string{
		HeaderSignatureV3: SignV3(testSecret, http.MethodPost, decodeV3URI(testBase+PathHubSpot), body, ts),
		HeaderTimestamp:   ts,
	}
}

func TestWebhookValidV3CreatesTheRequest(t *testing.T) {
	f := newFixture(t)
	body, _ := json.Marshal(webhookBody())
	w := f.post(PathHubSpot, body, f.signedV3(body, f.now.Add(-time.Minute)))
	assertAccepted(t, w)
	items := f.list()
	if len(items) != 1 {
		t.Fatalf("want 1 AccessRequest, got %d", len(items))
	}
	s := items[0].Spec
	if s.Source != accessrequestv1alpha1.SourceAgentiko || s.HubSpotContactID != "98765" ||
		s.Email != "grace@example.com" || !s.ConsentProcessing || s.ConsentNewsletter {
		t.Fatalf("spec %+v", s)
	}
	// The same contact again (a HubSpot retry, or a replay within the window): same answer, nothing changed.
	assertAccepted(t, f.post(PathHubSpot, body, f.signedV3(body, f.now)))
	if len(f.list()) != 1 {
		t.Fatal("a repeated webhook created a second request")
	}
}

func TestWebhookValidV2CreatesTheRequest(t *testing.T) {
	f := newFixture(t)
	body, _ := json.Marshal(webhookBody())
	h := map[string]string{HeaderVersion: "v2", HeaderSignature: SignV2(testSecret, http.MethodPost, testBase+PathHubSpot, body)}
	assertAccepted(t, f.post(PathHubSpot, body, h))
	if len(f.list()) != 1 {
		t.Fatal("want the request")
	}
}

func TestWebhookRefusesBeforeParsing(t *testing.T) {
	good, _ := json.Marshal(webhookBody())
	cases := map[string]func(f *fixture) (body []byte, h map[string]string){
		"no signature": func(f *fixture) ([]byte, map[string]string) { return good, nil },
		"bad signature": func(f *fixture) ([]byte, map[string]string) {
			h := f.signedV3(good, f.now)
			h[HeaderSignatureV3] = SignV3([]byte("another-secret"), http.MethodPost, testBase+PathHubSpot, good, h[HeaderTimestamp])
			return good, h
		},
		"stale timestamp": func(f *fixture) ([]byte, map[string]string) {
			return good, f.signedV3(good, f.now.Add(-6*time.Minute))
		},
		"tampered body": func(f *fixture) ([]byte, map[string]string) {
			h := f.signedV3(good, f.now)
			return bytes.Replace(good, []byte("grace@"), []byte("mallory@"), 1), h
		},
		"invalid JSON, unsigned (refused as unsigned, not as invalid)": func(f *fixture) ([]byte, map[string]string) {
			return []byte(`{"email":`), nil
		},
	}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			body, h := mk(f)
			w := f.post(PathHubSpot, body, h)
			if w.Code != http.StatusUnauthorized || !bytes.Equal(w.Body.Bytes(), bodyUnauthorized) {
				t.Fatalf("want 401, got %d %s", w.Code, w.Body.String())
			}
			if len(f.list()) != 0 {
				t.Fatal("a refused webhook created a request")
			}
		})
	}
}

func TestWebhookValidation(t *testing.T) {
	f := newFixture(t)
	b := webhookBody()
	delete(b, "hs_object_id")
	b["country"] = "Italy"
	b["consent_processing"] = "false"
	body, _ := json.Marshal(b)
	w := f.post(PathHubSpot, body, f.signedV3(body, f.now))
	var got struct{ Fields []string }
	_ = json.Unmarshal(w.Body.Bytes(), &got)
	if w.Code != http.StatusBadRequest || strings.Join(got.Fields, ",") != "consentProcessing,country,hubspotContactId" {
		t.Fatalf("want 400 [consentProcessing country hubspotContactId], got %d %v", w.Code, got.Fields)
	}
}

func TestWebhookDisabledWithoutSecret(t *testing.T) {
	for name, sec := range map[string]func() ([]byte, error){
		"no secret source": nil,
		"empty secret":     func() ([]byte, error) { return nil, nil },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, func(c *Config) { c.HubSpotSecret = sec })
			body, _ := json.Marshal(webhookBody())
			if w := f.post(PathHubSpot, body, f.signedV3(body, f.now)); w.Code != http.StatusNotFound {
				t.Fatalf("want 404, got %d", w.Code)
			}
		})
	}
}

func TestRequestNameIsPerEmail(t *testing.T) {
	a, b := RequestName("Ada@Example.com "), RequestName("ada@example.com")
	if a != b || len(a) > 63 || !strings.HasPrefix(a, "ar-") {
		t.Fatalf("names %q %q", a, b)
	}
	if RequestName("other@example.com") == a {
		t.Fatal("two emails, one name")
	}
}

// The forms carry no username: one in the webhook body is ignored (keys not
// listed are), and the portal refuses it as an unknown field.
func TestFormsCarryNoUsername(t *testing.T) {
	f := newFixture(t)
	b := webhookBody()
	b["krateo_demo_username"] = "grace"
	body, _ := json.Marshal(b)
	assertAccepted(t, f.post(PathHubSpot, body, f.signedV3(body, f.now)))
	raw, _ := json.Marshal(f.list()[0].Spec)
	if strings.Contains(string(raw), "username") {
		t.Fatalf("a username reached the submission: %s", raw)
	}
}

// A v2 webhook replayed after the freshness window, or without the signed
// timestamp, creates nothing.
func TestWebhookV2ReplayIsRefused(t *testing.T) {
	for name, ts := range map[string]any{
		"stale (1 hour)": strconv.FormatInt(time.Now().Add(-time.Hour).UnixMilli(), 10),
		"no timestamp":   nil,
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			b := webhookBody()
			if ts == nil {
				delete(b, "submitted_at")
			} else {
				b["submitted_at"] = ts
			}
			body, _ := json.Marshal(b)
			h := map[string]string{HeaderVersion: "v2", HeaderSignature: SignV2(testSecret, http.MethodPost, testBase+PathHubSpot, body)}
			if w := f.post(PathHubSpot, body, h); w.Code != http.StatusUnauthorized {
				t.Fatalf("want 401, got %d %s", w.Code, w.Body.String())
			}
			if len(f.list()) != 0 {
				t.Fatal("a replayed v2 webhook created a request")
			}
		})
	}
}

func TestGlobalCapOnTopOfPerClient(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.RatePerMinute, c.Burst, c.GlobalRatePerMinute, c.GlobalBurst = 60, 50, 1, 3 })
	codes := []int{}
	for i := 0; i < 5; i++ {
		body, _ := json.Marshal(validPortal())
		r := httptest.NewRequest(http.MethodPost, PathRequests, bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.RemoteAddr = net.JoinHostPort("198.51.100."+strconv.Itoa(10+i), "4000") // a new client each time
		w := httptest.NewRecorder()
		f.srv.ServeHTTP(w, r)
		codes = append(codes, w.Code)
	}
	if fmt.Sprint(codes) != "[202 202 202 429 429]" {
		t.Fatalf("five clients against a global burst of 3: got %v", codes)
	}
	if n := testutil.ToFloat64(f.srv.Metrics().limited.WithLabelValues("portal", "global")); n != 2 {
		t.Fatalf("global refusals counted %v, want 2", n)
	}
}

func TestIPv6IsKeyedPerSlash64(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.RatePerMinute, c.Burst = 1, 2 })
	send := func(peer string) int {
		body, _ := json.Marshal(validPortal())
		r := httptest.NewRequest(http.MethodPost, PathRequests, bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.RemoteAddr = net.JoinHostPort(peer, "4000")
		w := httptest.NewRecorder()
		f.srv.ServeHTTP(w, r)
		return w.Code
	}
	// Three addresses in one /64 share a bucket of 2.
	got := []int{send("2001:db8:1:2::1"), send("2001:db8:1:2::ffff"), send("2001:db8:1:2:abcd::9")}
	if fmt.Sprint(got) != "[202 202 429]" {
		t.Fatalf("one /64: got %v", got)
	}
	// Another /64 has its own.
	if c := send("2001:db8:1:3::1"); c != http.StatusAccepted {
		t.Fatalf("another /64: got %d", c)
	}
}

// Right after the install the quota controller has not computed the quota's usage, and the
// apiserver refuses every counted create: a 503 told apart from the cap and from a plain 403.
func TestQuotaPendingIsToldApart(t *testing.T) {
	gr := schema.GroupResource{Group: accessrequestv1alpha1.Group, Resource: "accessrequestsubmissions"}
	for _, tc := range []struct {
		name, path, route string
		body              any
		err               error
		reason            string
	}{
		{"pending, request", PathRequests, "portal", validPortal(),
			kerrors.NewForbidden(gr, "sub-x", errString("status unknown for quota: identity-lifecycle-access-request-submissions, resources: count/accessrequestsubmissions.identity.krateo.io")), reasonQuotaPending},
		{"pending, check", PathChecks, "check",
			map[string]string{"submission": naming.SubmissionName("ada@example.com"), "token": strings.Repeat("A", 43), "username": "ada"},
			kerrors.NewForbidden(gr, "sub-x", errString("status unknown for quota: identity-lifecycle-access-request-submissions")), reasonQuotaPending},
		{"cap, submit", PathSubmit, "submit",
			map[string]string{"submission": naming.SubmissionName("ada@example.com"), "token": strings.Repeat("A", 43), "username": "ada"},
			kerrors.NewForbidden(gr, "sub-x", errString("exceeded quota: identity-lifecycle-access-request-submissions")), reasonCap},
		{"a plain 403", PathRequests, "portal", validPortal(),
			kerrors.NewForbidden(gr, "sub-x", errString("RBAC: denied")), "apiserver"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.fail = tc.err
			var warned []string
			f.srv.SetWarn(func(msg string, _ ...any) { warned = append(warned, msg) })
			w := f.post(tc.path, tc.body, nil)
			if w.Code != http.StatusServiceUnavailable || !bytes.Equal(w.Body.Bytes(), bodyUnavailable) {
				t.Fatalf("want the generic 503, got %d %s", w.Code, w.Body.String())
			}
			for _, r := range []string{reasonCap, reasonQuotaPending, "apiserver"} {
				want := 0.0
				if r == tc.reason {
					want = 1
				}
				if n := testutil.ToFloat64(f.srv.Metrics().unavailable.WithLabelValues(tc.route, r)); n != want {
					t.Fatalf("reason %q counted %v, want %v", r, n, want)
				}
			}
			if tc.reason == reasonQuotaPending && (len(warned) != 1 || warned[0] != quotaPendingWarning) {
				t.Fatalf("want one WARN naming the pending quota, got %v", warned)
			}
		})
	}
}

func TestCapReachedIsCounted(t *testing.T) {
	gr := schema.GroupResource{Group: accessrequestv1alpha1.Group, Resource: "accessrequests"}
	f := newFixture(t)
	f.fail = kerrors.NewForbidden(gr, "ar-x", errString("exceeded quota: identity-lifecycle-access-requests"))
	var warned []string
	f.srv.SetWarn(func(msg string, _ ...any) { warned = append(warned, msg) })
	f.post(PathRequests, validPortal(), nil)
	if n := testutil.ToFloat64(f.srv.Metrics().unavailable.WithLabelValues("portal", "cap")); n != 1 {
		t.Fatalf("cap 503 counted %v, want 1", n)
	}
	if len(warned) != 1 || !strings.Contains(warned[0], "cap is reached") {
		t.Fatalf("want one WARN naming the cap, got %v", warned)
	}
}

// The phone is normalised before its E.164 check, on both routes: whitespace
// (spaces, tabs, no-break spaces) is removed, nothing else. An empty or absent
// phone stays valid (it is optional).
func TestPhoneWhitespaceIsRemoved(t *testing.T) {
	for in, want := range map[string]string{
		"+39 333 123 4567":  "+393331234567",
		"+39\t333 123 4567": "+393331234567",
		" +441234567890 ":   "+441234567890",
		"":                  "",
		"   ":               "",
	} {
		for _, route := range []string{"portal", "webhook"} {
			f := newFixture(t)
			var w *httptest.ResponseRecorder
			if route == "portal" {
				p := validPortal()
				p["phone"] = in
				w = f.post(PathRequests, p, nil)
			} else {
				b := webhookBody()
				b["phone"] = in
				body, _ := json.Marshal(b)
				w = f.post(PathHubSpot, body, f.signedV3(body, f.now))
			}
			assertAccepted(t, w)
			if got := f.list()[0].Spec.Phone; got != want {
				t.Fatalf("%s %q: stored %q, want %q", route, in, got, want)
			}
		}
	}
	f := newFixture(t)
	p := validPortal()
	delete(p, "phone")
	assertAccepted(t, f.post(PathRequests, p, nil))
	for _, bad := range []string{"+39-333-1234567", "+39 (333) 1234567", "39 333 123 4567", "+39 333 abc"} {
		for _, route := range []string{"portal", "webhook"} {
			f := newFixture(t)
			var w *httptest.ResponseRecorder
			if route == "portal" {
				p := validPortal()
				p["phone"] = bad
				w = f.post(PathRequests, p, nil)
			} else {
				b := webhookBody()
				b["phone"] = bad
				body, _ := json.Marshal(b)
				w = f.post(PathHubSpot, body, f.signedV3(body, f.now))
			}
			if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `"phone"`) {
				t.Fatalf("%s %q: want 400 naming phone, got %d %s", route, bad, w.Code, w.Body.String())
			}
		}
	}
}

// The HubSpot webhook draws its own bucket, never the forms' (second review,
// finding 4): a burst of form spam does not stall the webhook, and the
// webhook's bucket running dry does not refuse a form.
func TestWebhookAndFormsDrawSeparateBuckets(t *testing.T) {
	f := newFixture(t, func(c *Config) {
		c.GlobalRatePerMinute, c.GlobalBurst = 1, 1
		c.HubSpotRatePerMinute, c.HubSpotBurst = 1, 1
	})
	assertAccepted(t, f.post(PathRequests, validPortal(), nil))
	if w := f.post(PathRequests, validPortal(), nil); w.Code != http.StatusTooManyRequests {
		t.Fatalf("the forms' shared bucket (burst 1) is spent: want 429, got %d", w.Code)
	}
	body, _ := json.Marshal(webhookBody())
	assertAccepted(t, f.post(PathHubSpot, body, f.signedV3(body, f.now)))
	if w := f.post(PathHubSpot, body, f.signedV3(body, f.now)); w.Code != http.StatusTooManyRequests {
		t.Fatalf("the webhook's bucket (burst 1) is spent: want 429, got %d", w.Code)
	}
	if n := testutil.ToFloat64(f.srv.Metrics().limited.WithLabelValues("hubspot", "global")); n != 1 {
		t.Fatalf("webhook refusals counted %v, want 1", n)
	}
}

// The webhook has no per-client bucket: HubSpot's senders share addresses,
// so one sender address may use the whole webhook bucket.
func TestWebhookIsNotLimitedPerClient(t *testing.T) {
	f := newFixture(t, func(c *Config) {
		c.RatePerMinute, c.Burst = 1, 1
		c.HubSpotRatePerMinute, c.HubSpotBurst = 600, 5
	})
	for i := 0; i < 5; i++ {
		b := webhookBody()
		b["hs_object_id"], b["email"] = json.Number(strconv.Itoa(1000+i)), "u"+strconv.Itoa(i)+"@example.com"
		body, _ := json.Marshal(b)
		assertAccepted(t, f.post(PathHubSpot, body, f.signedV3(body, f.now)))
	}
}
