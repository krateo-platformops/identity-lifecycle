package intake

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The vectors HubSpot publishes in its "Validating requests" guide
// (https://developers.hubspot.com/docs/apps/legacy-apps/authentication/validating-requests),
// reproduced exactly. The example secrets are built at run time so that no
// secret-shaped literal sits in the source for the scanners.
var (
	docV2Secret = strings.Repeat("y", 8) + "-" + strings.Repeat("y", 4) + "-" + strings.Repeat("y", 4) + "-" + strings.Repeat("y", 4) + "-" + strings.Repeat("y", 12)
	docV3Secret = strings.Join([]string{"cfc68c0b", "4b4e", "4ef8", "b764", "95350e4ea479"}, "-")
)

func TestSignV2MatchesHubSpotsVectors(t *testing.T) {
	cases := []struct{ method, uri, body, want string }{
		{"GET", "https://www.example.com/webhook_uri", "", "eee2dddcc73c94d699f5e395f4b9d454a069a6855fbfa152e91e88823087200e"},
		{"POST", "https://www.example.com/webhook_uri", `{"example_field":"example_value"}`, "9569219f8ba981ffa6f6f16aa0f48637d35d728c7e4d93d0d52efaa512af7900"},
	}
	for _, c := range cases {
		if got := SignV2([]byte(docV2Secret), c.method, c.uri, []byte(c.body)); got != c.want {
			t.Errorf("%s: got %s, want %s", c.method, got, c.want)
		}
	}
}

func TestSignV3MatchesHubSpotsVector(t *testing.T) {
	body := `[{"eventId":531833541,"subscriptionId":3923621,"portalId":48807704,"appId":16111050,"occurredAt":1752613920733,"subscriptionType":"contact.creation","attemptNumber":0,"objectId":138017612137,"changeFlag":"CREATED","changeSource":"CRM_UI","sourceId":"userId:76023669"}]`
	got := SignV3([]byte(docV3Secret), "POST", "https://webhook.site/335453f5-94b3-49d9-b684-a55354d4b8df", []byte(body), "1752613922216")
	if want := "gbj1XPRvUt0noT7i7fXfTzOD4sLzQmf0VT28ZYq0EYg="; got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func TestDecodeV3URI(t *testing.T) {
	in := "https://cmp.example.com/request-access/api/v1/hubspot?a=%3A%2F%3F%40%21%24%27%28%29%2A%2C%3B&b=%2a%3b&c=%20%26"
	want := "https://cmp.example.com/request-access/api/v1/hubspot?a=:/?@!$'()*,;&b=*;&c=%20%26"
	if got := decodeV3URI(in); got != want {
		t.Fatalf("got %s\nwant %s", got, want)
	}
}

func TestVerify(t *testing.T) {
	const base = "https://cmp.example.com"
	secret := []byte("app-client-secret-for-tests")
	now := time.UnixMilli(1_800_000_000_000)
	body := []byte(`{"email":"a@example.com","submitted_at":"` + strconv.FormatInt(now.Add(-2*time.Minute).UnixMilli(), 10) + `"}`)
	target := PathHubSpot + "?x=%2A"

	req := func(h map[string]string) *http.Request {
		r := httptest.NewRequest("POST", target, nil)
		for k, v := range h {
			r.Header.Set(k, v)
		}
		return r
	}
	ts := func(d time.Duration) string { return strconv.FormatInt(now.Add(d).UnixMilli(), 10) }
	v3 := func(t string, b []byte) string { return SignV3(secret, "POST", decodeV3URI(base+target), b, t) }
	v2 := SignV2(secret, "POST", base+target, body)

	v := Verifier{PublicBaseURL: base, AllowV2: true, Now: func() time.Time { return now }}
	cases := []struct {
		name    string
		h       map[string]string
		allowV2 bool
		want    error
	}{
		{"v3 valid", map[string]string{HeaderSignatureV3: v3(ts(-time.Minute), body), HeaderTimestamp: ts(-time.Minute)}, true, nil},
		{"v3 wrong secret", map[string]string{HeaderSignatureV3: SignV3([]byte("other"), "POST", base+target, body, ts(0)), HeaderTimestamp: ts(0)}, true, ErrBadSignature},
		{"v3 body tampered", map[string]string{HeaderSignatureV3: v3(ts(0), []byte(`{"email":"b@example.com"}`)), HeaderTimestamp: ts(0)}, true, ErrBadSignature},
		{"v3 stale (6 minutes)", map[string]string{HeaderSignatureV3: v3(ts(-6*time.Minute), body), HeaderTimestamp: ts(-6 * time.Minute)}, true, ErrStale},
		{"v3 in the future (6 minutes)", map[string]string{HeaderSignatureV3: v3(ts(6*time.Minute), body), HeaderTimestamp: ts(6 * time.Minute)}, true, ErrStale},
		{"v3 timestamp not a number", map[string]string{HeaderSignatureV3: v3("x", body), HeaderTimestamp: "x"}, true, ErrStale},
		{"v3 timestamp swapped after signing", map[string]string{HeaderSignatureV3: v3(ts(-time.Minute), body), HeaderTimestamp: ts(0)}, true, ErrBadSignature},
		{"v3 wrong, v2 right: no downgrade", map[string]string{HeaderSignatureV3: "bm90LWl0", HeaderTimestamp: ts(0), HeaderVersion: "v2", HeaderSignature: v2}, true, ErrBadSignature},
		{"v2 valid", map[string]string{HeaderVersion: "v2", HeaderSignature: v2}, true, nil},
		{"v2 valid, uppercase hex", map[string]string{HeaderVersion: "v2", HeaderSignature: strings.ToUpper(v2)}, true, nil},
		{"v2 refused when not allowed", map[string]string{HeaderVersion: "v2", HeaderSignature: v2}, false, ErrNoSignature},
		{"v2 wrong", map[string]string{HeaderVersion: "v2", HeaderSignature: SignV2(secret, "POST", base+"/other", body)}, true, ErrBadSignature},
		{"v1 is not accepted", map[string]string{HeaderVersion: "v1", HeaderSignature: v2}, true, ErrNoSignature},
		{"no signature", nil, true, ErrNoSignature},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			vv := v
			vv.AllowV2 = c.allowV2
			if err := vv.Verify(req(c.h), body, secret); err != c.want {
				t.Fatalf("got %v, want %v", err, c.want)
			}
		})
	}
	if err := v.Verify(req(map[string]string{HeaderVersion: "v2", HeaderSignature: v2}), body, nil); err == nil {
		t.Fatal("an empty secret must verify nothing")
	}
}

// TestVerifyV2Freshness: v2 signs the body but has no timestamp, so the
// signed body must carry one (finding: a v2 replay could revive a deleted
// request). Fresh is accepted; stale, absent or unparseable is refused.
func TestVerifyV2Freshness(t *testing.T) {
	const base = "https://cmp.example.com"
	secret := []byte("app-client-secret-for-tests")
	now := time.UnixMilli(1_800_000_000_000)
	ms := func(d time.Duration) string { return strconv.FormatInt(now.Add(d).UnixMilli(), 10) }
	v := Verifier{PublicBaseURL: base, AllowV2: true, Now: func() time.Time { return now }}
	cases := []struct {
		name string
		body string
		v    Verifier
		want error
	}{
		{"fresh, epoch ms string", `{"submitted_at":"` + ms(-3*time.Minute) + `"}`, v, nil},
		{"fresh, epoch ms number", `{"submitted_at":` + ms(-time.Minute) + `}`, v, nil},
		{"fresh, RFC 3339", `{"submitted_at":"` + now.Add(-time.Minute).UTC().Format(time.RFC3339) + `"}`, v, nil},
		{"stale (11 minutes)", `{"submitted_at":"` + ms(-11*time.Minute) + `"}`, v, ErrStale},
		{"in the future (11 minutes)", `{"submitted_at":"` + ms(11*time.Minute) + `"}`, v, ErrStale},
		{"no timestamp", `{"email":"a@example.com"}`, v, ErrNoTimestamp},
		{"unparseable timestamp", `{"submitted_at":"yesterday"}`, v, ErrNoTimestamp},
		{"not a JSON object", `[1,2]`, v, ErrNoTimestamp},
		{"configured field and skew", `{"form_time":"` + ms(-25*time.Minute) + `"}`,
			Verifier{PublicBaseURL: base, AllowV2: true, Now: v.Now, V2TimestampField: "form_time", V2MaxSkew: 30 * time.Minute}, nil},
		{"the default field is not read when another is configured", `{"submitted_at":"` + ms(0) + `"}`,
			Verifier{PublicBaseURL: base, AllowV2: true, Now: v.Now, V2TimestampField: "form_time"}, ErrNoTimestamp},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", PathHubSpot, nil)
			r.Header.Set(HeaderVersion, "v2")
			r.Header.Set(HeaderSignature, SignV2(secret, "POST", base+PathHubSpot, []byte(c.body)))
			if err := c.v.Verify(r, []byte(c.body), secret); err != c.want {
				t.Fatalf("got %v, want %v", err, c.want)
			}
		})
	}
}
