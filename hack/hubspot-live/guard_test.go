package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func guardServer(t *testing.T, status int, body string) (*api, *int32) {
	t.Helper()
	var n int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&n, 1)
		if r.URL.Path != accountDetailsPath || r.Header.Get("Authorization") != "Bearer tok" {
			t.Errorf("unexpected request %s", r.URL.Path)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return newAPI(srv.URL, "tok"), &n
}

func TestGuardPassesOnlyADeveloperTestAccount(t *testing.T) {
	for _, c := range []struct {
		name   string
		status int
		body   string
		ok     bool
	}{
		{"developer test", 200, `{"portalId":123,"accountType":"DEVELOPER_TEST","dataHostingLocation":"eu1","uiDomain":"app-eu1.hubspot.com"}`, true},
		{"standard", 200, `{"portalId":123,"accountType":"STANDARD"}`, false},
		{"sandbox", 200, `{"portalId":123,"accountType":"SANDBOX"}`, false},
		{"legacy developer", 200, `{"portalId":123,"accountType":"APP_DEVELOPER"}`, false},
		{"unknown type", 200, `{"portalId":123,"accountType":"SOMETHING_NEW"}`, false},
		{"type missing", 200, `{"portalId":123}`, false},
		{"lower case is not the type", 200, `{"portalId":123,"accountType":"developer_test"}`, false},
		{"no portal id", 200, `{"accountType":"DEVELOPER_TEST"}`, false},
		{"refused", 403, `{"message":"missing scope"}`, false},
		{"not found", 404, `{}`, false},
		{"server error", 500, ``, false},
		{"unreadable", 200, `<html>`, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			a, n := guardServer(t, c.status, c.body)
			acc, err := checkAccount(context.Background(), a)
			if (err == nil) != c.ok {
				t.Fatalf("err %v, ok want %v", err, c.ok)
			}
			if c.ok && (acc.PortalID != 123 || acc.Hosting != "eu1") {
				t.Fatalf("%+v", acc)
			}
			if atomic.LoadInt32(n) != 1 {
				t.Fatalf("the guard sent %d requests", *n)
			}
			if err != nil && strings.Contains(err.Error(), "tok") {
				t.Fatalf("the error names the token: %v", err)
			}
		})
	}
	// an unreachable HubSpot ends the program too
	if _, err := checkAccount(context.Background(), newAPI("http://127.0.0.1:1", "tok")); err == nil {
		t.Fatal("an unreachable account endpoint must refuse")
	}
}

func TestAllowedDomain(t *testing.T) {
	for d, want := range map[string]bool{
		"example.com": true, "mail.example.org": true, "example.net": true, "a.test": true, "x.invalid": true, "foo.example": true,
		"gmail.com": false, "example.com.evil.io": false, "notexample.com": false, "": false, "a@example.com": false, "example.co": false,
	} {
		if allowedDomain(d) != want {
			t.Errorf("%q: want %v", d, want)
		}
	}
}

func TestTemplateNamesNoPersonOrObject(t *testing.T) {
	for in, want := range map[string]string{
		"/crm/v3/objects/contacts/42?idProperty=email":              "/crm/v3/objects/contacts/{id}",
		"/crm/v3/objects/contacts/a%40example.com?idProperty=email": "/crm/v3/objects/contacts/{email}",
		"/communication-preferences/v3/status/email/a@example.com":  "/communication-preferences/v3/status/email/{email}",
		"/marketing/v3/forms/0a1b2c3d-1111-2222-3333-444455556666":  "/marketing/v3/forms/{guid}",
		"/crm/v3/objects/contacts/gdpr-delete":                      "/crm/v3/objects/contacts/gdpr-delete",
	} {
		if got := template(in); got != want {
			t.Errorf("%s -> %s, want %s", in, got, want)
		}
	}
}

func TestFormsURL(t *testing.T) {
	if formsURL("") != "https://api.hsforms.com" || formsURL("na1") != "https://api.hsforms.com" || formsURL("eu1") != "https://api-eu1.hsforms.com" {
		t.Fatal("forms host")
	}
}

func TestOwnAddress(t *testing.T) {
	for e, want := range map[string]bool{
		"krateo-live-abc-x-1@example.com": true, "KRATEO-LIVE-abc@Example.org": true, "krateo-live-abc@x.test": true,
		"krateo-live-abc@gmail.com": false, "someone@example.com": false, "krateo-live-@": false, "": false, "xkrateo-live-a@example.com": false,
	} {
		if ownAddress(e) != want {
			t.Errorf("%q: want %v", e, want)
		}
	}
}

func TestRedact(t *testing.T) {
	for in, want := range map[string]string{
		"Portal 12345678 is not allowed":                                               "Portal <n> is not allowed",
		`The key "My service key" lacks scope`:                                         "The key <text> lacks scope",
		"token pat-na1-abcdef123456 refused":                                           "token <key> refused",
		"contact a@example.com not found":                                              "contact <address> not found",
		"missing [crm.objects.contacts.write, secret.x]":                               "missing <text>",
		"plain message":                                                                "plain message",
		"Some required fields were not set: [createdAt, HubSpotForm.style, my_secret]": "Some required fields were not set: createdAt, style, other",
	} {
		if got := redact(in); got != want {
			t.Errorf("%q -> %q, want %q", in, got, want)
		}
	}
	if len(redact(strings.Repeat("x ", 300))) > 200 {
		t.Fatal("too long")
	}
}

func TestAllowedBase(t *testing.T) {
	for raw, want := range map[string]bool{
		"https://api.hubapi.com":             true,
		"https://api.hubspot.com/":           true,
		"https://api-eu1.hsforms.com":        true,
		"http://127.0.0.1:8080":              true,
		"http://localhost:1":                 true,
		"http://api.hubapi.com":              false,
		"https://example.com":                false,
		"https://api.hubapi.com.example.com": false,
		"https://nothubapi.com":              false,
		"https://user:pw@api.hubapi.com":     false,
		"https://api.hubapi.com/?x=1":        false,
		"ftp://api.hubapi.com":               false,
		"":                                   false,
		"https://":                           false,
	} {
		if got := allowedBase(raw); got != want {
			t.Errorf("allowedBase(%q) = %v, want %v", raw, got, want)
		}
	}
}
