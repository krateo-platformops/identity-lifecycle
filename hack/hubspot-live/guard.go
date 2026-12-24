package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// accountDetailsPath is the account-information endpoint the guard reads (dated version, 2026-09).
const accountDetailsPath = "/account-info/2026-09/details"

// An account is what the guard reads of the account the token belongs to.
type account struct {
	PortalID int64
	Type     string
	Hosting  string
	UIDomain string
}

// checkAccount is the first call of the program and the only gate: it passes only an account whose accountType is
// exactly DEVELOPER_TEST. A refused request, an unreadable answer, a missing or any other accountType (STANDARD,
// SANDBOX, APP_DEVELOPER, an unknown one) is an error, and the program ends before it sends anything else.
func checkAccount(ctx context.Context, a *api) (account, error) {
	status, body, err := a.do(ctx, "GET", accountDetailsPath, nil)
	if err != nil {
		return account{}, fmt.Errorf("the account type could not be read: %w", err)
	}
	if status != 200 {
		return account{}, fmt.Errorf("the account type could not be read: status %d %s", status, errText(body))
	}
	var d struct {
		PortalID            int64  `json:"portalId"`
		AccountType         string `json:"accountType"`
		DataHostingLocation string `json:"dataHostingLocation"`
		UIDomain            string `json:"uiDomain"`
	}
	if json.Unmarshal(body, &d) != nil {
		return account{}, errors.New("the account type could not be read: unreadable answer")
	}
	if d.AccountType != "DEVELOPER_TEST" {
		t := d.AccountType
		if t == "" {
			t = "(missing)"
		}
		return account{}, fmt.Errorf("this is not a developer test account (accountType %s): nothing was done", t)
	}
	if d.PortalID == 0 {
		return account{}, errors.New("the account answered without a portal id: nothing was done")
	}
	return account{PortalID: d.PortalID, Type: d.AccountType, Hosting: d.DataHostingLocation, UIDomain: d.UIDomain}, nil
}

// allowedBase reports whether an address from the environment (HUBSPOT_API_URL, HUBSPOT_FORMS_URL) may receive the token and the test data: https
// and a HubSpot host (hubapi.com, hubspot.com, hsforms.com), or a plain http address on this machine for a local test server. No user
// information, query or fragment.
func allowedBase(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Hostname() == "" {
		return false
	}
	h := strings.ToLower(u.Hostname())
	if u.Scheme == "http" {
		return h == "localhost" || h == "127.0.0.1" || h == "::1"
	}
	if u.Scheme != "https" {
		return false
	}
	for _, d := range []string{"hubapi.com", "hubspot.com", "hsforms.com"} {
		if h == d || strings.HasSuffix(h, "."+d) {
			return true
		}
	}
	return false
}

// allowedDomain reports whether the domain is reserved for examples and tests (RFC 2606 / RFC 6761): no address of
// a real person can be under it.
func allowedDomain(d string) bool {
	d = strings.ToLower(strings.TrimSpace(d))
	if d == "" || strings.ContainsAny(d, "@/ ") {
		return false
	}
	for _, ok := range []string{"example.com", "example.net", "example.org"} {
		if d == ok || strings.HasSuffix(d, "."+ok) {
			return true
		}
	}
	for _, tld := range []string{"example", "test", "invalid", "localhost"} {
		if d == tld || strings.HasSuffix(d, "."+tld) {
			return true
		}
	}
	return false
}

// formsURL is the Forms API host of the account's data region (HubSpot's naming: api.hsforms.com for na1, api-<region>.hsforms.com
// otherwise; EXPECTED for regions other than na1 and eu1).
func formsURL(hosting string) string {
	h := strings.ToLower(strings.TrimSpace(hosting))
	if h == "" || h == "na1" {
		return "https://api.hsforms.com"
	}
	return "https://api-" + h + ".hsforms.com"
}
