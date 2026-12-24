package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

// An api is a minimal HubSpot HTTP client for the set-up and read-back calls of this program. The token is
// sent as a Bearer header and is never written anywhere: not in a log, a report or an error.
type api struct {
	base  string
	token string
	hc    *http.Client
	mu    sync.Mutex
	calls []call
}

// A call is one request that went out, as the rights report needs it.
type call struct {
	Method, Path string
	Status       int
	Missing      []string // missingScopes of a 403
}

var (
	reDigits = regexp.MustCompile(`/[0-9]+(/|$)`)
	reEmail  = regexp.MustCompile(`/[^/]+@[^/]+`)
	reGUID   = regexp.MustCompile(`/[0-9a-f]{8}-[0-9a-f-]{27}`)
)

// template turns the identifiers out of a path, so that the report names endpoints and no person or object.
func template(p string) string {
	if i := strings.Index(p, "?"); i >= 0 {
		p = p[:i]
	}
	p = reEmail.ReplaceAllString(p, "/{email}")
	p = reGUID.ReplaceAllString(p, "/{guid}")
	p = reDigits.ReplaceAllString(p, "/{id}$1")
	p = strings.Replace(p, "%40", "@", -1)
	p = reEmail.ReplaceAllString(p, "/{email}")
	return p
}

func newAPI(base, token string) *api {
	return &api{base: strings.TrimSuffix(base, "/"), token: token, hc: &http.Client{Timeout: 30 * time.Second}}
}

// do sends the request and returns the status and the body. An error is a transport error only, and it names no URL.
func (a *api) do(ctx context.Context, method, path string, body any) (int, []byte, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, errors.New("cannot encode the request")
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, a.base+path, rd) // #nosec G704 -- a.base is checked by allowedBase (https on a HubSpot host, or a local test server) before newAPI; path is built by this program
	if err != nil {
		return 0, nil, errors.New("cannot build the request")
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := a.hc.Do(req) // #nosec G704 -- same address as the line above: a.base is checked by allowedBase
	if err != nil {
		return 0, nil, errors.New("transport error")
	}
	defer res.Body.Close()
	out, _ := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	c := call{Method: method, Path: template(path), Status: res.StatusCode}
	if res.StatusCode == http.StatusForbidden {
		c.Missing = missingScopes(out)
	}
	a.mu.Lock()
	a.calls = append(a.calls, c)
	a.mu.Unlock()
	return res.StatusCode, out, nil
}

// missingScopes reads the scopes a 403 names in its error context (HubSpot answers {"context":{"requiredGranularScopes":[...]}} or
// {"errors":[{"context":{"requiredScopes":[...]}}]}); none when the body says nothing.
func missingScopes(b []byte) []string {
	var e struct {
		Context map[string][]string `json:"context"`
		Errors  []struct {
			Context map[string][]string `json:"context"`
		} `json:"errors"`
	}
	if json.Unmarshal(b, &e) != nil {
		return nil
	}
	var out []string
	add := func(m map[string][]string) {
		for k, v := range m {
			if strings.Contains(strings.ToLower(k), "scope") {
				out = append(out, v...)
			}
		}
	}
	add(e.Context)
	for _, x := range e.Errors {
		add(x.Context)
	}
	return out
}

// errText is the message of a HubSpot error answer (never personal data: HubSpot's own wording) cut to a line.
func errText(b []byte) string {
	var e struct {
		Message  string `json:"message"`
		Category string `json:"category"`
		Errors   []struct {
			Message string `json:"message"`
		} `json:"errors"`
		ErrorType string `json:"errorType"`
	}
	if json.Unmarshal(b, &e) != nil {
		return "(unreadable answer)"
	}
	s := e.Category
	if e.ErrorType != "" {
		s += " " + e.ErrorType
	}
	if e.Message != "" {
		s += ": " + e.Message
	}
	for _, x := range e.Errors {
		s += "; " + x.Message
	}
	return redact(s)
}

var (
	reLongNumber = regexp.MustCompile(`[0-9]{5,}`)
	reTokenLike  = regexp.MustCompile(`(?i)\b(pat|na1|eu1|ap1)-[A-Za-z0-9_-]{6,}`)
	reQuoted     = regexp.MustCompile(`"[^"]*"|'[^']*'|\[[^\]]*\]`)
	reAddress    = regexp.MustCompile(`[^\s@]+@[^\s@]+`)
	reUnset      = regexp.MustCompile(`(required fields were not set: )\[([^\]]*)\]`)
)

// formWords are the property names of HubSpot's published forms API. Only these are repeated from a "required fields were not set" answer.
var formWords = map[string]bool{}

func init() {
	for _, w := range strings.Fields(`allowLinkToResetKnownValues archivable archived backgroundWidth blockedEmailDomains cloneable
		communicationConsentText communicationsCheckboxes configuration consentToProcessCheckboxLabel consentToProcessFooterText consentToProcessText
		createNewContactForNewEmail createdAt cssClass dependentFields displayOptions editable fieldGroups fieldType fields fontFamily formType groupType
		helpTextColor helpTextSize hidden label labelTextColor labelTextSize language lawfulBasis legalConsentOptions legalConsentTextColor
		legalConsentTextSize lifecycleStages name notifyContactOwner notifyRecipients objectTypeId postSubmitAction prePopulateKnownValues privacyText
		recaptchaEnabled renderRawHtml required richTextType style submitAlignment submitButtonText submitColor submitFontColor submitSize
		subscriptionTypeId subscriptionTypeIds theme type updatedAt useDefaultBlockList validation value`) {
		formWords[w] = true
	}
}

// unsetFields keeps the names of unset fields readable: known words of the forms API as they are, anything else as "other".
func unsetFields(s string) string {
	return reUnset.ReplaceAllStringFunc(s, func(m string) string {
		p := reUnset.FindStringSubmatch(m)
		var out []string
		for _, w := range strings.FieldsFunc(p[2], func(r rune) bool { return r == ',' || r == ' ' || r == '"' }) {
			if i := strings.LastIndex(w, "."); i >= 0 {
				w = w[i+1:]
			}
			if !formWords[w] {
				w = "other"
			}
			out = append(out, w)
		}
		return p[1] + strings.Join(out, ", ")
	})
}

// redact makes a HubSpot message safe for a public log: no number of five digits or more (a portal or object id), nothing that looks like a key,
// no quoted or bracketed text (a key's, app's or property's name), no address; one line, at most 200 characters. The names of unset fields
// stay when they are words of the published forms API.
func redact(s string) string {
	s = reAddress.ReplaceAllString(s, "<address>")
	s = reTokenLike.ReplaceAllString(s, "<key>")
	s = unsetFields(s)
	s = reQuoted.ReplaceAllString(s, "<text>")
	s = reLongNumber.ReplaceAllString(s, "<n>")
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// A usedRight is an endpoint with the statuses it answered.
type usedRight struct {
	Endpoint string
	Statuses map[int]int
	Missing  []string
}

// rights summarises the calls by endpoint.
func (a *api) rights() []usedRight {
	a.mu.Lock()
	defer a.mu.Unlock()
	idx := map[string]*usedRight{}
	var order []string
	for _, c := range a.calls {
		k := c.Method + " " + c.Path
		u := idx[k]
		if u == nil {
			u = &usedRight{Endpoint: k, Statuses: map[int]int{}}
			idx[k] = u
			order = append(order, k)
		}
		u.Statuses[c.Status]++
		for _, m := range c.Missing {
			found := false
			for _, x := range u.Missing {
				found = found || x == m
			}
			if !found {
				u.Missing = append(u.Missing, m)
			}
		}
	}
	out := make([]usedRight, 0, len(order))
	for _, k := range order {
		out = append(out, *idx[k])
	}
	return out
}

func statusText(m map[int]int) string {
	var parts []string
	for _, s := range []int{200, 201, 204, 400, 401, 403, 404, 409, 429, 500, 502, 503} {
		if n := m[s]; n > 0 {
			parts = append(parts, fmt.Sprintf("%dx%d", s, n))
		}
	}
	for s, n := range m {
		switch s {
		case 200, 201, 204, 400, 401, 403, 404, 409, 429, 500, 502, 503:
		default:
			parts = append(parts, fmt.Sprintf("%dx%d", s, n))
		}
	}
	return strings.Join(parts, " ")
}
