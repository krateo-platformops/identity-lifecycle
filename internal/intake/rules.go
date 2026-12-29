package intake

import (
	"net/mail"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/naming"
)

// UsernameRules are the static rules a chosen username must meet: the ones
// the confirmation page may check before anything is filed, needing no
// cluster state. Whether the name is free is answered only by the controller,
// and only to the holder of a live confirmation link.
type UsernameRules interface {
	Check(username string) error
	// Rule is the rule a refused username breaks (naming.Rule*), "" when
	// Check accepts it.
	Rule(username string) string
}

// platformRules are naming.CheckUsername: authn's static rules
// (usernames.Check) with the tenant cap on top, and the installation's lists of
// refused names. The same rules apply to both routes, and again at approval.
type platformRules struct{ refused naming.Refused }

// DefaultUsernameRules are the rules the intake applies.
var DefaultUsernameRules UsernameRules = platformRules{}

func (p platformRules) Check(username string) error { return p.refused.CheckUsername(username) }

func (p platformRules) Rule(username string) string { return p.refused.UsernameRule(username) }

// Field limits, the CRD's.
const (
	maxName    = 100
	maxCompany = 200
	maxUseCase = 2000
	maxEmail   = 254
)

var (
	phonePattern   = regexp.MustCompile(`^\+[1-9][0-9]{6,14}$`)
	emailPattern   = regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[^@\s]+$`)
	contactPattern = regexp.MustCompile(`^[0-9]{1,20}$`)
)

// A Fields is a request as received, before validation.
type Fields struct {
	FirstName, LastName, Email, Company, Country, Phone, UseCase string
	ConsentProcessing, ConsentNewsletter                         bool
	HubSpotContactID                                             string
	// ProcessingConsentVersion and NewsletterConsentVersion are the ids of the texts the person
	// was shown, as the form sent them; Consent is the proof the service made of them (consent.go).
	ProcessingConsentVersion, NewsletterConsentVersion string
	Consent                                            *accessrequestv1alpha1.Consent
}

// Validate normalizes f (trimmed text, lowercase email, uppercase country)
// and returns the names of the invalid fields, sorted, none when valid.
// requireContact makes hubspotContactId required (the HubSpot webhook).
func Validate(f *Fields, requireContact bool) []string {
	var bad []string
	f.FirstName = strings.TrimSpace(f.FirstName)
	f.LastName = strings.TrimSpace(f.LastName)
	f.Company = strings.TrimSpace(f.Company)
	f.UseCase = strings.TrimSpace(f.UseCase)
	f.Email = strings.ToLower(strings.TrimSpace(f.Email))
	f.Country = strings.ToUpper(strings.TrimSpace(f.Country))
	f.Phone = stripSpaces(f.Phone)
	f.HubSpotContactID = strings.TrimSpace(f.HubSpotContactID)

	if !text(f.FirstName, maxName, false) {
		bad = append(bad, "firstName")
	}
	if !text(f.LastName, maxName, false) {
		bad = append(bad, "lastName")
	}
	if !email(f.Email) {
		bad = append(bad, "email")
	}
	if !text(f.Company, maxCompany, false) {
		bad = append(bad, "company")
	}
	if !countries[f.Country] {
		bad = append(bad, "country")
	}
	if f.Phone != "" && !phonePattern.MatchString(f.Phone) {
		bad = append(bad, "phone")
	}
	if !text(f.UseCase, maxUseCase, true) {
		bad = append(bad, "useCase")
	}
	if !f.ConsentProcessing {
		bad = append(bad, "consentProcessing")
	}
	if (requireContact || f.HubSpotContactID != "") && !contactPattern.MatchString(f.HubSpotContactID) {
		bad = append(bad, "hubspotContactId")
	}
	sort.Strings(bad)
	return bad
}

// text: non-empty, valid UTF-8, at most max characters, no control
// characters (but newlines and tabs when multiline).
func text(s string, max int, multiline bool) bool {
	if s == "" || !utf8.ValidString(s) || utf8.RuneCountInString(s) > max {
		return false
	}
	for _, r := range s {
		if multiline && (r == '\n' || r == '\r' || r == '\t') {
			continue
		}
		if unicode.IsControl(r) || r == ' ' || r == ' ' {
			return false
		}
	}
	return true
}

// email: a bare address (no display name, no comments), as the CRD's pattern
// and net/mail both accept it.
func email(s string) bool {
	if s == "" || len(s) > maxEmail || !emailPattern.MatchString(s) {
		return false
	}
	a, err := mail.ParseAddress(s)
	return err == nil && a.Name == "" && a.Address == s
}

// stripSpaces removes every whitespace character (spaces, tabs, no-break
// spaces): "+39 333 123 4567" is "+393331234567". Nothing else is rewritten,
// so hyphens, parentheses or a missing "+" still fail the E.164 check.
func stripSpaces(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, s)
}

// trimLower normalizes an address the way Validate does.
func trimLower(s string) string { return strings.ToLower(strings.TrimSpace(s)) }
