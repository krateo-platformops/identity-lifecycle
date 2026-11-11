package intake

import (
	"errors"
	"net/mail"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// UsernameRules are the static rules a requested username must meet: the
// ones a public form may check, needing no cluster state. Whether the name is
// already taken is decided only at approval, in-cluster, so nobody can
// enumerate who exists.
type UsernameRules interface {
	Check(username string) error
}

// TODO(usernames): switch to github.com/krateo-platformops/plumbing/usernames
// (usernames.Check) once it is tagged; localRules mirrors its reserved names
// and prefixes, plus this platform's length and DNS-label limits.
type localRules struct{}

// DefaultUsernameRules are the rules the intake applies.
var DefaultUsernameRules UsernameRules = localRules{}

// Username limits: a DNS-1123 label (the tenant namespace is named after the
// user), at least 3 characters, at most 56 (the tenant namespace prefix
// leaves 56 of the 63).
const (
	UsernameMinLength = 3
	UsernameMaxLength = 56
)

var usernamePattern = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)

var (
	reservedNames    = []string{"admin", "administrator", "root", "masterclient", "nodeclient", "aksservice"}
	reservedPrefixes = []string{"system", "kube-", "kubelet", "cluster-", "gke-", "eks-", "aks-"}
)

// The reasons Check refuses a username.
var (
	ErrUsernameLength   = errors.New("the username must be 3 to 56 characters")
	ErrUsernameForm     = errors.New("the username must be lowercase letters, digits and inner hyphens")
	ErrUsernameReserved = errors.New("the username is reserved")
)

func (localRules) Check(username string) error {
	if len(username) < UsernameMinLength || len(username) > UsernameMaxLength {
		return ErrUsernameLength
	}
	if !usernamePattern.MatchString(username) {
		return ErrUsernameForm
	}
	for _, n := range reservedNames {
		if username == n {
			return ErrUsernameReserved
		}
	}
	for _, p := range reservedPrefixes {
		if strings.HasPrefix(username, p) {
			return ErrUsernameReserved
		}
	}
	return nil
}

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
	FirstName, LastName, Email, Company, Country, Phone, Username, UseCase string
	ConsentProcessing, ConsentNewsletter                                   bool
	HubSpotContactID                                                       string
}

// Validate normalizes f (trimmed text, lowercase email, uppercase country)
// and returns the names of the invalid fields, sorted, none when valid.
// requireContact makes hubspotContactId required (the HubSpot webhook).
func Validate(f *Fields, rules UsernameRules, requireContact bool) []string {
	var bad []string
	f.FirstName = strings.TrimSpace(f.FirstName)
	f.LastName = strings.TrimSpace(f.LastName)
	f.Company = strings.TrimSpace(f.Company)
	f.UseCase = strings.TrimSpace(f.UseCase)
	f.Email = strings.ToLower(strings.TrimSpace(f.Email))
	f.Country = strings.ToUpper(strings.TrimSpace(f.Country))
	f.Phone = strings.TrimSpace(f.Phone)
	f.Username = strings.TrimSpace(f.Username)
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
	if rules.Check(f.Username) != nil {
		bad = append(bad, "username")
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
