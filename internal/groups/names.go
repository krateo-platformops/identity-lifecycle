package groups

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

// Limits of the contract.
const (
	// MaxDescription is the longest description, counted in characters (the provider's column is 255
	// characters; one more is a 500 there, so it is refused here first).
	MaxDescription = 255
	// MaxDepth is the deepest nesting a group may be created at; the provider has no limit of its own.
	MaxDepth = 5
	// MaxBody is the largest request body.
	MaxBody = 8 << 10
	// CountCap is where an exact number of people stops on a group's own page and in the people list's total.
	CountCap = 10000
	// ListCountCap is where the number of people stops in the list of groups.
	ListCountCap = 100
	// DefaultNameRule is the rule for the last part of a group name.
	DefaultNameRule = `^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`
)

// Segments splits a full group name "/a/b" into its parts; ok is false for anything that is not one (no
// leading slash, an empty part, a trailing slash).
func Segments(name string) ([]string, bool) {
	if !strings.HasPrefix(name, "/") || len(name) < 2 {
		return nil, false
	}
	parts := strings.Split(name[1:], "/")
	for _, p := range parts {
		if p == "" {
			return nil, false
		}
	}
	return parts, true
}

// Join makes the full name of a group called name inside the group parent ("" = the top).
func Join(parent, name string) string { return parent + "/" + name }

// Depth is the number of parts of a full name.
func Depth(name string) int {
	s, _ := Segments(name)
	return len(s)
}

// Protected is a list of protected groups. Each entry covers the group and everything below it, compared by
// whole segment: "/admins" covers "/admins" and "/admins/x" and not "/adminsx". Parts are compared without
// regard to case, which is stricter than the provider and so never lets a differently cased name through.
type Protected struct {
	entries [][]string
}

// NewProtected parses entries; one that is not a full group name is an error.
func NewProtected(entries []string) (Protected, error) {
	var p Protected
	for _, e := range entries {
		s, ok := Segments(e)
		if !ok {
			return Protected{}, &InvalidEntryError{Entry: e}
		}
		p.entries = append(p.entries, s)
	}
	return p, nil
}

// InvalidEntryError: a protected entry that is not a full group name.
type InvalidEntryError struct{ Entry string }

func (e *InvalidEntryError) Error() string {
	return "protected entry " + quote(e.Entry) + " is not a full group name such as /admins"
}

func quote(s string) string { return `"` + strings.ReplaceAll(s, `"`, `'`) + `"` }

// Covers reports whether name is a protected group or inside one. A name that is not a full group name is
// reported as covered: the check fails closed.
func (p Protected) Covers(name string) bool {
	parts, ok := Segments(name)
	if !ok {
		return true
	}
	for _, e := range p.entries {
		if len(e) > len(parts) {
			continue
		}
		match := true
		for i := range e {
			if !strings.EqualFold(e[i], parts[i]) {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

// NameRule checks the last part of a group name, and the description.
type NameRule struct{ re *regexp.Regexp }

// NewNameRule compiles rule ("" = DefaultNameRule).
func NewNameRule(rule string) (NameRule, error) {
	if rule == "" {
		rule = DefaultNameRule
	}
	re, err := regexp.Compile(rule)
	return NameRule{re: re}, err
}

// String is the rule as the list answer shows it.
func (n NameRule) String() string { return n.re.String() }

// Valid reports whether name may be the last part of a group name. A slash never may, whatever the rule says.
func (n NameRule) Valid(name string) bool {
	return name != "" && !strings.Contains(name, "/") && utf8.ValidString(name) && n.re.MatchString(name)
}

// DescriptionOK reports whether a description is within the limit. Characters are counted, not bytes.
func DescriptionOK(d string) bool {
	return utf8.ValidString(d) && utf8.RuneCountInString(d) <= MaxDescription
}

// Less orders two full names the way the list does: segment by segment, a parent before what is inside it.
func Less(a, b string) bool {
	as, _ := Segments(a)
	bs, _ := Segments(b)
	for i := 0; i < len(as) && i < len(bs); i++ {
		if as[i] != bs[i] {
			return as[i] < bs[i]
		}
	}
	return len(as) < len(bs)
}

var idRe = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)

// ValidID: what a group or person id looks like (Keycloak's are UUIDs). Anything else never reaches the provider:
// an id goes into the provider's URL, where "..", "count" or an encoded slash would name another resource.
func ValidID(id string) bool { return idRe.MatchString(id) }

// Reserved reports whether any part of the full name starts with "krateo:" or "system:" (any case). authn refuses
// the whole sign-in of everybody who is in such a group, so nobody may be added to one here, and none may be
// created inside one: a person can only be taken out, so that a person locked out can be repaired. Hard-coded:
// it is what authn does, not a setting.
func Reserved(name string) bool {
	for _, seg := range strings.Split(name, "/") {
		l := strings.ToLower(seg)
		if strings.HasPrefix(l, "krateo:") || strings.HasPrefix(l, "system:") {
			return true
		}
	}
	return false
}
