package naming

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/krateo-platformops/plumbing/usernames"
)

// Refused are the installation's lists of names that no new account may have (chart:
// usernames.refusedPrefixes, usernames.refusedParts): plain text, no patterns. Both are
// compared with usernames.Bounded(name, UsernameMaxLength), the label the platform makes of
// a name, not with the name as typed: that differs for a name with "--" in it. The zero
// value refuses nothing.
//
// They decide about new names only: nothing here is asked about a name somebody holds.
type Refused struct {
	// Prefixes the label may not start with.
	Prefixes []string
	// Parts the label may not contain anywhere.
	Parts []string
}

// The environment variables that carry the lists, to the controller and to the intake.
const (
	EnvRefusedPrefixes = "IDENTITY_LIFECYCLE_USERNAMES_REFUSED_PREFIXES"
	EnvRefusedParts    = "IDENTITY_LIFECYCLE_USERNAMES_REFUSED_PARTS"
)

var refusedEntry = regexp.MustCompile(`^[a-z0-9-]+$`)

// ParseRefused reads the two lists, each comma-separated; "" is an empty list. An entry that
// could never match, or an empty one, is an error: a list is never read as shorter than it
// was written.
func ParseRefused(prefixes, parts string) (Refused, error) {
	split := func(name, raw string) ([]string, error) {
		if raw == "" {
			return nil, nil
		}
		list := strings.Split(raw, ",")
		for _, e := range list {
			if len(e) > UsernameMaxLength || !refusedEntry.MatchString(e) {
				return nil, fmt.Errorf("%s: %q is not 1 to %d of a-z, 0-9 and '-'", name, e, UsernameMaxLength)
			}
		}
		return list, nil
	}
	var r Refused
	var err error
	if r.Prefixes, err = split("refused prefixes", prefixes); err != nil {
		return Refused{}, err
	}
	if r.Parts, err = split("refused parts", parts); err != nil {
		return Refused{}, err
	}
	return r, nil
}

// refuses says that a list names the label of username, which CheckUsername accepts.
func (r Refused) refuses(username string) bool {
	if len(r.Prefixes) == 0 && len(r.Parts) == 0 {
		return false
	}
	label := usernames.Bounded(username, UsernameMaxLength)
	for _, p := range r.Prefixes {
		if strings.HasPrefix(label, p) {
			return true
		}
	}
	for _, p := range r.Parts {
		if strings.Contains(label, p) {
			return true
		}
	}
	return false
}

// Names says that a list names username, which CheckUsername accepts: what is asked about a
// name somebody may hold, where the other rules have no say any more.
func (r Refused) Names(username string) bool {
	return CheckUsername(username) == nil && r.refuses(username)
}

// CheckUsername is the package's CheckUsername, and usernames.ErrReserved for a name that
// passes it and that a list names.
func (r Refused) CheckUsername(username string) error {
	if err := CheckUsername(username); err != nil {
		return err
	}
	if r.refuses(username) {
		return usernames.ErrReserved
	}
	return nil
}

// UsernameRule is the package's UsernameRule, with the lists: a name they name breaks
// RuleReserved.
func (r Refused) UsernameRule(username string) string {
	if rule := UsernameRule(username); rule != "" {
		return rule
	}
	if r.refuses(username) {
		return RuleReserved
	}
	return ""
}
