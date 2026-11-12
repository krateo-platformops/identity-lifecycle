// Package naming is the one definition of the usernames this platform
// accepts for an account. authn checks only that a name is not reserved (and
// whether it is claimed, bound or provisioned), not its shape, so these rules
// are the only gate on a username's shape: the intake applies them to both
// of its routes, the AccessRequest CRD's validation enforces the same shape,
// and the controller checks them again at approval, before it creates a user.
package naming

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"regexp"
	"strings"

	"github.com/krateo-platformops/plumbing/usernames"
)

// Username limits on top of usernames.Check: a tenant namespace is named
// after the user, so the name is a DNS-1123 label of 3 to 56 characters (the
// tenant namespace prefix leaves 56 of the 63). The AccessRequest CRD
// declares the same (MinLength, MaxLength, Pattern).
const (
	UsernameMinLength = 3
	UsernameMaxLength = 56
	UsernamePattern   = `^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
)

var usernamePattern = regexp.MustCompile(UsernamePattern)

// The reasons CheckUsername refuses a username on top of usernames.Check's.
var (
	ErrUsernameLength = errors.New("the username must be 3 to 56 characters")
	ErrUsernameForm   = errors.New("the username must be lowercase letters, digits and inner hyphens, starting and ending with a letter or digit")
)

// CheckUsername applies authn's static rules (usernames.Check: the form authn
// issues, the reserved names and prefixes) and the tenant cap on top.
func CheckUsername(username string) error {
	if err := usernames.Check(username); err != nil {
		return err
	}
	if len(username) < UsernameMinLength || len(username) > UsernameMaxLength {
		return ErrUsernameLength
	}
	if !usernamePattern.MatchString(username) {
		return ErrUsernameForm
	}
	return nil
}

// The names derived from an email address: one submission and one request per
// address while it exists. A second submission is a create the apiserver
// refuses (AlreadyExists), and changes nothing.
const (
	SubmissionPrefix = "sub-"
	RequestPrefix    = "ar-"
)

func emailHash(email string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(email))))
	return hex.EncodeToString(sum[:16])
}

// SubmissionName is the AccessRequestSubmission's name for an email.
func SubmissionName(email string) string { return SubmissionPrefix + emailHash(email) }

// RequestName is the AccessRequest's name for an email.
func RequestName(email string) string { return RequestPrefix + emailHash(email) }
