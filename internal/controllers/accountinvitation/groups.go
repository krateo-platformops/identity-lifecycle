package accountinvitation

import (
	"slices"
	"strings"
)

// GroupRules say which groups a person may be invited into. The admission policy
// decides first, by the same rules (templates/accountinvitation.yaml); this is the
// second check, on the settings the controller runs with.
type GroupRules struct {
	// Allowed groups, as full paths. Each covers the groups below it.
	Allowed []string
	// Protected groups, also below an allowed one. An entry with a slash in front is a
	// path and covers what is below it; any other covers every path it is part of.
	Protected []string
}

// Admits reports whether a person may be invited into the group.
func (r GroupRules) Admits(group string) bool {
	return slices.ContainsFunc(r.Allowed, func(a string) bool { return strings.HasPrefix(group+"/", a+"/") }) && !r.protected(group)
}

func (r GroupRules) protected(group string) bool {
	g := normal(group) + "/"
	return slices.ContainsFunc(r.Protected, func(p string) bool {
		name := "/" + strings.Trim(normal(p), "/") + "/"
		if name == "//" {
			return false
		}
		if strings.HasPrefix(p, "/") {
			return strings.HasPrefix(g, name)
		}
		return strings.Contains(g, name)
	})
}

// normal reads a path for the protection: in lower case, and with "~/" (Keycloak's way
// of writing a slash inside a name, which a name ending in "~" looks like too) as a slash.
func normal(path string) string {
	return strings.ReplaceAll(asciiLower(path), "~/", "/")
}

// asciiLower is CEL's lowerAscii: other letters stay as they are, as in the policy.
func asciiLower(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, s)
}
