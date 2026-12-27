package naming

import (
	"errors"
	"strings"
	"testing"

	"github.com/krateo-platformops/plumbing/usernames"
)

func TestRefusedNames(t *testing.T) {
	lists := Refused{Prefixes: []string{"t-"}, Parts: []string{"-t-"}}
	for _, c := range []struct {
		lists      Refused
		name, rule string
	}{
		{lists, "t-ray", RuleReserved},
		{lists, "max-t-meier", RuleReserved},
		// The label of a name with "--" is the name, "--" and a hash: it holds "-t-".
		{lists, "anna--t", RuleReserved},
		{lists, "max-tavern", ""},
		{lists, "cut-met", ""},
		{lists, "anna--u", ""},
		// Another rule speaks first.
		{lists, "t", RuleLength},
		{lists, "T-ray", RuleCharset},
		{lists, "t-ray-", RuleDNSLabel},
		{lists, "admin", RuleReserved},
		{Refused{}, "t-ray", ""},
		{Refused{}, "max-t-meier", ""},
		{Refused{}, "anna--t", ""},
		{Refused{Prefixes: []string{"ray"}}, "t-ray", ""},
		{Refused{Parts: []string{"ray"}}, "t-ray", RuleReserved},
		// Past 42 characters a name with "--" is not in its label.
		{Refused{Parts: []string{"zz"}}, "a--" + strings.Repeat("b", 45) + "zz", ""},
		{Refused{Parts: []string{"zz"}}, "a" + strings.Repeat("b", 45) + "zz", RuleReserved},
	} {
		if got := c.lists.UsernameRule(c.name); got != c.rule {
			t.Errorf("%+v %q: rule %q, want %q", c.lists, c.name, got, c.rule)
		}
		err := c.lists.CheckUsername(c.name)
		if (err == nil) != (c.rule == "") || (c.rule == RuleReserved) != errors.Is(err, usernames.ErrReserved) {
			t.Errorf("%+v %q: error %v for rule %q", c.lists, c.name, err, c.rule)
		}
	}
}

func TestParseRefused(t *testing.T) {
	r, err := ParseRefused("t-,test-", "-t-")
	if err != nil || strings.Join(r.Prefixes, "|") != "t-|test-" || strings.Join(r.Parts, "|") != "-t-" {
		t.Fatalf("got %+v %v", r, err)
	}
	if r, err := ParseRefused("", ""); err != nil || r.Prefixes != nil || r.Parts != nil {
		t.Fatalf("empty: got %+v %v", r, err)
	}
	for _, bad := range []string{",", "t-,", " t-", "t-, y", "T-", "t.*", "a_b", strings.Repeat("a", 57)} {
		if _, err := ParseRefused(bad, ""); err == nil {
			t.Errorf("prefixes %q accepted", bad)
		}
		if _, err := ParseRefused("", bad); err == nil {
			t.Errorf("parts %q accepted", bad)
		}
	}
}
