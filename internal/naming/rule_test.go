package naming

import (
	"strings"
	"testing"
)

func TestUsernameRule(t *testing.T) {
	for name, want := range map[string]string{
		"ada": "", "1ab": "", "a--b": "", strings.Repeat("a", 56): "",
		"": RuleLength, "ab": RuleLength, strings.Repeat("a", 57): RuleLength, strings.Repeat("a", 70): RuleLength,
		"Ada": RuleCharset, "a_b": RuleCharset, "a b": RuleCharset, "ada.l": RuleCharset, "krateo:x": RuleCharset, "ádá": RuleCharset,
		"ada-": RuleDNSLabel, "-ada": RuleDNSLabel,
		"admin": RuleReserved, "system-x": RuleReserved, "kube-system": RuleReserved,
	} {
		if got := UsernameRule(name); got != want {
			t.Errorf("%q: want %q, got %q", name, want, got)
		}
		if (UsernameRule(name) == "") != (CheckUsername(name) == nil) {
			t.Errorf("%q: the rule and CheckUsername disagree", name)
		}
	}
}
