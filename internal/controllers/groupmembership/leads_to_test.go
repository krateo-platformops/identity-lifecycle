package groupmembership

import "testing"

// A bare name is only ever taken for a group that has this name: the last part of the answered path.
func TestLeadsTo(t *testing.T) {
	for _, c := range []struct {
		path, name string
		want       bool
	}{
		{"/dev", "dev", true},
		{"/org-a/dev", "dev", true},
		{"/a~/b", "a/b", true},
		{"/org-a/a~/b", "a/b", true},
		{"/other", "dev", false},
		{"/dev/other", "dev", false},
		{"/mydev", "dev", false},
		{"/a~/dev", "dev", false}, // one group, called "a/dev"
		{"/Dev", "dev", false},
		{"dev", "dev", false},
		{"org-a/dev", "dev", false},
		{"/dev/", "dev", false},
		{"", "dev", false},
	} {
		if got := leadsTo(c.path, c.name); got != c.want {
			t.Errorf("leadsTo(%q, %q) = %v, want %v", c.path, c.name, got, c.want)
		}
	}
}
