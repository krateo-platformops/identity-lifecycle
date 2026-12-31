// Package people is the service behind the page of the people of an installation: it shows them, ends a person's access and
// lets them come back, by writing UserLifecycle objects.
package people

import (
	"errors"
	"fmt"
	"strings"
)

// Config is what the guards need to know of an installation.
type Config struct {
	// AdminGroup is the full path of the administrators group. Only its direct members change anything, and only they
	// are counted.
	AdminGroup string
	// Keep is how many administrators who can sign in must remain; at least 1.
	Keep int
	// ProtectedUsernames and ProtectedGroups (full paths, subgroups included) are the accounts no request changes.
	ProtectedUsernames, ProtectedGroups []string
	// ProtectedNone says that both lists are empty on purpose.
	ProtectedNone bool
}

// Validate refuses a configuration with which the guards would not guard.
func (c Config) Validate() error {
	if !strings.HasPrefix(c.AdminGroup, "/") || strings.HasSuffix(c.AdminGroup, "/") {
		return errors.New("the administrators group must be a full group path, such as /admins")
	}
	if c.Keep < 1 {
		return errors.New("at least one administrator must be kept")
	}
	empty := len(c.ProtectedUsernames) == 0 && len(c.ProtectedGroups) == 0
	if empty != c.ProtectedNone {
		return errors.New("name the protected accounts or groups, or say that there are none; not both")
	}
	for _, u := range c.ProtectedUsernames {
		if strings.TrimSpace(u) == "" {
			return errors.New("an empty protected username")
		}
	}
	for _, g := range c.ProtectedGroups {
		if !strings.HasPrefix(g, "/") || strings.HasSuffix(g, "/") {
			return fmt.Errorf("protected group %q is not a full group path", g)
		}
		if c.AdminGroup == g || strings.HasPrefix(c.AdminGroup, g+"/") {
			return fmt.Errorf("protected group %q covers the administrators group: nobody would be counted", g)
		}
	}
	return nil
}
