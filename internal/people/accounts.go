package people

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/krateo-platformops/identity-lifecycle/internal/people/provider"
	"github.com/krateo-platformops/identity-lifecycle/internal/people/record"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
)

const (
	// MemberCap is how many direct members of a group are read. More is an answer that cannot be used, never a shorter one.
	MemberCap = 500
	// groupCap bounds the walk through the subgroups of the protected groups.
	groupCap = 200
)

// serviceAccountPrefix is how the provider names the account of a client. It errs on the side of refusing; the ids of the
// clients' accounts catch one that was renamed.
const serviceAccountPrefix = "service-account-"

// The kinds of an account.
const (
	KindPerson         = "person"
	KindProtected      = "protected"
	KindServiceAccount = "service_account"
)

// Protected are the accounts that no request changes, resolved to ids.
type Protected struct {
	accounts, services map[string]bool
}

// Kind of an account.
func (p Protected) Kind(a provider.Account) string {
	switch {
	case p.services[a.ID] || strings.HasPrefix(strings.ToLower(a.Username), serviceAccountPrefix):
		return KindServiceAccount
	case p.accounts[a.ID]:
		return KindProtected
	}
	return KindPerson
}

// ReadProtected resolves the protected accounts now. Anything listed that is not there, or cannot be read, is an error:
// an account that cannot be resolved cannot be protected.
func ReadProtected(ctx context.Context, p provider.Provider, c Config) (Protected, error) {
	out := Protected{accounts: map[string]bool{}}
	var err error
	if out.services, err = p.ServiceAccountIDs(ctx); err != nil {
		return Protected{}, fmt.Errorf("the service accounts: %w", err)
	}
	for _, name := range c.ProtectedUsernames {
		// The provider keeps usernames in lower case and is asked for the exact one.
		a, err := p.ByUsername(ctx, strings.ToLower(name))
		if err != nil {
			return Protected{}, fmt.Errorf("the protected account %q: %w", name, err)
		}
		out.accounts[a.ID] = true
	}
	walked := 0
	for _, path := range c.ProtectedGroups {
		g, err := p.Group(ctx, path)
		if err != nil {
			return Protected{}, fmt.Errorf("the protected group %q: %w", path, err)
		}
		for todo := []provider.Group{g}; len(todo) > 0; {
			g, todo = todo[0], todo[1:]
			if walked++; walked > groupCap {
				return Protected{}, fmt.Errorf("more than %d protected groups and subgroups", groupCap)
			}
			members, err := p.Members(ctx, g.ID, MemberCap)
			if err != nil {
				return Protected{}, fmt.Errorf("the members of %q: %w", g.Path, err)
			}
			for _, m := range members {
				out.accounts[m.ID] = true
			}
			subs, err := p.Subgroups(ctx, g.ID)
			if err != nil {
				return Protected{}, fmt.Errorf("the subgroups of %q: %w", g.Path, err)
			}
			todo = append(todo, subs...)
		}
	}
	return out, nil
}

// readAdministrators are the direct members of the administrators group.
func readAdministrators(ctx context.Context, p provider.Provider, c Config) ([]provider.Account, error) {
	g, err := p.Group(ctx, c.AdminGroup)
	if err != nil {
		return nil, fmt.Errorf("the administrators group: %w", err)
	}
	members, err := p.Members(ctx, g.ID, MemberCap)
	if err != nil {
		return nil, fmt.Errorf("the administrators: %w", err)
	}
	return members, nil
}

// beingEnded: a record that names the person in any way asks for the end of access. That of another account which has the
// person's platform username counts as well: nobody can rely on this person to sign in.
func beingEnded(records []record.Record, a provider.Account) bool {
	m := record.Of(records, a.Username, a.ID)
	asked := func(r record.Record) bool { return r.State == userlifecyclev1alpha1.StateDeactivated }
	return slices.ContainsFunc(m.Records, asked) || slices.ContainsFunc(m.Held, asked)
}

// counts says whether a direct member of the administrators group is an administrator who can sign in right now.
func counts(ctx context.Context, p provider.Provider, protected Protected, records []record.Record, a provider.Account) (bool, error) {
	if !a.Enabled || protected.Kind(a) != KindPerson || beingEnded(records, a) {
		return false, nil
	}
	s, err := p.SignIn(ctx, a)
	if err != nil {
		return false, fmt.Errorf("how an administrator signs in: %w", err)
	}
	return s.Possible(), nil
}

// enoughRemain says whether the target may be taken away: they are not counted, or enough of the others are.
func enoughRemain(ctx context.Context, p provider.Provider, c Config, protected Protected, records []record.Record,
	admins []provider.Account, targetID string) (bool, error) {
	i := slices.IndexFunc(admins, func(a provider.Account) bool { return a.ID == targetID })
	if i < 0 {
		return true, nil
	}
	counted, err := counts(ctx, p, protected, records, admins[i])
	if err != nil || !counted {
		return err == nil, err
	}
	others := 0
	for _, a := range admins {
		if a.ID == targetID {
			continue
		}
		counted, err := counts(ctx, p, protected, records, a)
		if err != nil {
			return false, err
		}
		if counted {
			if others++; others >= c.Keep {
				return true, nil
			}
		}
	}
	return false, nil
}
