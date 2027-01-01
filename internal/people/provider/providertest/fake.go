// Package providertest is a provider.Provider held in memory, for the tests of the people service. It keeps what the
// real one does: a search shows no service accounts, group members include them, a lookup by exact username finds them.
package providertest

import (
	"context"
	"slices"
	"strings"

	"github.com/krateo-platformops/identity-lifecycle/internal/people/provider"
)

// A Fake is filled before use; it is not safe to change while it is read.
type Fake struct {
	IssuerURL string
	Accounts  []provider.Account
	// ServiceAccounts are the ids of the accounts that belong to a client.
	ServiceAccounts map[string]bool
	Groups          []provider.Group
	// DirectMembers are account ids by group id.
	DirectMembers map[string][]string
	// SignIns are by account id; an account without one has nothing to sign in with.
	SignIns map[string]provider.SignIn
	// Links are the ids of the accounts linked to an outside provider.
	Links map[string]bool
	// Fail makes the method of that name answer the error: "Members", "SignIn" and so on.
	Fail map[string]error
}

var _ provider.Provider = (*Fake)(nil)

// Issuer implements provider.Provider.
func (f *Fake) Issuer(context.Context) (string, error) {
	if err := f.Fail["Issuer"]; err != nil {
		return "", err
	}
	return f.IssuerURL, nil
}

func (f *Fake) find(match func(provider.Account) bool) (provider.Account, error) {
	if i := slices.IndexFunc(f.Accounts, match); i >= 0 {
		return f.Accounts[i], nil
	}
	return provider.Account{}, provider.ErrNotFound
}

// Account implements provider.Provider.
func (f *Fake) Account(_ context.Context, id string) (provider.Account, error) {
	if err := f.Fail["Account"]; err != nil {
		return provider.Account{}, err
	}
	return f.find(func(a provider.Account) bool { return a.ID == id })
}

// ByUsername implements provider.Provider.
func (f *Fake) ByUsername(_ context.Context, username string) (provider.Account, error) {
	if err := f.Fail["ByUsername"]; err != nil {
		return provider.Account{}, err
	}
	return f.find(func(a provider.Account) bool { return a.Username == username })
}

// Search implements provider.Provider: the query is the start of the username, first name, last name or email.
func (f *Fake) Search(_ context.Context, query string, first, limit int) ([]provider.Account, error) {
	if err := f.Fail["Search"]; err != nil {
		return nil, err
	}
	q := strings.ToLower(query)
	all := []provider.Account{}
	for _, a := range f.Accounts {
		match := slices.ContainsFunc([]string{a.Username, a.FirstName, a.LastName, a.Email}, func(v string) bool {
			return strings.HasPrefix(strings.ToLower(v), q)
		})
		if match && !f.ServiceAccounts[a.ID] {
			all = append(all, a)
		}
	}
	slices.SortFunc(all, func(a, b provider.Account) int { return strings.Compare(a.Username, b.Username) })
	all = all[min(max(first, 0), len(all)):]
	return all[:min(max(limit, 0), len(all))], nil
}

// Group implements provider.Provider.
func (f *Fake) Group(_ context.Context, path string) (provider.Group, error) {
	if err := f.Fail["Group"]; err != nil {
		return provider.Group{}, err
	}
	if i := slices.IndexFunc(f.Groups, func(g provider.Group) bool { return g.Path == path }); i >= 0 {
		return f.Groups[i], nil
	}
	return provider.Group{}, provider.ErrNotFound
}

func (f *Fake) group(id string) (provider.Group, error) {
	if i := slices.IndexFunc(f.Groups, func(g provider.Group) bool { return g.ID == id }); i >= 0 {
		return f.Groups[i], nil
	}
	return provider.Group{}, provider.ErrNotFound
}

// Subgroups implements provider.Provider.
func (f *Fake) Subgroups(_ context.Context, id string) ([]provider.Group, error) {
	if err := f.Fail["Subgroups"]; err != nil {
		return nil, err
	}
	parent, err := f.group(id)
	if err != nil {
		return nil, err
	}
	var out []provider.Group
	for _, g := range f.Groups {
		if rest, ok := strings.CutPrefix(g.Path, parent.Path+"/"); ok && !strings.Contains(rest, "/") {
			out = append(out, g)
		}
	}
	return out, nil
}

// Members implements provider.Provider.
func (f *Fake) Members(_ context.Context, id string, max int) ([]provider.Account, error) {
	if err := f.Fail["Members"]; err != nil {
		return nil, err
	}
	if _, err := f.group(id); err != nil {
		return nil, err
	}
	if len(f.DirectMembers[id]) > max {
		return nil, provider.ErrCapped
	}
	out := []provider.Account{}
	for _, m := range f.DirectMembers[id] {
		a, err := f.find(func(a provider.Account) bool { return a.ID == m })
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, nil
}

// SignIn implements provider.Provider.
func (f *Fake) SignIn(_ context.Context, a provider.Account) (provider.SignIn, error) {
	if err := f.Fail["SignIn"]; err != nil {
		return provider.SignIn{}, err
	}
	return f.SignIns[a.ID], nil
}

// Linked implements provider.Provider.
func (f *Fake) Linked(_ context.Context, a provider.Account) (bool, error) {
	if err := f.Fail["Linked"]; err != nil {
		return false, err
	}
	return a.FederationLink != "" || f.Links[a.ID], nil
}

// ServiceAccountIDs implements provider.Provider.
func (f *Fake) ServiceAccountIDs(context.Context) (map[string]bool, error) {
	if err := f.Fail["ServiceAccountIDs"]; err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for id, v := range f.ServiceAccounts {
		if v {
			out[id] = true
		}
	}
	return out, nil
}
