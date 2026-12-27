// Package groups is the groups service: the identity provider's own groups,
// listed and changed live, one HTTP answer per action. There is no object per
// group in Kubernetes and no copy. See the service contract (docs/groups.md).
//
// The package holds the provider interface, the checks that run before every
// change, the HTTP handlers and the wiring (Main). Keycloak and SCIM are two
// implementations of Provider, in provider/keycloak and provider/scim.
package groups

import (
	"context"
	"errors"
)

// The errors a Provider answers with. Anything else it returns is treated as
// "the provider did not answer properly" (503 provider_unavailable): the checks
// fail closed, an unreadable answer is never "nothing found".
var (
	// ErrNotFound: the group does not exist (any more).
	ErrNotFound = errors.New("groups: not found")
	// ErrPersonNotFound: no person has that username (or id).
	ErrPersonNotFound = errors.New("groups: no such person")
	// ErrAlreadyExists: a group with that name is already there.
	ErrAlreadyExists = errors.New("groups: already exists")
	// ErrUnavailable: the provider did not answer, or answered something this
	// service cannot read. Wrap it for the detail.
	ErrUnavailable = errors.New("groups: provider unavailable")
	// ErrOutcomeUnknown: the change was SENT and then no clear answer came (a timeout, a cut connection, a 5xx), so it
	// may or may not have been made. Wrap it together with ErrUnavailable. A change that was never sent (no admin
	// token, no connection) or that the provider clearly refused (a 4xx) is a plain ErrUnavailable: nothing was changed.
	ErrOutcomeUnknown = errors.New("groups: the outcome of the change is unknown")
)

// Capabilities says what a provider can do; the page offers nothing else.
type Capabilities struct {
	// Nested: groups inside groups.
	Nested bool
	// Descriptions: a group has a description of its own.
	Descriptions bool
	// Rules: the provider can say which sign-in rules lead into a group.
	Rules bool
}

// A Group as the provider holds it.
type Group struct {
	// ID is the provider's own id: opaque, URL-safe, stable while the group exists.
	ID string
	// Name is the full real name, "/projects/orders-team".
	Name string
	// ParentID is "" for a group at the top.
	ParentID string
	// Description is "" when empty (and ignored when the provider has none).
	Description string
}

// A Person as the provider holds them. There is no e-mail address here by design.
type Person struct {
	ID          string
	Username    string
	DisplayName string
	// Disabled: the provider says the account is disabled. False when it does not say.
	Disabled bool
}

// A Condition of a Rule: the attribute must carry the value.
type Condition struct {
	Attribute string
	Value     string
}

// Match kinds of a Rule.
const (
	MatchExact    = "exact"
	MatchPattern  = "pattern"
	MatchEveryone = "everyone"
	// MatchOther: a rule that names the group but is not understood; it may admit anybody.
	MatchOther = "other"
)

// A Rule is a sign-in rule of the provider that puts people into a group.
type Rule struct {
	// Group is the full name of the group the rule leads into.
	Group string
	// Provider and ProviderName are the sign-in provider's name and display name.
	Provider     string
	ProviderName string
	// Conditions: ALL must be true; empty for MatchEveryone.
	Conditions []Condition
	Match      string
	// Decides: the rule is applied at every sign-in, not only the first.
	Decides bool
}

// A Provider is the identity provider's group store. Every method may be
// called concurrently.
type Provider interface {
	Capabilities() Capabilities

	// Groups lists the groups after the full name `after` ("" = from the start), in contract order: by full
	// name, a parent directly before what is inside it. An `after` that no longer names a group starts from
	// the nearest following one. more reports whether groups remain after the returned ones.
	Groups(ctx context.Context, after string, limit int) (items []Group, more bool, err error)
	// Group reads one group; ErrNotFound when it does not exist.
	Group(ctx context.Context, id string) (Group, error)
	// Children reads ALL groups directly inside the group, or fails: a partial answer is an error.
	Children(ctx context.Context, id string) ([]Group, error)

	// CountPeople counts the people of a group, at most limit; more reports that there are more than limit.
	CountPeople(ctx context.Context, id string, limit int) (n int, more bool, err error)
	// People lists the people of a group from the opaque cursor `after` ("" = the start). next is "" at the end.
	People(ctx context.Context, id, after string, limit int) (items []Person, next string, err error)
	// FindPerson finds a person by exact username; ErrPersonNotFound when there is none.
	FindPerson(ctx context.Context, username string) (Person, error)
	// PersonByID reads a person by id; ErrPersonNotFound when there is none.
	PersonByID(ctx context.Context, id string) (Person, error)

	// Rules lists every rule of the provider that leads into a group. A provider without rules returns none.
	Rules(ctx context.Context) ([]Rule, error)
	// Linked reports which of the people sign in through the sign-in provider `provider`: the ids of its users, at most limit;
	// complete is false when there are more than limit (the answer is then not exhaustive).
	Linked(ctx context.Context, provider string, limit int) (ids map[string]bool, complete bool, err error)

	// CreateGroup creates a group at the top (parentID and parentName "") or inside a group (its id and full name);
	// ErrAlreadyExists when the name is taken, ErrNotFound when the parent does not exist. The returned Group is built
	// from what is known, with no read after the creation: a read that failed would say "nothing was changed" about
	// a group that exists. An answer that cannot be used is ErrOutcomeUnknown.
	CreateGroup(ctx context.Context, parentID, parentName, name, description string) (Group, error)
	// SetDescription changes the description of a group, and nothing else about it.
	SetDescription(ctx context.Context, id, description string) error
	// DeleteGroup deletes a group. The provider deletes everything inside it too: callers check that first.
	DeleteGroup(ctx context.Context, id string) error
	// MemberOf reports whether the person is a direct member of the group; ErrPersonNotFound when there is no such person.
	MemberOf(ctx context.Context, personID, groupID string) (bool, error)
	// AddPerson puts a person into a group; one already in it is not an error.
	AddPerson(ctx context.Context, groupID, personID string) error
	// RemovePerson takes a person out of a group; one not in it is not an error.
	RemovePerson(ctx context.Context, groupID, personID string) error
}
