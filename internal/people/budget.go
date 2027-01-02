package people

import (
	"context"
	"errors"
	"time"

	"github.com/krateo-platformops/identity-lifecycle/internal/people/provider"
)

// readingWaits is how long one reading waits for the identity provider in all: for its token, for every read, and for
// another request that is asking the same. Reads of the cluster are not part of it.
const readingWaits = 5 * time.Second

// A budget is what one reading has left to wait for the provider. A reading asks one thing after the other, so nothing
// guards it.
type budget struct {
	left time.Duration
	// silent is the error of the read that got no answer: after it this reading asks nothing more.
	silent error
}

type budgetKey struct{}

// withBudget is ctx for one reading. It carries the budget and no deadline: what is asked of the cluster with it goes on
// when the budget is used up. A change has none, and its reads are bounded by its own context.
func withBudget(ctx context.Context) context.Context {
	return context.WithValue(ctx, budgetKey{}, &budget{left: readingWaits})
}

// spend runs ask, which waits for the provider, on the budget of ctx; without one it only runs it.
func spend(ctx context.Context, ask func(context.Context) error) error {
	b, ok := ctx.Value(budgetKey{}).(*budget)
	if !ok {
		return ask(ctx)
	}
	if b.silent != nil {
		return b.silent
	}
	if b.left <= 0 {
		return &provider.Unanswered{Err: errors.New("the time of this reading for the identity provider is used up")}
	}
	began := time.Now()
	actx, cancel := context.WithTimeout(ctx, b.left)
	defer cancel()
	err := ask(actx)
	b.left -= time.Since(began)
	// An error about one thing is an answer: the next one may be read.
	var u *provider.Unanswered
	if errors.Is(err, provider.ErrNoToken) || (errors.As(err, &u) && !u.OneThing) {
		b.silent = err
	}
	return err
}

func spendFor[T any](ctx context.Context, ask func(context.Context) (T, error)) (T, error) {
	var out T
	err := spend(ctx, func(ctx context.Context) (err error) {
		out, err = ask(ctx)
		return err
	})
	return out, err
}

// budgeted is a provider whose reads spend the budget of their context.
type budgeted struct{ from provider.Provider }

var _ provider.Provider = budgeted{}

func (b budgeted) Issuer(ctx context.Context) (string, error) { return spendFor(ctx, b.from.Issuer) }

func (b budgeted) Account(ctx context.Context, id string) (provider.Account, error) {
	return spendFor(ctx, func(ctx context.Context) (provider.Account, error) { return b.from.Account(ctx, id) })
}

func (b budgeted) ByUsername(ctx context.Context, username string) (provider.Account, error) {
	return spendFor(ctx, func(ctx context.Context) (provider.Account, error) { return b.from.ByUsername(ctx, username) })
}

func (b budgeted) Search(ctx context.Context, query string, first, limit int) ([]provider.Account, error) {
	return spendFor(ctx, func(ctx context.Context) ([]provider.Account, error) { return b.from.Search(ctx, query, first, limit) })
}

func (b budgeted) Group(ctx context.Context, path string) (provider.Group, error) {
	return spendFor(ctx, func(ctx context.Context) (provider.Group, error) { return b.from.Group(ctx, path) })
}

func (b budgeted) Subgroups(ctx context.Context, id string) ([]provider.Group, error) {
	return spendFor(ctx, func(ctx context.Context) ([]provider.Group, error) { return b.from.Subgroups(ctx, id) })
}

func (b budgeted) Members(ctx context.Context, id string, max int) ([]provider.Account, error) {
	return spendFor(ctx, func(ctx context.Context) ([]provider.Account, error) { return b.from.Members(ctx, id, max) })
}

func (b budgeted) SignIn(ctx context.Context, a provider.Account) (provider.SignIn, error) {
	return spendFor(ctx, func(ctx context.Context) (provider.SignIn, error) { return b.from.SignIn(ctx, a) })
}

func (b budgeted) Linked(ctx context.Context, a provider.Account) (bool, error) {
	return spendFor(ctx, func(ctx context.Context) (bool, error) { return b.from.Linked(ctx, a) })
}

func (b budgeted) ServiceAccountIDs(ctx context.Context) (map[string]bool, error) {
	return spendFor(ctx, b.from.ServiceAccountIDs)
}
