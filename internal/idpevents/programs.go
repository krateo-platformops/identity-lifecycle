package idpevents

import (
	"log/slog"
	"sync"
	"time"
)

// A Program is an account of the identity provider that a program uses, as the installation names it. The provider does
// not say of an account that it is a program's, and a name says nothing about it, so the two ids are given.
type Program struct {
	// Name is how the installation calls it: for log lines and the metric only.
	Name string `json:"name"`
	// ClientID is the provider's id of the program's client (not the client's name).
	ClientID string `json:"clientId"`
	// AccountID is the provider's id of the client's service account.
	AccountID string `json:"accountId"`
}

// neverSeenAfter is how long a listed program may go without an event before the log says so, once.
const neverSeenAfter = 24 * time.Hour

// Programs are the listed programs, and which of them have been seen. A nil *Programs knows none. What is not on the
// list is never called a program: its record says that the kind of the actor is not known, and it is written all the same.
type Programs struct {
	mu      sync.Mutex
	list    []Program
	seen    []bool
	partial []bool
	started time.Time
	hinted  bool
	log     *slog.Logger
}

// NewPrograms returns the list, whose clock starts at now.
func NewPrograms(list []Program, now time.Time, log *slog.Logger) *Programs {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Programs{list: list, seen: make([]bool, len(list)), partial: make([]bool, len(list)), started: now, log: log}
}

// Is reports whether an event that names a client and an account by their ids is a listed program's: both have to fit.
// An account that fits without its client is logged once, as a sign that the list is no longer right.
func (p *Programs) Is(clientID, accountID string) bool {
	if p == nil || clientID == "" || accountID == "" {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for i, x := range p.list {
		if x.AccountID != accountID {
			continue
		}
		if x.ClientID == clientID {
			p.seen[i] = true
			return true
		}
		if !p.partial[i] {
			p.partial[i] = true
			p.log.Warn("A listed program's account was used with another client than the listed one: it is not recorded as a program; check the list", "program", x.Name)
		}
	}
	return false
}

// IsAccount reports whether an account is a listed program's, for the events that do not name the client by its id.
func (p *Programs) IsAccount(accountID string) bool {
	if p == nil || accountID == "" {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, x := range p.list {
		if x.AccountID == accountID {
			return true
		}
	}
	return false
}

// Seen reports whether an event of the i-th program has been read since the start.
func (p *Programs) Seen(i int) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.seen[i]
}

// Hint says once, a day after the start, which listed programs have made no change since. That is no error: a program
// may have had nothing to change. But an id that no longer fits looks the same.
func (p *Programs) Hint(now time.Time) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.hinted || now.Sub(p.started) < neverSeenAfter {
		return
	}
	p.hinted = true
	for i, x := range p.list {
		if !p.seen[i] {
			p.log.Info("A listed program has made no change since the reader started: nothing to do if it had none to make; if it was set up again, its ids in the list are old", "program", x.Name)
		}
	}
}
