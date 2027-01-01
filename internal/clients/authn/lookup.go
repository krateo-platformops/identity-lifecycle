package authn

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/krateo-platformops/plumbing/usernames"
)

// Asking which usernames an identity has (authn >= 0.97.0, docs/api.md "/usernames/lookup"):
//
//	POST <authn>/usernames/lookup   {"identity": {"strategy": "oidc", "issuer": "<iss>", "subject": "<id>"}}
//	200 {"usernames": [{"username": "<name>", "signedIn": true}], "complete": true, "unassigned": ["<name>"]}
//
// It needs the mapping's spec.usernameLookup.allowed, reads every sign-in record and writes an audit record of its own,
// so a caller asks before a change, not to fill a list. It is asked once: there is no retry here.

// LookupPath is the path of the lookup on authn's internal listener.
const LookupPath = "/usernames/lookup"

// A Lookup is authn's answer about one identity.
type Lookup struct {
	// Names are the usernames of the identity; never nil.
	Names []LookupName
	// Complete is false when an entry that could be this identity's does not say whose it is: an empty Names then does
	// not mean "none".
	Complete bool
	// Unassigned are the usernames of those entries.
	Unassigned []string
}

// A LookupName is one username of the identity.
type LookupName struct {
	Username string
	// SignedIn is false for a name that is only reserved.
	SignedIn bool
}

// Has says whether username is one of the identity's, compared exactly.
func (l Lookup) Has(username string) bool {
	return slices.ContainsFunc(l.Names, func(n LookupName) bool { return n.Username == username })
}

// HasUnassigned says whether username is one that could be the identity's, compared exactly.
func (l Lookup) HasUnassigned(username string) bool { return slices.Contains(l.Unassigned, username) }

// Lookup asks which usernames who has. Strategy, Issuer (exactly as in the ID tokens) and Subject are all required.
// Every answer but a well-formed 200 is an *Error: a failure is never an empty answer.
func (c *Client) Lookup(ctx context.Context, who Claimant) (Lookup, error) {
	fail := func(e *Error) (Lookup, error) {
		e.call = "lookup"
		return Lookup{}, e
	}
	if who.Strategy == "" || who.Issuer == "" || who.Subject == "" {
		return fail(&Error{Class: ClassRejected, Cause: "IncompleteIdentity"})
	}
	body, _ := json.Marshal(struct {
		Identity Claimant `json:"identity"`
	}{who})
	ans, perr := c.post(ctx, LookupPath, body)
	if perr != nil {
		return fail(perr)
	}
	if ans.status != http.StatusOK {
		return fail(refusal(ans))
	}
	unreadable := &Error{Class: ClassUnavailable, Status: ans.status, Cause: "UnreadableAnswer"}
	var v struct {
		Usernames *[]struct {
			Username string `json:"username"`
			SignedIn *bool  `json:"signedIn"`
		} `json:"usernames"`
		Complete   *bool    `json:"complete"`
		Unassigned []string `json:"unassigned"`
	}
	if json.Unmarshal(ans.raw, &v) != nil || v.Usernames == nil || v.Complete == nil {
		return fail(unreadable)
	}
	l := Lookup{Names: make([]LookupName, 0, len(*v.Usernames)), Complete: *v.Complete, Unassigned: v.Unassigned}
	for _, n := range *v.Usernames {
		if n.Username == "" || n.SignedIn == nil {
			return fail(unreadable)
		}
		l.Names = append(l.Names, LookupName{Username: n.Username, SignedIn: *n.SignedIn})
	}
	return l, nil
}

// Ownership says whether the identity that was looked up is the holder of a given username. The zero value is none of
// the three: a caller goes on only on an explicit Other.
type Ownership string

// The answers of Judge.
const (
	// Own: the username is one of the identity's.
	Own Ownership = "own"
	// Other: authn answered completely and the username is not among the identity's.
	Other Ownership = "other"
	// Unclear: it could not be told. Never to be treated as Other.
	Unclear Ownership = "unclear"
)

// A Judgement is what one lookup says.
type Judgement struct {
	Ownership Ownership
	// Name is the platform's name of the identity, for an audit record: one of the names authn answered, never a
	// computed one. Empty when there is none or the answer was not complete.
	Name string
	// RetryAfter is set, when authn said one, on an Unclear that comes from a failure.
	RetryAfter time.Duration
}

// Judge reads the outcome of Lookup (l and err as returned) for the username of the person who asks, exactly as their
// token has it. providerUsername is the looked-up account's name at the identity provider; it only chooses among
// several names authn answered.
func Judge(l Lookup, err error, username, providerUsername string) Judgement {
	if err != nil {
		j := Judgement{Ownership: Unclear}
		var e *Error
		if errors.As(err, &e) {
			j.RetryAfter = e.RetryAfter
		}
		return j
	}
	j := Judgement{Ownership: Unclear}
	if l.Complete {
		j.Name = platformName(l.Names, providerUsername)
	}
	switch {
	case username == "": // nobody to compare with
	case l.Has(username):
		j.Ownership = Own
	case l.HasUnassigned(username), !l.Complete:
	default:
		j.Ownership = Other
	}
	return j
}

// platformName chooses one of several names: those signed in under before those only reserved; among them the one that
// is the provider username in its issued form; else the first as authn ordered them.
func platformName(names []LookupName, providerUsername string) string {
	signedIn := slices.DeleteFunc(slices.Clone(names), func(n LookupName) bool { return !n.SignedIn })
	if len(signedIn) > 0 {
		names = signedIn
	}
	if len(names) == 0 {
		return ""
	}
	want := usernames.Normalize(providerUsername)
	for _, n := range names {
		if n.Username == want {
			return n.Username
		}
	}
	return names[0].Username
}
