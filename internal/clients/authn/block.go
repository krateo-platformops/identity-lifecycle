package authn

import (
	"context"
	"encoding/json"
	"net/http"
	"time"
)

// Blocking a username, lifting the block, and retiring the username of an account that was deleted:
//
//	POST <authn>/sessions/end        {"username": "<name>", "block": true, "claimant": {...}, "cause": {...}}
//	POST <authn>/sessions/unblock    {"username": "<name>", "claimant": {...}, "cause": {...}}
//	POST <authn>/usernames/retire    {"username": "<name>", "claimant": {...}, "cause": {...}}   (authn >= 0.123.0)
//
// The mapping needs spec.sessionEnd.allowed for the first two and spec.usernameRetire.allowed for the third. The claimant is always
// sent: authn then refuses (NameClaimed) a username that is another identity's, and writes nothing. All three are safe to repeat.

// Paths of the three calls on authn's internal listener.
const (
	SessionEndPath     = "/sessions/end"
	SessionUnblockPath = "/sessions/unblock"
	RetirePath         = "/usernames/retire"
)

// A Cause is the object a call is made for; authn writes it into its own record.
type Cause struct {
	Group      string `json:"group,omitempty"`
	Version    string `json:"version,omitempty"`
	Resource   string `json:"resource"`
	Namespace  string `json:"namespace,omitempty"`
	Name       string `json:"name"`
	UID        string `json:"uid,omitempty"`
	Generation int64  `json:"generation,omitempty"`
}

// A NameOutcome is what became of one username.
type NameOutcome string

const (
	// NameDone: blocked, unblocked or retired, as asked (also when it was so before).
	NameDone NameOutcome = "Done"
	// NameNotTheirs: 409 NameClaimed or NotAPerson: another identity's, a reserved name or a service's. Nothing was written, and a
	// repeat answers the same.
	NameNotTheirs NameOutcome = "NotTheirs"
	// NameRetired: unblock only: the username is retired, and nobody gets it. Nothing was written, and a repeat answers the same.
	NameRetired NameOutcome = "Retired"
	// NameNotBlocked: retire only: the username must be blocked first.
	NameNotBlocked NameOutcome = "NotBlocked"
	// NameNotEnded: retire only: something issued to the person can still be valid; NotBefore says until when.
	NameNotEnded NameOutcome = "NotEnded"
	// NameFailed: nothing was decided, or this service or authn has to be set up; Err says what. It is tried again.
	NameFailed NameOutcome = "Failed"
)

// A NameResult is the answer about one username.
type NameResult struct {
	Outcome NameOutcome
	// ListFull: the username is blocked, and authn's list of blocked people has no room for it (507). A repeat does not change it.
	ListFull bool
	// AlreadyBlocked: with Block, the username was blocked before this call. It is true unless authn said false (authn >= 0.123.0), so that
	// nobody lifts a block of which it is not known who made it.
	AlreadyBlocked bool
	// NotBefore: with NameNotEnded, when to ask again. Zero: authn cannot say; the username is to be blocked once more.
	NotBefore time.Time
	// Err is set with NameFailed, and only then.
	Err *Error
	// Write is what was sent, for the record.
	Write Write
	// Cause is authn's cause of an answer that is not a 200, a bare identifier.
	Cause string
}

type nameCall struct {
	Username string   `json:"username"`
	Block    *bool    `json:"block,omitempty"`
	Claimant Claimant `json:"claimant"`
	Cause    *Cause   `json:"cause,omitempty"`
}

// Block ends the person's sign-in under username and refuses the next one, until Unblock.
func (c *Client) Block(ctx context.Context, username string, who Claimant, cause *Cause) NameResult {
	yes := true
	ans, res := c.nameCall(ctx, SessionEndPath, "block", who, nameCall{Username: username, Block: &yes, Claimant: who, Cause: cause})
	if res.Outcome != "" {
		return res
	}
	if ans.status == http.StatusOK {
		var v struct {
			Blocked        *bool `json:"blocked"`
			AlreadyBlocked *bool `json:"alreadyBlocked"`
		}
		if json.Unmarshal(ans.raw, &v) != nil || v.Blocked == nil || !*v.Blocked {
			return unreadableName(ans, "block")
		}
		res.Outcome, res.AlreadyBlocked = NameDone, v.AlreadyBlocked == nil || *v.AlreadyBlocked
		return res
	}
	err := refusal(ans)
	res.Cause = err.Cause
	if ans.status == http.StatusInsufficientStorage && err.Cause == "BlockedListFull" {
		res.Outcome, res.ListFull, res.AlreadyBlocked = NameDone, true, true
		return res
	}
	return refusedName(res, err, "block")
}

// Unblock lets the person sign in under username again.
func (c *Client) Unblock(ctx context.Context, username string, who Claimant, cause *Cause) NameResult {
	ans, res := c.nameCall(ctx, SessionUnblockPath, "unblock", who, nameCall{Username: username, Claimant: who, Cause: cause})
	if res.Outcome != "" {
		return res
	}
	if ans.status == http.StatusOK {
		var v struct {
			Changed *bool `json:"changed"`
		}
		if json.Unmarshal(ans.raw, &v) != nil || v.Changed == nil {
			return unreadableName(ans, "unblock")
		}
		res.Outcome = NameDone
		return res
	}
	err := refusal(ans)
	res.Cause = err.Cause
	if ans.status == http.StatusConflict && err.Cause == "NameRetired" {
		res.Outcome = NameRetired
		return res
	}
	return refusedName(res, err, "unblock")
}

// Retire reduces what authn keeps of username to the name, which nobody gets again. The account of the claimant must be deleted.
func (c *Client) Retire(ctx context.Context, username string, who Claimant, cause *Cause) NameResult {
	ans, res := c.nameCall(ctx, RetirePath, "retire", who, nameCall{Username: username, Claimant: who, Cause: cause})
	if res.Outcome != "" {
		return res
	}
	if ans.status == http.StatusOK {
		var v struct {
			Retired *bool `json:"retired"`
		}
		if json.Unmarshal(ans.raw, &v) != nil || v.Retired == nil || !*v.Retired {
			return unreadableName(ans, "retire")
		}
		res.Outcome = NameDone
		return res
	}
	err := refusal(ans)
	res.Cause = err.Cause
	if ans.status == http.StatusConflict {
		switch err.Cause {
		case "NotBlocked":
			res.Outcome = NameNotBlocked
			return res
		case "NotEndedYet":
			res.Outcome, res.NotBefore = NameNotEnded, notBefore(ans)
			return res
		}
	}
	return refusedName(res, err, "retire")
}

// nameCall sends one of the three. An empty Outcome: authn answered, and the caller reads the answer.
func (c *Client) nameCall(ctx context.Context, path, call string, who Claimant, in nameCall) (answer, NameResult) {
	if in.Username == "" || who.Strategy == "" || who.Issuer == "" || who.Subject == "" {
		return answer{}, failedName(NameResult{}, &Error{Class: ClassRejected, Cause: "IncompleteIdentity"}, call)
	}
	body, _ := json.Marshal(in)
	ans, perr := c.post(ctx, path, body)
	if perr != nil {
		return ans, failedName(NameResult{Write: ans.w}, perr, call)
	}
	return ans, NameResult{Write: ans.w}
}

// refusedName reads the refusals the three have in common.
func refusedName(res NameResult, err *Error, call string) NameResult {
	if err.Status == http.StatusConflict {
		switch err.Cause {
		case "NameClaimed", "NotAPerson":
			res.Outcome = NameNotTheirs
			return res
		case "PeopleNamespaceNotSet": // authn has to be set up; a repeat works then
			err.Class = ClassMisconfigured
		}
	}
	if err.Status == http.StatusNotFound { // an authn without the call
		err.Class = ClassMisconfigured
	}
	return failedName(res, err, call)
}

func failedName(res NameResult, err *Error, call string) NameResult {
	err.call = call
	res.Outcome, res.Err, res.Cause = NameFailed, err, err.Cause
	return res
}

func unreadableName(ans answer, call string) NameResult {
	return failedName(NameResult{Write: ans.w}, &Error{Class: ClassUnavailable, Status: ans.status, Cause: "UnreadableAnswer"}, call)
}

// notBefore is the time in a NotEndedYet answer; zero when it says none.
func notBefore(ans answer) time.Time {
	var v struct {
		Details struct {
			Causes []struct {
				NotBefore string `json:"notBefore"`
			} `json:"causes"`
		} `json:"details"`
	}
	if json.Unmarshal(ans.raw, &v) != nil || len(v.Details.Causes) == 0 {
		return time.Time{}
	}
	at, err := time.Parse(time.RFC3339, v.Details.Causes[0].NotBefore)
	if err != nil {
		return time.Time{}
	}
	return at
}
