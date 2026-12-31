package people

import (
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/authn"
)

// An open page reads a person again and again: a settled answer is asked for once a minute, for each account.
func TestASettledHolderIsKeptForAMinute(t *testing.T) {
	a := twoOfOneName(t)
	now := time.Now()
	a.s.Now = func() time.Time { return now }
	names := &fakeNames{holders: map[string]string{"johndoe": "d1"}}
	a.s.Names = names
	read := func(id, want string, asked int) {
		t.Helper()
		if _, body := a.call("ada", http.MethodGet, "/"+id, ""); body["platformUsernameHolder"] != want || len(names.names) != asked {
			t.Fatalf("%s: %v after %d questions, want %s after %d", id, body["platformUsernameHolder"], len(names.names), want, asked)
		}
	}
	read("d1", "person", 1)
	read("d1", "person", 1)
	read("d2", "another", 2) // the same name, another account
	read("d2", "another", 2)
	read("j1", "nobody", 3)
	names.holders = map[string]string{"johndoe": "d2"}
	now = now.Add(59 * time.Second)
	read("d1", "person", 3)
	read("j1", "nobody", 3)
	now = now.Add(time.Second)
	read("d1", "another", 4)
	read("d2", "person", 5)
	// Reading does not make an answer younger.
	now = now.Add(40 * time.Second)
	read("d2", "person", 5)
	now = now.Add(20 * time.Second)
	read("d2", "person", 6)
	// Renamed at the identity provider: the answer was about another name.
	for i := range a.p.Accounts {
		if a.p.Accounts[i].ID == "d2" {
			a.p.Accounts[i].Username = "renamed"
		}
	}
	read("d2", "nobody", 7)
}

// No answer is not kept: the next reading asks again.
func TestAnUnknownHolderIsNotKept(t *testing.T) {
	a := twoOfOneName(t)
	names := &fakeNames{err: &authn.Error{Class: authn.ClassUnavailable, Status: 503}}
	a.s.Names = names
	read := func(want string, asked int) {
		t.Helper()
		if _, body := a.call("ada", http.MethodGet, "/d1", ""); body["platformUsernameHolder"] != want || len(names.names) != asked {
			t.Fatalf("%v after %d questions, want %s after %d", body["platformUsernameHolder"], len(names.names), want, asked)
		}
	}
	read("unknown", 1)
	read("unknown", 2)
	names.err, names.verdict = nil, &authn.Verdict{Reason: authn.ReasonNameHeldLegacy}
	read("unknown", 3)
	names.verdict = nil
	read("nobody", 4)
	read("nobody", 4)
}

// After a change through the service the next reading of that person asks again, and that of another does not.
func TestAChangeDropsTheKeptHolder(t *testing.T) {
	a := twoOfOneName(t)
	names := &fakeNames{holders: map[string]string{"johndoe": "d1"}}
	a.s.Names = names
	a.call("ada", http.MethodGet, "/d1", "")
	a.call("ada", http.MethodGet, "/d2", "")
	if status, body := a.call("ada", http.MethodPost, "/d2/deactivate", `{"username":"johndoe"}`); status != 202 || len(names.names) != 2 {
		t.Fatal(status, body, names.names)
	}
	if a.call("ada", http.MethodGet, "/d1", ""); len(names.names) != 2 {
		t.Error("asked again for somebody who was not changed")
	}
	if a.call("ada", http.MethodGet, "/d2", ""); len(names.names) != 3 {
		t.Error("the answer from before the change was used")
	}
}

func TestTheKeptHoldersAreBounded(t *testing.T) {
	a := newApp(t)
	a.s.Names = &fakeNames{}
	for i := range holdersMax + 5 {
		a.s.holder(t.Context(), "name", strconv.Itoa(i))
		if n := len(a.s.holders); n > holdersMax {
			t.Fatal(n, "are kept")
		}
	}
	if len(a.s.holders) == 0 {
		t.Error("nothing is kept")
	}
}
