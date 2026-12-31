package people

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/krateo-platformops/identity-lifecycle/internal/people/record"
)

// twoOfOneName is an installation with two accounts whose usernames give one platform username.
func twoOfOneName(t *testing.T) *app {
	t.Helper()
	a := newApp(t)
	a.p.Accounts = append(a.p.Accounts, account("d1", "john.doe"), account("d2", "johndoe"))
	return a
}

// Every row and every answer about one person has the name authn makes of the username, whoever holds it.
func TestThePlatformUsername(t *testing.T) {
	a := twoOfOneName(t)
	want := map[string]string{"john.doe": "johndoe", "johndoe": "johndoe", "jo.example": "joexample", "ada": "ada"}
	check := func(what string, body map[string]any, names ...string) {
		t.Helper()
		got := rows(body)
		for _, n := range names {
			if got[n]["platformUsername"] != want[n] {
				t.Errorf("%s: %s: %v", what, n, got[n])
			}
		}
	}
	_, body := a.call("ada", http.MethodGet, "", "")
	check("the list", body, "john.doe", "johndoe", "jo.example", "ada")
	for id, name := range map[string]string{"d1": "john.doe", "d2": "johndoe", "j1": "jo.example"} {
		if _, body := a.call("ada", http.MethodGet, "/"+id, ""); body["platformUsername"] != want[name] {
			t.Errorf("one person: %v", body)
		}
	}
	if status, body := a.call("ada", http.MethodPost, "/j1/deactivate", joBody); status != 202 || body["platformUsername"] != want["jo.example"] {
		t.Errorf("the answer to a change: %d %v", status, body)
	}
	_, body = a.call("ada", http.MethodGet, "?state=deactivated", "")
	check("the deactivated ones", body, "jo.example")
	a.p.Fail["Search"], a.p.Fail["ByUsername"] = errors.New("down"), errors.New("down")
	_, body = a.call("ada", http.MethodGet, "", "")
	check("from the records alone", body, "jo.example")
}

// The change is made and reading it back fails: the short answer has the name too.
func TestThePlatformUsernameWhenReadingBackFails(t *testing.T) {
	a := newApp(t)
	a.g.Records = goneAfterTheWrite{a.g.Records, a}
	status, body := a.call("ada", http.MethodPost, "/j1/deactivate", joBody)
	if status != 202 || body["state"] != "unknown" || body["platformUsername"] != "joexample" {
		t.Fatal(status, body)
	}
}

// goneAfterTheWrite is a store after whose write neither the records nor the accounts can be read.
type goneAfterTheWrite struct {
	record.Store
	a *app
}

func (g goneAfterTheWrite) Create(ctx context.Context, username, by string) (record.Record, error) {
	r, err := g.Store.Create(ctx, username, by)
	g.a.p.Fail["Account"] = errors.New("down")
	g.a.g.Records = unreadable{}
	return r, err
}

type unreadable struct{ record.Store }

func (unreadable) List(context.Context) ([]record.Record, error) { return nil, errors.New("down") }
