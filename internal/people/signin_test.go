package people

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/krateo-platformops/identity-lifecycle/internal/people/provider"
)

func TestSignInOfOnePerson(t *testing.T) {
	broken := errors.New("broken")
	for _, c := range []struct {
		name, want string
		prepare    func(*app)
	}{
		{"a password", "possible", func(a *app) { a.p.SignIns["j1"] = provider.SignIn{Password: true} }},
		{"nothing to sign in with", "none", func(*app) {}},
		{"not read", "unknown", func(a *app) { a.p.Fail["SignIn"] = broken }},
		{"the account not read", "unknown", func(a *app) {
			o := finished("jo.example")
			o.Status.AccountID = "j1"
			if err := a.client.Create(context.Background(), o); err != nil {
				t.Fatal(err)
			}
			a.p.Fail["Account"] = broken
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			a := newApp(t)
			c.prepare(a)
			status, body := a.call("ada", http.MethodGet, "/j1", "")
			if status != 200 || body["signIn"] != c.want {
				t.Fatal(status, body)
			}
		})
	}
}

func TestSignInIsNotInTheList(t *testing.T) {
	a := newApp(t)
	status, body := a.call("ada", http.MethodGet, "", "")
	rows, _ := body["items"].([]any)
	if status != 200 || len(rows) == 0 {
		t.Fatal(status, body)
	}
	for _, r := range rows {
		if _, has := r.(map[string]any)["signIn"]; has {
			t.Error("the list says how people sign in", r)
		}
	}
}

// The page and the rule read one function: an administrator shown with none is not counted, one shown with possible is.
func TestSignInAgreesWithTheCount(t *testing.T) {
	for _, c := range []struct {
		signIn, refused string
		has             bool
	}{{"possible", "", true}, {"none", CodeLastAdministrator, false}} {
		a := newApp(t)
		if !c.has {
			delete(a.p.SignIns, "a1")
		}
		if _, body := a.call("ada", http.MethodGet, "/a1", ""); body["signIn"] != c.signIn {
			t.Error(c.signIn, body)
		}
		_, body := a.call("ada", http.MethodGet, "/a2", "")
		if got, offered := actions(body)["deactivate"]; !offered || got != c.refused {
			t.Error(c.signIn, body)
		}
	}
}
