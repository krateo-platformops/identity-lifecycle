package people

import (
	"context"
	"net/http"
	"slices"
	"strconv"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/people/provider"
)

// endedWithTheName is the finished end of access of an account whose name on the platform is platform.
func endedWithTheName(username, id, platform string) *userlifecyclev1alpha1.UserLifecycle {
	o := finished(username)
	now := metav1.NewTime(time.Now())
	o.Status.AccountID, o.Status.PlatformUsernames, o.Status.PlatformUsernamesDeterminedAt = id, []string{platform}, &now
	return o
}

// john.doe was ended and had the platform username that johndoe would have as well. johndoe is ended and brought back like
// anybody else, and nothing changes for john.doe, who can be brought back on their own.
func TestTheOtherAccountOfThePair(t *testing.T) {
	ctx := context.Background()
	a := twoOfOneName(t)
	a.p.Accounts[slices.IndexFunc(a.p.Accounts, func(x provider.Account) bool { return x.ID == "d1" })].Enabled = false
	john := endedWithTheName("john.doe", "d1", "johndoe")
	john.UID = "uid-john"
	if err := a.client.Create(ctx, john); err != nil {
		t.Fatal(err)
	}
	of := func(username string) *userlifecyclev1alpha1.UserLifecycle {
		t.Helper()
		var found *userlifecyclev1alpha1.UserLifecycle
		for _, o := range a.objects(t) {
			if o.Spec.Username == username {
				found = &o
			}
		}
		if found == nil {
			t.Fatal("no record of", username)
		}
		return found
	}
	request := func(username string) string {
		o := of(username)
		return `{"username":"` + username + `","uid":"` + string(o.UID) + `","generation":` + strconv.FormatInt(o.Generation, 10) + `}`
	}
	version := of("john.doe").ResourceVersion
	johnAsBefore := func(when string) {
		t.Helper()
		if _, body := a.call("ada", http.MethodGet, "/d1", ""); body["state"] != "ended" || of("john.doe").ResourceVersion != version {
			t.Errorf("%s: john.doe: %v", when, body)
		}
	}

	_, body := a.call("ada", http.MethodGet, "/d2", "")
	if got, offered := actions(body)["deactivate"]; body["state"] != "active" || body["lifecycle"] != nil || !offered || got != "" {
		t.Fatal(body)
	}
	_, list := a.call("ada", http.MethodGet, "", "")
	if r := rows(list); r["johndoe"]["state"] != "active" || r["john.doe"]["state"] != "ended" {
		t.Error(r["johndoe"], r["john.doe"])
	}
	johnAsBefore("before")
	if status, body := a.call("ada", http.MethodPost, "/d2/deactivate", `{"username":"johndoe"}`); status != 202 || body["state"] != "ending" || len(a.objects(t)) != 2 {
		t.Fatal(status, body)
	}
	if of("johndoe").Name == of("john.doe").Name {
		t.Error("one object for two people")
	}
	johnAsBefore("johndoe ended")
	if status, body := a.call("ada", http.MethodPost, "/d2/reactivate", request("johndoe")); status != 202 {
		t.Fatal(status, body)
	}
	johnAsBefore("johndoe brought back")
	other := of("johndoe").ResourceVersion
	if status, body := a.call("ada", http.MethodPost, "/d1/reactivate", request("john.doe")); status != 202 {
		t.Fatal(status, body)
	}
	if of("john.doe").Spec.State != userlifecyclev1alpha1.StateActive || of("johndoe").ResourceVersion != other {
		t.Error("bringing john.doe back touched johndoe, or did nothing")
	}
}

// An administrator whose platform username is that of an account that was ended is not counted as one who remains and
// changes nothing, but can be ended. With that account brought back they count again.
func TestTheLastAdministratorAndSuchAPair(t *testing.T) {
	world := func(state string) *world {
		o := endedWithTheName("b.o", "d1", "bo")
		o.Spec.State = state
		w := newWorld(t, o)
		w.p.Accounts = append(w.p.Accounts, account("a3", "cy"))
		w.p.DirectMembers["g1"] = append(w.p.DirectMembers["g1"], "a3") // asks, and has nothing to sign in with
		return w
	}
	by := func(caller string, r Request) Request { r.Caller = caller; return r }
	deactivated, active := userlifecyclev1alpha1.StateDeactivated, userlifecyclev1alpha1.StateActive

	if _, _, err := world(deactivated).change(by("cy", deactivate("a1", "ada"))); code(err) != CodeLastAdministrator {
		t.Error("bo was counted:", err)
	}
	if out, _, err := world(active).change(by("cy", deactivate("a1", "ada"))); err != nil || !out.Written {
		t.Error("control, bo is counted:", err)
	}
	if _, _, err := world(deactivated).change(by("bo", deactivate("j1", "jo.example"))); code(err) != CodeNotAdministrator {
		t.Error("bo may ask:", err)
	}
	if out, _, err := world(active).change(by("bo", deactivate("j1", "jo.example"))); err != nil || !out.Written {
		t.Error("control, bo may ask:", err)
	}
	if out, _, err := world(deactivated).change(by("ada", deactivate("a2", "bo"))); err != nil || !out.Written || !out.Subject.New {
		t.Error("bo cannot be ended:", err)
	}
	// An id nobody has is not somebody who is gone because such a record has the name.
	if _, _, err := world(deactivated).change(by("ada", deactivate("none", "bo"))); code(err) != CodePersonNotFound {
		t.Error("no such account:", err)
	}
}
