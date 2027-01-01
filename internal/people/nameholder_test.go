package people

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"testing"
	"time"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/authn"
)

// fakeNames answers the check as authn does: a name that was signed in with is its holder's, any other is available.
type fakeNames struct {
	holders map[string]string // platform username to account id
	verdict *authn.Verdict    // answered for every name instead
	err     error
	hangs   bool // answers only when the caller gives up

	asked []authn.Claimant
	names []string
	// left is how long the last caller was ready to wait; 0 is for ever.
	left time.Duration
}

func (f *fakeNames) Check(ctx context.Context, name string, who *authn.Claimant) (authn.Verdict, authn.Write, error) {
	f.names = append(f.names, name)
	if who != nil {
		f.asked = append(f.asked, *who)
	}
	f.left = 0
	if d, ok := ctx.Deadline(); ok {
		f.left = time.Until(d)
	}
	switch {
	case f.hangs:
		select {
		case <-ctx.Done():
		case <-time.After(20 * time.Second):
		}
		return authn.Verdict{}, authn.Write{}, &authn.Error{Class: authn.ClassUnavailable, Cause: "Transport"}
	case f.err != nil:
		return authn.Verdict{}, authn.Write{}, f.err
	case f.verdict != nil:
		return *f.verdict, authn.Write{}, nil
	}
	id, held := f.holders[name]
	switch {
	case !held:
		return authn.Verdict{Available: true}, authn.Write{}, nil
	case who != nil && id == who.Subject:
		return authn.Verdict{Reason: authn.ReasonNameClaimed, ClaimedBy: authn.ClaimedByYou, SignedIn: authn.SignedInYes}, authn.Write{}, nil
	}
	return authn.Verdict{Reason: authn.ReasonNameClaimed, ClaimedBy: authn.ClaimedByAnother}, authn.Write{}, nil
}

// Two accounts, one platform username: each reading says whose it is, whatever authn answers the person is read and the
// same actions are offered.
func TestWhoseThePlatformUsernameIs(t *testing.T) {
	down := &authn.Error{Class: authn.ClassUnavailable, Status: 503}
	for name, c := range map[string]struct {
		names            NameChecker
		johnDoe, johndoe string
	}{
		"john.doe signed in": {&fakeNames{holders: map[string]string{"johndoe": "d1"}}, "person", "another"},
		"johndoe signed in":  {&fakeNames{holders: map[string]string{"johndoe": "d2"}}, "another", "person"},
		"nobody signed in":   {&fakeNames{}, "nobody", "nobody"},
		"a local account's":  {&fakeNames{verdict: &authn.Verdict{Reason: authn.ReasonNameProvisioned}}, "another", "another"},
		"authn down":         {&fakeNames{err: down}, "unknown", "unknown"},
		"not allowed to ask": {&fakeNames{err: &authn.Error{Class: authn.ClassMisconfigured, Status: 403}}, "unknown", "unknown"},
		"held, unclear":      {&fakeNames{verdict: &authn.Verdict{Reason: authn.ReasonNameHeldLegacy}}, "unknown", "unknown"},
		"a reason not known": {&fakeNames{verdict: &authn.Verdict{Reason: authn.ReasonUnknown}}, "unknown", "unknown"},
		"nobody to ask":      {nil, "unknown", "unknown"},
	} {
		t.Run(name, func(t *testing.T) {
			a := twoOfOneName(t)
			a.s.Names = c.names
			for id, want := range map[string]string{"d1": c.johnDoe, "d2": c.johndoe} {
				status, body := a.call("ada", http.MethodGet, "/"+id, "")
				if status != 200 || body["platformUsernameHolder"] != want || body["platformUsername"] != "johndoe" || body["state"] != "active" {
					t.Errorf("%s: %d %v, want %s", id, status, body, want)
				}
				if got := actions(body); !reflect.DeepEqual(got, map[string]string{"deactivate": "", "reactivate": CodeNothingToBring}) {
					t.Errorf("%s: the actions are %v", id, got)
				}
			}
		})
	}
}

// One question for one reading, with the account as the claimant and a limit on the wait.
func TestTheQuestionWhoseTheNameIs(t *testing.T) {
	a := twoOfOneName(t)
	names := &fakeNames{}
	a.s.Names = names
	a.call("ada", http.MethodGet, "/d1", "")
	want := []authn.Claimant{{Strategy: "oidc", Issuer: a.p.IssuerURL, Subject: "d1"}}
	if !reflect.DeepEqual(names.asked, want) || !reflect.DeepEqual(names.names, []string{"johndoe"}) {
		t.Errorf("asked %v for %v", names.names, names.asked)
	}
	if names.left <= 0 || names.left > 2*time.Second {
		t.Errorf("the question may take %v", names.left)
	}
	// With no issuer there is nobody to ask about.
	a.p.Fail["Issuer"] = errors.New("down")
	if status, body := a.call("ada", http.MethodGet, "/d2", ""); status != 200 || body["platformUsernameHolder"] != "unknown" || len(names.asked) != 1 {
		t.Error(status, body, names.asked)
	}
}

// An authn that does not answer holds up neither the reading of a person nor a change.
func TestAHangingAuthnDoesNotHoldUpTheReading(t *testing.T) {
	a := twoOfOneName(t)
	names := &fakeNames{hangs: true}
	a.s.Names, a.s.HolderTimeout = names, 50*time.Millisecond
	start := time.Now()
	status, body := a.call("ada", http.MethodGet, "/d1", "")
	if took := time.Since(start); status != 200 || body["platformUsernameHolder"] != "unknown" || took > 10*time.Second {
		t.Fatal(took, status, body)
	}
	if len(names.names) != 1 {
		t.Error("asked", len(names.names), "times")
	}
}

// Neither the list nor a change asks, and their answers do not have the field.
func TestOnlyTheReadingOfOnePersonAsksWhoseTheNameIs(t *testing.T) {
	a := twoOfOneName(t)
	names := &fakeNames{holders: map[string]string{"johndoe": "d1"}}
	a.s.Names = names
	_, list := a.call("ada", http.MethodGet, "", "")
	if len(rows(list)) == 0 {
		t.Fatal(list)
	}
	status, changed := a.call("ada", http.MethodPost, "/d2/deactivate", `{"username":"johndoe"}`)
	if status != 202 {
		t.Fatal(status, changed)
	}
	_, ended := a.call("ada", http.MethodGet, "?state=deactivated", "")
	answers := map[string]map[string]any{"the answer to a change": changed}
	for n, r := range rows(list) {
		answers["the list: "+n] = r
	}
	for n, r := range rows(ended) {
		answers["the deactivated: "+n] = r
	}
	for n, r := range answers {
		if _, has := r["platformUsernameHolder"]; has {
			t.Error(n, r)
		}
	}
	if len(names.names) != 0 {
		t.Error("asked for", names.names)
	}
	// Control: the reading of one person does.
	if _, body := a.call("ada", http.MethodGet, "/d2", ""); body["platformUsernameHolder"] != "another" || len(names.names) != 1 {
		t.Error(body)
	}
}
