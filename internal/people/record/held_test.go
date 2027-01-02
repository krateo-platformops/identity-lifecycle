package record

import (
	"testing"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
)

// ofJohnDoe is the record of the account id-a, called john.doe, whose name on the platform is johndoe.
func ofJohnDoe(change func(*Record)) Record {
	r := Record{Name: "a", Username: "john.doe", State: userlifecyclev1alpha1.StateDeactivated, HasProvider: true}
	r.Status.AccountID = "id-a"
	r.Status.PlatformUsernames, r.Status.PlatformUsernamesDeterminedAt = []string{"johndoe"}, at(0)
	if change != nil {
		change(&r)
	}
	return r
}

func held(m Match) (out string) {
	for _, r := range m.Held {
		out += r.Name
	}
	return out
}

// The record of an account that has the platform username of another is not that other's: it is kept apart, and the other
// is seen as without it.
func TestTheRecordOfAnotherAccountIsHeld(t *testing.T) {
	johndoe := Record{Name: "b", Username: "johndoe", State: userlifecyclev1alpha1.StateDeactivated, HasProvider: true}
	johndoe.Status.AccountID = "id-b"
	for name, c := range map[string]struct {
		change func(*Record)
		state  string
	}{
		"ended":         {nil, StateActive},
		"brought back":  {func(r *Record) { r.State = userlifecyclev1alpha1.StateActive }, StateActive},
		"being removed": {func(r *Record) { r.Deleting = true }, StateActive},
	} {
		m := Of([]Record{ofJohnDoe(c.change)}, "johndoe", "id-b")
		if _, own := m.Own(); own || refs(m) != " " || held(m) != "a" {
			t.Errorf("%s: %q, held %q", name, refs(m), held(m))
		}
		if v := StateOf(m, true, AccountEnabled, now); v.State != c.state || v.Change != nil {
			t.Errorf("%s: shown as %q", name, v.State)
		}
		if v := StateOf(m, true, AccountDisabled, now); v.State != StateBlockedElsewhere {
			t.Errorf("%s: switched off, shown as %q", name, v.State)
		}
	}
	// With a record of their own as well, each has their own, in whatever order they are read.
	for _, all := range [][]Record{{ofJohnDoe(nil), johndoe}, {johndoe, ofJohnDoe(nil)}} {
		m := Of(all, "johndoe", "id-b")
		if r, own := m.Own(); !own || r.Name != "b" || held(m) != "a" {
			t.Errorf("johndoe: %q, held %q", refs(m), held(m))
		}
		m = Of(all, "john.doe", "id-a")
		if r, own := m.Own(); !own || r.Name != "a" || held(m) != "" {
			t.Errorf("john.doe: %q, held %q", refs(m), held(m))
		}
	}
}

// Whatever does not prove that the record is about another account stays a conflict.
func TestWhatIsNotProvenStaysAConflict(t *testing.T) {
	second := ofJohnDoe(func(r *Record) { r.Name, r.Username, r.Status.AccountID = "c", "JohnDoe", "id-b" })
	first := ofJohnDoe(func(r *Record) { r.Name, r.Username, r.Status.AccountID = "b", "johndoe", "id-b" })
	for name, c := range map[string]struct {
		all []Record
		id  string
	}{
		"the record noted no account":           {[]Record{ofJohnDoe(func(r *Record) { r.Status.AccountID = "" })}, "id-b"},
		"the account of the person is unknown":  {[]Record{ofJohnDoe(nil)}, ""},
		"another directory":                     {[]Record{ofJohnDoe(func(r *Record) { r.Elsewhere = true })}, "id-b"},
		"no directory":                          {[]Record{ofJohnDoe(func(r *Record) { r.HasProvider = false })}, "id-b"},
		"the same account under another name":   {[]Record{ofJohnDoe(nil)}, "id-a"},
		"several of their own":                  {[]Record{first, second}, "id-b"},
		"several of their own and another's":    {[]Record{first, ofJohnDoe(nil), second}, "id-b"},
		"their own and one that is not settled": {[]Record{first, ofJohnDoe(func(r *Record) { r.Status.AccountID = "" })}, "id-b"},
	} {
		m := Of(c.all, "johndoe", c.id)
		if _, own := m.Own(); own || m.Refusal != RefusalSeveralObjects {
			t.Errorf("%s: %q, held %q", name, refs(m), held(m))
		}
		if v := StateOf(m, true, AccountEnabled, now); v.State != StateSeveralObjects {
			t.Errorf("%s: shown as %q", name, v.State)
		}
	}
	// By its spec.username a record of an earlier account is still what it was, not held.
	m := Of([]Record{ofJohnDoe(func(r *Record) { r.Username = "johndoe" })}, "johndoe", "id-b")
	if m.Refusal != RefusalRecordOtherAccount || held(m) != "" {
		t.Errorf("made again under the same name: %q, held %q", refs(m), held(m))
	}
}

// A record that names the id of an account that is gone is about that account, also while the controller does nothing for it. Somebody else
// with the same username is not seen as ended by it, and cannot change it.
func TestTheRecordOfAnAccountThatIsGone(t *testing.T) {
	o := &userlifecyclev1alpha1.UserLifecycle{Spec: userlifecyclev1alpha1.UserLifecycleSpec{Username: "jo.example", State: userlifecyclev1alpha1.StateDeactivated,
		DeletedAccountID: "id-gone", IdentityProvider: &userlifecyclev1alpha1.IdentityProviderHook{BaseURL: "https://idp.example.com", Realm: "people"}}}
	k := Kube{IdentityProvider: o.Spec.IdentityProvider}
	m := Of([]Record{k.fromObject(o)}, "jo.example", "id-new")
	if _, own := m.Own(); own || m.Refusal != RefusalRecordOtherAccount {
		t.Fatalf("somebody else with the username: %q", refs(m))
	}
	o.Status.AccountID = "id-noted"
	if r := k.fromObject(o); r.Status.AccountID != "id-noted" {
		t.Fatalf("the account that the controller noted is not kept: %q", r.Status.AccountID)
	}
	if o.Spec.DeletedAccountID, o.Status.AccountID = "", ""; k.fromObject(o).Status.AccountID != "" {
		t.Fatal("an account out of nothing")
	}
}
