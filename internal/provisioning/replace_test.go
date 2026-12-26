package provisioning

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/authn"
)

func TestMayReplace(t *testing.T) {
	claimed := func(by, signed string) authn.Verdict {
		return authn.Verdict{Reason: authn.ReasonNameClaimed, ClaimedBy: by, SignedIn: signed}
	}
	for name, c := range map[string]struct {
		v            authn.Verdict
		err          error
		reserved, no SignIn
	}{
		"no answer":                   {err: errors.New("down"), reserved: SignInUnknown, no: SignInUnknown},
		"available":                   {v: authn.Verdict{Available: true}, reserved: NotSignedIn, no: NotSignedIn},
		"held, signed in":             {v: claimed(authn.ClaimedByYou, authn.SignedInYes), reserved: HasSignedIn, no: HasSignedIn},
		"held, not signed in":         {v: claimed(authn.ClaimedByYou, authn.SignedInNo), reserved: NotSignedIn, no: NotSignedIn},
		"held, not said":              {v: claimed(authn.ClaimedByYou, authn.SignedInUnknown), reserved: SignInUnknown, no: HasSignedIn},
		"claimed by somebody else":    {v: claimed(authn.ClaimedByAnother, ""), reserved: SignInUnknown, no: SignInUnknown},
		"reason invalid":              {v: authn.Verdict{Reason: authn.ReasonInvalid}, reserved: SignInUnknown, no: SignInUnknown},
		"reason reserved":             {v: authn.Verdict{Reason: authn.ReasonReserved}, reserved: SignInUnknown, no: SignInUnknown},
		"claimed, not for a claimant": {v: claimed("", ""), reserved: SignInUnknown, no: SignInUnknown},
		"reason name_held_legacy":     {v: authn.Verdict{Reason: authn.ReasonNameHeldLegacy}, reserved: SignInUnknown, no: SignInUnknown},
		"reason name_provisioned":     {v: authn.Verdict{Reason: authn.ReasonNameProvisioned}, reserved: SignInUnknown, no: NotSignedIn},
		"reason name_bound":           {v: authn.Verdict{Reason: authn.ReasonNameBound}, reserved: SignInUnknown, no: NotSignedIn},
		"a reason not known here":     {v: authn.Verdict{Reason: authn.ReasonUnknown}, reserved: SignInUnknown, no: SignInUnknown},
		"a reason added later":        {v: authn.Verdict{Reason: "name_something_new"}, reserved: SignInUnknown, no: SignInUnknown},
	} {
		if got := MayReplace(c.v, c.err, true); got != c.reserved {
			t.Errorf("%s, names reserved: %v, want %v", name, got, c.reserved)
		}
		if got := MayReplace(c.v, c.err, false); got != c.no {
			t.Errorf("%s: %v, want %v", name, got, c.no)
		}
	}
}

func TestNameRefusal(t *testing.T) {
	NameRecheckWait = 0
	for reason, part := range map[string]string{
		authn.ReasonNameBound: "RoleBinding", authn.ReasonNameProvisioned: "provisioned", authn.ReasonNameClaimed: "another identity",
		authn.ReasonNameHeldLegacy: "earlier authn", authn.ReasonReserved: "reserved", authn.ReasonInvalid: "does not issue",
		"name_something_new": `reason "name_something_new"`,
	} {
		got, err := NameRefusal(context.Background(), func() (authn.Verdict, error) { return authn.Verdict{Reason: reason}, nil }, false)
		if err != nil || !strings.Contains(got, part) {
			t.Errorf("%s: %q, %v", reason, got, err)
		}
	}
	if got, err := NameRefusal(context.Background(), func() (authn.Verdict, error) { return authn.Verdict{Available: true}, nil }, false); got != "" || err != nil {
		t.Errorf("available: %q, %v", got, err)
	}
	if _, err := NameRefusal(context.Background(), func() (authn.Verdict, error) { return authn.Verdict{}, errors.New("down") }, false); err == nil {
		t.Error("no answer taken for an answer")
	}
}

func TestHeldByAnother(t *testing.T) {
	for name, c := range map[string]struct {
		claimedBy string
		want      bool
	}{"another": {authn.ClaimedByAnother, true}, "you": {authn.ClaimedByYou, false}, "not said": {"", false}} {
		if got := HeldByAnother(authn.Verdict{Reason: authn.ReasonNameClaimed, ClaimedBy: c.claimedBy}); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}
