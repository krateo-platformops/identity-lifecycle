package provisioning

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/audit/audittest"

	at "github.com/krateo-platformops/identity-lifecycle/internal/auditing/auditingtest"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/authn"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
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

// closing answers the writes that close and delete an account.
type closing struct {
	status int
	err    error
}

func (c closing) Disable(context.Context, string) (idp.Write, error) {
	return idp.Write{Method: http.MethodPut, Status: c.status}, c.err
}

func (c closing) Logout(context.Context, string) (idp.Write, error) {
	return idp.Write{Method: http.MethodPost, Status: c.status}, c.err
}

func (c closing) DeleteUser(context.Context, string) (idp.Write, error) {
	return idp.Write{Method: http.MethodDelete, Status: c.status}, c.err
}

// The records of closing and deleting an account name it by its id and the realm the id belongs to, also when the provider refuses.
func TestTheRecordsNameTheClosedAccount(t *testing.T) {
	const id = "0b2c6c1e-7777-4888-8999-aaaabbbbcccc"
	for name, c := range map[string]struct {
		answer  closing
		actions []string
		outcome string
	}{
		"done":    {closing{status: 204}, []string{ActionAccountDisable, ActionSessionLogout, ActionAccountDelete}, audit.OutcomeSuccess},
		"refused": {closing{403, errors.New("refused")}, []string{ActionAccountDisable, ActionAccountDelete}, audit.OutcomeFailure},
	} {
		t.Run(name, func(t *testing.T) {
			f := memberships(t, nil, nil)
			f.steps.Address, f.steps.Realm = "https://idp.example.com", "people"
			if err := f.steps.CloseAccount(f.ctx, f.req, c.answer, f.req.Username, id); !errors.Is(err, c.answer.err) {
				t.Fatal(err)
			}
			if err := f.steps.RemoveAccount(f.ctx, f.req, c.answer, id); !errors.Is(err, c.answer.err) {
				t.Fatal(err)
			}
			var actions []string
			for _, r := range f.Rec.Records() {
				a := at.Attrs(r)
				actions = append(actions, a[audit.KeyAction])
				if a[audit.KeyAffectedUserUID] != id || a[audit.KeyIdentityProviderRealm] != "people" || a[audit.KeyOutcome] != c.outcome {
					t.Errorf("record %v", a)
				}
				audittest.AssertConformant(t, audit.WriterController, r)
			}
			if !slices.Equal(actions, c.actions) {
				t.Errorf("records of %v, want %v", actions, c.actions)
			}
			if found := f.NotAllowed(t); len(found) != 0 {
				t.Errorf("records that the audit library does not allow: %v", found)
			}
		})
	}
}
