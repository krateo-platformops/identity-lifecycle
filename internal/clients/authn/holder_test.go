package authn

import "testing"

func TestHolderOf(t *testing.T) {
	for name, c := range map[string]struct {
		v    Verdict
		want Holder
	}{
		"available":                 {Verdict{Available: true}, HolderNobody},
		"not a name authn gives":    {Verdict{Reason: ReasonInvalid}, HolderNobody},
		"only named by a grant":     {Verdict{Reason: ReasonNameBound}, HolderNobody},
		"the claimant's":            {Verdict{Reason: ReasonNameClaimed, ClaimedBy: ClaimedByYou, SignedIn: SignedInYes}, HolderPerson},
		"reserved for the claimant": {Verdict{Reason: ReasonNameClaimed, ClaimedBy: ClaimedByYou, SignedIn: SignedInNo}, HolderPerson},
		"another's":                 {Verdict{Reason: ReasonNameClaimed, ClaimedBy: ClaimedByAnother}, HolderAnother},
		"claimed, not said by whom": {Verdict{Reason: ReasonNameClaimed}, HolderAnother},
		"a local account's":         {Verdict{Reason: ReasonNameProvisioned}, HolderLocal},
		"reserved":                  {Verdict{Reason: ReasonReserved}, HolderLocal},
		"held, not known by whom":   {Verdict{Reason: ReasonNameHeldLegacy}, HolderUnclear},
		"a reason not known here":   {Verdict{Reason: ReasonUnknown}, HolderUnclear},
	} {
		if got := HolderOf(c.v); got != c.want {
			t.Errorf("%s: %d, want %d", name, got, c.want)
		}
	}
}
