package authn

// A Holder is whose a username on the platform is, for the claimant of the question.
type Holder int

// The answers of HolderOf.
const (
	HolderNobody  Holder = iota // nobody has signed in with it: free, not a name authn gives, or only named by a grant
	HolderPerson                // the claimant's
	HolderAnother               // another identity's (or somebody's, asked without a claimant)
	HolderLocal                 // a local account's or a reserved one
	HolderUnclear               // it cannot be told
	HolderRetired               // nobody's any more: only the name is kept, and nobody can sign in with it
)

// HolderOf reads a verdict of Check. An error of Check is no verdict: the caller must not ask what it says.
func HolderOf(v Verdict) Holder {
	switch v.Reason {
	case ReasonNameClaimed:
		if v.Retired {
			return HolderRetired
		}
		if v.ClaimedBy == ClaimedByYou {
			return HolderPerson
		}
		return HolderAnother
	case ReasonNameProvisioned, ReasonReserved:
		return HolderLocal
	case ReasonNameHeldLegacy, ReasonUnknown:
		return HolderUnclear
	default: // available, invalid, name_bound
		return HolderNobody
	}
}
