package v1alpha1

import (
	"github.com/krateo-platformops/plumbing/usernames"
	"k8s.io/apimachinery/pkg/util/validation"
)

// LabelForms returns the values the UserLabel label may carry for username:
// the username itself, if it is a valid label value, and its usernames.Bounded
// form (BoundedLabelMaxLen) if that is. Adapters stamp the second; objects
// stamped before it existed, and the realm chart, carry the first.
// De-duplicated; empty when neither is valid. The leaver selects by exactly
// this set, and whatever ensures the label must accept exactly this set.
func LabelForms(username string) []string {
	var out []string
	if len(validation.IsValidLabelValue(username)) == 0 {
		out = append(out, username)
	}
	if b := usernames.Bounded(username, BoundedLabelMaxLen); len(validation.IsValidLabelValue(b)) == 0 && b != username {
		out = append(out, b)
	}
	return out
}
