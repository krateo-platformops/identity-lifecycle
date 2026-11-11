package intake

import (
	"errors"
	"strings"
	"testing"

	"github.com/krateo-platformops/plumbing/usernames"

	"github.com/krateo-platformops/identity-lifecycle/internal/naming"
)

func TestUsernameRules(t *testing.T) {
	r := DefaultUsernameRules
	for _, ok := range []string{"ada", "ada-lovelace", "a1b", strings.Repeat("a", 56)} {
		if err := r.Check(ok); err != nil {
			t.Errorf("%q: refused: %v", ok, err)
		}
	}
	// authn's rules come from plumbing/usernames, as authn's guard applies them.
	for _, name := range []string{"admin", "root", "masterclient", "system-x", "kube-x", "kubelet1", "gke-a", "aks-a"} {
		if err := r.Check(name); !errors.Is(err, usernames.ErrReserved) {
			t.Errorf("%q: want usernames.ErrReserved, got %v", name, err)
		}
	}
	for _, name := range []string{"Ada", "a_b", "krateo:x", "a.b"} {
		if err := r.Check(name); err == nil {
			t.Errorf("%q: accepted", name)
		}
	}
	if err := r.Check(""); !errors.Is(err, usernames.ErrEmpty) {
		t.Errorf("empty: %v", err)
	}
	// The tenant cap on top: 56, under authn's 63.
	if err := r.Check(strings.Repeat("a", 57)); !errors.Is(err, naming.ErrUsernameLength) {
		t.Errorf("57 characters: want ErrUsernameLength, got %v", err)
	}
	if err := r.Check(strings.Repeat("a", 64)); !errors.Is(err, usernames.ErrTooLong) {
		t.Errorf("64 characters: want usernames.ErrTooLong, got %v", err)
	}
	if err := r.Check("ab"); !errors.Is(err, naming.ErrUsernameLength) {
		t.Errorf("2 characters: want ErrUsernameLength, got %v", err)
	}
}
