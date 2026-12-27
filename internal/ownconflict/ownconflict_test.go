package ownconflict

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/krateo-platformops/plumbing/kubeutil/errortext"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/krateo-platformops/identity-lifecycle/internal/actionable"
)

// Only a conflict about the object itself stays a conflict.
func TestOnlyAConflictAboutTheObjectItselfStaysAConflict(t *testing.T) {
	things := schema.GroupResource{Group: "example.com", Resource: "things"}
	conflict := func(r schema.GroupResource, name string) error {
		return apierrors.NewConflict(r, name, errors.New("changed"))
	}
	own := conflict(things, "jane")
	binding := conflict(schema.GroupResource{Group: "rbac.authorization.k8s.io", Resource: "rolebindings"}, "jane")
	other := errors.New("the other failure")
	for name, c := range map[string]struct {
		err  error
		want bool
		say  []string
	}{
		"the object":            {errortext.With(own, "cannot record"), true, []string{"cannot record"}},
		"the object among more": {errors.Join(errortext.With(binding, "cannot delete"), own), true, []string{"cannot delete"}},
		"a binding":             {actionable.With(errortext.With(binding, "cannot delete"), "say this"), false, []string{"cannot delete"}},
		"a wrapped binding":     {fmt.Errorf("cannot delete: %w", binding), false, []string{"conflict"}},
		"a binding and another": {errors.Join(errortext.With(binding, "cannot delete"), errortext.With(other, "cannot read")), false,
			[]string{"cannot delete", "cannot read"}},
		"two bindings": {errors.Join(errortext.With(binding, "cannot mark"), errortext.With(binding, "cannot delete")), false,
			[]string{"cannot mark", "cannot delete"}},
		"another of the resource": {errortext.With(conflict(things, "john"), "cannot read"), false, []string{"cannot read"}},
		"the name in another group": {errortext.With(conflict(schema.GroupResource{Group: "other.example.com", Resource: "things"}, "jane"), "cannot read"),
			false, []string{"cannot read"}},
		"no conflict": {errortext.With(other, "cannot read"), false, []string{"cannot read"}},
	} {
		got := Keep(c.err, things, "jane")
		if apierrors.IsConflict(got) != c.want {
			t.Errorf("%s: conflict %v, want %v", name, !c.want, c.want)
		}
		public := strings.ToLower(errortext.PublicText(got, errortext.Object{}, ""))
		for _, say := range c.say {
			if !strings.Contains(public, say) {
				t.Errorf("%s: %q does not say %q", name, public, say)
			}
		}
		if message, ok := actionable.Message(c.err); ok {
			if kept, _ := actionable.Message(got); kept != message {
				t.Errorf("%s: message %q, want %q", name, kept, message)
			}
		}
		if errors.Is(c.err, other) && !errors.Is(got, other) {
			t.Errorf("%s: the other failure is not reachable any more", name)
		}
	}
	if Keep(nil, things, "jane") != nil {
		t.Error("nil is not kept")
	}
}
