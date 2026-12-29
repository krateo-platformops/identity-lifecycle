// Package ownconflict keeps an error a conflict only when it is about the object that is being reconciled.
//
// The runtime takes a conflict for one about that object: it ends the pass and writes no status. A conflict about another object (a
// binding, a ConfigMap, a membership object, a quota) is a failure like any other, and the status of the pass is written.
package ownconflict

import (
	"github.com/krateo-platformops/plumbing/kubeutil/errortext"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/krateo-platformops/identity-lifecycle/internal/actionable"
)

// Keep is err as it is when a conflict in it is about the object of this resource and name, or when err is no conflict. Otherwise the
// conflicts in it are replaced by their public text and the message for the condition; of errors collected in one, the others stay as
// they are, with their types.
//
// The API status of a conflict carries no namespace: a conflict about an object of the same resource and name in another namespace
// counts as one about this object.
func Keep(err error, resource schema.GroupResource, name string) error {
	if about(err, resource, name) {
		return err
	}
	return without(err)
}

// about says whether any error in the tree of err is a conflict about this object.
func about(err error, resource schema.GroupResource, name string) bool {
	if st, ok := err.(apierrors.APIStatus); ok {
		s := st.Status()
		if s.Reason == metav1.StatusReasonConflict && s.Details != nil && s.Details.Name == name &&
			s.Details.Group == resource.Group && s.Details.Kind == resource.Resource {
			return true
		}
	}
	switch u := err.(type) {
	case interface{ Unwrap() error }:
		return u.Unwrap() != nil && about(u.Unwrap(), resource, name)
	case interface{ Unwrap() []error }:
		for _, one := range u.Unwrap() {
			if about(one, resource, name) {
				return true
			}
		}
	}
	return false
}

func without(err error) error {
	if !apierrors.IsConflict(err) {
		return err
	}
	if many, ok := err.(interface{ Unwrap() []error }); ok {
		out := &collected{text: err.Error()}
		for _, one := range many.Unwrap() {
			out.errs = append(out.errs, without(one))
		}
		return out
	}
	flat := error(errortext.NewError(errortext.PublicText(err, errortext.Object{}, ""), nil))
	if message, ok := actionable.Message(err); ok {
		flat = actionable.With(flat, message)
	}
	return flat
}

// collected is several errors in one, with the text they had together.
type collected struct {
	text string
	errs []error
}

func (c *collected) Error() string   { return c.text }
func (c *collected) Unwrap() []error { return c.errs }
