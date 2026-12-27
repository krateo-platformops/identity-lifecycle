// Package actionable carries, beside an error whose public text is short and uniform, the words a person needs to act on it. The
// controller puts them into its own condition, which the runtime does not rewrite. The words come from the object's own fields and the
// controller's own settings, not from an upstream answer, with one exception: an ambiguous group name is given with a few of the paths
// the identity provider answered for it.
package actionable

import (
	"errors"
	"strings"

	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	"github.com/krateo-platformops/provider-runtime/pkg/meta"
	"github.com/krateo-platformops/provider-runtime/pkg/reconciler"
	"github.com/krateo-platformops/provider-runtime/pkg/resource"
)

type actionableError struct {
	err     error
	message string
}

func (e *actionableError) Error() string { return e.err.Error() }

func (e *actionableError) Unwrap() error { return e.err }

// With returns err carrying message. Its error text stays that of err.
func With(err error, message string) error { return &actionableError{err: err, message: message} }

// Message is what err, or an error it wraps, carries for the condition.
func Message(err error) (string, bool) {
	var a *actionableError
	if !errors.As(err, &a) {
		return "", false
	}
	return a.message, true
}

// Text is Message, or else the text of err.
func Text(err error) string {
	if m, ok := Message(err); ok {
		return m
	}
	return err.Error()
}

// Ready is for an error returned by Connect or Observe: when it carries words for a person, Ready says them, with the status and reason
// the runtime would have written. Otherwise, and when the provider set Ready itself, err is returned as it is.
func Ready(mg resource.Managed, err error) error {
	message, ok := Message(err)
	if !ok || reconciler.IsReadyAssessed(err) {
		return err
	}
	c := commonv1.NotObserved()
	if meta.WasDeleted(mg) || mg.GetCondition(commonv1.TypeReady).Reason == commonv1.ReasonDeleting {
		c = commonv1.Deleting()
	}
	mg.SetConditions(c.WithMessage(message))
	return reconciler.ReadyAssessed(err)
}

// Say is for an error returned by Update: the runtime leaves Ready as it is there, so only its message is replaced, unless it says the
// words already.
func Say(mg resource.Managed, err error) error {
	if message, ok := Message(err); ok {
		if c := mg.GetCondition(commonv1.TypeReady); !strings.Contains(c.Message, message) {
			mg.SetConditions(c.WithMessage(message))
		}
	}
	return err
}
