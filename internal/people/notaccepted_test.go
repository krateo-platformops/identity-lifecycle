package people

import (
	"context"
	"net/http"
	"testing"
)

// late is an audit trail whose receiver does not answer: the intent waits in the queue.
type late struct{ *trail }

func (l late) Intent(_ context.Context, e Entry) error {
	l.intents = append(l.intents, e)
	return errNotAccepted
}

// An intent that was handed over and not accepted in time may still arrive: the change is not made, and a result closes the intent.
func TestAnIntentThatIsNotAcceptedInTimeIsClosed(t *testing.T) {
	a := newApp(t)
	a.s.Audit = late{a.audit}
	status, body := a.call("ada", http.MethodPost, "/j1/deactivate", joBody)
	if status != http.StatusServiceUnavailable || len(a.objects(t)) != 0 {
		t.Fatal(status, body)
	}
	if len(a.audit.intents) != 1 || len(a.audit.results) != 1 {
		t.Fatalf("%d intents and %d results, want one of each", len(a.audit.intents), len(a.audit.results))
	}
	i, r := a.audit.intents[0], a.audit.results[0]
	if r.RequestID == "" || r.RequestID != i.RequestID || r.Code != CodeProviderDown || r.Subject != i.Subject {
		t.Errorf("the result does not close the intent: %+v against %+v", r, i)
	}
}
