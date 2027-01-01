package people

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/people/record"
)

// numbering answers a write as the API server does: a new object has a uid and generation 1, a changed one the next
// generation.
type numbering struct{ record.Store }

func (n numbering) Create(ctx context.Context, username, by string) (record.Record, error) {
	r, err := n.Store.Create(ctx, username, by)
	r.UID, r.Generation = "uid-new", 1
	return r, err
}

func (n numbering) SetState(ctx context.Context, r record.Record, state, by string) (record.Record, error) {
	out, err := n.Store.SetState(ctx, r, state, by)
	out.Generation = r.Generation + 1
	return out, err
}

// hangingState never answers a change of an object that is there.
type hangingState struct{ record.Store }

func (hangingState) SetState(ctx context.Context, _ record.Record, _, _ string) (record.Record, error) {
	<-ctx.Done()
	return record.Record{}, ctx.Err()
}

const shownBody = `{"username":"jo.example","uid":"uid-1","generation":1}`

// causedBy joins as a reader does: the controller's records name the object and the generation they acted on.
func causedBy(result audit.Event, uid string, generation int64) bool {
	return result.ObjectUID == uid && result.ObjectGeneration == generation && generation > 0
}

// The result names the object as this change left it, which is what the controller then acts on; the intent does not know
// the generation yet.
func TestTheResultNamesTheObjectAsWritten(t *testing.T) {
	for name, c := range map[string]struct {
		state, path, body string // of the record that is there; none when empty
		before, uid       string
		generation        int64
	}{
		"a new record":       {"", "/j1/deactivate", joBody, "", "uid-new", 1},
		"brought back":       {userlifecyclev1alpha1.StateDeactivated, "/j1/reactivate", shownBody, "uid-1", "uid-1", 2},
		"ended another time": {userlifecyclev1alpha1.StateActive, "/j1/deactivate", shownBody, "uid-1", "uid-1", 2},
	} {
		t.Run(name, func(t *testing.T) {
			a := newApp(t)
			if c.state != "" {
				if err := a.client.Create(context.Background(), object("x", "jo.example", c.state)); err != nil {
					t.Fatal(err)
				}
			}
			a.g.Records = numbering{a.g.Records}
			if status, body := a.call("ada", http.MethodPost, c.path, c.body); status != 202 || len(a.audit.intents) != 1 || len(a.audit.results) != 1 {
				t.Fatal(status, body, a.audit)
			}
			intent, result := auditor.intent(a.audit.intents[0]), auditor.result(a.audit.results[0])
			if intent.ObjectUID != c.before || intent.ObjectGeneration != 0 || a.audit.intents[0].Subject.Generation != 0 {
				t.Errorf("the intent has uid %q, generation %d", intent.ObjectUID, intent.ObjectGeneration)
			}
			if !causedBy(result, c.uid, c.generation) {
				t.Errorf("the result has uid %q, generation %d", result.ObjectUID, result.ObjectGeneration)
			}
			// Control: the generation before this change, the next one and another object are not joined.
			if causedBy(result, c.uid, c.generation-1) || causedBy(result, c.uid, c.generation+1) || causedBy(result, "uid-other", c.generation) {
				t.Error("joined with what is not this change")
			}
		})
	}
}

// What was not made has no generation, whatever was read before; the uid only when the object was known.
func TestNoGenerationWithoutAWrite(t *testing.T) {
	existing := func(a *app, username string) {
		if err := a.client.Create(context.Background(), object("x", username, userlifecyclev1alpha1.StateActive)); err != nil {
			t.Fatal(err)
		}
	}
	// The outcome is not known.
	a := newApp(t)
	existing(a, "jo.example")
	a.g.Records, a.s.ChangeTimeout = hangingState{a.g.Records}, 200*time.Millisecond
	if status, body := a.call("ada", http.MethodPost, "/j1/deactivate", shownBody); status != 503 || len(a.audit.results) != 1 {
		t.Fatal(status, body)
	}
	if ev := auditor.result(a.audit.results[0]); ev.Outcome != audit.OutcomeUnknown || ev.ObjectUID != "uid-1" || ev.ObjectGeneration != 0 {
		t.Errorf("unknown, the object known: %+v", ev)
	}
	a = newApp(t)
	a.g.Records, a.s.ChangeTimeout = hanging{a.g.Records}, 200*time.Millisecond
	if status, body := a.call("ada", http.MethodPost, "/j1/deactivate", joBody); status != 503 || len(a.audit.results) != 1 {
		t.Fatal(status, body)
	}
	if ev := auditor.result(a.audit.results[0]); ev.Outcome != audit.OutcomeUnknown || ev.ObjectUID != "" || ev.ObjectGeneration != 0 {
		t.Errorf("unknown, a new object: %+v", ev)
	}
	// Refused after the record was found.
	a = newApp(t)
	existing(a, "bo")
	delete(a.p.SignIns, "a1")
	status, body := a.call("ada", http.MethodPost, "/a2/deactivate", `{"username":"bo","uid":"uid-1","generation":1}`)
	if status != 409 || reason(body) != CodeLastAdministrator || len(a.audit.refused) != 1 {
		t.Fatal(status, body)
	}
	if ev, ok := auditor.refusal(a.audit.refused[0]); !ok || ev.ObjectUID != "uid-1" || ev.ObjectGeneration != 0 {
		t.Errorf("refused: %v %+v", ok, ev)
	}
	// Even if a generation were there, only a change that was made says it.
	e := entry()
	e.Subject.RecordUID, e.Subject.Generation = "uid-1", 4
	for _, code := range []string{CodeOutcomeUnknown, record.RefusalChangedMeanwhile} {
		e.Code = code
		if ev := auditor.result(e); ev.ObjectUID != "uid-1" || ev.ObjectGeneration != 0 {
			t.Errorf("%s: %+v", code, ev)
		}
	}
	e.Code = ""
	if ev := auditor.intent(e); ev.ObjectGeneration != 0 {
		t.Errorf("intent: %+v", ev)
	}
}
