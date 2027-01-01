package people

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/krateo-platformops/audit"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/people/record"
	"github.com/krateo-platformops/identity-lifecycle/internal/serve"
)

var auditor = EmitterAuditor{Server: "https://idp.example.com", Realm: "people"}

func entry() Entry {
	return Entry{Actor: serve.Identity{Username: "ada", Class: "human"}, Action: record.ActionDeactivate, RequestID: "r-1",
		Subject: Subject{ID: idOnly.ID, PlatformName: "jo.example", Record: "jo-example-1a2b3c4d", New: true}}
}

// whole is the intent's record, every field.
func whole() audit.Event {
	return audit.Event{UserName: "ada", ActorClass: "human", Action: "user.deactivate", Verb: "create", HTTPMethod: "POST",
		IdentityProvider: audit.IdentityProvider{Realm: "people"},
		RequestID:        "r-1", Preview: audit.PreviewFalse, ObjectScope: audit.ObjectScopeCluster, AffectedUser: "jo.example", AffectedUserUID: idOnly.ID,
		Group: userlifecyclev1alpha1.Group, Version: userlifecyclev1alpha1.Version, Resource: "userlifecycles",
		ObjectName: "jo-example-1a2b3c4d", RecordPhase: audit.RecordPhaseIntent}
}

func same(t *testing.T, got, want audit.Event) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("record\n %+v\nwant\n %+v", got, want)
	}
}

func TestIntentAndResults(t *testing.T) {
	same(t, auditor.intent(entry()), whole())

	want := whole()
	want.RecordPhase, want.Outcome = audit.RecordPhaseResult, audit.OutcomeSuccess
	same(t, auditor.result(entry()), want)

	e := entry()
	e.Code, e.Err = CodeOutcomeUnknown, context.DeadlineExceeded
	want.Outcome, want.ErrorType = audit.OutcomeUnknown, audit.ErrorTypeNoAnswer
	same(t, auditor.result(e), want)

	e.Code, e.Err = "changed_meanwhile", nil
	want.Outcome, want.ErrorType = audit.OutcomeFailure, audit.ErrorTypeOther
	same(t, auditor.result(e), want)
}

// The method is the one of the write, and a refusal has none: nothing was sent. The realm is on every record of a change but that of a
// refusal before the person was looked up, and on no read.
func TestTheRealmAndTheMethod(t *testing.T) {
	for _, action := range append([]string{record.ActionDeactivate, record.ActionReactivate}, deletionActions...) {
		for isNew, method := range map[bool]string{true: http.MethodPost, false: http.MethodPatch} {
			e := entry()
			e.Action, e.Subject.New = action, isNew
			for _, ev := range []audit.Event{auditor.intent(e), auditor.result(e)} {
				if ev.HTTPMethod != method || ev.IdentityProvider.Realm != "people" {
					t.Errorf("%s: method %q, realm %q", action, ev.HTTPMethod, ev.IdentityProvider.Realm)
				}
			}
			for code, realm := range map[string]string{CodeOwnAccess: "people", CodeProtectionUnknown: "people", CodeStepUp: "", CodeNotAPerson: ""} {
				e.Code = code
				if ev, ok := auditor.refusal(e); !ok || ev.HTTPMethod != "" || ev.IdentityProvider.Realm != realm {
					t.Errorf("%s %s: method %q, realm %q", action, code, ev.HTTPMethod, ev.IdentityProvider.Realm)
				}
			}
		}
	}
	e := entry()
	e.Action, e.Code = ActionRead, CodeNotAdministrator
	if ev, ok := auditor.refusal(e); !ok || ev.HTTPMethod != "" || ev.IdentityProvider.Realm != "" {
		t.Errorf("a refused read: %+v", ev)
	}
}

// A refusal before the person was looked up names nobody and no object; a way back of an existing record is a patch.
func TestRefusals(t *testing.T) {
	e := Entry{Actor: serve.Identity{Username: "ada", Class: "human"}, Action: record.ActionReactivate, RequestID: "r-2", Code: CodeStepUp}
	got, ok := auditor.refusal(e)
	if !ok {
		t.Fatal("no record")
	}
	same(t, got, audit.Event{UserName: "ada", ActorClass: "human", Action: "user.reactivate", Verb: "patch",
		ServerAddress: "https://idp.example.com", RequestID: "r-2", RecordPhase: audit.RecordPhaseResult,
		Outcome: audit.OutcomeDenied, DenialReason: "step_up_required"})

	for _, code := range []string{CodeProviderDown, CodeOutcomeUnknown, CodePersonNotFound, CodeTooMany, CodeBadRequest, CodeNotSignedIn} {
		e.Code = code
		if _, ok := auditor.refusal(e); ok {
			t.Errorf("%s is not a denial", code)
		}
	}
}

// Every code a change can be refused with has a reason, or is a failure.
func TestNoDenialWithoutAReason(t *testing.T) {
	failures := map[string]bool{CodeProviderDown: true, CodeOutcomeUnknown: true, CodeWriteRefused: true, CodePersonNotFound: true}
	for code := range sentences {
		if (denialReasons[code] == "") != failures[code] {
			t.Errorf("%s: reason %q", code, denialReasons[code])
		}
	}
}

func TestNoWriterNoChange(t *testing.T) {
	if err := auditor.Intent(context.Background(), entry()); !errors.Is(err, errNotAccepted) {
		t.Fatal(err)
	}
}

// A refused read: one record with an outcome of denied; of one person only the id, and only one with the form of an
// id. What else stands in the address appears nowhere.
func TestRefusedReads(t *testing.T) {
	const id, text = "0b2c6c1e-1111-4222-8333-944455556666", "somebody@example.com-typed-here"
	for _, c := range []struct{ path, verbKey, uid string }{
		{"", "list/", ""}, {"/" + id, "get/", id}, {"/" + text, "get/", ""},
	} {
		a := newApp(t)
		a.denied[c.verbKey] = true
		if status, body := a.call("ada", http.MethodGet, c.path, ""); status != 403 {
			t.Fatal(status, body)
		}
		if len(a.audit.refused) != 1 {
			t.Fatal(c.path, a.audit.refused)
		}
		got, ok := auditor.refusal(a.audit.refused[0])
		if !ok {
			t.Fatal(c.path, "no record")
		}
		same(t, got, audit.Event{UserName: "ada", Action: "user.read", Verb: "get", ServerAddress: "https://idp.example.com",
			ActorClass: "human", RequestID: got.RequestID, AffectedUserUID: c.uid,
			RecordPhase: audit.RecordPhaseResult, Outcome: audit.OutcomeDenied, DenialReason: "not_administrator"})
		if strings.Contains(fmt.Sprintf("%+v", got), "typed-here") {
			t.Errorf("free text of the address in the record: %+v", got)
		}
	}
	e := Entry{Actor: serve.Identity{Username: "ada"}, Action: ActionRead, Code: CodeProtectionUnknown}
	if _, ok := auditor.refusal(e); ok {
		t.Error("a refused read with a reason of the changes")
	}
}

// A change refused before the person was looked up: the id of the address only when it is one.
func TestRefusedChangeBeforeTheLookup(t *testing.T) {
	const id = "0b2c6c1e-1111-4222-8333-944455556666"
	for path, uid := range map[string]string{id: id, "typed-here": ""} {
		a := newApp(t)
		a.call("stale", http.MethodPost, "/"+path+"/deactivate", joBody)
		if len(a.audit.refused) != 1 || a.audit.refused[0].Subject != (Subject{ID: uid}) {
			t.Fatal(path, a.audit.refused)
		}
	}
}

// A refusal of one's own access carries the id and the name, also where the name is the actor's.
func TestRefusalOfOwnAccess(t *testing.T) {
	e := entry()
	e.Code, e.Subject.PlatformName, e.Subject.New = CodeOwnAccess, "ada", false
	got, ok := auditor.refusal(e)
	if !ok || got.UserName != "ada" || got.AffectedUser != "ada" || got.AffectedUserUID != idOnly.ID {
		t.Errorf("%v %+v", ok, got)
	}
}

// Outside that refusal the actor's own name is not written for the person affected, on a change and on a refusal.
func TestTheActorsNameIsNotWrittenTwice(t *testing.T) {
	e := entry()
	e.Subject.PlatformName = "ada"
	for _, ev := range []audit.Event{auditor.intent(e), auditor.result(e)} {
		if ev.AffectedUser != "" || ev.AffectedUserUID != idOnly.ID {
			t.Errorf("change: %+v", ev)
		}
	}
	e.Code = CodeProtectionUnknown
	got, ok := auditor.refusal(e)
	if !ok || got.AffectedUser != "" || got.AffectedUserUID != idOnly.ID {
		t.Errorf("refusal: %v %+v", ok, got)
	}
}

// Exactly a UUID is an id for a record.
func TestTheFormOfAnId(t *testing.T) {
	for in, want := range map[string]string{
		idOnly.ID: idOnly.ID, strings.ToUpper(idOnly.ID): idOnly.ID, "": "", "jo.example": "", outside.ID: "",
		"{" + idOnly.ID + "}": "", idOnly.ID + "\n": "", " " + idOnly.ID: "", idOnly.ID + ":jo.example": "",
		strings.ReplaceAll(idOnly.ID, "-", ""): "",
	} {
		if got := accountIDOf(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
