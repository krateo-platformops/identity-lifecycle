package people

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/authn"
	"github.com/krateo-platformops/identity-lifecycle/internal/people/provider"
)

// No answer from the provider or authn, wherever it happens on the way of a change: provider_unavailable with the time
// to wait, nothing written, nothing announced.
func TestNoAnswerIsNotADenial(t *testing.T) {
	silent := &provider.Unanswered{Err: errors.New("no answer"), RetryAfter: 9 * time.Second}
	slow := &authn.Error{Class: authn.ClassUnavailable, Status: 503, RetryAfter: 9 * time.Second}
	refused := &authn.Error{Class: authn.ClassMisconfigured, Status: 403, RetryAfter: 9 * time.Second}
	for name, arrange := range map[string]func(*world){
		"group":            func(w *world) { w.p.Fail["Group"] = silent },
		"members":          func(w *world) { w.p.Fail["Members"] = silent },
		"issuer":           func(w *world) { w.p.Fail["Issuer"] = silent },
		"account":          func(w *world) { w.p.Fail["Account"] = silent; w.a.answers["a1"] = named("ada") },
		"service accounts": func(w *world) { w.p.Fail["ServiceAccountIDs"] = silent },
		"listed account":   func(w *world) { w.p.Fail["ByUsername"] = silent },
		"subgroups":        func(w *world) { w.p.Fail["Subgroups"] = silent },
		"caller at authn":  func(w *world) { w.a.fail["a1"] = slow },
		"person at authn":  func(w *world) { w.a.fail["j1"] = slow },
		"refused by authn": func(w *world) { w.a.fail["j1"] = refused },
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			arrange(w)
			out, intents, err := w.change(deactivate("j1", "jo.example"))
			var r *Refusal
			if !errors.As(err, &r) || r.Code != CodeProviderDown || r.RetryAfter != 9*time.Second || r.Sentence == "" {
				t.Fatalf("%v %v", err, errors.Unwrap(err))
			}
			if out.Written || intents != 0 || len(w.objects(t)) != 0 {
				t.Error("something was written or announced")
			}
		})
	}
}

// The trail holds a denial for an answer that settles nothing, and none for no answer.
func TestWhatLeavesARecordOfDenial(t *testing.T) {
	for name, c := range map[string]struct {
		err     error
		code    string
		records int
	}{
		"no answer":            {&provider.Unanswered{Err: errors.New("no answer")}, CodeProviderDown, 0},
		"settles nothing":      {errors.New("half an answer"), CodeProtectionUnknown, 1},
		"client secrets shown": {provider.ErrClientSecrets, CodeProtectionUnknown, 1},
	} {
		t.Run(name, func(t *testing.T) {
			a := newApp(t)
			a.p.Fail["ServiceAccountIDs"] = c.err
			status, body := a.call("ada", http.MethodPost, "/j1/deactivate", joBody)
			if status != 503 || reason(body) != c.code || len(a.objects(t)) != 0 {
				t.Fatal(status, body)
			}
			au := EmitterAuditor{}
			recorded := 0
			for _, e := range a.audit.refused {
				if _, ok := au.refusal(e); ok {
					recorded++
				}
			}
			if recorded != c.records || len(a.audit.intents) != 0 {
				t.Errorf("%d records of denial, want %d", recorded, c.records)
			}
			// Reading goes on, and says why nothing can be changed.
			status, body = a.call("ada", http.MethodGet, "", "")
			b, _ := body["blocked"].(map[string]any)
			if status != 200 || b["code"] != c.code || rows(body)["jo.example"] == nil {
				t.Error(status, body)
			}
			if _, x := a.s.person(context.Background(), a.s.Tokens.(fakeTokens)["ada"], "j1"); x != nil {
				t.Error(x)
			}
		})
	}
}
