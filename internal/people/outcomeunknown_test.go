package people

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/identity-lifecycle/internal/people/provider"
)

// A change whose outcome is not known is said as the groups service says it, and gives no time to try again, whatever
// the cause knew. The other codes keep their own reason and their time.
func TestHowAnUnknownOutcomeIsSaid(t *testing.T) {
	for code, c := range map[string]struct{ reason, message, retry string }{
		CodeOutcomeUnknown:    {"OutcomeUnknown", "the outcome of the change is unknown", ""},
		CodeProviderDown:      {CodeProviderDown, sentences[CodeProviderDown], "8"},
		CodeLastAdministrator: {CodeLastAdministrator, sentences[CodeLastAdministrator], "8"},
	} {
		r := refuse(code)
		r.RetryAfter = 7 * time.Second
		w := httptest.NewRecorder()
		(&refused{Refusal: r, status: r.Status()}).write(w)
		var body struct {
			Message string
			Details struct {
				Causes []struct{ Reason, Message string }
			}
		}
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || len(body.Details.Causes) != 1 {
			t.Fatal(err, w.Body)
		}
		got := body.Details.Causes[0]
		if w.Code != r.Status() || got.Reason != c.reason || got.Message != c.message || w.Header().Get("Retry-After") != c.retry {
			t.Errorf("%s: %d %+v, Retry-After %q", code, w.Code, got, w.Header().Get("Retry-After"))
		}
		if body.Message != code+": "+sentences[code] {
			t.Errorf("%s: the message is %q", code, body.Message)
		}
	}
}

// Through the whole service: a write that never answers has no Retry-After, a provider that says when has it.
func TestRetryAfterOfAChange(t *testing.T) {
	post := func(a *app) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/identity/v1/people/j1/deactivate", strings.NewReader(joBody))
		r.Header.Set("Authorization", "Bearer ada")
		r.Header.Set("Origin", "https://portal.example.com")
		w := httptest.NewRecorder()
		a.h.ServeHTTP(w, r)
		return w
	}
	a := newApp(t)
	a.g.Records = hanging{a.g.Records}
	a.s.ChangeTimeout = 200 * time.Millisecond
	if w := post(a); w.Code != 503 || w.Header().Get("Retry-After") != "" || !strings.Contains(w.Body.String(), `"OutcomeUnknown"`) {
		t.Error(w.Code, w.Header(), w.Body)
	}
	a = newApp(t)
	a.p.Fail["Account"] = &provider.Unanswered{Err: errors.New("no answer"), RetryAfter: 7 * time.Second}
	if w := post(a); w.Code != 503 || w.Header().Get("Retry-After") != "8" || !strings.Contains(w.Body.String(), `"`+CodeProviderDown+`"`) {
		t.Error(w.Code, w.Header(), w.Body)
	}
}
