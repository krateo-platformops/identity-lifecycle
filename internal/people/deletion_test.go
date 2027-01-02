package people

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/audit/audittest"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/authn"
	"github.com/krateo-platformops/identity-lifecycle/internal/people/provider"
	"github.com/krateo-platformops/identity-lifecycle/internal/people/record"
)

const (
	requestPath  = "/j1/request-deletion"
	withdrawPath = "/j1/withdraw-deletion"
)

// deletionApp has the two actions switched on, and the object, if any.
func deletionApp(t *testing.T, objects ...*userlifecyclev1alpha1.UserLifecycle) *app {
	t.Helper()
	a := newApp(t)
	for _, o := range objects {
		if err := a.client.Create(context.Background(), o); err != nil {
			t.Fatal(err)
		}
	}
	a.s.Settings.AccountDeletion = true
	a.h = a.s.Handler()
	return a
}

// requested is an end of access with a request for the deletion, as the controller left it: the account is disabled.
func requested(d *userlifecyclev1alpha1.AccountDeletionStatus) *userlifecyclev1alpha1.UserLifecycle {
	o := finished("jo.example")
	o.Spec.AccountDeletionRequested = true
	at := metav1.NewTime(time.Now().Add(-time.Hour))
	o.Status.AccountID, o.Status.AccountDisabledAt, o.Status.AccountDeletion = "j1", &at, d
	return o
}

func deletion(body map[string]any) map[string]any {
	d, _ := body["accountDeletion"].(map[string]any)
	return d
}

func (a *app) spec(t *testing.T) userlifecyclev1alpha1.UserLifecycleSpec {
	t.Helper()
	o := a.objects(t)
	if len(o) != 1 {
		t.Fatalf("%d records", len(o))
	}
	return o[0].Spec
}

// Off, the service is as without them: no routes, no actions, no rights said.
func TestTheDeletionIsOffByDefault(t *testing.T) {
	a := newApp(t)
	if status, _ := a.call("ada", http.MethodPost, requestPath, joBody); status != 404 {
		t.Error(status)
	}
	// Nothing is requested, so there is nothing to withdraw.
	if status, _ := a.call("ada", http.MethodPost, withdrawPath, joBody); status != 200 {
		t.Error(status)
	}
	if len(a.objects(t)) != 0 || len(a.audit.intents)+len(a.audit.refused) != 0 {
		t.Error("something was written")
	}
	_, body := a.call("ada", http.MethodGet, "/j1", "")
	if got := actions(body); len(got) != 2 || body["accountDeletion"] != nil {
		t.Error(body)
	}
	_, body = a.call("ada", http.MethodGet, "", "")
	if can := body["can"].(map[string]any); len(can) != 2 {
		t.Error(can)
	}
}

// A request for somebody active ends their access in the same step; withdrawn, the person stays without access, and
// coming back is the separate action it was.
func TestRequestWithdrawAndBack(t *testing.T) {
	a := deletionApp(t)
	_, body := a.call("ada", http.MethodGet, "/j1", "")
	if got := actions(body); got[record.ActionRequestDeletion] != "" || len(got) != 3 {
		t.Fatalf("offered %v", got)
	}
	raw, _ := json.Marshal(body["actions"])
	if strings.Count(string(raw), `"messageCode":"ends_access_and_deletes"`) != 1 {
		t.Errorf("no word of what it does: %s", raw)
	}

	status, body := a.call("ada", http.MethodPost, requestPath, joBody)
	if status != 202 || body["state"] != "ending" {
		t.Fatal(status, body)
	}
	if s := a.spec(t); s.State != userlifecyclev1alpha1.StateDeactivated || !s.AccountDeletionRequested || s.Username != "jo.example" || s.IdentityProvider == nil {
		t.Fatalf("written %+v", s)
	}
	if d := deletion(body); d["requested"] != true || d["state"] != "requested" || d["dueAt"] != nil || d["text"] == "" {
		t.Errorf("shown %v", d)
	}
	got := actions(body)
	if w, offered := got[record.ActionWithdrawDeletion]; !offered || w != "" || got[record.ActionReactivate] != CodeDeletionRequested {
		t.Errorf("offered %v", got)
	}
	if _, offered := got[record.ActionRequestDeletion]; offered {
		t.Errorf("offered again: %v", got)
	}
	e := a.audit
	if len(e.intents) != 1 || len(e.results) != 1 || e.intents[0].Action != record.ActionRequestDeletion || e.intents[0].Actor.Username != "ada" ||
		e.results[0].RequestID != e.intents[0].RequestID || e.results[0].Code != "" || e.results[0].Subject.PlatformName != "joexample" || !e.results[0].Subject.New {
		t.Errorf("trail %+v", e)
	}

	// The object in the fake has no uid and no generation, as the answer says.
	if status, body = a.call("ada", http.MethodPost, "/j1/reactivate", joBody); status != 409 || reason(body) != CodeDeletionRequested {
		t.Fatal(status, body)
	}
	if s := a.spec(t); s.State != userlifecyclev1alpha1.StateDeactivated || !s.AccountDeletionRequested {
		t.Fatalf("brought back with a deletion pending: %+v", s)
	}
	if status, body = a.call("ada", http.MethodPost, withdrawPath, joBody); status != 202 || body["accountDeletion"] != nil {
		t.Fatal(status, body)
	}
	if s := a.spec(t); s.State != userlifecyclev1alpha1.StateDeactivated || s.AccountDeletionRequested {
		t.Fatalf("after the withdrawal %+v", s)
	}
	if last := e.results[len(e.results)-1]; last.Action != record.ActionWithdrawDeletion || last.Code != "" {
		t.Errorf("trail %+v", last)
	}
	if status, _ = a.call("ada", http.MethodPost, "/j1/reactivate", joBody); status != 202 || a.spec(t).State != userlifecyclev1alpha1.StateActive {
		t.Fatal(status, a.spec(t))
	}
}

// Asked for again, or withdrawn when nothing is requested: 200, nothing is written or recorded.
func TestAlreadyRequestedOrWithdrawn(t *testing.T) {
	a := deletionApp(t, requested(nil))
	a.p.Accounts[2].Enabled = false
	if status, body := a.call("ada", http.MethodPost, requestPath, shownBody); status != 200 || deletion(body)["requested"] != true || len(a.audit.intents) != 0 {
		t.Error(status, body)
	}
	a = deletionApp(t, finished("jo.example"))
	if status, body := a.call("ada", http.MethodPost, withdrawPath, shownBody); status != 200 || len(a.audit.intents) != 0 {
		t.Error(status, body)
	}
}

// Somebody whose access was ended from here earlier: the account is switched off, by this record, and can be deleted.
func TestARequestAfterAccessEnded(t *testing.T) {
	o := requested(nil)
	o.Spec.AccountDeletionRequested = false
	a := deletionApp(t, o)
	a.p.Accounts[2].Enabled = false
	_, body := a.call("ada", http.MethodGet, "/j1", "")
	if got := actions(body); got[record.ActionRequestDeletion] != "" || len(got) != 2 {
		t.Fatalf("offered %v", got)
	}
	if status, body := a.call("ada", http.MethodPost, requestPath, shownBody); status != 202 || deletion(body)["requested"] != true {
		t.Fatal(status, body)
	}
	if s := a.spec(t); s.State != userlifecyclev1alpha1.StateDeactivated || !s.AccountDeletionRequested || a.audit.intents[0].Subject.New {
		t.Errorf("written %+v", s)
	}
}

// The gates in front are those of ending access, with a right of its own for the request.
func TestGatesOfTheDeletion(t *testing.T) {
	for _, path := range []string{requestPath, withdrawPath} {
		// Withdrawing takes the right to end access, which is there with the deletion switched off too.
		right := map[string]string{requestPath: "request-deletion", withdrawPath: "deactivate"}[path]
		for _, c := range []struct {
			token, deny, reason string
			status              int
		}{
			{"", "", CodeNotSignedIn, 401}, {"agent", "", CodeHumanRequired, 403}, {"session", "", CodeStepUp, 403}, {"stale", "", CodeStepUp, 403},
			{"bare", "", CodeGroupNames, 403}, {"ada", "create/" + right, CodeNotAdministrator, 403}, {"jo", "", CodeNotAdministrator, 403},
		} {
			a := deletionApp(t, requested(nil))
			a.denied[c.deny] = true
			before := a.spec(t)
			status, body := a.call(c.token, http.MethodPost, path, shownBody)
			if after := a.spec(t); status != c.status || reason(body) != c.reason || after.State != before.State ||
				after.AccountDeletionRequested != before.AccountDeletionRequested || len(a.audit.intents) != 0 {
				t.Errorf("%s as %q: %d %v, %+v", path, c.token, status, reason(body), after)
			}
		}
	}
	// The right to end access is not the right to request a deletion, and the page says so.
	a := deletionApp(t)
	a.denied["create/request-deletion"] = true
	_, body := a.call("ada", http.MethodGet, "", "")
	if can := body["can"].(map[string]any); can["deactivate"] != true || can["requestDeletion"] != false || can["withdrawDeletion"] != true {
		t.Error(can)
	}
	_, body = a.call("ada", http.MethodGet, "/j1", "")
	if got := actions(body); got[record.ActionRequestDeletion] != CodeNotAdministrator || got[record.ActionDeactivate] != "" {
		t.Error(got)
	}
}

func TestRefusedDeletions(t *testing.T) {
	at := metav1.NewTime(time.Now().Add(-time.Minute))
	recorded := &userlifecyclev1alpha1.AccountDeletionStatus{State: userlifecyclev1alpha1.AccountDeletionDeleting, IntentRecordedAt: &at}
	ask := func(action, id, username string, shown bool) Request {
		r := Request{Action: action, Caller: "ada", ID: id, Username: username}
		if shown {
			r.UID, r.Generation = "uid-1", 1
		}
		return r
	}
	const request, withdraw = record.ActionRequestDeletion, record.ActionWithdrawDeletion
	off := func(w *world) { w.p.Accounts[2].Enabled = false }
	general := requested(recorded)
	general.Spec.AccountDeletionRequested = false
	noProvider := object("x", "jo.example", userlifecyclev1alpha1.StateActive)
	noProvider.Spec.IdentityProvider = nil
	back := reactivate("j1", "jo.example")
	for _, c := range []struct {
		name    string
		objects []client.Object
		arrange func(*world)
		req     Request
		code    string
	}{
		{"not an administrator", nil, nil, Request{Action: request, Caller: "joexample", ID: "j1", Username: "jo.example"}, CodeNotAdministrator},
		{"oneself", nil, nil, ask(request, "a1", "ada", false), CodeOwnAccess},
		{"a protected account", nil, nil, ask(request, "e1", "sam.example", false), CodeAccountProtected},
		{"a protected account, withdraw", nil, nil, ask(withdraw, "e1", "sam.example", false), CodeAccountProtected},
		{"a service account", nil, nil, ask(request, "s1", "service-account-tool", false), CodeNotAPerson},
		{"the last administrator", nil, func(w *world) { delete(w.p.SignIns, "a1") }, ask(request, "a2", "bo", false), CodeLastAdministrator},
		{"no such person", nil, nil, ask(request, "none", "nobody", false), CodePersonNotFound},
		{"something changed", []client.Object{requested(nil)}, off, ask(withdraw, "j1", "jo.example", false), "changed_meanwhile"},
		{"a record with no provider", []client.Object{noProvider}, nil, ask(request, "j1", "jo.example", true), CodeRecordIncomplete},
		// what the controller would never delete
		{"linked to an outside provider", nil, func(w *world) { w.p.Links = map[string]bool{"j1": true} }, ask(request, "j1", "jo.example", false), CodeAccountLinked},
		{"held by a user store", nil, func(w *world) { w.p.Accounts[2].FederationLink = "store" }, ask(request, "j1", "jo.example", false), CodeAccountLinked},
		{"links not read: no answer", nil, func(w *world) { w.p.Fail["Linked"] = &provider.Unanswered{Err: errors.New("x")} }, ask(request, "j1", "jo.example", false), CodeProviderDown},
		{"links not read", nil, func(w *world) { w.p.Fail["Linked"] = errors.New("x") }, ask(request, "j1", "jo.example", false), CodeProtectionUnknown},
		{"switched off elsewhere, no record", nil, off, ask(request, "j1", "jo.example", false), CodeDisabledElsewhere},
		{"switched off elsewhere, a record", []client.Object{finished("jo.example")}, off, ask(request, "j1", "jo.example", true), CodeDisabledElsewhere},
		// too late
		{"withdrawn when recorded", []client.Object{requested(recorded)}, off, ask(withdraw, "j1", "jo.example", true), CodeDeletionRecorded},
		{"brought back when recorded", []client.Object{requested(recorded)}, off, back, CodeDeletionRecorded},
		{"brought back when the general period's is recorded", []client.Object{general.DeepCopy()}, off, back, CodeDeletionRecorded},
		{"brought back when requested", []client.Object{requested(nil)}, off, back, CodeDeletionRequested},
		{"requested when the general period's is recorded", []client.Object{general}, off, ask(request, "j1", "jo.example", true), CodeDeletionRecorded},
		{"withdrawn when the account is gone", []client.Object{requested(recorded)}, func(w *world) {
			w.p.Accounts = slices.Delete(w.p.Accounts, 2, 3)
		}, ask(withdraw, "j1", "jo.example", true), CodeAccountGone},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, o := range c.objects {
				o.SetResourceVersion("")
			}
			w := newWorld(t, c.objects...)
			if c.arrange != nil {
				c.arrange(w)
			}
			before := w.objects(t)
			out, intents, err := w.change(c.req)
			if code(err) != c.code || out.Written || intents != 0 {
				t.Fatalf("%q, want %q; %+v, %d intents", code(err), c.code, out, intents)
			}
			if after := w.objects(t); len(after) != len(before) || (len(after) > 0 && after[0].ResourceVersion != before[0].ResourceVersion) {
				t.Error("written")
			}
			if sentences[c.code] == "" && c.code != CodeProtectionUnknown {
				t.Error("no sentence")
			}
		})
	}
}

// What the page offers and what a change is refused for are the same.
func TestThePageSaysWhatIsRefused(t *testing.T) {
	at := metav1.NewTime(time.Now().Add(-time.Minute))
	due := metav1.NewTime(time.Now().Add(time.Hour))
	get := func(a *app) (map[string]string, map[string]any) {
		_, body := a.call("ada", http.MethodGet, "/j1", "")
		return actions(body), body
	}
	a := deletionApp(t)
	a.p.Links = map[string]bool{"j1": true}
	if got, _ := get(a); got["request-deletion"] != CodeAccountLinked || got["deactivate"] != "" {
		t.Error(got)
	}
	a = deletionApp(t, requested(&userlifecyclev1alpha1.AccountDeletionStatus{State: userlifecyclev1alpha1.AccountDeletionDeleting, IntentRecordedAt: &at, DueAt: &at}))
	a.p.Accounts[2].Enabled = false
	got, body := get(a)
	if got["withdraw-deletion"] != CodeDeletionRecorded || got["reactivate"] != CodeDeletionRecorded || deletion(body)["state"] != "deleting" || body["pollAfterSeconds"] != 30.0 {
		t.Error(got, body)
	}
	// The same of the general period's, which nobody requested, and with the switch off: there is nothing to withdraw.
	for _, on := range []bool{true, false} {
		o := requested(&userlifecyclev1alpha1.AccountDeletionStatus{State: userlifecyclev1alpha1.AccountDeletionDeleting, IntentRecordedAt: &at})
		o.Spec.AccountDeletionRequested = false
		a = deletionApp(t, o)
		a.p.Accounts[2].Enabled = false
		a.s.Settings.AccountDeletion = on
		a.h = a.s.Handler()
		got, body = get(a)
		if _, offered := got["withdraw-deletion"]; offered || got["reactivate"] != CodeDeletionRecorded || deletion(body)["requested"] != false {
			t.Error(on, got, body)
		}
		if status, body := a.call("ada", http.MethodPost, "/j1/reactivate", shownBody); status != 409 || reason(body) != CodeDeletionRecorded || a.spec(t).State != userlifecyclev1alpha1.StateDeactivated {
			t.Error(on, status, body)
		}
	}
	// The control: while the general period only runs, the person can come back.
	o := requested(&userlifecyclev1alpha1.AccountDeletionStatus{State: userlifecyclev1alpha1.AccountDeletionWaiting, DueAt: &due})
	o.Spec.AccountDeletionRequested = false
	a = deletionApp(t, o)
	a.p.Accounts[2].Enabled = false
	if got, _ = get(a); got["reactivate"] != "" {
		t.Error(got)
	}
	// Held: the date is still there, and why.
	a = deletionApp(t, requested(&userlifecyclev1alpha1.AccountDeletionStatus{State: userlifecyclev1alpha1.AccountDeletionBlocked, Reason: userlifecyclev1alpha1.ReasonDeletionDeclaredUser, DueAt: &due}))
	a.p.Accounts[2].Enabled = false
	got, body = get(a)
	if d := deletion(body); got["withdraw-deletion"] != "" || d["state"] != "held" || d["code"] != "DeclaredUser" || d["dueAt"] != due.UTC().Format(time.RFC3339) || body["pollAfterSeconds"] != nil {
		t.Error(got, body)
	}
	_, body = a.call("ada", http.MethodGet, "", "")
	if d := deletion(rows(body)["jo.example"]); d["state"] != "held" || d["requested"] != true {
		t.Errorf("the list says %v", d)
	}
	if d := rows(body)["bo"]["accountDeletion"]; d != nil {
		t.Errorf("the list says of somebody else %v", d)
	}
}

// Switched off while a request is open: no new request, the open one is shown, nobody comes back with it, and it can be withdrawn.
func TestAnOpenRequestCanBeWithdrawnWithTheDeletionOff(t *testing.T) {
	a := deletionApp(t, requested(nil))
	a.p.Accounts[2].Enabled = false
	a.s.Settings.AccountDeletion = false
	a.h = a.s.Handler()
	_, body := a.call("ada", http.MethodGet, "/j1", "")
	got := actions(body)
	if w, offered := got["withdraw-deletion"]; !offered || w != "" || deletion(body)["requested"] != true || got["reactivate"] != CodeDeletionRequested || len(got) != 2 {
		t.Error(got, body)
	}
	_, body = a.call("ada", http.MethodGet, "", "")
	if can := body["can"].(map[string]any); can["withdrawDeletion"] != true || can["requestDeletion"] != false || len(can) != 4 {
		t.Error(can)
	}
	if status, _ := a.call("ada", http.MethodPost, requestPath, shownBody); status != 404 {
		t.Error(status)
	}
	a.denied["create/deactivate"] = true
	if status, body := a.call("ada", http.MethodPost, withdrawPath, shownBody); status != 403 || reason(body) != CodeNotAdministrator || !a.spec(t).AccountDeletionRequested {
		t.Error(status, body)
	}
	a.denied["create/deactivate"] = false
	status, body := a.call("ada", http.MethodPost, withdrawPath, shownBody)
	if s := a.spec(t); status != 202 || s.AccountDeletionRequested || s.State != userlifecyclev1alpha1.StateDeactivated || len(a.audit.intents) != 1 {
		t.Fatal(status, body, s)
	}
	if got := actions(body); len(got) != 1 || got["reactivate"] != "" {
		t.Errorf("afterwards %v", got)
	}
	_, body = a.call("ada", http.MethodGet, "", "")
	if can := body["can"].(map[string]any); len(can) != 2 {
		t.Error(can)
	}
}

// The end: the account goes first, then the record. An open page is told so, and a change that is repeated does nothing.
func TestAfterTheDeletion(t *testing.T) {
	a := deletionApp(t, requested(&userlifecyclev1alpha1.AccountDeletionStatus{State: userlifecyclev1alpha1.AccountDeletionDeleted}))
	a.p.Accounts = slices.Delete(a.p.Accounts, 2, 3)
	status, body := a.call("ada", http.MethodGet, "/j1", "")
	if got := actions(body); status != 200 || body["account"] != "gone" || deletion(body)["state"] != "deleted" || body["pollAfterSeconds"] != 30.0 ||
		got["withdraw-deletion"] != CodeAccountGone {
		t.Error(status, body)
	}
	if _, body = a.call("ada", http.MethodGet, "", ""); rows(body)["jo.example"] != nil {
		t.Error("still in the list")
	}
	if _, body = a.call("ada", http.MethodGet, "?state=deactivated", ""); deletion(rows(body)["jo.example"])["state"] != "deleted" {
		t.Error("the record is not shown")
	}
	before := a.objects(t)[0].ResourceVersion
	for _, p := range []string{requestPath, withdrawPath} {
		if status, body := a.call("ada", http.MethodPost, p, shownBody); status != 409 || reason(body) != CodeAccountGone {
			t.Errorf("%s: %d %v", p, status, body)
		}
	}
	if a.objects(t)[0].ResourceVersion != before {
		t.Error("written")
	}
	o := a.objects(t)[0]
	if err := a.client.Delete(context.Background(), &o); err != nil {
		t.Fatal(err)
	}
	a.audit.refused = nil
	if status, body := a.call("ada", http.MethodGet, "/j1", ""); status != 404 || reason(body) != CodePersonNotFound {
		t.Error(status, body)
	}
	for _, p := range []string{requestPath, withdrawPath} {
		if status, body := a.call("ada", http.MethodPost, p, shownBody); status != 404 || reason(body) != CodePersonNotFound || len(a.objects(t)) != 0 {
			t.Errorf("%s: %d %v", p, status, body)
		}
	}
	if len(a.audit.intents) != 0 {
		t.Error("announced")
	}
}

// A page can tell a service that does not offer the deletion from a person who may not ask for it.
func TestWhetherTheDeletionIsOffered(t *testing.T) {
	a := deletionApp(t)
	a.denied["create/request-deletion"], a.denied["create/deactivate"] = true, true
	_, body := a.call("ada", http.MethodGet, "", "")
	if can := body["can"].(map[string]any); can["requestDeletion"] != false || can["withdrawDeletion"] != false {
		t.Error(can)
	}
	a = deletionApp(t)
	a.p.Fail["Group"] = errors.New("x")
	_, body = a.call("ada", http.MethodGet, "", "")
	if can := body["can"].(map[string]any); body["blocked"] == nil || can["requestDeletion"] != false || can["withdrawDeletion"] != false {
		t.Error(body["blocked"], can)
	}
	a = deletionApp(t, requested(nil))
	a.p.Accounts[2].Enabled = false
	_, body = a.call("ada", http.MethodGet, "/j1", "")
	raw, _ := json.Marshal(body["actions"])
	if strings.Count(string(raw), `"messageCode":"access_stays_ended"`) != 1 {
		t.Errorf("no word of what a withdrawal leaves: %s", raw)
	}
}

// What the page says before the request: only what is known, and only where it can be requested.
func TestWhatIsSaidBeforeTheRequest(t *testing.T) {
	entry := func(a *app, name string) map[string]any {
		_, body := a.call("ada", http.MethodGet, "/j1", "")
		list, _ := body["actions"].([]any)
		for _, x := range list {
			if m := x.(map[string]any); m["name"] == name {
				return m
			}
		}
		return nil
	}
	mine := authn.Verdict{Reason: authn.ReasonNameClaimed, ClaimedBy: authn.ClaimedByYou}
	for name, c := range map[string]struct {
		delay   int
		retires bool
		holder  authn.Verdict
		linked  bool
		wantD   any
		wantR   any
	}{
		"nothing known":             {0, false, mine, false, nil, nil},
		"both":                      {86400, true, mine, false, 86400.0, true},
		"retiring is off":           {86400, false, mine, false, 86400.0, nil},
		"the name is another's":     {86400, true, authn.Verdict{Reason: authn.ReasonNameClaimed}, false, 86400.0, nil},
		"the name is nobody's":      {86400, true, authn.Verdict{}, false, 86400.0, nil},
		"the name is a local one":   {86400, true, authn.Verdict{Reason: authn.ReasonReserved}, false, 86400.0, nil},
		"whose it is, is not known": {86400, true, authn.Verdict{Reason: authn.ReasonUnknown}, false, 86400.0, nil},
		"it cannot be requested":    {86400, true, mine, true, nil, nil},
	} {
		a := deletionApp(t)
		a.s.Settings.DeletionDelay, a.s.Settings.RetiresUsernames = c.delay, c.retires
		a.p.Links = map[string]bool{"j1": c.linked}
		a.s.Names = &fakeNames{verdict: &c.holder}
		got := entry(a, "request-deletion")
		if got == nil || got["delaySeconds"] != c.wantD || got["retiresUsername"] != c.wantR {
			t.Errorf("%s: %v", name, got)
		}
		if other := entry(a, "deactivate"); other["delaySeconds"] != nil || other["retiresUsername"] != nil {
			t.Errorf("%s: said of another action: %v", name, other)
		}
	}
}

// requestedMeanwhile is a store in which somebody asks for the deletion just before a change of the state is written.
type requestedMeanwhile struct {
	record.Store
	before func()
}

func (s requestedMeanwhile) SetState(ctx context.Context, r record.Record, state, by string) (record.Record, error) {
	s.before()
	return s.Store.SetState(ctx, r, state, by)
}

// A request between the look and the write: the person is not brought back, the request stays, and the answer says why.
func TestARequestWhileSomebodyIsBroughtBack(t *testing.T) {
	a := deletionApp(t, finished("jo.example"))
	a.p.Accounts[2].Enabled = false
	a.g.Records = requestedMeanwhile{a.g.Records, func() {
		o := a.objects(t)[0]
		o.Spec.AccountDeletionRequested = true
		if err := a.client.Update(context.Background(), &o); err != nil {
			t.Fatal(err)
		}
	}}
	status, body := a.call("ada", http.MethodPost, "/j1/reactivate", shownBody)
	if status != 409 || reason(body) != CodeDeletionRequested {
		t.Fatal(status, body)
	}
	if s := a.spec(t); s.State != userlifecyclev1alpha1.StateDeactivated || !s.AccountDeletionRequested {
		t.Errorf("stored %+v", s)
	}
	if len(a.audit.intents) != 1 || len(a.audit.results) != 1 || a.audit.results[0].Code != CodeDeletionRequested {
		t.Errorf("trail %+v", a.audit)
	}
}

// refusingWrites is a store whose writes the API server does not take.
type refusingWrites struct{ record.Store }

func (refusingWrites) RequestDeletion(context.Context, string, *record.Record, string) (record.Record, error) {
	return record.Record{}, errors.Join(record.ErrRefused, apierrors.NewForbidden(schema.GroupResource{Resource: "userlifecycles"}, "jo", errors.New("policy")))
}

// A change the cluster does not take is a failure with a known outcome.
func TestAWriteTheClusterRefuses(t *testing.T) {
	a := deletionApp(t)
	a.g.Records = refusingWrites{a.g.Records}
	status, body := a.call("ada", http.MethodPost, requestPath, joBody)
	if status != 503 || reason(body) != CodeWriteRefused || len(a.objects(t)) != 0 {
		t.Fatal(status, body)
	}
	if len(a.audit.intents) != 1 || len(a.audit.results) != 1 || a.audit.results[0].Code != CodeWriteRefused || a.audit.results[0].Err == nil {
		t.Errorf("trail %+v", a.audit)
	}
}

func (refusingWrites) WithdrawDeletion(context.Context, record.Record, string) (record.Record, error) {
	return record.Record{}, errors.Join(record.ErrRefused, apierrors.NewForbidden(schema.GroupResource{Resource: "userlifecycles"}, "jo", errors.New("policy")))
}

// recorded are the action and the outcome of each record of the trail, as they are written; an intent has no outcome.
func (a *app) recorded() []string {
	var out []string
	for _, e := range a.audit.intents {
		ev := auditor.intent(e)
		out = append(out, ev.Action+" "+ev.RecordPhase)
	}
	for _, e := range a.audit.results {
		ev := auditor.result(e)
		out = append(out, ev.Action+" "+ev.Outcome)
	}
	for _, e := range a.audit.refused {
		if ev, ok := auditor.refusal(e); ok {
			out = append(out, ev.Action+" "+ev.Outcome)
		}
	}
	return out
}

// A request and its withdrawal are recorded as themselves, whatever became of them, and nothing else is recorded beside them: not that
// access ended, which a request brings with it, and not that it came back.
func TestTheDeletionIsRecordedAsItself(t *testing.T) {
	for _, c := range []struct{ path, body, action string }{
		{requestPath, joBody, "user.deletion_request"},
		{withdrawPath, shownBody, "user.deletion_withdraw"},
	} {
		fresh := func() *app {
			if c.path == requestPath {
				return deletionApp(t)
			}
			a := deletionApp(t, requested(nil))
			a.p.Accounts[2].Enabled = false
			return a
		}
		check := func(what string, a *app, token string, status int, want ...string) {
			t.Helper()
			if got, body := a.call(token, http.MethodPost, c.path, c.body); got != status {
				t.Fatalf("%s, %s: %d %v", c.path, what, got, body)
			}
			if got := a.recorded(); !slices.Equal(got, want) {
				t.Errorf("%s, %s: recorded %q, want %q", c.path, what, got, want)
			}
		}
		check("made", fresh(), "ada", 202, c.action+" intent", c.action+" success")
		check("refused", fresh(), "stale", 403, c.action+" denied")
		a := fresh()
		a.g.Records = refusingWrites{a.g.Records}
		check("failed", a, "ada", 503, c.action+" intent", c.action+" failure")
	}
}

// The API server's refusal has the whole object in it. Neither the log nor the audit record takes a word of it.
func TestARefusalLeavesNoNameInTheLog(t *testing.T) {
	const name, policy = "object-of-jo", "who-may"
	// Whole words: a request id can hold the letters of a short name.
	names := []*regexp.Regexp{regexp.MustCompile(`\bjo\.example\b`), regexp.MustCompile(`\bada\b`), regexp.MustCompile(name)}
	const sent = `{"metadata":{"name":"` + name + `","annotations":{"identity.krateo.io/requested-by":"ada"}},"spec":{"username":"jo.example"}}`
	invalid := apierrors.NewInvalid(schema.GroupKind{Group: "identity.krateo.io", Kind: "UserLifecycle"}, name,
		field.ErrorList{field.Invalid(field.NewPath("patch"), sent, `strict decoding error: unknown field "spec.accountDeletionRequested"`)})
	forbidden := apierrors.NewForbidden(schema.GroupResource{Group: "identity.krateo.io", Resource: "userlifecycles"}, name,
		errors.New("ValidatingAdmissionPolicy '"+policy+"' with binding '"+policy+"' denied request: "+sent))
	silence := &url.Error{Op: "Patch", URL: "https://10.0.0.1/apis/identity.krateo.io/v1alpha1/userlifecycles/" + name + "?by=ada&of=jo.example", Err: context.DeadlineExceeded}
	for _, c := range []struct {
		name, path, code string
		fail             error
		meanwhile        bool // a request is made between the look and the write
		status           int
		want, errorType  string // in the log line; in the record
	}{
		{"a field the CRD does not have", requestPath, CodeWriteRefused, invalid, false, 503, "the CRD has no field spec.accountDeletionRequested", audit.ErrorTypeDelegatedRefused},
		{"a policy", requestPath, CodeWriteRefused, forbidden, false, 503, policy, audit.ErrorTypeDelegatedRefused},
		{"no answer", requestPath, CodeOutcomeUnknown, silence, false, 503, "deadline exceeded", audit.ErrorTypeNoAnswer},
		{"requested meanwhile", "/j1/reactivate", CodeDeletionRequested, invalid, true, 409, "422 Invalid", audit.ErrorTypeDelegatedRefused},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, no := range names {
				if !no.MatchString(c.fail.Error()) {
					t.Fatalf("INVALID: %q is not in the refusal", no)
				}
			}
			a := deletionApp(t)
			body := joBody
			if c.meanwhile {
				a = deletionApp(t, finished("jo.example"))
				a.p.Accounts[2].Enabled = false
				body = shownBody
			}
			a.g.Records = record.Kube{IdentityProvider: hook.DeepCopy(), Client: interceptor.NewClient(a.client.(client.WithWatch), interceptor.Funcs{
				Create: func(context.Context, client.WithWatch, client.Object, ...client.CreateOption) error { return c.fail },
				Patch: func(ctx context.Context, w client.WithWatch, _ client.Object, _ client.Patch, _ ...client.PatchOption) error {
					o := a.objects(t)[0]
					o.Spec.AccountDeletionRequested = true
					if err := w.Update(ctx, &o); err != nil {
						t.Error(err)
					}
					return c.fail
				},
			})}
			var log bytes.Buffer
			got, acks := &keeping{}, auditing.NewAcks()
			lp := sdklog.NewLoggerProvider(sdklog.WithProcessor(sdklog.NewSimpleProcessor(auditing.AckExporter(got, acks))))
			a.s.Log = slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug}))
			a.s.Audit = EmitterAuditor{Em: auditing.NewActionEmitter(lp, sdkmetric.NewMeterProvider()), Acks: acks, Flush: lp.ForceFlush,
				Server: "https://idp.example.com", Log: a.s.Log, Wait: time.Second}
			if status, answer := a.call("ada", http.MethodPost, c.path, body); status != c.status {
				t.Fatal(status, answer)
			}
			if !strings.Contains(log.String(), "code="+c.code) || !strings.Contains(log.String(), c.want) {
				t.Errorf("the log does not say %s and %q: %s", c.code, c.want, log.String())
			}
			for _, no := range names {
				if no.MatchString(log.String()) {
					t.Errorf("%q is in the log: %s", no, log.String())
				}
			}
			if len(got.records) != 2 {
				t.Fatalf("%d records", len(got.records))
			}
			// The record names who and whom in attributes of their own; what the API server said is a class.
			attrs := audittest.Attributes(got.records[1])
			if v := valueOf(attrs, audit.KeyErrorType); v != c.errorType {
				t.Errorf("the record's error is %q, want %q", v, c.errorType)
			}
			for _, r := range got.records {
				if s := fmt.Sprint(audittest.Attributes(r), r.Body()); strings.Contains(s, "requested-by") || strings.Contains(s, "denied request") || strings.Contains(s, "10.0.0.1") || strings.Contains(s, name) {
					t.Errorf("the API server's words are in the record: %s", s)
				}
			}
		})
	}
}

func TestTheSettingsOfTheDeletion(t *testing.T) {
	read := func(env map[string]string) (Settings, error) {
		// Without the other settings an error is certain; those that were read are there all the same.
		s, err := readSettings(func(k string) string { return env[k] })
		return s.service, err
	}
	s, _ := read(nil)
	if s.AccountDeletion || s.DeletionDelay != 0 || s.RetiresUsernames {
		t.Errorf("not off by default: %+v", s)
	}
	s, _ = read(map[string]string{"IDENTITY_LIFECYCLE_PEOPLE_ACCOUNT_DELETION": "true",
		"IDENTITY_LIFECYCLE_PEOPLE_ACCOUNT_DELETION_DELAY_SECONDS": "86400", "IDENTITY_LIFECYCLE_PEOPLE_RETIRES_USERNAMES": "true"})
	if !s.AccountDeletion || s.DeletionDelay != 86400 || !s.RetiresUsernames {
		t.Errorf("not read: %+v", s)
	}
	for _, v := range []string{"0", "-1", "24h"} {
		if _, err := read(map[string]string{"IDENTITY_LIFECYCLE_PEOPLE_ACCOUNT_DELETION_DELAY_SECONDS": v}); err == nil || !strings.Contains(err.Error(), "ACCOUNT_DELETION_DELAY_SECONDS") {
			t.Errorf("%q is accepted: %v", v, err)
		}
	}
}
