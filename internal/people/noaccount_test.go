package people

import (
	"context"
	"net/http"
	"slices"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/people/provider"
	"github.com/krateo-platformops/identity-lifecycle/internal/people/record"
)

// withoutAccount is a finished end of access that found no account of the username, under the name the service gives a record.
func withoutAccount(username string) *userlifecyclev1alpha1.UserLifecycle {
	o := finished(username)
	o.Name = record.Name(username)
	o.Status.AccountNotFound = &userlifecyclev1alpha1.AccountNotFoundStatus{Username: username, Realm: hook.Realm, At: metav1.NewTime(time.Now().Add(-time.Hour))}
	return o
}

func appWith(t *testing.T, o *userlifecyclev1alpha1.UserLifecycle) *app {
	t.Helper()
	a := newApp(t)
	if err := a.client.Create(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	return a
}

func versions(t *testing.T, a *app) (out []string) {
	for _, o := range a.objects(t) {
		out = append(out, o.Name+"/"+o.ResourceVersion)
	}
	return out
}

// The account came into being after the record: it is never shown as ended or on its way, neither action is offered or carried
// out, and once the record is deleted everything is as for anybody else.
func TestTheRecordIsOlderThanTheAccount(t *testing.T) {
	for name, enabled := range map[string]bool{"enabled": true, "disabled": false} {
		t.Run(name, func(t *testing.T) {
			old := withoutAccount("jo.example")
			a := appWith(t, old)
			a.p.Accounts[2].Enabled = enabled
			before := versions(t, a)

			status, body := a.call("ada", http.MethodGet, "/j1", "")
			change, _ := body["change"].(map[string]any)
			got := actions(body)
			if status != 200 || body["state"] != record.StateNeedsAPerson || change["code"] != record.CodeRecordWithoutAccount || body["account"] != name ||
				got["deactivate"] != record.RefusalRecordNoAccount || got["reactivate"] != record.RefusalRecordNoAccount || body["lifecycle"] != nil || body["pollAfterSeconds"] != nil {
				t.Fatal(status, body)
			}
			for _, query := range []string{"", "?state=deactivated"} {
				_, body = a.call("ada", http.MethodGet, query, "")
				if r := rows(body)["jo.example"]; r["state"] != record.StateNeedsAPerson || r["needsPerson"] != true || r["endsAtLatest"] != nil {
					t.Errorf("list %q: %v", query, r)
				}
			}
			for _, act := range []string{record.ActionDeactivate, record.ActionReactivate} {
				// Without what was shown, and by somebody who names the record.
				for _, b := range []string{joBody, `{"username":"jo.example","uid":"uid-1","generation":1}`} {
					a.audit.refused = nil
					if status, body = a.call("ada", http.MethodPost, "/j1/"+act, b); status != 409 || reason(body) != record.RefusalRecordNoAccount {
						t.Errorf("%s: %d %v", act, status, body)
					}
					if len(a.audit.refused) != 1 || denialReasons[a.audit.refused[0].Code] != "state_conflict" || a.audit.refused[0].Subject.ID != "j1" {
						t.Errorf("%s: recorded %+v", act, a.audit.refused)
					}
				}
			}
			if after := versions(t, a); !slices.Equal(before, after) || len(a.audit.intents) != 0 {
				t.Fatalf("written: %v, then %v; %d intents", before, after, len(a.audit.intents))
			}

			if err := a.client.Delete(context.Background(), old); err != nil {
				t.Fatal(err)
			}
			want := map[bool]string{true: record.StateActive, false: record.StateBlockedElsewhere}[enabled]
			if _, body = a.call("ada", http.MethodGet, "/j1", ""); body["state"] != want || actions(body)["deactivate"] != "" {
				t.Fatal(body)
			}
			status, body = a.call("ada", http.MethodPost, "/j1/deactivate", joBody)
			if status != 202 || body["state"] != record.StateEnding || len(a.objects(t)) != 1 || a.objects(t)[0].Name != old.Name || a.objects(t)[0].Status.AccountNotFound != nil {
				t.Fatal(status, body)
			}
		})
	}
}

// No account then and none now: nobody to show.
func TestARecordOfNobodyIsNotListed(t *testing.T) {
	a := appWith(t, withoutAccount("nobody.example"))
	// The control: a person whose account was found and is gone is listed.
	gone := object("gone", "gone.example", userlifecyclev1alpha1.StateDeactivated)
	gone.UID, gone.Status.AccountID = "uid-2", "g1"
	if err := a.client.Create(context.Background(), gone); err != nil {
		t.Fatal(err)
	}
	status, body := a.call("ada", http.MethodGet, "?state=deactivated", "")
	if got := rows(body); status != 200 || body["complete"] != true || len(got) != 1 || got["gone.example"] == nil {
		t.Fatal(status, body)
	}
	if status, body = a.call("ada", http.MethodGet, "/n1", ""); status != 404 || reason(body) != CodePersonNotFound {
		t.Fatal(status, body)
	}
	for _, act := range []string{record.ActionDeactivate, record.ActionReactivate} {
		if status, body = a.call("ada", http.MethodPost, "/n1/"+act, `{"username":"nobody.example"}`); status != 404 || reason(body) != CodePersonNotFound {
			t.Errorf("%s: %d %v", act, status, body)
		}
	}
	if len(a.objects(t)) != 2 || len(a.audit.intents) != 0 {
		t.Fatal("something was written")
	}
	// The account comes into being: it is listed at once, before the controller looks again.
	a.p.Accounts = append(a.p.Accounts, provider.Account{ID: "n1", Username: "nobody.example", Enabled: true})
	_, body = a.call("ada", http.MethodGet, "?state=deactivated", "")
	if r := rows(body)["nobody.example"]; r["state"] != record.StateNeedsAPerson || r["id"] != "n1" {
		t.Fatal(body)
	}
}

// An administrator whose name such a record has is neither counted nor may they change anything, until it is deleted.
func TestAnAdministratorWithSuchARecord(t *testing.T) {
	w := newWorld(t, withoutAccount("bo"))
	req := deactivate("j1", "jo.example")
	req.Caller = "bo"
	if _, _, err := w.change(req); code(err) != CodeNotAdministrator {
		t.Fatal(err)
	}
	req = deactivate("a1", "ada")
	w.p.Accounts = append(w.p.Accounts, account("a3", "cy"))
	w.p.DirectMembers["g1"] = append(w.p.DirectMembers["g1"], "a3") // an administrator with nothing to sign in with
	req.Caller = "cy"
	if _, _, err := w.change(req); code(err) != CodeLastAdministrator {
		t.Fatal(err)
	}
}
