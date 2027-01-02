package accessrequest

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/uuid"
	"sigs.k8s.io/controller-runtime/pkg/client"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	provisioningv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/provisioning/v1alpha1"
	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm/hubspot"
)

// A request ends with its account: the same sweep, the same order, without waiting for the window.

const endedAccount = "0b2c6c1e-7777-4888-8999-aaaabbbbcccc"

var endNow = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

// requestOfAccount is an approved request, an hour old, whose person has the email and never signed in.
func requestOfAccount() *accessrequestv1alpha1.AccessRequest {
	cr := decidedRequest("old", accessrequestv1alpha1.DecisionApproved, accessrequestv1alpha1.PhaseEmailQueued, time.Hour, endNow)
	cr.Status.KeycloakUserID = endedAccount
	return cr
}

// endingAccount is the UserLifecycle that has recorded the deletion of that account an hour ago and waits for the request.
func endingAccount() *userlifecyclev1alpha1.UserLifecycle {
	at := metav1.NewTime(endNow.Add(-time.Hour))
	ul := &userlifecyclev1alpha1.UserLifecycle{ObjectMeta: metav1.ObjectMeta{Name: "user-old", UID: "uid-ul"}}
	ul.Spec.Username, ul.Spec.State = "user-old", userlifecyclev1alpha1.StateDeactivated
	ul.Status.AccountID = endedAccount
	ul.Status.AccountDeletion = &userlifecyclev1alpha1.AccountDeletionStatus{State: userlifecyclev1alpha1.AccountDeletionBlocked,
		Reason: userlifecyclev1alpha1.ReasonDeletionRequestEnding, IntentRecordedAt: &at}
	return ul
}

// withHubSpot puts a CRM copy on the harness.
func (h *retHarness) withHubSpot(gw *fakeGateway) {
	h.t.Helper()
	tok := filepath.Join(h.t.TempDir(), "token")
	if err := os.WriteFile(tok, []byte("a-token"), 0o600); err != nil {
		h.t.Fatal(err)
	}
	h.ret.c.crm = hubspot.NewProviderOn(gw, hubspot.Config{NewsletterSubscriptionTypeID: 7}, tok)
}

func TestARequestEndsWithItsAccount(t *testing.T) {
	for name, c := range map[string]struct {
		after    time.Duration
		accounts bool
		state    string
		gone     bool
	}{
		"no retention":               {0, true, userlifecyclev1alpha1.AccountDeletionBlocked, true},
		"inside the window":          {retentionWindow, true, userlifecyclev1alpha1.AccountDeletionBlocked, true},
		"nothing waits for it":       {0, true, userlifecyclev1alpha1.AccountDeletionDeleting, false},
		"no account is deleted here": {retentionWindow, false, userlifecyclev1alpha1.AccountDeletionBlocked, false},
	} {
		t.Run(name, func(t *testing.T) {
			ul := endingAccount()
			if ul.Status.AccountDeletion.State = c.state; c.state == userlifecyclev1alpha1.AccountDeletionDeleting {
				ul.Status.AccountDeletion.Reason = ""
			}
			h := newRetHarnessWith(t, c.after, true, c.accounts, requestOfAccount(), ul)
			h.sweep()
			if !c.gone {
				h.mustExist("old")
				return
			}
			h.mustBeDeleted("old")
			if got, want := strings.Join(h.sink.actions(), ","), auditActionDecision+","+auditActionRetentionDelete; got != want {
				t.Fatalf("records = %s, want %s", got, want)
			}
			if n := len(h.sink.results(auditActionRetentionDelete)); n != 1 {
				t.Fatalf("%d results of the deletion, want 1", n)
			}
			if r := h.sink.result(auditActionRetentionDelete); r.Message != bodyDeletedWithAccount || r.Outcome != audit.OutcomeSuccess || r.ObjectName != "" {
				t.Fatalf("result %+v", r)
			}
		})
	}
}

// Everything but the one request of the one account whose deletion is recorded and waits stays.
func TestARequestThatDoesNotEndWithAnAccount(t *testing.T) {
	now := metav1.NewTime(endNow)
	for name, change := range map[string]func(*accessrequestv1alpha1.AccessRequest, *userlifecyclev1alpha1.UserLifecycle){
		"another account": func(r *accessrequestv1alpha1.AccessRequest, _ *userlifecyclev1alpha1.UserLifecycle) {
			r.Status.KeycloakUserID = string(uuid.NewUUID())
		},
		"no account": func(r *accessrequestv1alpha1.AccessRequest, _ *userlifecyclev1alpha1.UserLifecycle) {
			r.Status.KeycloakUserID = ""
		},
		"neither has an account": func(r *accessrequestv1alpha1.AccessRequest, ul *userlifecyclev1alpha1.UserLifecycle) {
			r.Status.KeycloakUserID, ul.Status.AccountID = "", ""
		},
		"another username": func(_ *accessrequestv1alpha1.AccessRequest, ul *userlifecyclev1alpha1.UserLifecycle) {
			ul.Spec.Username = "user-older"
		},
		"undecided": func(r *accessrequestv1alpha1.AccessRequest, _ *userlifecyclev1alpha1.UserLifecycle) {
			r.Spec.Decision, r.Status.Phase = accessrequestv1alpha1.DecisionPending, accessrequestv1alpha1.PhasePending
		},
		"a decision without its decider": func(r *accessrequestv1alpha1.AccessRequest, _ *userlifecyclev1alpha1.UserLifecycle) {
			r.Annotations = nil
		},
		"signed in": func(r *accessrequestv1alpha1.AccessRequest, _ *userlifecyclev1alpha1.UserLifecycle) {
			r.Status.OnboardedAt, r.Status.Phase = &now, accessrequestv1alpha1.PhaseOnboarded
		},
		"still provisioned": func(r *accessrequestv1alpha1.AccessRequest, _ *userlifecyclev1alpha1.UserLifecycle) {
			r.Status.Phase = accessrequestv1alpha1.PhaseUserCreated
		},
		"being replaced": func(r *accessrequestv1alpha1.AccessRequest, _ *userlifecyclev1alpha1.UserLifecycle) {
			r.Status.Replacement = &provisioningv1alpha1.Replacement{}
		},
		"of a tool": func(r *accessrequestv1alpha1.AccessRequest, _ *userlifecyclev1alpha1.UserLifecycle) {
			r.Labels = map[string]string{"app.kubernetes.io/managed-by": "Helm"}
		},
		"Active": func(_ *accessrequestv1alpha1.AccessRequest, ul *userlifecyclev1alpha1.UserLifecycle) {
			ul.Spec.State = userlifecyclev1alpha1.StateActive
		},
		"paused": func(_ *accessrequestv1alpha1.AccessRequest, ul *userlifecyclev1alpha1.UserLifecycle) {
			ul.Spec.AccountDeletionPaused = true
		},
		"no date": func(_ *accessrequestv1alpha1.AccessRequest, ul *userlifecyclev1alpha1.UserLifecycle) {
			ul.Status.AccountDeletion = nil
		},
		"not recorded": func(_ *accessrequestv1alpha1.AccessRequest, ul *userlifecyclev1alpha1.UserLifecycle) {
			ul.Status.AccountDeletion.IntentRecordedAt = nil
		},
		"held back for something else": func(_ *accessrequestv1alpha1.AccessRequest, ul *userlifecyclev1alpha1.UserLifecycle) {
			ul.Status.AccountDeletion.Reason = userlifecyclev1alpha1.ReasonDeletionDeclaredUser
		},
	} {
		t.Run(name, func(t *testing.T) {
			r, ul := requestOfAccount(), endingAccount()
			change(r, ul)
			if EndsWithAccount(r, ul.Status.AccountID, ul.Spec.Username) && deletesAccountOf(ul, r) {
				t.Fatal("it is said to end with the account")
			}
			h := newRetHarnessWith(t, 0, true, true, r, ul)
			h.sweep()
			h.mustExist("old")
			if got := h.sink.actions(); len(got) != 0 {
				t.Fatalf("records %v", got)
			}
		})
	}
}

// Without a confirmed record nothing goes, and the request says so; once it is confirmed it goes.
func TestARequestEndsWithItsAccountOnlyRecorded(t *testing.T) {
	h := newRetHarnessWith(t, 0, false, true, requestOfAccount(), endingAccount())
	h.sweep()
	cr := h.mustExist("old")
	if c := cr.GetCondition(accessrequestv1alpha1.TypeRetentionBlocked); c.Status != metav1.ConditionTrue || c.Reason != accessrequestv1alpha1.ReasonAuditRecordNotConfirmed {
		t.Fatalf("condition %+v", c)
	}
	if why := Waiting(cr); !strings.HasPrefix(why, string(accessrequestv1alpha1.ReasonAuditRecordNotConfirmed)) {
		t.Fatalf("waiting: %q", why)
	}
	h.sink.confirm = true
	h.sweep()
	h.mustBeDeleted("old")
}

// The CRM copy is cleaned up first, as at the end of the window; while the CRM does not answer the request stays and says so.
func TestARequestEndsWithItsAccountAfterItsCRMCopy(t *testing.T) {
	r, form := requestOfAccount(), endNow.Add(-2*time.Hour)
	r.Status.CRM = &accessrequestv1alpha1.CRMStatus{CopiedAt: &metav1.Time{Time: form}, ContactBeforeCopy: accessrequestv1alpha1.CRMContactAbsent}
	gw := &fakeGateway{contact: &hubspot.Contact{ID: "42", CreatedAt: form.Add(time.Second)}, findErr: errors.New("unexpected status 503")}
	h := newRetHarnessWith(t, 30*24*time.Hour, true, true, r, endingAccount())
	h.withHubSpot(gw)
	h.sweep()
	cr := h.mustExist("old")
	if why := Waiting(cr); !strings.HasPrefix(why, string(accessrequestv1alpha1.ReasonCRMCleanupPending)) || len(gw.calls) != 1 {
		t.Fatalf("waiting: %q, calls %v", why, gw.calls)
	}
	if n := len(h.sink.results(auditActionRetentionDelete)); n != 0 {
		t.Fatalf("%d deletions recorded", n)
	}
	gw.findErr = nil
	h.now = cr.Status.CRM.RetentionNextAttemptAt.Add(time.Second)
	h.sweep()
	h.mustBeDeleted("old")
	if got := gw.kinds(); got != "find,find,subscribed,archive" {
		t.Fatalf("calls = %s, want those of retention", got)
	}
	if body := h.sink.result(auditActionCRMCleanup).Message; body != bodyDelCRMArchived {
		t.Fatalf("body = %q", body)
	}
	if got := h.sink.actions(); got[len(got)-1] != auditActionRetentionDelete || got[len(got)-2] != auditActionCRMCleanup {
		t.Fatalf("records %v: the cleanup is recorded before the deletion", got)
	}
}

// A write to the CRM copy that was under way when the deletion was recorded has ended before the cleanup begins, and no other one begins.
func TestTheCRMCopyIsHandedOverWhenTheAccountEnds(t *testing.T) {
	r, ul := requestOfAccount(), endingAccount()
	r.Status.CRM = &accessrequestv1alpha1.CRMStatus{CopiedAt: &metav1.Time{Time: endNow.Add(-2 * time.Hour)}}
	ul.Status.AccountDeletion.IntentRecordedAt = &metav1.Time{Time: endNow}
	gw := &fakeGateway{}
	h := newRetHarnessWith(t, 0, true, true, r, ul)
	h.withHubSpot(gw)
	h.sweep()
	h.mustExist("old")
	if len(gw.calls) != 0 {
		t.Fatalf("calls %v", gw.calls)
	}
	e := &external{reader: h.kube, now: func() time.Time { return h.now }, accountEnds: h.ret.c.accountEnds}
	if why, _ := e.crmHandedOver(context.Background(), r); !strings.Contains(why, "is being deleted") {
		t.Fatalf("handed over: %q", why)
	}
	h.now = endNow.Add(crmMargin(h.ret.c.crm))
	h.sweep()
	h.mustBeDeleted("old")
	if len(gw.calls) == 0 {
		t.Fatal("the copy was not cleaned up")
	}
}

// With the CRM off nothing is called for a copy that an earlier setting made.
func TestARequestEndsWithItsAccountWithTheCRMOff(t *testing.T) {
	r := requestOfAccount()
	r.Status.CRM = &accessrequestv1alpha1.CRMStatus{CopiedAt: &metav1.Time{Time: endNow.Add(-2 * time.Hour)}}
	h := newRetHarnessWith(t, 0, true, true, r, endingAccount())
	h.sweep()
	h.mustBeDeleted("old")
	if n := len(h.sink.results(auditActionCRMCleanup)); n != 0 {
		t.Fatalf("%d cleanup records", n)
	}
}

// Active again while the records are made: the request stays.
func TestARequestStaysWhenThePersonIsActiveAgain(t *testing.T) {
	ul := endingAccount()
	h := newRetHarnessWith(t, 0, true, true, requestOfAccount(), ul)
	h.ret.sink = hookSink{h.sink, func(audit.Event) {
		cur := &userlifecyclev1alpha1.UserLifecycle{}
		if err := h.kube.Get(context.Background(), client.ObjectKeyFromObject(ul), cur); err != nil {
			t.Error(err)
			return
		}
		cur.Spec.State = userlifecyclev1alpha1.StateActive
		if err := h.kube.Update(context.Background(), cur); err != nil {
			t.Error(err)
		}
	}}
	h.sweep()
	h.mustExist("old")
	if got := strings.Join(h.sink.actions(), ","); got != auditActionDecision {
		t.Fatalf("records %s, want the decision's alone", got)
	}
}
