package accessrequest

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	provisioningv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/provisioning/v1alpha1"
	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/authn"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp/idptest"
	"github.com/krateo-platformops/identity-lifecycle/internal/provisioning"
)

// runFor reconciles, with the time each pass asks for, until done.
func (h *harness) runFor(what string, done func(*accessrequestv1alpha1.AccessRequest) bool) *accessrequestv1alpha1.AccessRequest {
	h.t.Helper()
	for range 200 {
		if cr := h.get(); done(cr) {
			return cr
		}
		res, _ := h.reconcileErr()
		h.advance(max(res.RequeueAfter, time.Second))
	}
	h.t.Fatalf("never %s: %+v", what, h.get().Status)
	return nil
}

// resend asks for the email again and confirms the new account.
func (h *harness) resend(value string) {
	h.t.Helper()
	h.annotate(accessrequestv1alpha1.AnnotationResend, value)
	h.annotate(accessrequestv1alpha1.AnnotationResendConfirmed, value)
}

// emailed is a request whose email was accepted an hour ago.
func emailed(t *testing.T) (*harness, string) {
	t.Helper()
	h := newHarness(t, nil, nil, withoutCRM)
	h.reconcile()
	h.decide(accessrequestv1alpha1.DecisionApproved, true)
	h.runFor("emailed", func(cr *accessrequestv1alpha1.AccessRequest) bool { return cr.Status.EmailQueuedAt != nil })
	h.advance(time.Hour)
	return h, h.get().Status.KeycloakUserID
}

func replacedDone(cr *accessrequestv1alpha1.AccessRequest) bool {
	return cr.Status.EmailQueuedAt != nil && cr.Status.Replacement == nil && cr.Status.LastResend == "t1"
}

func accountDisabled(cr *accessrequestv1alpha1.AccessRequest) bool {
	p := cr.Status.Replacement
	return p != nil && p.DisabledAt != nil && !p.Removed
}

func claimOf(id string) authn.Claimant {
	return authn.Claimant{Strategy: "oidc", Issuer: testIssuer, Subject: id}
}

func TestResend(t *testing.T) {
	h := newHarness(t, nil, nil, withoutCRM)
	h.reconcile()
	h.resend("t0") // asked before the first email: answered by it
	h.decide(accessrequestv1alpha1.DecisionApproved, true)
	h.reconcile()
	h.reconcile()
	if got := h.fk.Calls(idptest.CallActions); got != 1 {
		t.Fatalf("a resend asked before the first email is answered by it: want 1 email, got %d", got)
	}
	old := h.get().Status.KeycloakUserID

	h.advance(10 * time.Second)
	h.resend("t1")
	h.reconcile()
	if h.fk.Calls(idptest.CallSetUser) != 0 || h.get().Status.Replacement != nil {
		t.Fatal("within a minute of the last email nothing happens")
	}
	h.advance(time.Hour)
	cr := h.runFor("replaced", replacedDone)
	id := cr.Status.KeycloakUserID
	if id == old || h.fk.UserID("ada") != id || !h.fk.Enabled(id) || h.fk.Calls(idptest.CallDeleteUser) != 1 ||
		h.fk.Calls(idptest.CallCreateUser) != 2 || h.fk.Calls(idptest.CallActions) != 2 {
		t.Fatalf("old %s new %s: %d deletes, %d creates, %d emails", old, id, h.fk.Calls(idptest.CallDeleteUser), h.fk.Calls(idptest.CallCreateUser), h.fk.Calls(idptest.CallActions))
	}
	if gms := h.memberships(); len(gms) != 1 || gms[0].Spec.ExpectedUserID != id {
		t.Fatalf("memberships: %+v", gms)
	}
	if cr.Status.MailAttempt != nil || cr.Status.AutomaticReplacements != 0 || cr.GetCondition(commonv1.TypeReady).Status != metav1.ConditionTrue {
		t.Fatalf("%+v", cr.Status)
	}
	for range 3 {
		h.advance(time.Hour)
		h.reconcile()
	}
	if got := h.fk.Calls(idptest.CallActions); got != 2 {
		t.Fatalf("a resend value is processed once, got %d emails", got)
	}
}

// A resend on a first pass, before the object has the finalizer, replaces the account
// like any other.
func TestResendOnAFirstPassWithoutFinalizer(t *testing.T) {
	h, old := emailed(t)
	cr := h.get()
	cr.Finalizers = nil
	if err := h.kube.Update(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	h.resend("t1")
	h.reconcile()
	cr = h.get()
	if len(cr.Finalizers) != 1 || cr.Status.Replacement == nil || cr.Status.LastResend != "t1" || h.fk.Enabled(old) ||
		cr.Status.ResendEffect != provisioningv1alpha1.ResendEffectNone {
		t.Fatalf("after one pass: %v, %+v, the old account enabled %v", cr.Finalizers, cr.Status, h.fk.Enabled(old))
	}
	cr = h.runFor("replaced", replacedDone)
	if cr.Status.KeycloakUserID == old || h.fk.Calls(idptest.CallDeleteUser) != 1 || h.fk.Calls(idptest.CallActions) != 2 {
		t.Fatalf("%+v: %d deletes, %d emails", cr.Status, h.fk.Calls(idptest.CallDeleteUser), h.fk.Calls(idptest.CallActions))
	}
}

func lifecycleFor(h *harness) {
	h.t.Helper()
	ul := &userlifecyclev1alpha1.UserLifecycle{
		ObjectMeta: metav1.ObjectMeta{Name: "someone"},
		Spec:       userlifecyclev1alpha1.UserLifecycleSpec{Username: "ada", State: "Active"},
	}
	if err := h.kube.Create(context.Background(), ul); err != nil {
		h.t.Fatal(err)
	}
}

func TestNotReplaced(t *testing.T) {
	for name, c := range map[string]struct {
		change func(*harness, string)
		says   string
		cause  string
	}{
		"disabled by somebody":     {func(h *harness, id string) { h.fk.SetEnabled(id, false) }, "enable it there", "Disabled"},
		"linked outside":           {func(h *harness, id string) { h.fk.SetLinks(id, "upstream") }, "outside identity provider", "Linked"},
		"without the mark":         {func(h *harness, _ string) { h.fk.DropAttributes = true }, "does not carry the mark", "NotMarked"},
		"named by a UserLifecycle": {func(h *harness, _ string) { lifecycleFor(h) }, "UserLifecycle someone", "HasLifecycle"},
	} {
		t.Run(name, func(t *testing.T) {
			h, id := emailed(t)
			c.change(h, id)
			h.resend("t1")
			for range 3 {
				h.reconcile()
				cr := h.get()
				got := cr.GetCondition(commonv1.TypeReady)
				if got.Reason != accessrequestv1alpha1.ReasonNotReplaced || !strings.Contains(got.Message, c.says) {
					t.Fatalf("says %s %q", got.Reason, got.Message)
				}
				if cr.Status.NotReplacedCause != c.cause || cr.Status.ResendEffect != "Replace" {
					t.Fatalf("cause %q, resendEffect %q", cr.Status.NotReplacedCause, cr.Status.ResendEffect)
				}
				if cr.Status.LastResend != "t1" || cr.Status.Replacement != nil || cr.Status.KeycloakUserID != id {
					t.Fatalf("%+v", cr.Status)
				}
				h.advance(time.Hour)
			}
			if h.fk.Calls(idptest.CallSetUser) != 0 || h.fk.Calls(idptest.CallLogout) != 0 || h.fk.Calls(idptest.CallDeleteUser) != 0 ||
				h.fk.Calls(idptest.CallActions) != 1 || len(h.memberships()) != 1 {
				t.Fatal("touched")
			}
		})
	}
}

func TestSignInDuringAReplacement(t *testing.T) {
	kept := func(t *testing.T, h *harness, id string) {
		t.Helper()
		cr := h.get()
		c := cr.GetCondition(commonv1.TypeReady)
		if cr.Status.Phase != accessrequestv1alpha1.PhaseOnboarded || cr.Status.OnboardedAt == nil || cr.Status.Replacement != nil || cr.Status.KeycloakUserID != id {
			t.Fatalf("want the account kept: %+v", cr.Status)
		}
		if c.Reason != accessrequestv1alpha1.ReasonSignedInDuringReplacement || c.Status != metav1.ConditionFalse || h.fk.Enabled(id) ||
			h.fk.Calls(idptest.CallDeleteUser) != 0 || h.fk.Calls(idptest.CallActions) != 1 || len(h.memberships()) != 1 {
			t.Fatalf("says %+v; %d deletes, %d memberships", c, h.fk.Calls(idptest.CallDeleteUser), len(h.memberships()))
		}
		if !cr.Status.AccountDisabled || cr.Status.ResendEffect != "None" {
			t.Fatalf("%+v", cr.Status)
		}
		// The condition stands while the account is disabled, and goes once it is not.
		h.advance(time.Hour)
		h.reconcile()
		if got := h.ready().Reason; got != accessrequestv1alpha1.ReasonSignedInDuringReplacement {
			t.Fatalf("lost: %s", got)
		}
		h.fk.SetEnabled(id, true)
		h.reconcile()
		if got := h.ready(); got.Status != metav1.ConditionTrue || h.get().Status.AccountDisabled {
			t.Fatalf("enabled again: %+v", got)
		}
	}
	t.Run("before anything is changed", func(t *testing.T) {
		h, id := emailed(t)
		h.authn.before = func() {
			if h.fk.Calls(idptest.CallLinks) > 0 {
				h.authn.taken["ada"], h.authn.claims["ada"] = "name_claimed", claimOf(id)
			}
		}
		h.resend("t1")
		h.reconcile()
		h.reconcile()
		if !h.fk.Enabled(id) || h.fk.Calls(idptest.CallSetUser) != 0 || h.get().Status.OnboardedAt == nil {
			t.Fatalf("touched: %d writes, %+v", h.fk.Calls(idptest.CallSetUser), h.get().Status)
		}
	})
	t.Run("seen right after the account was disabled", func(t *testing.T) {
		h, id := emailed(t)
		h.authn.before = func() {
			if !h.fk.Enabled(id) {
				h.authn.taken["ada"], h.authn.claims["ada"] = "name_claimed", claimOf(id)
			}
		}
		h.resend("t1")
		h.reconcile() // one pass: no time goes by
		kept(t, h, id)
	})
	t.Run("seen right before the delete", func(t *testing.T) {
		h, id := emailed(t)
		h.resend("t1")
		h.runFor("disabled", accountDisabled)
		h.claim("ada", claimOf(id))
		h.advance(provisioning.SignInSettle)
		h.reconcile()
		kept(t, h, id)
	})
	t.Run("authn does not answer once the account is disabled", func(t *testing.T) {
		h, id := emailed(t)
		h.authn.before = func() {
			if !h.fk.Enabled(id) && h.authn.signedIn == "" {
				h.authn.code = http.StatusInternalServerError
			}
		}
		h.resend("t1")
		for range 4 {
			_, _ = h.reconcileErr()
			h.advance(time.Minute)
		}
		if h.fk.Calls(idptest.CallDeleteUser) != 0 || h.fk.UserID("ada") != id {
			t.Fatal("decided without an answer")
		}
		h.authn.before = nil
		h.authnFails(0, "")
		h.runFor("replaced", replacedDone)
	})
}

func TestAccountGoneAfterASignInDuringAReplacement(t *testing.T) {
	h, id := emailed(t)
	h.authn.before = func() {
		if !h.fk.Enabled(id) {
			h.authn.taken["ada"], h.authn.claims["ada"] = "name_claimed", claimOf(id)
		}
	}
	h.resend("t1")
	h.reconcile()
	h.fk.RemoveUser("ada")
	for range 2 {
		h.advance(time.Hour)
		h.reconcile()
		c := h.ready()
		if c.Reason != accessrequestv1alpha1.ReasonSignedInDuringReplacement || !strings.Contains(c.Message, "does not exist any more") || h.get().Status.AccountDisabled {
			t.Fatalf("says %+v", c)
		}
	}
}

// Whatever a step of a replacement waits for, the reason says that the account is replaced,
// until the new account's email is accepted.
func TestReasonWhileReplacing(t *testing.T) {
	h, _ := emailed(t)
	h.resend("t1")
	for i := range 40 {
		switch i {
		case 0:
			h.fk.Force(idptest.CallCreateUser, http.StatusServiceUnavailable)
		case 8:
			h.fk.Force(idptest.CallCreateUser, 0)
			h.fk.Force(idptest.CallActions, http.StatusForbidden)
		case 16:
			h.fk.Force(idptest.CallActions, 0)
		}
		res, _ := h.reconcileErr()
		cr := h.get()
		if replacedDone(cr) {
			if i < 16 {
				t.Fatalf("done at step %d", i)
			}
			if cr.Status.ResendEffect != "Replace" {
				t.Fatalf("resendEffect %q", cr.Status.ResendEffect)
			}
			return
		}
		if c := cr.GetCondition(commonv1.TypeReady); c.Reason != accessrequestv1alpha1.ReasonReplacingAccount || cr.Status.ResendEffect != "None" {
			t.Fatalf("step %d: %s %q, resendEffect %q", i, c.Reason, c.Message, cr.Status.ResendEffect)
		}
		h.advance(max(res.RequeueAfter, time.Minute))
	}
	t.Fatal("never replaced")
}

func TestResendEffectAtTheFirstLook(t *testing.T) {
	h, _ := emailed(t)
	cr := h.get()
	if cr.Status.ResendEffect != "Replace" {
		t.Fatalf("after the email: %q", cr.Status.ResendEffect)
	}
	cr.Status.ResendEffect = "" // an object without the field
	if err := h.kube.Status().Update(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	h.reconcile()
	if got := h.get().Status.ResendEffect; got != "Replace" {
		t.Fatalf("at the first look: %q", got)
	}
}

func TestUnconfirmed(t *testing.T) {
	for name, confirmed := range map[string]string{"missing": "", "different": "t2", "of an earlier request": "t0"} {
		t.Run(name, func(t *testing.T) {
			h, id := emailed(t)
			if confirmed != "" {
				h.annotate(accessrequestv1alpha1.AnnotationResendConfirmed, confirmed)
			}
			h.annotate(accessrequestv1alpha1.AnnotationResend, "t1")
			stands := func() {
				t.Helper()
				h.reconcile()
				cr := h.get()
				c := cr.GetCondition(commonv1.TypeReady)
				if c.Reason != accessrequestv1alpha1.ReasonNotReplaced || cr.Status.NotReplacedCause != "NotConfirmed" ||
					cr.Status.LastResend != "t1" || cr.Status.ResendEffect != "Replace" || cr.Status.Replacement != nil {
					t.Fatalf("%+v %+v", c, cr.Status)
				}
				if h.fk.Calls(idptest.CallSetUser) != 0 || h.fk.Calls(idptest.CallDeleteUser) != 0 || h.fk.Calls(idptest.CallActions) != 1 || h.fk.UserID("ada") != id {
					t.Fatal("touched")
				}
			}
			stands()
			h.annotate(accessrequestv1alpha1.AnnotationResendConfirmed, "t1")
			h.advance(time.Hour)
			stands()
			h.resend("t3")
			cr := h.runFor("replaced", func(cr *accessrequestv1alpha1.AccessRequest) bool {
				return cr.Status.LastResend == "t3" && cr.Status.Replacement == nil && cr.Status.EmailQueuedAt != nil
			})
			if cr.Status.KeycloakUserID == id || cr.Status.NotReplacedCause != "" || h.fk.Calls(idptest.CallActions) != 2 {
				t.Fatalf("%+v", cr.Status)
			}
		})
	}
}

func TestSignInWithNotReplacedStanding(t *testing.T) {
	h, id := emailed(t)
	h.annotate(accessrequestv1alpha1.AnnotationResend, "t1")
	h.reconcile()
	if got := h.ready().Reason; got != accessrequestv1alpha1.ReasonNotReplaced {
		t.Fatalf("%s", got)
	}
	h.claim("ada", claimOf(id))
	h.advance(time.Hour)
	h.reconcile()
	cr := h.get()
	if c := cr.GetCondition(commonv1.TypeReady); cr.Status.Phase != accessrequestv1alpha1.PhaseOnboarded || c.Status != metav1.ConditionTrue ||
		cr.Status.NotReplacedCause != "" || cr.Status.ResendEffect != "None" {
		t.Fatalf("%+v %+v", c, cr.Status)
	}
	// Signed in: asking again is left unanswered, and nothing is sent.
	h.resend("t2")
	h.reconcile()
	if h.get().Status.LastResend != "t1" || h.fk.Calls(idptest.CallActions) != 1 || h.fk.Calls(idptest.CallSetUser) != 0 {
		t.Fatalf("%+v", h.get().Status)
	}
}

func TestSendAgainWhereNothingIsReplaced(t *testing.T) {
	t.Run("rejected: left unanswered", func(t *testing.T) {
		h := newHarness(t, nil, nil, withoutCRM)
		h.reconcile()
		h.decide(accessrequestv1alpha1.DecisionRejected, true)
		h.reconcile()
		h.resend("t1")
		h.reconcile()
		if st := h.get().Status; st.ResendEffect != "None" || st.LastResend != "" || h.fk.Calls(idptest.CallActions) != 0 {
			t.Fatalf("%+v", st)
		}
	})
	t.Run("while a replacement runs: the new account's email answers it", func(t *testing.T) {
		h, _ := emailed(t)
		h.resend("t1")
		h.runFor("disabled", accountDisabled)
		h.resend("t2")
		cr := h.runFor("emailed", func(cr *accessrequestv1alpha1.AccessRequest) bool {
			return cr.Status.Replacement == nil && cr.Status.EmailQueuedAt != nil
		})
		h.advance(time.Hour)
		h.reconcile()
		if cr.Status.LastResend != "t2" || h.fk.Calls(idptest.CallActions) != 2 || h.fk.Calls(idptest.CallDeleteUser) != 1 {
			t.Fatalf("%+v", cr.Status)
		}
	})
}

// Neither an account nor a mailbox is touched before the status says what is about to happen.
func TestNothingBeforeItIsRecorded(t *testing.T) {
	t.Run("a replacement", func(t *testing.T) {
		h, id := emailed(t)
		h.resend("t1")
		h.failStatus = true
		_, _ = h.reconcileErr()
		if h.fk.Calls(idptest.CallSetUser) != 0 || h.fk.Calls(idptest.CallLogout) != 0 || !h.fk.Enabled(id) {
			t.Fatal("the account was changed although the replacement could not be recorded")
		}
	})
	t.Run("an email", func(t *testing.T) {
		h := newHarness(t, nil, nil, withoutCRM)
		h.reconcile()
		h.decide(accessrequestv1alpha1.DecisionApproved, true)
		h.fk.Force(idptest.CallActions, http.StatusForbidden)
		_, _ = h.reconcileErr()
		h.fk.Force(idptest.CallActions, 0)
		h.advance(time.Hour)
		h.failStatus = true
		_, _ = h.reconcileErr()
		if got := h.fk.Calls(idptest.CallActions); got != 1 {
			t.Fatalf("an email was asked for although the attempt could not be recorded: %d requests", got)
		}
	})
}

func TestTheIdStaysUntilTheAccountIsDeleted(t *testing.T) {
	h, id := emailed(t)
	h.resend("t1")
	h.fk.Force(idptest.CallDeleteUser, http.StatusInternalServerError)
	for range 8 {
		_, _ = h.reconcileErr()
		if got := h.get().Status.KeycloakUserID; got != id {
			t.Fatalf("after %d delete requests the status names %q", h.fk.Calls(idptest.CallDeleteUser), got)
		}
		h.advance(time.Minute)
	}
	if h.fk.Calls(idptest.CallDeleteUser) == 0 || h.fk.UserID("ada") != id || h.fk.Calls(idptest.CallActions) != 1 {
		t.Fatalf("%d delete requests, %d email requests", h.fk.Calls(idptest.CallDeleteUser), h.fk.Calls(idptest.CallActions))
	}
	h.fk.Force(idptest.CallDeleteUser, 0)
	h.runFor("replaced", replacedDone)
}

// A sign-in that shows only between the look after the disable and the delete is seen by the
// last look.
func TestSignInSeenByTheLastLook(t *testing.T) {
	h, id := emailed(t)
	h.resend("t1")
	h.runFor("disabled", accountDisabled)
	h.advance(provisioning.SignInSettle)
	looks := 0
	h.authn.before = func() {
		if looks++; looks == 2 {
			h.authn.taken["ada"], h.authn.claims["ada"] = "name_claimed", claimOf(id)
		}
	}
	h.reconcile()
	if h.fk.Calls(idptest.CallDeleteUser) != 0 || h.get().Status.OnboardedAt == nil {
		t.Fatalf("deleted after %d looks: %+v", looks, h.get().Status)
	}
}

func TestDeleteNotBeforeTheSignInCouldShow(t *testing.T) {
	h, _ := emailed(t)
	h.resend("t1")
	h.runFor("disabled", accountDisabled)
	at := h.get().Status.Replacement.DisabledAt.Time
	h.advance(at.Add(provisioning.SignInSettle - 2*time.Second).Sub(h.clock()))
	h.reconcile()
	if h.fk.Calls(idptest.CallDeleteUser) != 0 {
		t.Fatal("deleted too early")
	}
	h.advance(3 * time.Second)
	h.reconcile()
	if h.fk.Calls(idptest.CallDeleteUser) != 1 {
		t.Fatal("not deleted")
	}
}

func TestLifecycleDuringAReplacement(t *testing.T) {
	h, id := emailed(t)
	h.resend("t1")
	h.runFor("disabled", accountDisabled)
	lifecycleFor(h)
	h.advance(provisioning.SignInSettle)
	h.reconcile()
	c := h.ready()
	if !h.get().Status.AccountDisabled {
		t.Fatal("does not say that the account is disabled")
	}
	if c.Reason != accessrequestv1alpha1.ReasonNotReplaced || !strings.Contains(c.Message, "disabled by this replacement") || h.fk.Calls(idptest.CallDeleteUser) != 0 || h.fk.UserID("ada") != id {
		t.Fatalf("says %+v", c)
	}
}

func TestNameTakenDuringAReplacement(t *testing.T) {
	h, _ := emailed(t)
	h.resend("t1")
	h.runFor("removed", func(cr *accessrequestv1alpha1.AccessRequest) bool {
		return cr.Status.Replacement != nil && cr.Status.Replacement.Removed
	})
	h.fk.AddUser("ada")
	h.advance(time.Minute)
	h.reconcile()
	if c := h.ready(); c.Reason != accessrequestv1alpha1.ReasonUsernameTaken || !strings.Contains(c.Message, "has no account any more") {
		t.Fatalf("says %+v", c)
	}
	if h.fk.Calls(idptest.CallActions) != 1 {
		t.Fatal("mailed")
	}
}

func TestServerErrorReplacesByItselfAndStops(t *testing.T) {
	h := newHarness(t, nil, nil, withoutCRM)
	h.reconcile()
	h.decide(accessrequestv1alpha1.DecisionApproved, true)
	h.fk.Force(idptest.CallActions, http.StatusInternalServerError)
	for range 600 {
		res, _ := h.reconcileErr()
		h.advance(max(res.RequeueAfter, 10*time.Second))
	}
	cr := h.get()
	n := int(cr.Status.AutomaticReplacements)
	if n != provisioning.MaxAutomaticReplacements || h.fk.Calls(idptest.CallCreateUser) != n+1 || h.fk.Calls(idptest.CallActions) != n+1 {
		t.Fatalf("%d replacements, %d creates, %d email requests", n, h.fk.Calls(idptest.CallCreateUser), h.fk.Calls(idptest.CallActions))
	}
	if c := cr.GetCondition(commonv1.TypeReady); c.Reason != accessrequestv1alpha1.ReasonEmailFailed || !strings.Contains(c.Message, "after 5 new accounts") {
		t.Fatalf("says %+v", c)
	}
	h.fk.Force(idptest.CallActions, 0)
	h.resend("t1")
	h.runFor("emailed", func(cr *accessrequestv1alpha1.AccessRequest) bool { return cr.Status.EmailQueuedAt != nil })
}

func TestEmailWithoutAnAnswer(t *testing.T) {
	for name, attempt := range map[string]func(string) *provisioningv1alpha1.MailAttempt{
		"recorded and nothing known": func(id string) *provisioningv1alpha1.MailAttempt {
			return &provisioningv1alpha1.MailAttempt{AccountID: id, At: metav1.Now()}
		},
		"failed with no record": func(string) *provisioningv1alpha1.MailAttempt { return nil },
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, nil, nil, withoutCRM)
			h.reconcile()
			h.decide(accessrequestv1alpha1.DecisionApproved, true)
			h.fk.Force(idptest.CallActions, http.StatusForbidden)
			_, _ = h.reconcileErr()
			h.fk.Force(idptest.CallActions, 0)
			cr := h.get()
			id := cr.Status.KeycloakUserID
			cr.Status.MailAttempt = attempt(id)
			if err := h.kube.Status().Update(context.Background(), cr); err != nil {
				t.Fatal(err)
			}
			for range 3 {
				h.advance(time.Hour)
				h.reconcile()
			}
			if c := h.ready(); c.Reason != accessrequestv1alpha1.ReasonMailOutcomeUnknown || h.fk.Calls(idptest.CallActions) != 1 || h.fk.Calls(idptest.CallSetUser) != 0 {
				t.Fatalf("acted by itself: %+v, %d requests", c, h.fk.Calls(idptest.CallActions))
			}
			h.resend("t1")
			cr = h.runFor("replaced", replacedDone)
			if cr.Status.KeycloakUserID == id || h.fk.Calls(idptest.CallActions) != 2 {
				t.Fatalf("%+v", cr.Status)
			}
		})
	}
}

// Nothing is disabled or deleted unless authn's answer shows that the person has not
// signed in.
func TestNotKnownWhetherSignedIn(t *testing.T) {
	untouched := func(t *testing.T, h *harness, id string) {
		t.Helper()
		if !h.fk.Enabled(id) || h.fk.UserID("ada") != id || h.fk.Calls(idptest.CallLogout) != 0 || len(h.memberships()) != 1 || h.fk.Calls(idptest.CallActions) != 1 {
			t.Fatalf("touched: %+v", h.get().Status)
		}
	}
	notKnown := func(t *testing.T, h *harness) {
		t.Helper()
		if got := h.ready(); got.Message != provisioning.NotKnownMessage {
			t.Fatalf("says %+v", got)
		}
	}
	t.Run("another identity holds the name", func(t *testing.T) {
		h, id := emailed(t)
		h.claim("ada", claimOf("somebody-else"))
		h.resend("t1")
		h.reconcile()
		untouched(t, h, id)
		if st := h.get().Status; st.NotReplacedCause != "NameUnavailable" || st.Replacement != nil || st.LastResend != "t1" || st.AccountDisabled {
			t.Fatalf("%+v", st)
		}
	})
	t.Run("claimed, and authn does not say by whom", func(t *testing.T) {
		h, id := emailed(t)
		h.claim("ada", claimOf("somebody-else"))
		h.authn.unsaid = true
		h.resend("t1")
		for range 3 {
			h.reconcile()
			h.advance(time.Hour)
		}
		notKnown(t, h)
		untouched(t, h, id)
		if st := h.get().Status; st.Replacement != nil || st.LastResend == "t1" || st.Phase != accessrequestv1alpha1.PhaseEmailQueued {
			t.Fatalf("%+v", st)
		}
		h.authn.mu.Lock()
		delete(h.authn.taken, "ada")
		h.authn.mu.Unlock()
		h.runFor("replaced", replacedDone)
	})
	t.Run("no issuer to ask about", func(t *testing.T) {
		h, id := emailed(t)
		h.resend("t1")
		h.c.opts.KeycloakIssuer = ""
		h.reconcile()
		notKnown(t, h)
		untouched(t, h, id)
	})
	t.Run("after the account is disabled", func(t *testing.T) {
		h, id := emailed(t)
		h.authn.before = func() {
			if !h.fk.Enabled(id) {
				h.authn.taken["ada"], h.authn.claims["ada"] = "name_claimed", claimOf("somebody-else")
			}
		}
		h.resend("t1")
		for range 4 {
			_, _ = h.reconcileErr()
			h.advance(time.Hour)
		}
		if h.fk.Calls(idptest.CallDeleteUser) != 0 || len(h.memberships()) != 1 {
			t.Fatalf("%+v", h.get().Status)
		}
		if st := h.get().Status; st.NotReplacedCause != "NameUnavailable" || !st.AccountDisabled {
			t.Fatalf("says %+v: %+v", h.ready(), st)
		}
	})
	t.Run("right before the delete", func(t *testing.T) {
		h, _ := emailed(t)
		h.resend("t1")
		h.runFor("disabled", accountDisabled)
		h.advance(provisioning.SignInSettle)
		looks := 0
		h.authn.before = func() {
			if looks++; looks == 2 {
				h.authn.taken["ada"], h.authn.claims["ada"] = "name_claimed", claimOf("somebody-else")
			}
		}
		_, _ = h.reconcileErr()
		if h.fk.Calls(idptest.CallDeleteUser) != 0 {
			t.Fatalf("deleted after %d looks: %+v", looks, h.get().Status)
		}
	})
}

// The account was deleted and the person had signed in: no new one is made.
func TestAccountGoneAfterASignIn(t *testing.T) {
	h, id := emailed(t)
	h.resend("t1")
	h.runFor("disabled", accountDisabled)
	h.fk.RemoveUser("ada")
	h.claim("ada", claimOf(id))
	h.runFor("said", func(cr *accessrequestv1alpha1.AccessRequest) bool { return cr.Status.NotReplacedCause == "Gone" })
	for range 3 {
		h.advance(time.Hour)
		_, _ = h.reconcileErr()
	}
	cr := h.get()
	if h.fk.Calls(idptest.CallCreateUser) != 1 || cr.Status.ResendEffect != "None" || cr.Status.Replacement != nil {
		t.Fatalf("%d creates, %+v", h.fk.Calls(idptest.CallCreateUser), cr.Status)
	}
}

func TestAccountGoneAndNamedDuringAReplacement(t *testing.T) {
	h, _ := emailed(t)
	h.resend("t1")
	h.runFor("disabled", accountDisabled)
	h.fk.RemoveUser("ada")
	lifecycleFor(h)
	h.advance(provisioning.SignInSettle)
	h.reconcile()
	c, st := h.ready(), h.get().Status
	if !strings.Contains(c.Message, "does not exist any more") || strings.Contains(c.Message, "stays so") || st.NotReplacedCause != "Gone" || st.ResendEffect != "None" {
		t.Fatalf("says %+v, %q %q", c, st.NotReplacedCause, st.ResendEffect)
	}
}

// Nothing is deleted unless a new account could have the name; where the replacement had
// disabled the account, the request says so and is kept until it is enabled.
func TestNameUnavailable(t *testing.T) {
	said := func(t *testing.T, h *harness, part string) {
		t.Helper()
		c, st := h.ready(), h.get().Status
		if c.Reason != accessrequestv1alpha1.ReasonNotReplaced || st.NotReplacedCause != "NameUnavailable" || !strings.Contains(c.Message, part) {
			t.Fatalf("says %+v, cause %q", c, st.NotReplacedCause)
		}
	}
	t.Run("before anything is changed", func(t *testing.T) {
		h, id := emailed(t)
		h.take("ada", authn.ReasonNameBound)
		h.resend("t1")
		h.reconcile()
		said(t, h, "RoleBinding or ClusterRoleBinding")
		if !h.fk.Enabled(id) || h.fk.Calls(idptest.CallLogout) != 0 || len(h.memberships()) != 1 || h.get().Status.AccountDisabled {
			t.Fatalf("touched: %+v", h.get().Status)
		}
	})
	t.Run("no answer", func(t *testing.T) {
		h, id := emailed(t)
		h.authn.before = func() {
			// Only the question about the name carries no claimant.
			if h.authn.lastClaimant == nil {
				h.authn.code, h.authn.cause = http.StatusServiceUnavailable, "Unavailable"
			}
		}
		h.resend("t1")
		h.reconcile()
		if got := h.ready().Message; got != provisioning.NameNotKnownMessage || !h.fk.Enabled(id) {
			t.Fatalf("says %q", got)
		}
	})
	t.Run("after the account is disabled", func(t *testing.T) {
		h, id := emailed(t)
		h.authn.before = func() {
			if !h.fk.Enabled(id) {
				h.authn.taken["ada"] = authn.ReasonNameBound
			}
		}
		h.resend("t1")
		h.runFor("stopped", func(cr *accessrequestv1alpha1.AccessRequest) bool { return cr.Status.NotReplacedCause != "" })
		said(t, h, "enable the account")
		cr := h.get()
		if h.fk.Calls(idptest.CallDeleteUser) != 0 || h.fk.Enabled(id) || !cr.Status.AccountDisabled {
			t.Fatalf("%+v", cr.Status)
		}
		if kept, why := sweeps(t, cr); !kept || !strings.Contains(why, "left disabled") {
			t.Fatalf("deleted with the account disabled: %q", why)
		}
		h.fk.SetEnabled(id, true)
		h.advance(time.Hour)
		h.reconcile()
		said(t, h, "enable the account")
		if h.get().Status.AccountDisabled || len(h.memberships()) != 1 {
			t.Fatalf("%d memberships, %+v", len(h.memberships()), h.get().Status)
		}
	})
	t.Run("rejected while disabled", func(t *testing.T) {
		h, id := emailed(t)
		h.resend("t1")
		h.runFor("disabled", accountDisabled)
		h.decide(accessrequestv1alpha1.DecisionRejected, true)
		h.reconcile()
		cr := h.get()
		if !cr.Status.AccountDisabled {
			t.Fatalf("%+v", cr.Status)
		}
		h.fk.SetEnabled(id, true)
		h.advance(time.Hour)
		h.reconcile()
		if h.get().Status.AccountDisabled {
			t.Fatalf("%+v", h.get().Status)
		}
	})
}

// sweeps runs the retention sweep over a request like cr, approved and past its period, and
// answers whether it is still there.
func sweeps(t *testing.T, cr *accessrequestv1alpha1.AccessRequest) (kept bool, why string) {
	t.Helper()
	old := decidedRequest("busy", accessrequestv1alpha1.DecisionApproved, cr.Status.Phase, 2*retentionWindow, time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC))
	old.Status.Replacement = cr.Status.Replacement.DeepCopy()
	old.Status.AccountDisabled = cr.Status.AccountDisabled
	r := newRetHarness(t, retentionWindow, true, old)
	r.sweep()
	r.sweep()
	got, ok := r.get("busy")
	if ok {
		why = got.GetCondition(accessrequestv1alpha1.TypeRetentionBlocked).Message
	}
	return ok, why
}

// The retention sweep keeps an approved request for as long as its account is being replaced,
// whichever step the replacement is at.
func TestRetentionDuringAReplacement(t *testing.T) {
	h, _ := emailed(t)
	h.resend("t1")
	seen := 0
	for range 100 {
		cr := h.get()
		if replacedDone(cr) {
			break
		}
		if cr.Status.Replacement != nil {
			seen++
			if kept, _ := sweeps(t, cr); !kept {
				t.Fatalf("deleted during a replacement, phase %q: %+v", cr.Status.Phase, cr.Status.Replacement)
			}
		}
		res, _ := h.reconcileErr()
		h.advance(max(res.RequeueAfter, time.Second))
	}
	if seen < 2 {
		t.Fatalf("the replacement was seen %d times", seen)
	}
	if kept, why := sweeps(t, h.get()); kept {
		t.Fatalf("kept after the replacement ended, phase %q: %s", h.get().Status.Phase, why)
	}
}

// A replacement that a sign-in overtook leaves the account disabled: the request says so and
// is kept until the account is enabled.
func TestRetentionWithTheAccountLeftDisabled(t *testing.T) {
	h, id := emailed(t)
	h.authn.before = func() {
		if !h.fk.Enabled(id) {
			h.authn.taken["ada"], h.authn.claims["ada"] = "name_claimed", claimOf(id)
		}
	}
	h.resend("t1")
	cr := h.runFor("kept", func(cr *accessrequestv1alpha1.AccessRequest) bool { return cr.Status.AccountDisabled })
	if kept, why := sweeps(t, cr); !kept || !strings.Contains(why, "left disabled") {
		t.Fatalf("deleted with the account disabled (%q), or does not say why it is kept", why)
	}
	h.fk.SetEnabled(id, true)
	h.advance(time.Hour)
	h.reconcile()
	if kept, why := sweeps(t, h.get()); kept {
		t.Fatalf("kept once the account is enabled: %s", why)
	}
}

// The next look of a replacement is asked for by the step before it, not left to the poll.
func TestReplacementDoesNotWaitForThePoll(t *testing.T) {
	h, id := emailed(t)
	hook := PollIntervalHook(h.clock)
	const poll = time.Hour
	h.resend("t1")
	seen := 0
	for range 100 {
		cr := h.get()
		if replacedDone(cr) && cr.Status.KeycloakUserID != id {
			if seen == 0 {
				t.Fatal("never seen under way")
			}
			return
		}
		if cr.Status.Replacement != nil {
			seen++
			if d := hook(cr, poll); d > provisioning.SignInSettle+time.Second || cr.Status.Replacement.Removed && cr.Status.KeycloakUserID == "" && d != time.Second {
				t.Fatalf("next look after %s: %+v", d, cr.Status)
			}
		}
		h.reconcile()
		h.advance(time.Second)
	}
	t.Fatal("not replaced")
}

func TestResendWithinTheMinuteIsLookedAtWhenItIsOver(t *testing.T) {
	h, _ := emailed(t)
	h.resend("t1")
	cr := h.runFor("replaced", replacedDone)
	h.mu.Lock()
	h.now = cr.Status.EmailQueuedAt.Add(10 * time.Second)
	h.mu.Unlock()
	h.resend("t2")
	h.reconcile()
	if d := PollIntervalHook(h.clock)(h.get(), time.Hour); d > resendInterval || h.get().Status.Replacement != nil {
		t.Fatalf("next look after %s", d)
	}
}

// The account is disabled and the time of that was never stored.
func TestEndingBeforeTheDisablingIsStored(t *testing.T) {
	disabledOnly := func(t *testing.T) (*harness, string) {
		t.Helper()
		h, id := emailed(t)
		h.fk.Force(idptest.CallLogout, http.StatusInternalServerError)
		h.resend("t1")
		_, _ = h.reconcileErr()
		if p := h.get().Status.Replacement; p == nil || p.DisabledAt != nil || h.fk.Enabled(id) {
			t.Fatalf("%+v", h.get().Status)
		}
		h.fk.Force(idptest.CallLogout, 0)
		return h, id
	}
	t.Run("an obstacle", func(t *testing.T) {
		h, id := disabledOnly(t)
		lifecycleFor(h)
		h.advance(time.Hour)
		h.reconcile()
		if !h.get().Status.AccountDisabled || !strings.Contains(h.ready().Message, "disabled by this replacement") {
			t.Fatalf("%+v: %+v", h.get().Status, h.ready())
		}
		for _, gm := range h.memberships() {
			if err := h.kube.Delete(context.Background(), &gm); err != nil {
				t.Fatal(err)
			}
		}
		h.fk.SetEnabled(id, true)
		h.advance(time.Hour)
		h.reconcile()
		got := h.ready().Message
		if h.get().Status.AccountDisabled || len(h.memberships()) != 0 || !strings.Contains(got, "not asked for again: a UserLifecycle names this user") {
			t.Fatalf("%d memberships: %+v: %q", len(h.memberships()), h.get().Status, got)
		}
	})
	t.Run("a rejection", func(t *testing.T) {
		h, _ := disabledOnly(t)
		h.decide(accessrequestv1alpha1.DecisionRejected, true)
		h.reconcile()
		if !h.get().Status.AccountDisabled || !strings.Contains(h.ready().Message, "left it disabled") {
			t.Fatalf("%+v: %+v", h.get().Status, h.ready())
		}
	})
}

// No email was accepted yet and the automatic replacement stops late.
func TestNotReplacedBeforeAnyEmail(t *testing.T) {
	h := newHarness(t, nil, nil, withoutCRM)
	h.fk.Force(idptest.CallActions, http.StatusInternalServerError)
	h.reconcile()
	h.decide(accessrequestv1alpha1.DecisionApproved, true)
	h.authn.before = func() {
		if id := h.get().Status.KeycloakUserID; id != "" && !h.fk.Enabled(id) {
			h.authn.taken["ada"] = authn.ReasonNameBound
		}
	}
	h.runFor("stopped", func(cr *accessrequestv1alpha1.AccessRequest) bool { return cr.Status.NotReplacedCause != "" })
	sent := h.fk.Calls(idptest.CallActions)
	for range 3 {
		h.advance(time.Hour)
		h.reconcile()
	}
	st := h.get().Status
	if st.NotReplacedCause != "NameUnavailable" || h.ready().Reason != accessrequestv1alpha1.ReasonNotReplaced || !st.AccountDisabled ||
		len(h.memberships()) != 0 || h.fk.Calls(idptest.CallActions) != sent || h.fk.Calls(idptest.CallCreateUser) != 1 {
		t.Fatalf("%d memberships, %+v: %+v", len(h.memberships()), st, h.ready())
	}
}

// Names reserved: a name that is bound stops the replacement before the account is touched.
func TestBoundNameWhereNamesAreReserved(t *testing.T) {
	h := newHarness(t, nil, nil, withoutCRM, withUsernameReserve)
	h.reconcile()
	h.decide(accessrequestv1alpha1.DecisionApproved, true)
	h.runFor("emailed", func(cr *accessrequestv1alpha1.AccessRequest) bool { return cr.Status.EmailQueuedAt != nil })
	h.advance(time.Hour)
	id := h.get().Status.KeycloakUserID
	h.take("ada", authn.ReasonNameBound)
	h.resend("t1")
	h.reconcile()
	if !h.fk.Enabled(id) || h.fk.Calls(idptest.CallLogout) != 0 || h.get().Status.NotReplacedCause != "NameUnavailable" {
		t.Fatalf("%+v", h.get().Status)
	}
}

// Nothing is deleted while authn does not say whether the name can be had again.
func TestNoAnswerAboutTheNameRightBeforeTheDelete(t *testing.T) {
	h, _ := emailed(t)
	h.resend("t1")
	h.runFor("disabled", accountDisabled)
	h.advance(provisioning.SignInSettle)
	h.authn.before = func() {
		if h.authn.lastClaimant == nil {
			h.authn.code, h.authn.cause = http.StatusServiceUnavailable, "Unavailable"
		}
	}
	_, _ = h.reconcileErr()
	if h.fk.Calls(idptest.CallDeleteUser) != 0 || !strings.Contains(h.ready().Message, provisioning.NameNotKnownMessage) {
		t.Fatalf("%+v", h.ready())
	}
}
