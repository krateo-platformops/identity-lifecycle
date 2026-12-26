package accessrequest

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	at "github.com/krateo-platformops/identity-lifecycle/internal/auditing/auditingtest"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm/hubspot"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp/idptest"
	"github.com/krateo-platformops/identity-lifecycle/internal/provisioning"
)

// The records of the access request's writes, each as a success, a refusal and a failure, checked with the schema's own check and for
// what the audit library counts as not allowed.

var (
	cellRefused = kerrors.NewForbidden(schema.GroupResource{Group: accessrequestv1alpha1.Group, Resource: "objects"}, "o", errors.New("refused"))
	cellFailed  = kerrors.NewInternalError(errors.New("connection reset"))
)

func failed(action string) string    { return at.Cell(action, audit.OutcomeFailure) }
func succeeded(action string) string { return at.Cell(action, audit.OutcomeSuccess) }

// approve takes the request to an approval.
func approve(h *harness) {
	h.reconcile()
	h.decide(accessrequestv1alpha1.DecisionApproved, true)
	_, _ = h.reconcileErr()
}

func TestProvisioningCellsPassTheAuditSchema(t *testing.T) {
	for name, tc := range map[string]struct {
		do     func(*harness)
		action string
	}{
		"username check refused": {func(h *harness) { h.authnFails(http.StatusForbidden, ""); approve(h) }, auditActionNameCheck},
		"username check failed":  {func(h *harness) { h.authnFails(http.StatusInternalServerError, ""); approve(h) }, auditActionNameCheck},
		"create failed":          {func(h *harness) { h.fk.Force(idptest.CallCreateUser, http.StatusInternalServerError); approve(h) }, auditActionCreateUser},
		"actions email refused":  {func(h *harness) { h.fk.Force(idptest.CallActions, http.StatusForbidden); approve(h) }, auditActionActionsEmail},
		"copy refused":           {func(h *harness) { h.hs.Force(hsForm, http.StatusBadRequest); _, _ = h.reconcileErr() }, auditActionCRMCopy},
		"outcome update refused": {func(h *harness) {
			h.reconcile()
			h.hs.Force(hsContact, http.StatusForbidden)
			h.decide(accessrequestv1alpha1.DecisionRejected, true)
			_, _ = h.reconcileErr()
			h.advance(copySettle + time.Second)
			_, _ = h.reconcileErr()
		}, auditActionCRMOutcome},
		"outcome update failed": {func(h *harness) {
			h.reconcile()
			h.hs.Force(hsContact, http.StatusBadGateway)
			h.decide(accessrequestv1alpha1.DecisionRejected, true)
			_, _ = h.reconcileErr()
			h.advance(copySettle + time.Second)
			_, _ = h.reconcileErr()
		}, auditActionCRMOutcome},
		"membership request refused": {func(h *harness) { breakMembershipCreate(h, cellRefused); approve(h) }, provisioning.ActionMembershipRequest},
		"membership request failed":  {func(h *harness) { breakMembershipCreate(h, cellFailed); approve(h) }, provisioning.ActionMembershipRequest},
	} {
		t.Run(name, func(t *testing.T) {
			h := newAuditHarness(t)
			tc.do(h)
			h.audit.CheckRecorded(t, failed(tc.action))
		})
	}
}

func breakMembershipCreate(h *harness, err error) {
	h.c.kube = interceptor.NewClient(h.kube.(client.WithWatch), interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if _, ok := obj.(*groupmembershipv1alpha1.GroupMembership); ok {
				return err
			}
			return c.Create(ctx, obj, opts...)
		},
	})
}

func TestNewsletterCellsPassTheAuditSchema(t *testing.T) {
	for name, tc := range map[string]struct {
		status  int
		outcome string
	}{
		"set":     {0, audit.OutcomeSuccess},
		"refused": {http.StatusForbidden, audit.OutcomeFailure},
		"failed":  {http.StatusBadGateway, audit.OutcomeFailure},
	} {
		t.Run(name, func(t *testing.T) {
			h := noticeHarness(t, true)
			if tc.status != 0 {
				h.hs.Force(hsSubscribe, tc.status)
			}
			h.advance(copySettle + time.Second)
			_, _ = h.reconcileErr()
			h.audit.CheckRecorded(t, at.Cell(auditActionCRMOutcome, tc.outcome))
		})
	}
}

func TestConfirmationEmailCellsPassTheAuditSchema(t *testing.T) {
	for name, tc := range map[string]struct {
		do     func(t *testing.T, fail bool) *subHarness
		action string
	}{
		"confirmation": {func(t *testing.T, fail bool) *subHarness {
			h := newSubHarness(t)
			h.mail.fail = fail
			_, _ = h.reconcile()
			return h
		}, auditActionConfirmationEmail},
		"re-send": {func(t *testing.T, fail bool) *subHarness {
			h := newSubHarness(t)
			h.emailed()
			h.now = h.now.Add(time.Minute)
			h.mail.fail = fail
			h.resend()
			return h
		}, auditActionResendEmail},
		"repeat request": {func(t *testing.T, fail bool) *subHarness {
			h := newSubHarness(t, existingRequest(accessrequestv1alpha1.PhaseOnboarded, accessrequestv1alpha1.DecisionApproved))
			h.mail.fail = fail
			_, _ = h.reconcile()
			return h
		}, auditActionRepeatEmail},
	} {
		t.Run(name+" sent", func(t *testing.T) { tc.do(t, false).audit.CheckRecorded(t, succeeded(tc.action)) })
		t.Run(name+" not sent", func(t *testing.T) { tc.do(t, true).audit.CheckRecorded(t, failed(tc.action)) })
	}
}

// breakDelete answers the confirmation reconciler's deletes of objects of the kind of like with err.
func breakDelete[T client.Object](h *subHarness, err error) {
	h.cr.kube = interceptor.NewClient(h.cr.kube.(client.WithWatch), interceptor.Funcs{
		Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			if _, ok := obj.(T); ok {
				return err
			}
			return c.Delete(ctx, obj, opts...)
		},
	})
}

func TestFilingCellsPassTheAuditSchema(t *testing.T) {
	// file answers a final confirmation of a submission that ticked the newsletter, then lets the answered confirmation expire.
	file := func(t *testing.T, before func(*subHarness)) *subHarness {
		h := newSubHarness(t)
		sub, _ := h.sub()
		tickNewsletter(sub)
		if err := h.kube.Update(context.Background(), sub); err != nil {
			t.Fatal(err)
		}
		token := h.emailed()
		before(h)
		ticket := h.file(token, "ada", true)
		_ = h.reconcileTicket(ticket)
		h.now = h.now.Add(DefaultResultTTL + time.Second)
		_ = h.reconcileTicket(ticket)
		return h
	}
	authnAnswers := func(code int) func(*subHarness) {
		return func(h *subHarness) {
			h.authn.mu.Lock()
			defer h.authn.mu.Unlock()
			h.authn.code = code
		}
	}
	for name, tc := range map[string]struct {
		before func(*subHarness)
		want   []string
	}{
		"filed": {func(*subHarness) {}, []string{succeeded(auditActionNameCheck), succeeded(auditActionRequestCreate),
			succeeded(audit.ActionConsentRecord), succeeded(auditActionSubmissionDelete), succeeded(auditActionConfirmDelete)}},
		"username check refused":      {authnAnswers(http.StatusForbidden), []string{failed(auditActionNameCheck)}},
		"username check failed":       {authnAnswers(http.StatusInternalServerError), []string{failed(auditActionNameCheck)}},
		"request refused":             {func(h *subHarness) { h.failRequestCreate = cellRefused }, []string{failed(auditActionRequestCreate)}},
		"request failed":              {func(h *subHarness) { h.failRequestCreate = cellFailed }, []string{failed(auditActionRequestCreate)}},
		"submission delete refused":   {func(h *subHarness) { breakDelete[*accessrequestv1alpha1.AccessRequestSubmission](h, cellRefused) }, []string{failed(auditActionSubmissionDelete)}},
		"submission delete failed":    {func(h *subHarness) { breakDelete[*accessrequestv1alpha1.AccessRequestSubmission](h, cellFailed) }, []string{failed(auditActionSubmissionDelete)}},
		"confirmation delete refused": {func(h *subHarness) { breakDelete[*accessrequestv1alpha1.AccessRequestConfirmation](h, cellRefused) }, []string{failed(auditActionConfirmDelete)}},
		"confirmation delete failed":  {func(h *subHarness) { breakDelete[*accessrequestv1alpha1.AccessRequestConfirmation](h, cellFailed) }, []string{failed(auditActionConfirmDelete)}},
	} {
		t.Run(name, func(t *testing.T) { file(t, tc.before).audit.CheckRecorded(t, tc.want...) })
	}
}

// emitted writes the records a retention harness's sink was given, as the controller's sink does, on a new Harness.
func emitted(t *testing.T, h *retHarness) *at.Harness {
	t.Helper()
	h.sink.mu.Lock()
	events := append([]audit.Event(nil), h.sink.inOrder...)
	h.sink.mu.Unlock()
	ah := at.New(t, nil)
	for _, ev := range events {
		if ev.Preview != audit.PreviewTrue {
			ev.Preview = audit.PreviewFalse // the harness has no Namespace object to read it from
		}
		ah.Emitter.Emit(context.Background(), ev)
	}
	return ah
}

func breakRequestDelete(h *retHarness, err error) {
	h.ret.c.kube = interceptor.NewClient(h.ret.c.kube.(client.WithWatch), interceptor.Funcs{
		Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			if _, ok := obj.(*accessrequestv1alpha1.AccessRequest); ok {
				return err
			}
			return c.Delete(ctx, obj, opts...)
		},
	})
}

func TestRetentionCellsPassTheAuditSchema(t *testing.T) {
	old := func(t *testing.T) *retHarness {
		now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
		return newRetHarness(t, retentionWindow, true, decidedRequest("old", accessrequestv1alpha1.DecisionRejected,
			accessrequestv1alpha1.PhaseRejected, 2*retentionWindow, now))
	}
	for name, err := range map[string]error{"deletion refused": cellRefused, "deletion failed": cellFailed} {
		t.Run(name, func(t *testing.T) {
			h := old(t)
			breakRequestDelete(h, err)
			_ = h.ret.sweep(context.Background())
			emitted(t, h).CheckRecorded(t, succeeded(auditActionDecision), failed(auditActionRetentionDelete))
		})
		t.Run("expiry's "+name, func(t *testing.T) {
			h := newExpiredRecHarness(t, nil)
			breakRequestDelete(h.retHarness, err)
			h.drive(30)
			emitted(t, h.retHarness).CheckRecorded(t, failed(auditActionRetentionDelete))
		})
	}
	form := at0(2 * retentionWindow)
	ours := func() *hubspot.Contact { return &hubspot.Contact{ID: "42", CreatedAt: form.Add(time.Second)} }
	for name, tc := range map[string]struct {
		archive error
		outcome string
	}{
		"clean-up done":   {nil, audit.OutcomeSuccess},
		"clean-up failed": {errors.New("unexpected status 502"), audit.OutcomeFailure},
	} {
		t.Run(name, func(t *testing.T) {
			h := hsRetHarness(t, &fakeGateway{contact: ours(), archiveErr: tc.archive}, form, true)
			h.sweep()
			emitted(t, h).CheckRecorded(t, at.Cell(auditActionCRMCleanup, tc.outcome))
		})
		t.Run("subscriber's "+name, func(t *testing.T) {
			h, sg := subscriberHarness(t, accessrequestv1alpha1.DecisionRejected, accessrequestv1alpha1.CRMContactAbsent,
				func(g *subGateway) { g.status = "UNSUBSCRIBED" })
			sg.archiveErr = tc.archive
			h.watchWith("42", hubspot.RemovalArchive, tickRecord())
			h.now = h.now.Add(DefaultSubscriberLookEvery + time.Minute)
			h.pass(h.watcher())
			want := []string{at.Cell(auditActionCRMCleanup, tc.outcome)}
			if tc.archive == nil {
				want = append(want, succeeded(audit.ActionConsentWithdraw))
			}
			emitted(t, h).CheckRecorded(t, want...)
		})
	}
}

// A deletion of a request that is held back writes no record of a delete.
func TestAHeldBackRequestDeletionWritesNoRecord(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	rejected := func(age time.Duration) *accessrequestv1alpha1.AccessRequest {
		return decidedRequest("old", accessrequestv1alpha1.DecisionRejected, accessrequestv1alpha1.PhaseRejected, age, now)
	}
	unattributed := rejected(2 * retentionWindow)
	delete(unattributed.Annotations, accessrequestv1alpha1.AnnotationDecidedBy)
	pending := rejected(2 * retentionWindow)
	pending.Spec.Decision, pending.Status.Phase = accessrequestv1alpha1.DecisionPending, ""
	provisioningStill := decidedRequest("old", accessrequestv1alpha1.DecisionApproved, accessrequestv1alpha1.PhaseUserCreated, 2*retentionWindow, now)
	for name, tc := range map[string]struct {
		cr      *accessrequestv1alpha1.AccessRequest
		confirm bool
	}{
		"younger than the window":  {rejected(retentionWindow / 2), true},
		"the decision unconfirmed": {rejected(2 * retentionWindow), false},
		"the decider unknown":      {unattributed, true},
		"not decided":              {pending, true},
		"still being provisioned":  {provisioningStill, true},
	} {
		t.Run(name, func(t *testing.T) {
			h := newRetHarness(t, retentionWindow, tc.confirm, tc.cr)
			h.sweep()
			h.mustExist("old")
			// The decision's own record is written (and, where the trail does not take it, asked again): nothing says anything of a deletion.
			for _, ev := range h.sink.inOrder {
				if ev.Action != auditActionDecision {
					t.Fatalf("a record beside the decision's of a request whose deletion is held back: %s %q", ev.Action, ev.RecordPhase)
				}
			}
		})
	}
}

// An expiry whose own record the trail does not take goes no further: nothing says anything of a clean-up or of a deletion.
func TestAHeldBackExpiryWritesNoRecordOfADeletion(t *testing.T) {
	h := newExpiredRecHarness(t, nil)
	h.sink.confirm = false
	h.drive(3)
	h.mustExist("old")
	if len(h.sink.inOrder) == 0 {
		t.Fatal("the trail was not asked for the expiry's record")
	}
	for _, ev := range h.sink.inOrder {
		if ev.Action != auditActionExpire {
			t.Fatalf("a record beside the expiry's: %s %q", ev.Action, ev.RecordPhase)
		}
	}
}
