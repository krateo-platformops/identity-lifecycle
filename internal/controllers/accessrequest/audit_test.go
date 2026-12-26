package accessrequest

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/krateo-platformops/audit"
	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	at "github.com/krateo-platformops/identity-lifecycle/internal/auditing/auditingtest"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm/hubspot"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp/idptest"
	"github.com/krateo-platformops/identity-lifecycle/internal/provisioning"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// The write sites of the AccessRequest controller, through the real
// Reconciler, the real OTel Logs SDK and the real Keycloak and HubSpot
// clients, against audit schema v1 (writer class controller). The username is
// the Affected sentinel; the email and names carry the Identity sentinel, the
// HubSpot token is the Token sentinel, and every error the gateways return
// carries both: none may reach a record.

var allBodies = map[string]bool{
	bodyUserCreated: true, bodyUserCreateFailed: true,
	bodyEmailQueued: true, bodyEmailFailed: true, bodyCopied: true, bodyCopyFailed: true,
	bodyOutcomeUpdated: true, bodyOutcomeFailed: true,
	"username check answered": true, "username check failed": true,
	provisioning.BodyMembershipObjectCreated: true, provisioning.BodyMembershipObjectCreateFailed: true,
}

type sentinelIdP struct{ idp.UserGateway }

func wrapErr(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%w: refused for %s bearing %s", err, at.Identity, at.Token)
}

func (g sentinelIdP) CreateUser(ctx context.Context, u idp.NewUser) (string, idp.Write, error) {
	id, w, err := g.UserGateway.CreateUser(ctx, u)
	return id, w, wrapErr(err)
}

func (g sentinelIdP) ExecuteActionsEmail(ctx context.Context, id string, e idp.ActionsEmail) (idp.Write, error) {
	w, err := g.UserGateway.ExecuteActionsEmail(ctx, id, e)
	return w, wrapErr(err)
}

type sentinelCRM struct{ crm.Provider }

func (g sentinelCRM) CopyRequest(ctx context.Context, r crm.Request) (crm.Write, error) {
	w, err := g.Provider.CopyRequest(ctx, r)
	return w, wrapErr(err)
}

func (g sentinelCRM) RecordOutcome(ctx context.Context, r crm.Request, o crm.Outcome) (crm.Write, error) {
	w, err := g.Provider.RecordOutcome(ctx, r, o)
	return w, wrapErr(err)
}

func newAuditHarness(t *testing.T) *harness {
	t.Helper()
	cr := newRequest(at.Affected)
	cr.Spec.Email = at.Identity + "@example.com"
	cr.Spec.FirstName = at.Identity
	cr.Generation = 3
	// The namespace of the request is there, so that the records of the writes on the API server know whether it is a preview sandbox.
	h := newHarness(t, cr, []client.Object{&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: testNamespace}}})
	inner := h.c.newGateway
	h.c.newGateway = func(o idp.KeycloakOpts) idp.UserGateway { return sentinelIdP{inner(o)} }
	h.c.crm = sentinelCRM{h.c.crm}
	return h
}

func (h *harness) records() []sdklog.Record { return h.audit.Rec.Records() }

func assertTarget(t *testing.T, r sdklog.Record, address, method, status string) {
	t.Helper()
	u, _ := url.Parse(address)
	a := at.Attrs(r)
	if a[audit.KeyServerAddress] != u.Host || a[audit.KeyHTTPMethod] != method || a[audit.KeyHTTPStatusCode] != status {
		t.Errorf("server.address is the endpoint %v, method %q, status %q; want %s %q",
			a[audit.KeyServerAddress] == u.Host, a[audit.KeyHTTPMethod], a[audit.KeyHTTPStatusCode], method, status)
	}
	if a[audit.KeyCauseResource] != accessrequestv1alpha1.AccessRequestResource || a[audit.KeyCauseUID] != testUID ||
		a[audit.KeyCauseNamespace] != testNamespace || a[audit.KeyCauseName] != testName {
		t.Errorf("cause_ref %q uid %q namespace %q", a[audit.KeyCauseResource], a[audit.KeyCauseUID], a[audit.KeyCauseNamespace])
	}
	if a[audit.KeyCauseGeneration] == "" {
		t.Error("cause_ref has no generation")
	}
	for _, k := range []string{audit.KeyObjectResource, audit.KeyObjectName, audit.KeyNamespace, audit.KeyPreview} {
		if _, ok := a[k]; ok {
			t.Errorf("an external write carries %s", k)
		}
	}
}

func TestAuditEveryWriteOfAnApproval(t *testing.T) {
	h := newAuditHarness(t)
	h.reconcile()
	h.decide(accessrequestv1alpha1.DecisionApproved, true)
	h.reconcile()
	h.settle()
	recs := h.records()
	h.audit.AssertRecords(t, recs, 6, allBodies)

	for _, c := range []struct{ action, verb, address, method, status string }{
		{auditActionNameCheck, "post", h.authn.srv.URL, "POST", "200"},
		{auditActionCRMCopy, "post", h.hs.srv.URL, "POST", "200"},
		{auditActionCreateUser, "post", h.fk.URL(), "POST", "201"},
		{auditActionActionsEmail, "put", h.fk.URL(), "PUT", "204"},
		{auditActionCRMOutcome, "patch", h.hs.srv.URL, "PATCH", "200"},
	} {
		got := at.Pick(recs, c.action, c.verb, audit.OutcomeSuccess)
		if len(got) != 1 {
			t.Fatalf("%s: got %d success record(s), want 1", c.action, len(got))
		}
		assertTarget(t, got[0], c.address, c.method, c.status)
		wantProv := ""
		if c.action == auditActionCRMCopy || c.action == auditActionCRMOutcome {
			wantProv = "hubspot"
		}
		if got := at.Attrs(got[0])[audit.KeyCRMProvider]; got != wantProv {
			t.Errorf("%s: krateo.audit.crm.provider = %q, want %q (only the CRM actions carry it)", c.action, got, wantProv)
		}
		if a := at.Attrs(got[0]); a[audit.KeyCauseGeneration] != "3" {
			t.Errorf("%s: cause_ref generation %q, want the reconciled generation 3", c.action, a[audit.KeyCauseGeneration])
		}
	}

	// The GroupMembership the request made: the object in object_ref as the API server answered it, the request in cause_ref, so that the
	// trail joins by uid from the request to the membership and on to the GroupMembership controller's own records.
	gm := &groupmembershipv1alpha1.GroupMembership{}
	if err := h.kube.Get(context.Background(), client.ObjectKey{Namespace: testNamespace, Name: joinName(h.get())}, gm); err != nil {
		t.Fatal(err)
	}
	joins := at.Pick(recs, provisioning.ActionMembershipRequest, "create", audit.OutcomeSuccess)
	if len(joins) != 1 {
		t.Fatalf("%d membership.request record(s) of the request's create, want 1", len(joins))
	}
	ja := at.Attrs(joins[0])
	for k, want := range map[string]string{
		audit.KeyHTTPMethod: "POST", audit.KeyObjectResource: groupmembershipv1alpha1.GroupMembershipResource, audit.KeyObjectKind: "GroupMembership",
		audit.KeyObjectName: gm.Name, audit.KeyObjectUID: string(gm.UID), audit.KeyNamespace: testNamespace,
		audit.KeyCauseResource: accessrequestv1alpha1.AccessRequestResource, audit.KeyCauseUID: testUID, audit.KeyCauseGeneration: "3",
	} {
		if ja[k] != want {
			t.Errorf("membership.request %s = %q, want %q", k, ja[k], want)
		}
	}

	// The token and the personal data reach no status either.
	b, _ := json.Marshal(h.get().Status)
	if strings.Contains(string(b), at.Token) || strings.Contains(string(b), at.Identity) {
		t.Fatal("a sentinel reached the status")
	}
}

func TestAuditFailuresAreRecorded(t *testing.T) {
	t.Run("email answered 500", func(t *testing.T) {
		h := newAuditHarness(t)
		h.c.crm = nil
		h.reconcile()
		h.decide(accessrequestv1alpha1.DecisionApproved, true)
		h.fk.Force(idptest.CallActions, http.StatusInternalServerError)
		if _, err := h.reconcileErr(); err == nil {
			t.Fatal("want the failure")
		}
		recs := at.Pick(h.records(), auditActionActionsEmail, "put", audit.OutcomeFailure)
		h.audit.AssertRecords(t, recs, 1, allBodies)
		assertTarget(t, recs[0], h.fk.URL(), "PUT", "500")
		h.audit.CheckRecorded(t, at.Cell(auditActionActionsEmail, audit.OutcomeFailure))
	})
	t.Run("create answered 409", func(t *testing.T) {
		h := newAuditHarness(t)
		h.c.crm = nil
		h.reconcile()
		h.decide(accessrequestv1alpha1.DecisionApproved, true)
		h.fk.Force(idptest.CallCreateUser, http.StatusConflict)
		h.reconcile()
		recs := at.Pick(h.records(), auditActionCreateUser, "post", audit.OutcomeFailure)
		h.audit.AssertRecords(t, recs, 1, allBodies)
		assertTarget(t, recs[0], h.fk.URL(), "POST", "409")
		h.audit.CheckRecorded(t, at.Cell(auditActionCreateUser, audit.OutcomeFailure))
	})
	t.Run("hubspot answered 503", func(t *testing.T) {
		h := newAuditHarness(t)
		h.hs.Force(hsForm, http.StatusServiceUnavailable)
		h.reconcile()
		recs := at.Pick(h.records(), auditActionCRMCopy, "post", audit.OutcomeFailure)
		h.audit.AssertRecords(t, recs, 1, allBodies)
		assertTarget(t, recs[0], h.hs.srv.URL, "POST", "503")
		h.audit.CheckRecorded(t, at.Cell(auditActionCRMCopy, audit.OutcomeFailure))
	})
	t.Run("hubspot token missing, before the wire", func(t *testing.T) {
		h := newAuditHarness(t)
		h.c.crm = sentinelCRM{hubspot.NewProvider(hubspot.Config{PortalID: "146", FormGUID: "form-guid", FormsBaseURL: h.hs.srv.URL, APIBaseURL: h.hs.srv.URL, ProcessingConsentText: "x"}, h.hsTokenFile)}
		h.reconcile() // the look-up and the copy need the token too: it is there for them
		if err := os.Remove(h.hsTokenFile); err != nil {
			t.Fatal(err)
		}
		h.decide(accessrequestv1alpha1.DecisionRejected, true)
		h.settle()
		recs := at.Pick(h.records(), auditActionCRMOutcome, "patch", audit.OutcomeFailure)
		h.audit.AssertRecords(t, recs, 1, allBodies)
		a := at.Attrs(recs[0])
		if _, ok := a[audit.KeyHTTPMethod]; ok {
			t.Error("a write that never left carries a method")
		}
		h.audit.CheckRecorded(t, at.Cell(auditActionCRMOutcome, audit.OutcomeFailure))
	})
}

// TestAuditRecordsPassAuditschema sends an approval's records through the
// OTLP/HTTP exporter to a stand-in collector and checks them with the
// schema's own CLI.
func TestAuditRecordsPassAuditschema(t *testing.T) {
	col, logger := at.NewCollector(t)
	ah := at.New(t, logger)
	h := newAuditHarness(t)
	h.c.audit, h.c.excluded, h.c.tracer = ah.Emitter, ah.Excluded, ah.Tracer
	h.reconcile()
	h.decide(accessrequestv1alpha1.DecisionApproved, true)
	h.reconcile()
	h.settle()
	if col.Count() != 6 {
		t.Fatalf("collector got %d records, want 6", col.Count())
	}
	ah.AssertAllAllowed(t)
	col.CheckAuditschema(t, 6)
}

// A copy held because its consent text cannot be resolved was never sent: it leaves no audit record of a write (the
// condition says why), while a copy that goes out and fails still does (the 503 case above).
func TestHeldCopyLeavesNoWriteRecord(t *testing.T) {
	cat := consentCatalog()
	cr := newRequest(at.Affected)
	cr.Spec.Consent = consentRecord(cat, false)
	cat.Processing.Versions[0].Texts[0].Text = "EXAMPLE processing text, edited later"
	h := newHarness(t, cr, nil, withCatalog(cat))
	h.reconcile()
	if c := h.get().GetCondition(accessrequestv1alpha1.TypeCRMSynced); h.hs.Calls(hsForm) != 0 || !strings.Contains(c.Message, "fingerprint") {
		t.Fatalf("calls %d cond %+v", h.hs.Calls(hsForm), c)
	}
	for _, o := range []string{audit.OutcomeFailure, audit.OutcomeSuccess} {
		if recs := at.Pick(h.records(), auditActionCRMCopy, "post", o); len(recs) != 0 {
			t.Fatalf("%d %s record(s) for a copy that was never sent", len(recs), o)
		}
	}
}
