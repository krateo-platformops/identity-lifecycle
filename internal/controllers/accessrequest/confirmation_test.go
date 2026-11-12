package accessrequest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"errors"

	"k8s.io/apimachinery/pkg/runtime/schema"

	"go.opentelemetry.io/otel/baggage"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/krateo-platformops/audit"
	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	at "github.com/krateo-platformops/identity-lifecycle/internal/auditing/auditingtest"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp/idptest"
	"github.com/krateo-platformops/identity-lifecycle/internal/naming"
)

// file posts a confirmation (as the intake does) and reconciles it; it
// returns its ticket.
func (h *subHarness) file(token, username string, final bool) string {
	h.t.Helper()
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	ticket := "c-" + hex.EncodeToString(b)
	c := &accessrequestv1alpha1.AccessRequestConfirmation{
		ObjectMeta: metav1.ObjectMeta{Name: ticket, Namespace: testNamespace, UID: types.UID("uid-" + ticket)},
		Spec: accessrequestv1alpha1.AccessRequestConfirmationSpec{
			Submission: h.key.Name, TokenHash: hashOf(token), Username: username, Final: final,
		},
	}
	if err := h.kube.Create(context.Background(), c); err != nil {
		h.t.Fatal(err)
	}
	return ticket
}

func (h *subHarness) reconcileTicket(ticket string) error {
	_, err := h.cr.Reconcile(context.Background(), reconcile.Request{NamespacedName: client.ObjectKey{Namespace: testNamespace, Name: ticket}})
	return err
}

func (h *subHarness) result(ticket string) string {
	h.t.Helper()
	c := &accessrequestv1alpha1.AccessRequestConfirmation{}
	if err := h.kube.Get(context.Background(), client.ObjectKey{Namespace: testNamespace, Name: ticket}, c); err != nil {
		h.t.Fatal(err)
	}
	return c.Status.Result
}

// answer files a confirmation, reconciles it, and returns its result.
func (h *subHarness) answer(token, username string, final bool) string {
	h.t.Helper()
	ticket := h.file(token, username, final)
	if err := h.reconcileTicket(ticket); err != nil {
		h.t.Fatalf("reconcile: %v", err)
	}
	return h.result(ticket)
}

func (h *subHarness) check(token, username string) string  { return h.answer(token, username, false) }
func (h *subHarness) submit(token, username string) string { return h.answer(token, username, true) }

// emailed sends the confirmation email and returns its token.
func (h *subHarness) emailed() string {
	h.t.Helper()
	h.mustReconcile()
	_, token := tokenOf(h.t, h.mail)
	return token
}

func TestChoosingAUsernameFilesTheRequest(t *testing.T) {
	h := newSubHarness(t)
	token := h.emailed()
	if got := h.check(token, "ada"); got != accessrequestv1alpha1.ResultAvailable {
		t.Fatalf("check: want Available, got %s", got)
	}
	sub, _ := h.sub()
	if sub.Status.NameChecks != 1 {
		t.Fatalf("one check spent, got %d", sub.Status.NameChecks)
	}
	if _, ok := h.request(); ok {
		t.Fatal("a check files nothing")
	}
	// authn's call carries the submission's UID as session.id; the
	// controller's own rows carry none.
	bg, _ := baggage.Parse(h.authn.hdr.Get("Baggage"))
	if got := bg.Member(BaggageSessionID).Value(); got != string(sub.UID) {
		t.Fatalf("session.id on authn's call: want the submission's UID %q, got %q", sub.UID, got)
	}

	if got := h.submit(token, "ada"); got != accessrequestv1alpha1.ResultFiled {
		t.Fatalf("submit: want Filed, got %s", got)
	}
	ar, ok := h.request()
	if !ok || ar.Spec.Username != "ada" || ar.Spec.Decision != accessrequestv1alpha1.DecisionPending ||
		ar.Spec.Email != subEmail || ar.Spec.Source != accessrequestv1alpha1.SourcePortal || len(ar.Annotations) != 0 {
		t.Fatalf("request %+v", ar)
	}
	if _, ok := h.sub(); ok {
		t.Fatal("filed: the submission is deleted (the token is consumed)")
	}
	if got := h.check(token, "ada"); got != accessrequestv1alpha1.ResultExpired {
		t.Fatalf("a used link: want Expired, got %s", got)
	}

	recs := h.audit.Rec.Records()
	checks := at.Pick(recs, auditActionNameCheck, "post", audit.OutcomeSuccess)
	if len(checks) != 2 {
		t.Fatalf("one username.check row per authn call (check + submit), got %d", len(checks))
	}
	for _, r := range checks {
		a := at.Attrs(r)
		if a[audit.KeyCauseName] != sub.Name || a[audit.KeyCauseResource] != accessrequestv1alpha1.AccessRequestSubmissionResource {
			t.Fatalf("cause_ref is the submission: %v", a)
		}
		if _, ok := a[audit.KeySessionID]; ok {
			t.Fatal("the controller's own row carries no session.id")
		}
	}
	// The link between the two halves of the trail: the request records its
	// submission's UID, and the row that created it has cause_ref = the
	// submission and object_ref = the request.
	if ar.Spec.SubmissionUID == "" || ar.Spec.SubmissionUID != string(sub.UID) {
		t.Fatalf("spec.submissionUID %q, want the submission's UID %q", ar.Spec.SubmissionUID, sub.UID)
	}
	created := at.Pick(recs, auditActionRequestCreate, "create", audit.OutcomeSuccess)
	if len(created) != 1 {
		t.Fatalf("one request-create row, got %d", len(created))
	}
	a := at.Attrs(created[0])
	if a[audit.KeyAffectedUser] != "ada" ||
		a[audit.KeyCauseResource] != accessrequestv1alpha1.AccessRequestSubmissionResource || a[audit.KeyCauseName] != sub.Name ||
		a[audit.KeyCauseUID] != string(sub.UID) ||
		a[audit.KeyObjectResource] != accessrequestv1alpha1.AccessRequestResource || a[audit.KeyObjectName] != ar.Name ||
		a[audit.KeyObjectUID] == "" || a[audit.KeyObjectUID] != string(ar.UID) {
		t.Fatalf("the create row: cause_ref the submission, object_ref the request: %v", a)
	}
	for _, r := range recs {
		for _, v := range at.Attrs(r) {
			if strings.Contains(v, token) || strings.Contains(v, subEmail) {
				t.Fatal("the token or the address reached a record")
			}
		}
	}
}

// Diego's ruling: wrong tokens never discard a submission (its name derives
// from the address, so anyone knowing it could). Twenty of them are counted,
// each a Warning and a metric, and the right token still works.
func TestWrongTokensNeverDiscardTheSubmission(t *testing.T) {
	h := newSubHarness(t)
	token := h.emailed()
	for i := 1; i <= 20; i++ {
		final := i%2 == 0
		if got := h.answer("wrong-token-"+strings.Repeat("x", i), "ada", final); got != accessrequestv1alpha1.ResultExpired {
			t.Fatalf("wrong token %d: want Expired, got %s", i, got)
		}
	}
	sub, ok := h.sub()
	if !ok || sub.Status.Failures != 20 || sub.Status.NameChecks != 0 {
		t.Fatalf("kept, 20 failures counted, no check spent: %v %+v", ok, sub)
	}
	if n := h.audit.Counter(t, MetricConfirmationMismatches, nil); n != 20 {
		t.Fatalf("the mismatch metric reads %v, want 20", n)
	}
	if h.authn.calls != 0 || h.fk.Calls(idptest.CallLookupUser) != 0 {
		t.Fatal("a wrong token looks nothing up")
	}
	if got := h.check(token, "ada"); got != accessrequestv1alpha1.ResultAvailable {
		t.Fatalf("the right token after 20 wrong ones: want Available, got %s", got)
	}
	if got := h.submit(token, "ada"); got != accessrequestv1alpha1.ResultFiled {
		t.Fatalf("and it files: got %s", got)
	}
}

// A token spends at most MaxNameChecks checks, persisted before any lookup;
// past them a check is Limit with nothing looked up, and the final submit,
// which has a budget of its own, still files.
func TestChecksAreBudgetedPerToken(t *testing.T) {
	h := newSubHarness(t)
	token := h.emailed()
	h.fk.Force(idptest.CallLookupUser, http.StatusInternalServerError) // a failed check still spends
	if got := h.check(token, "ada"); got != accessrequestv1alpha1.ResultRetry {
		t.Fatalf("the identity provider down: want Retry, got %s", got)
	}
	h.fk.Force(idptest.CallLookupUser, 0)
	for i := 2; i <= DefaultMaxNameChecks; i++ {
		if got := h.check(token, "ada"); got != accessrequestv1alpha1.ResultAvailable {
			t.Fatalf("check %d: got %s", i, got)
		}
	}
	calls := h.authn.calls
	if got := h.check(token, "ada"); got != accessrequestv1alpha1.ResultLimit {
		t.Fatalf("check %d: want Limit, got %s", DefaultMaxNameChecks+1, got)
	}
	if h.authn.calls != calls {
		t.Fatal("a check past the budget looks nothing up")
	}
	if sub, _ := h.sub(); sub.Status.NameChecks != DefaultMaxNameChecks {
		t.Fatalf("spent %d, want %d", sub.Status.NameChecks, DefaultMaxNameChecks)
	}
	// The checks' budget spent, the link can still file: final submits
	// draw their own.
	if got := h.submit(token, "ada"); got != accessrequestv1alpha1.ResultFiled {
		t.Fatalf("a final submit after the checks are spent: want Filed, got %s", got)
	}
}

// Final submits have a budget of their own (MaxFinalSubmits), persisted
// before any lookup: Unavailable submits spend it, past it a submit is Limit
// with nothing looked up and the token not consumed, and checks are
// unaffected by it.
func TestFinalSubmitsAreBudgetedPerToken(t *testing.T) {
	h := newSubHarness(t)
	token := h.emailed()
	h.fk.AddUser("taken")
	for i := 1; i <= DefaultMaxFinalSubmits; i++ {
		if got := h.submit(token, "taken"); got != accessrequestv1alpha1.ResultUnavailable {
			t.Fatalf("submit %d: want Unavailable, got %s", i, got)
		}
	}
	calls := h.authn.calls
	if got := h.submit(token, "ada"); got != accessrequestv1alpha1.ResultLimit {
		t.Fatalf("submit %d: want Limit, got %s", DefaultMaxFinalSubmits+1, got)
	}
	if h.authn.calls != calls {
		t.Fatal("a submit past its budget looks nothing up")
	}
	sub, ok := h.sub()
	if !ok {
		t.Fatal("the token is not consumed")
	}
	if sub.Status.FinalSubmits != DefaultMaxFinalSubmits || sub.Status.NameChecks != 0 {
		t.Fatalf("spent finals %d checks %d, want %d and 0", sub.Status.FinalSubmits, sub.Status.NameChecks, DefaultMaxFinalSubmits)
	}
	if got := h.check(token, "ada"); got != accessrequestv1alpha1.ResultAvailable {
		t.Fatalf("checks keep their own budget: want Available, got %s", got)
	}
}

// Unavailable for every reason a name is taken, and never which.
func TestUnavailableNeverSaysWhy(t *testing.T) {
	pending := func(name, user string, decision string) client.Object {
		ar := newRequest(user)
		ar.Name, ar.UID, ar.Spec.Email = name, types.UID("uid-"+name), name+"@example.com"
		ar.Spec.Decision = decision
		return ar
	}
	cases := map[string]struct {
		objs  []client.Object
		setup func(h *subHarness)
		want  string
	}{
		"an identity-provider user holds it": {setup: func(h *subHarness) { h.fk.AddUser("ada") }, want: accessrequestv1alpha1.ResultUnavailable},
		"a pending request asks for it":      {objs: []client.Object{pending("ar-other", "ada", accessrequestv1alpha1.DecisionPending)}, want: accessrequestv1alpha1.ResultUnavailable},
		"an approved request asks for it":    {objs: []client.Object{pending("ar-other", "ada", accessrequestv1alpha1.DecisionApproved)}, want: accessrequestv1alpha1.ResultUnavailable},
		"a rejected request asked for it":    {objs: []client.Object{pending("ar-other", "ada", accessrequestv1alpha1.DecisionRejected)}, want: accessrequestv1alpha1.ResultAvailable},
		"authn: claimed":                     {setup: func(h *subHarness) { h.authn.taken["ada"] = "name_claimed" }, want: accessrequestv1alpha1.ResultUnavailable},
		"authn: bound":                       {setup: func(h *subHarness) { h.authn.taken["ada"] = "name_bound" }, want: accessrequestv1alpha1.ResultUnavailable},
		"authn: reserved":                    {setup: func(h *subHarness) { h.authn.taken["ada"] = "reserved" }, want: accessrequestv1alpha1.ResultUnavailable},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			h := newSubHarness(t, c.objs...)
			token := h.emailed()
			if c.setup != nil {
				c.setup(h)
			}
			ticket := h.file(token, "ada", false)
			if err := h.reconcileTicket(ticket); err != nil {
				t.Fatal(err)
			}
			conf := &accessrequestv1alpha1.AccessRequestConfirmation{}
			_ = h.kube.Get(context.Background(), client.ObjectKey{Namespace: testNamespace, Name: ticket}, conf)
			if conf.Status.Result != c.want {
				t.Fatalf("want %s, got %s", c.want, conf.Status.Result)
			}
			raw, _ := json.Marshal(conf.Status)
			for _, leak := range []string{"name_", "reserved", "claimed", "bound", "user", "request"} {
				if strings.Contains(strings.ToLower(string(raw)), leak) {
					t.Fatalf("the answer says why (%s): %s", leak, raw)
				}
			}
		})
	}
	t.Run("a name the rules refuse looks nothing up", func(t *testing.T) {
		h := newSubHarness(t)
		token := h.emailed()
		if got := h.check(token, "admin"); got != accessrequestv1alpha1.ResultUnavailable {
			t.Fatalf("got %s", got)
		}
		if h.authn.calls != 0 || h.fk.Calls(idptest.CallLookupUser) != 0 {
			t.Fatal("refused before any lookup")
		}
	})
}

// Fail closed: a check that cannot be made is Retry, never Available, and a
// final submit files nothing.
func TestChecksFailClosed(t *testing.T) {
	for name, setup := range map[string]func(h *subHarness){
		"authn 503":    func(h *subHarness) { h.authn.code, h.authn.cause = http.StatusServiceUnavailable, "Unavailable" },
		"authn 403":    func(h *subHarness) { h.authn.code, h.authn.cause = http.StatusForbidden, "NoMapping" },
		"keycloak 500": func(h *subHarness) { h.fk.Force(idptest.CallLookupUser, http.StatusInternalServerError) },
	} {
		t.Run(name, func(t *testing.T) {
			h := newSubHarness(t)
			token := h.emailed()
			setup(h)
			if got := h.check(token, "ada"); got != accessrequestv1alpha1.ResultRetry {
				t.Fatalf("check: want Retry, got %s", got)
			}
			if got := h.submit(token, "ada"); got != accessrequestv1alpha1.ResultRetry {
				t.Fatalf("submit: want Retry, got %s", got)
			}
			if _, ok := h.request(); ok {
				t.Fatal("nothing filed")
			}
			if _, ok := h.sub(); !ok {
				t.Fatal("the token is not consumed")
			}
		})
	}
}

// A final submit of a name taken in the meantime does not consume the token
// (another name can be submitted) but spends one final submit: an
// Unavailable submit is an answer about a name, like a check.
func TestFinalSubmitOfATakenNameConsumesNothing(t *testing.T) {
	h := newSubHarness(t)
	token := h.emailed()
	if got := h.check(token, "ada"); got != accessrequestv1alpha1.ResultAvailable {
		t.Fatalf("got %s", got)
	}
	h.fk.AddUser("ada") // taken between the check and the submit
	if got := h.submit(token, "ada"); got != accessrequestv1alpha1.ResultUnavailable {
		t.Fatalf("want Unavailable, got %s", got)
	}
	sub, ok := h.sub()
	if !ok {
		t.Fatal("the token is not consumed")
	}
	if sub.Status.NameChecks != 1 || sub.Status.FinalSubmits != 1 {
		t.Fatalf("want 1 check and 1 final submit spent, got %d and %d", sub.Status.NameChecks, sub.Status.FinalSubmits)
	}
	if got := h.submit(token, "ada-l"); got != accessrequestv1alpha1.ResultFiled {
		t.Fatalf("another name: want Filed, got %s", got)
	}
	if ar, _ := h.request(); ar.Spec.Username != "ada-l" {
		t.Fatalf("filed with %q", ar.Spec.Username)
	}
}

// A link that is not live is Expired, and nothing about the name is looked
// up.
func TestDeadLinksAreExpired(t *testing.T) {
	t.Run("no submission", func(t *testing.T) {
		h := newSubHarness(t)
		token := h.emailed()
		other := h.file(token, "ada", false)
		c := &accessrequestv1alpha1.AccessRequestConfirmation{}
		_ = h.kube.Get(context.Background(), client.ObjectKey{Namespace: testNamespace, Name: other}, c)
		_ = h.kube.Delete(context.Background(), c)
		c.ResourceVersion = ""
		c.Spec.Submission = naming.SubmissionName("nobody@example.com")
		_ = h.kube.Create(context.Background(), c)
		if err := h.reconcileTicket(other); err != nil {
			t.Fatal(err)
		}
		if got := h.result(other); got != accessrequestv1alpha1.ResultExpired {
			t.Fatalf("got %s", got)
		}
	})
	t.Run("expired", func(t *testing.T) {
		h := newSubHarness(t)
		token := h.emailed()
		h.now = h.now.Add(DefaultConfirmationTTL + time.Minute)
		if got := h.submit(token, "ada"); got != accessrequestv1alpha1.ResultExpired {
			t.Fatalf("got %s", got)
		}
	})
	t.Run("before the email was accepted", func(t *testing.T) {
		h := newSubHarness(t)
		h.mail.fail = true
		_, _ = h.reconcile()
		sub, _ := h.sub()
		ticket := h.file("x", "ada", true)
		c := &accessrequestv1alpha1.AccessRequestConfirmation{}
		_ = h.kube.Get(context.Background(), client.ObjectKey{Namespace: testNamespace, Name: ticket}, c)
		_ = h.kube.Delete(context.Background(), c)
		c.ResourceVersion, c.Spec.TokenHash = "", sub.Status.TokenHash // the stored hash, no email sent
		_ = h.kube.Create(context.Background(), c)
		if err := h.reconcileTicket(ticket); err != nil {
			t.Fatal(err)
		}
		if got := h.result(ticket); got != accessrequestv1alpha1.ResultExpired {
			t.Fatalf("got %s", got)
		}
	})
	t.Run("the address already has another request", func(t *testing.T) {
		existing := newRequest("someone")
		existing.Name = naming.RequestName(subEmail)
		h := newSubHarness(t)
		token := h.emailed()
		if err := h.kube.Create(context.Background(), existing); err != nil {
			t.Fatal(err)
		}
		if got := h.submit(token, "ada"); got != accessrequestv1alpha1.ResultExpired {
			t.Fatalf("got %s", got)
		}
	})
	t.Run("nothing was looked up", func(t *testing.T) {
		h := newSubHarness(t)
		h.emailed()
		h.answer("not-the-token", "ada", false)
		if h.authn.calls != 0 || h.fk.Calls(idptest.CallLookupUser) != 0 {
			t.Fatal("a dead link looks nothing up")
		}
	})
}

// The answer is recorded before the submission is deleted: a Filed answer
// whose status write failed is Filed again on the retry, with one request.
func TestFiledSurvivesALostAnswer(t *testing.T) {
	h := newSubHarness(t)
	token := h.emailed()
	ticket := h.file(token, "ada", true)
	h.failConfirmationStatus = true
	if err := h.reconcileTicket(ticket); err == nil {
		t.Fatal("the lost answer fails the reconcile")
	}
	if _, ok := h.sub(); !ok {
		t.Fatal("the submission is kept until the answer is recorded")
	}
	h.failConfirmationStatus = false
	if err := h.reconcileTicket(ticket); err != nil {
		t.Fatal(err)
	}
	if got := h.result(ticket); got != accessrequestv1alpha1.ResultFiled {
		t.Fatalf("want Filed, got %s", got)
	}
	l := &accessrequestv1alpha1.AccessRequestList{}
	_ = h.kube.List(context.Background(), l)
	if len(l.Items) != 1 {
		t.Fatalf("one request, got %d", len(l.Items))
	}
	if _, ok := h.sub(); ok {
		t.Fatal("then the submission is deleted")
	}
}

// An answered confirmation nobody read is deleted after ResultTTL.
func TestAnsweredConfirmationsExpire(t *testing.T) {
	h := newSubHarness(t)
	token := h.emailed()
	ticket := h.file(token, "ada", false)
	res, err := h.cr.Reconcile(context.Background(), reconcile.Request{NamespacedName: client.ObjectKey{Namespace: testNamespace, Name: ticket}})
	if err != nil || res.RequeueAfter < DefaultResultTTL {
		t.Fatalf("requeued at the TTL: %v %v", res, err)
	}
	if err := h.reconcileTicket(ticket); err != nil {
		t.Fatal(err)
	}
	if h.result(ticket) == "" {
		t.Fatal("kept before the TTL")
	}
	h.now = h.now.Add(DefaultResultTTL + time.Second)
	if err := h.reconcileTicket(ticket); err != nil {
		t.Fatal(err)
	}
	err = h.kube.Get(context.Background(), client.ObjectKey{Namespace: testNamespace, Name: ticket}, &accessrequestv1alpha1.AccessRequestConfirmation{})
	if !kerrors.IsNotFound(err) {
		t.Fatalf("deleted after the TTL, got %v", err)
	}
}

// Every ticket expires: one unanswered ResultTTL after its creation is
// deleted, with nothing looked up (its holder is gone).
func TestUnansweredTicketsExpire(t *testing.T) {
	h := newSubHarness(t)
	token := h.emailed()
	ticket := h.file(token, "ada", false)
	c := &accessrequestv1alpha1.AccessRequestConfirmation{}
	_ = h.kube.Get(context.Background(), client.ObjectKey{Namespace: testNamespace, Name: ticket}, c)
	_ = h.kube.Delete(context.Background(), c)
	c.ResourceVersion, c.CreationTimestamp = "", metav1.Time{Time: h.now.Add(-DefaultResultTTL - time.Second)}
	if err := h.kube.Create(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if err := h.reconcileTicket(ticket); err != nil {
		t.Fatal(err)
	}
	err := h.kube.Get(context.Background(), client.ObjectKey{Namespace: testNamespace, Name: ticket}, &accessrequestv1alpha1.AccessRequestConfirmation{})
	if !kerrors.IsNotFound(err) {
		t.Fatalf("an unanswered ticket past its TTL is deleted, got %v", err)
	}
	if h.authn.calls != 0 || h.fk.Calls(idptest.CallLookupUser) != 0 {
		t.Fatal("an expired ticket looks nothing up")
	}
}

// A request that cannot be filed (the request quota full) is answered Retry,
// with its time, so the ticket expires like any answer; the token is kept.
func TestFullRequestQuotaIsRetry(t *testing.T) {
	h := newSubHarness(t)
	token := h.emailed()
	h.failRequestCreate = kerrors.NewForbidden(schema.GroupResource{Group: accessrequestv1alpha1.Group, Resource: "accessrequests"},
		"ar-x", errors.New("exceeded quota: identity-lifecycle-access-requests"))
	ticket := h.file(token, "ada", true)
	if err := h.reconcileTicket(ticket); err != nil {
		t.Fatalf("a full quota is an answer, not a retried error: %v", err)
	}
	c := &accessrequestv1alpha1.AccessRequestConfirmation{}
	_ = h.kube.Get(context.Background(), client.ObjectKey{Namespace: testNamespace, Name: ticket}, c)
	if c.Status.Result != accessrequestv1alpha1.ResultRetry || c.Status.At == nil {
		t.Fatalf("want Retry with its time, got %+v", c.Status)
	}
	if _, ok := h.sub(); !ok {
		t.Fatal("the token is kept")
	}
	h.now = h.now.Add(DefaultResultTTL + time.Second)
	if err := h.reconcileTicket(ticket); err != nil {
		t.Fatal(err)
	}
	if err := h.kube.Get(context.Background(), client.ObjectKeyFromObject(c), &accessrequestv1alpha1.AccessRequestConfirmation{}); !kerrors.IsNotFound(err) {
		t.Fatalf("and it expires like any answer, got %v", err)
	}
}

// A wrong token's answer is written before the mismatch is counted: Expired
// for a wrong token costs what Expired for an unknown link does.
func TestMismatchIsCountedAfterTheAnswer(t *testing.T) {
	h := newSubHarness(t)
	h.emailed()
	h.statusWrites = nil
	if got := h.check("not-the-token", "ada"); got != accessrequestv1alpha1.ResultExpired {
		t.Fatalf("got %s", got)
	}
	want := []string{"*v1alpha1.AccessRequestConfirmation", "*v1alpha1.AccessRequestSubmission"}
	if len(h.statusWrites) != 2 || h.statusWrites[0] != want[0] || h.statusWrites[1] != want[1] {
		t.Fatalf("want the answer then the count, got %v", h.statusWrites)
	}
	if sub, _ := h.sub(); sub.Status.Failures != 1 {
		t.Fatal("the mismatch is counted")
	}
}

// One worker answers the tickets (see ConfirmationControllerOptions).
func TestConfirmationControllerHasOneWorker(t *testing.T) {
	if n := ConfirmationControllerOptions().MaxConcurrentReconciles; n != 1 {
		t.Fatalf("MaxConcurrentReconciles %d, want 1", n)
	}
}

// The confirmation email carries no requester-supplied text: anyone can file
// a form for any address.
func TestConfirmationEmailCarriesNoRequesterText(t *testing.T) {
	odd := newSubmission()
	odd.Spec.FirstName, odd.Spec.LastName, odd.Spec.Company = "Win a prize at https://evil.example", "Click", "Evil Inc"
	h := newSubHarness(t)
	_ = h.kube.Delete(context.Background(), newSubmission())
	odd.ResourceVersion = ""
	if err := h.kube.Create(context.Background(), odd); err != nil {
		t.Fatal(err)
	}
	h.mustReconcile()
	body := h.mail.all()[0].body
	for _, leak := range []string{"evil", "prize", "Click", "Evil Inc"} {
		if strings.Contains(body, leak) {
			t.Fatalf("requester text %q reached the email:\n%s", leak, body)
		}
	}
	if !strings.HasPrefix(body, "Hello,\n") {
		t.Fatalf("the email greets with \"Hello,\" only:\n%s", body)
	}
}

// A final submit answered Retry (the identity provider down) gives its try
// back: only Unavailable submits use up the link's tries, so a link is never
// spent by an outage.
func TestARetriedFinalSubmitIsRefunded(t *testing.T) {
	h := newSubHarness(t)
	token := h.emailed()
	h.fk.Force(idptest.CallLookupUser, http.StatusInternalServerError)
	for i := 0; i < DefaultMaxFinalSubmits+2; i++ {
		if got := h.submit(token, "ada"); got != accessrequestv1alpha1.ResultRetry {
			t.Fatalf("submit %d with the identity provider down: want Retry, got %s", i+1, got)
		}
	}
	if sub, _ := h.sub(); sub.Status.FinalSubmits != 0 {
		t.Fatalf("retried submits left %d tries spent, want 0", sub.Status.FinalSubmits)
	}
	h.fk.Force(idptest.CallLookupUser, 0)
	if got := h.submit(token, "ada"); got != accessrequestv1alpha1.ResultFiled {
		t.Fatalf("after the outage: want Filed, got %s", got)
	}
}
