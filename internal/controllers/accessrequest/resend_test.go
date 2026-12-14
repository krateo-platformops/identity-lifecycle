package accessrequest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/krateo-platformops/audit"
	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	at "github.com/krateo-platformops/identity-lifecycle/internal/auditing/auditingtest"
	"github.com/krateo-platformops/identity-lifecycle/internal/naming"
)

// fileResend files a resend ticket for name, as the intake does, and returns it.
func (h *subHarness) fileResend(submission string) string {
	h.t.Helper()
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	ticket := "c-" + hex.EncodeToString(b)
	c := &accessrequestv1alpha1.AccessRequestConfirmation{
		ObjectMeta: metav1.ObjectMeta{Name: ticket, Namespace: testNamespace, UID: types.UID("uid-" + ticket),
			CreationTimestamp: metav1.Time{Time: h.now}},
		Spec: accessrequestv1alpha1.AccessRequestConfirmationSpec{Submission: submission, Resend: true},
	}
	if err := h.kube.Create(context.Background(), c); err != nil {
		h.t.Fatal(err)
	}
	return ticket
}

func (h *subHarness) ticketGone(ticket string) bool {
	err := h.kube.Get(context.Background(), client.ObjectKey{Namespace: testNamespace, Name: ticket}, &accessrequestv1alpha1.AccessRequestConfirmation{})
	return kerrors.IsNotFound(err)
}

// resend files a resend for the harness's submission and reconciles it.
func (h *subHarness) resend() {
	h.t.Helper()
	h.resendFor(h.key.Name)
}

func (h *subHarness) resendFor(submission string) {
	h.t.Helper()
	ticket := h.fileResend(submission)
	if _, err := h.rr.Reconcile(context.Background(), reconcile.Request{NamespacedName: client.ObjectKey{Namespace: testNamespace, Name: ticket}}); err != nil {
		h.t.Fatalf("resend reconcile: %v", err)
	}
	if !h.ticketGone(ticket) {
		h.t.Fatal("a resend ticket is deleted once acted on: nobody reads its answer")
	}
}

func (h *subHarness) liveHash() string {
	s, ok := h.sub()
	if !ok {
		h.t.Fatal("no submission")
	}
	return s.Status.TokenHash
}

// A pending request's resend emails a NEW link to the address and REPLACES
// the token: the old link is Expired from then on, the new one works, and
// the check budgets are not reset.
func TestResendReplacesTheToken(t *testing.T) {
	h := newSubHarness(t)
	old := h.emailed()
	if got := h.check(old, "ada"); got != accessrequestv1alpha1.ResultAvailable {
		t.Fatalf("check: %s", got)
	}
	h.now = h.now.Add(2 * time.Hour)
	before, _ := h.sub()

	h.resend()

	mails := h.mail.all()
	if len(mails) != 2 || mails[1].to != subEmail {
		t.Fatalf("want a second email to the address, got %d", len(mails))
	}
	_, fresh := tokenOf(t, h.mail)
	if fresh == old {
		t.Fatal("the resent link carries a new token")
	}
	sub, _ := h.sub()
	if sub.Status.TokenHash != hashOf(fresh) || sub.Status.TokenHash == before.Status.TokenHash {
		t.Fatal("the stored hash is the new token's, replacing the old one (one live token)")
	}
	if sub.Status.Resends != 1 || sub.Status.LastResendAt == nil || !sub.Status.LastResendAt.Time.Truncate(time.Second).Equal(h.now.Truncate(time.Second)) {
		t.Fatalf("resend spent and stamped: %+v", sub.Status)
	}
	if !sub.Status.ExpiresAt.Time.Truncate(time.Second).Equal(h.now.Add(DefaultConfirmationTTL).Truncate(time.Second)) {
		t.Fatalf("expiry restarts from the resend (the email says the link lasts the TTL): %v", sub.Status.ExpiresAt)
	}
	if sub.Status.NameChecks != 1 || sub.Status.FinalSubmits != 0 {
		t.Fatalf("a resend buys a link, not more tries at names: %+v", sub.Status)
	}
	if h.check(old, "ada") != accessrequestv1alpha1.ResultExpired || h.submit(old, "ada") != accessrequestv1alpha1.ResultExpired {
		t.Fatal("the old token is rejected after a resend")
	}
	if s, _ := h.sub(); s.Status.Failures != 2 {
		t.Fatalf("the old token's uses are counted as mismatches, got %d", s.Status.Failures)
	}
	if got := h.submit(fresh, "ada"); got != accessrequestv1alpha1.ResultFiled {
		t.Fatalf("the new token files the request: %s", got)
	}
	// The trail: one email.confirmation.resend row, no address or token in it.
	rows := at.Pick(h.audit.Rec.Records(), auditActionResendEmail, "create", audit.OutcomeSuccess)
	if len(rows) != 1 {
		t.Fatalf("one resend row, got %d", len(rows))
	}
	for _, r := range h.audit.Rec.Records() {
		for _, v := range at.Attrs(r) {
			if strings.Contains(v, fresh) || strings.Contains(v, subEmail) {
				t.Fatal("the token or the address reached a record")
			}
		}
	}
}

// However often it is asked, a submission has exactly one live token: the
// stored hash is always the last emailed token's, and only that one verifies.
func TestResendNeverLeavesTwoLiveTokens(t *testing.T) {
	h := newSubHarness(t)
	tokens := []string{h.emailed()}
	for i := 0; i < DefaultMaxResends; i++ {
		h.now = h.now.Add(DefaultResendInterval)
		h.resend()
		_, tok := tokenOf(t, h.mail)
		tokens = append(tokens, tok)
		if h.liveHash() != hashOf(tok) {
			t.Fatalf("resend %d: the stored hash is not the last token's", i+1)
		}
	}
	live := 0
	for _, tok := range tokens {
		if h.check(tok, "ada") == accessrequestv1alpha1.ResultAvailable {
			live++
		}
	}
	if live != 1 {
		t.Fatalf("want exactly one live token, got %d of %d", live, len(tokens))
	}
}

// Past MaxResends, and sooner than ResendInterval, a resend is dropped: no
// email, no write, no error (the requester is told nothing either way).
func TestResendIsRateLimitedPerRequest(t *testing.T) {
	h := newSubHarness(t)
	h.emailed()
	h.now = h.now.Add(time.Minute)
	h.resend()
	if n := len(h.mail.all()); n != 2 {
		t.Fatalf("first resend sent, got %d mails", n)
	}
	hash := h.liveHash()

	h.now = h.now.Add(DefaultResendInterval - time.Second)
	h.resend()
	if len(h.mail.all()) != 2 || h.liveHash() != hash {
		t.Fatal("a resend inside the interval is dropped")
	}
	if s, _ := h.sub(); s.Status.Resends != 1 {
		t.Fatalf("a dropped resend spends nothing, got %d", s.Status.Resends)
	}

	for i := 2; i <= DefaultMaxResends; i++ {
		h.now = h.now.Add(DefaultResendInterval)
		h.resend()
	}
	if n := len(h.mail.all()); n != 1+DefaultMaxResends {
		t.Fatalf("want %d mails, got %d", 1+DefaultMaxResends, n)
	}
	hash = h.liveHash()
	h.now = h.now.Add(DefaultResendInterval)
	h.resend()
	if n := len(h.mail.all()); n != 1+DefaultMaxResends || h.liveHash() != hash {
		t.Fatal("past MaxResends a resend is dropped, however late")
	}
}

// An address with no submission: nothing is emailed, nothing created, the
// ticket is deleted and the reconcile is clean, like any other.
func TestResendUnknownAddress(t *testing.T) {
	h := newSubHarness(t)
	h.emailed()
	h.resendFor(naming.SubmissionName("nobody@example.com"))
	if n := len(h.mail.all()); n != 1 {
		t.Fatalf("nothing is sent for an unknown address, got %d mails", n)
	}
	if s, _ := h.sub(); s.Status.Resends != 0 {
		t.Fatal("another address's request is untouched")
	}
}

// Only a request awaiting confirmation resends: not one whose address already
// has a request (the link was used), not an expired one, not one whose first
// email is not out yet.
func TestResendOnlyForPendingRequests(t *testing.T) {
	t.Run("already confirmed", func(t *testing.T) {
		h := newSubHarness(t)
		tok := h.emailed()
		if h.submit(tok, "ada") != accessrequestv1alpha1.ResultFiled {
			t.Fatal("filing")
		}
		h.refile() // a leftover submission for the same address
		h.resend()
		if n := len(h.mail.all()); n != 1 {
			t.Fatalf("no resend once the address has a request, got %d mails", n)
		}
	})
	t.Run("expired", func(t *testing.T) {
		h := newSubHarness(t)
		h.emailed()
		h.now = h.now.Add(DefaultConfirmationTTL + time.Second)
		h.resend()
		if n := len(h.mail.all()); n != 1 {
			t.Fatalf("no resend past the expiry, got %d mails", n)
		}
	})
	t.Run("first email not sent", func(t *testing.T) {
		h := newSubHarness(t)
		h.resend()
		if n := len(h.mail.all()); n != 0 {
			t.Fatalf("the first email is the submission reconciler's, got %d mails", n)
		}
		if s, _ := h.sub(); s.Status.Resends != 0 || s.Status.TokenHash != "" {
			t.Fatalf("nothing written: %+v", s.Status)
		}
	})
}

// A resend whose email fails is not retried (a retry would mint another
// token and spend another resend): the budget stays spent, the condition says
// so, and the ticket is deleted.
func TestResendMailFailureIsNotRetried(t *testing.T) {
	h := newSubHarness(t)
	h.emailed()
	h.now = h.now.Add(time.Minute)
	h.mail.fail = true
	h.resend()
	s, _ := h.sub()
	if s.Status.Resends != 1 {
		t.Fatalf("the resend stays spent, got %d", s.Status.Resends)
	}
	if c := s.GetCondition(TypeConfirmationEmail); c.Reason != "Failed" {
		t.Fatalf("the condition records the failure: %+v", c)
	}
	h.mail.fail = false
	h.now = h.now.Add(DefaultResendInterval)
	h.resend()
	if n := len(h.mail.all()); n != 2 {
		t.Fatalf("a later resend works, got %d mails", n)
	}
}

// A stale ticket (older than ResultTTL: a backlog, a restart) is dropped
// unacted on.
func TestResendStaleTicketIsDropped(t *testing.T) {
	h := newSubHarness(t)
	h.emailed()
	ticket := h.fileResend(h.key.Name)
	h.now = h.now.Add(DefaultResultTTL + time.Second)
	if _, err := h.rr.Reconcile(context.Background(), reconcile.Request{NamespacedName: client.ObjectKey{Namespace: testNamespace, Name: ticket}}); err != nil {
		t.Fatal(err)
	}
	if !h.ticketGone(ticket) || len(h.mail.all()) != 1 {
		t.Fatal("a stale ticket is deleted and sends nothing")
	}
}

// The check controller leaves resend tickets to the resend controller:
// answering one would write a result nobody reads.
func TestConfirmationReconcilerIgnoresResendTickets(t *testing.T) {
	h := newSubHarness(t)
	h.emailed()
	ticket := h.fileResend(h.key.Name)
	if err := h.reconcileTicket(ticket); err != nil {
		t.Fatal(err)
	}
	if h.result(ticket) != "" || h.ticketGone(ticket) {
		t.Fatal("the confirmation reconciler must not answer or delete a resend ticket")
	}
	if !isResend(&accessrequestv1alpha1.AccessRequestConfirmation{Spec: accessrequestv1alpha1.AccessRequestConfirmationSpec{Resend: true}}) ||
		isResend(&accessrequestv1alpha1.AccessRequestConfirmation{}) {
		t.Fatal("the predicates split the two kinds of ticket")
	}
}

// blindCache is a client whose reads see nothing: an informer cache that has
// not caught up. Writes go through.
type blindCache struct{ client.Client }

func (blindCache) Get(context.Context, client.ObjectKey, client.Object, ...client.GetOption) error {
	return kerrors.NewNotFound(schema.GroupResource{Group: "identity.krateo.io", Resource: "x"}, "x")
}
func (blindCache) List(context.Context, client.ObjectList, ...client.ListOption) error { return nil }

// Every decision is on the uncached reader: with a client whose cache sees
// nothing, a pending request still resends, and a request filed meanwhile
// (invisible to that cache) still blocks it.
func TestResendDecidesOnUncachedReads(t *testing.T) {
	h := newSubHarness(t)
	h.emailed()
	blind := *h.r
	blind.kube = blindCache{h.kube}
	rr := NewResendReconciler(&blind)
	run := func() {
		ticket := h.fileResend(h.key.Name)
		if _, err := rr.Reconcile(context.Background(), reconcile.Request{NamespacedName: client.ObjectKey{Namespace: testNamespace, Name: ticket}}); err != nil {
			t.Fatal(err)
		}
	}
	h.now = h.now.Add(time.Minute)
	run()
	if len(h.mail.all()) != 2 {
		t.Fatal("the resend decides on the reader, not on a cache that sees nothing")
	}
	_, fresh := tokenOf(t, h.mail)
	if h.submit(fresh, "ada") != accessrequestv1alpha1.ResultFiled {
		t.Fatal("filing")
	}
	h.refile()
	h.now = h.now.Add(DefaultResendInterval)
	run()
	if len(h.mail.all()) != 2 {
		t.Fatal("a request filed meanwhile blocks the resend although the cache has not seen it")
	}
}
