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

func (h *subHarness) nextHash() string {
	h.t.Helper()
	s, ok := h.sub()
	if !ok {
		h.t.Fatal("no submission")
	}
	return s.Status.NextTokenHash
}

// A pending request's resend emails a NEW link to the address and writes it
// to the NEXT slot only: the current hash and its expiry are untouched, and
// the check budgets are not reset.
func TestResendWritesTheNextSlotOnly(t *testing.T) {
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
	st := sub.Status
	if st.TokenHash != before.Status.TokenHash || !st.ExpiresAt.Equal(before.Status.ExpiresAt) {
		t.Fatal("the current link and its expiry are untouched by a resend (no extension)")
	}
	if st.NextTokenHash != hashOf(fresh) || st.NextExpiresAt == nil ||
		!st.NextExpiresAt.Time.Truncate(time.Second).Equal(h.now.Add(DefaultConfirmationTTL).Truncate(time.Second)) {
		t.Fatalf("the next slot holds the new token's hash, valid for the ttl from the resend: %+v", st)
	}
	if st.Resends != 1 || st.LastResendAt == nil {
		t.Fatalf("resend spent and stamped: %+v", st)
	}
	if st.NameChecks != 1 || st.FinalSubmits != 0 {
		t.Fatalf("a resend buys a link, not more tries at names: %+v", st)
	}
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

// Anyone knowing the address can ask for a resend: the requester's own link
// keeps working through every one of them, and files the request.
func TestAttackersResendsLeaveTheOriginalLinkWorking(t *testing.T) {
	h := newSubHarness(t)
	orig := h.emailed()
	for i := 0; i < DefaultMaxResends+2; i++ {
		h.now = h.now.Add(DefaultResendInterval)
		h.resend()
	}
	if s, _ := h.sub(); s.Status.Resends != DefaultMaxResends {
		t.Fatalf("budget spent: %d", s.Status.Resends)
	}
	if got := h.check(orig, "ada"); got != accessrequestv1alpha1.ResultAvailable {
		t.Fatalf("the original link after the resends: %s", got)
	}
	if got := h.submit(orig, "ada"); got != accessrequestv1alpha1.ResultFiled {
		t.Fatalf("and it files: %s", got)
	}
}

// A resend whose mail fails leaves the requester's link working. The budget
// stays spent, the failed next token simply never arrived, nothing is retried.
func TestResendMailFailureLeavesTheOriginalLinkWorking(t *testing.T) {
	h := newSubHarness(t)
	orig := h.emailed()
	h.now = h.now.Add(time.Minute)
	h.mail.fail = true
	h.resend()
	s, _ := h.sub()
	if s.Status.Resends != 1 {
		t.Fatalf("the resend stays spent, got %d", s.Status.Resends)
	}
	if c := s.GetCondition(TypeConfirmationEmail); c.Reason != "Failed" || !strings.Contains(c.Message, "earlier link still works") {
		t.Fatalf("the condition records the failure for a resend: %+v", c)
	}
	if n := len(h.mail.all()); n != 1 {
		t.Fatalf("nothing was sent, got %d", n)
	}
	if got := h.check(orig, "ada"); got != accessrequestv1alpha1.ResultAvailable {
		t.Fatalf("the original link after a failed resend: %s", got)
	}
	if got := h.submit(orig, "ada"); got != accessrequestv1alpha1.ResultFiled {
		t.Fatalf("and it files: %s", got)
	}
	// A later resend works.
	h2 := newSubHarness(t)
	h2.emailed()
	h2.now = h2.now.Add(time.Minute)
	h2.mail.fail = true
	h2.resend()
	h2.mail.fail = false
	h2.now = h2.now.Add(DefaultResendInterval)
	h2.resend()
	if n := len(h2.mail.all()); n != 2 {
		t.Fatalf("a later resend works, got %d mails", n)
	}
}

// The first use of the new link promotes it, and the earlier link stops working.
func TestUsingTheNewLinkKillsTheOld(t *testing.T) {
	h := newSubHarness(t)
	old := h.emailed()
	h.now = h.now.Add(time.Minute)
	h.resend()
	_, fresh := tokenOf(t, h.mail)
	if got := h.check(fresh, "ada"); got != accessrequestv1alpha1.ResultAvailable {
		t.Fatalf("the new link: %s", got)
	}
	s, _ := h.sub()
	if s.Status.TokenHash != hashOf(fresh) || s.Status.NextTokenHash != "" || s.Status.NextExpiresAt != nil {
		t.Fatalf("promoted, the next slot cleared: %+v", s.Status)
	}
	if h.check(old, "ada") != accessrequestv1alpha1.ResultExpired || h.submit(old, "ada") != accessrequestv1alpha1.ResultExpired {
		t.Fatal("the old link stops working once the new one is used")
	}
	if got := h.submit(fresh, "ada"); got != accessrequestv1alpha1.ResultFiled {
		t.Fatalf("the new link files: %s", got)
	}
}

// Using the old link after a resend works and clears the next slot: the
// resent link is dead from then on.
func TestUsingTheOldLinkAfterAResendClearsTheNext(t *testing.T) {
	h := newSubHarness(t)
	old := h.emailed()
	h.now = h.now.Add(time.Minute)
	h.resend()
	_, fresh := tokenOf(t, h.mail)
	if got := h.check(old, "ada"); got != accessrequestv1alpha1.ResultAvailable {
		t.Fatalf("the old link: %s", got)
	}
	if h.nextHash() != "" {
		t.Fatal("using the old link clears the next slot")
	}
	if got := h.check(fresh, "ada"); got != accessrequestv1alpha1.ResultExpired {
		t.Fatalf("the resent link after the old one was used: %s", got)
	}
	if got := h.submit(old, "ada"); got != accessrequestv1alpha1.ResultFiled {
		t.Fatalf("the old link files: %s", got)
	}
}

// However often it is asked, at most two hashes are stored and only the
// original and the last resent token verify.
func TestResendNeverLeavesMoreThanTwoLiveLinks(t *testing.T) {
	h := newSubHarness(t)
	tokens := []string{h.emailed()}
	for i := 0; i < DefaultMaxResends; i++ {
		h.now = h.now.Add(DefaultResendInterval)
		h.resend()
		_, tok := tokenOf(t, h.mail)
		tokens = append(tokens, tok)
		s, _ := h.sub()
		n := 0
		for _, x := range []string{s.Status.TokenHash, s.Status.NextTokenHash} {
			if x != "" {
				n++
			}
		}
		if n > 2 || s.Status.NextTokenHash != hashOf(tok) || s.Status.TokenHash != hashOf(tokens[0]) {
			t.Fatalf("resend %d: %+v", i+1, s.Status)
		}
	}
	s, _ := h.sub()
	live := 0
	for _, tok := range tokens {
		if matchSlot(s, hashOf(tok), h.now) != slotNone {
			live++
		}
	}
	if live != 2 || matchSlot(s, hashOf(tokens[0]), h.now) != slotCurrent || matchSlot(s, hashOf(tokens[len(tokens)-1]), h.now) != slotNext {
		t.Fatalf("want exactly the original and the last resent live, got %d", live)
	}
}

// A resend never extends the original expiry: the original link dies at its
// own time, the resent one lives on its own, and the submission is kept
// until the last of them expires.
func TestResendDoesNotExtendTheOriginalExpiry(t *testing.T) {
	h := newSubHarness(t)
	orig := h.emailed()
	h.now = h.now.Add(DefaultConfirmationTTL - 10*time.Minute)
	h.resend()
	_, fresh := tokenOf(t, h.mail)
	h.now = h.now.Add(11 * time.Minute) // past the original's expiry
	h.mustReconcile()
	if _, ok := h.sub(); !ok {
		t.Fatal("the submission is kept while the resent link is live")
	}
	if got := h.check(orig, "ada"); got != accessrequestv1alpha1.ResultExpired {
		t.Fatalf("the original link past its own expiry: %s", got)
	}
	if got := h.submit(fresh, "ada"); got != accessrequestv1alpha1.ResultFiled {
		t.Fatalf("the resent link: %s", got)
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
	hash := h.nextHash()

	h.now = h.now.Add(DefaultResendInterval - time.Second)
	h.resend()
	if len(h.mail.all()) != 2 || h.nextHash() != hash {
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
	hash = h.nextHash()
	h.now = h.now.Add(DefaultResendInterval)
	h.resend()
	if n := len(h.mail.all()); n != 1+DefaultMaxResends || h.nextHash() != hash {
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

// N3: a confirmation read the old hash, and a resend-driven promotion lands
// before its budget write (a conflict retry): the presented hash is checked
// again on the fresh submission, so it is answered Expired and spends nothing.
func TestConfirmationRechecksTheHashOnAConflictRetry(t *testing.T) {
	h := newSubHarness(t)
	old := h.emailed()
	h.now = h.now.Add(time.Minute)
	h.resend()
	_, fresh := tokenOf(t, h.mail)
	h.beforeSubStatus = func() { // the new link is used meanwhile: it is promoted, the old one dies
		s, _ := h.sub()
		useSlot(s, hashOf(fresh), h.now)
		if err := h.kube.Status().Update(context.Background(), s); err != nil {
			t.Fatal(err)
		}
	}
	if got := h.check(old, "ada"); got != accessrequestv1alpha1.ResultExpired {
		t.Fatalf("the old hash after a concurrent promotion: %s", got)
	}
	s, _ := h.sub()
	if s.Status.NameChecks != 0 || s.Status.TokenHash != hashOf(fresh) {
		t.Fatalf("nothing spent, the promotion kept: %+v", s.Status)
	}
	if got := h.check(fresh, "ada"); got != accessrequestv1alpha1.ResultAvailable {
		t.Fatalf("the promoted link: %s", got)
	}
}

// N4: a request filed between the resend's reads and its write (a conflict
// retry) stops the resend: the pending-only conditions are re-evaluated on
// every attempt, with a fresh read of the address's request.
func TestResendRechecksPendingOnAConflictRetry(t *testing.T) {
	h := newSubHarness(t)
	h.emailed()
	h.now = h.now.Add(time.Minute)
	h.beforeSubStatus = func() {
		if err := h.kube.Create(context.Background(), existingRequest(accessrequestv1alpha1.PhasePending, accessrequestv1alpha1.DecisionPending)); err != nil {
			t.Fatal(err)
		}
		s, _ := h.sub()
		s.Annotations = map[string]string{"touched": "1"}
		if err := h.kube.Update(context.Background(), s); err != nil { // bumps the resourceVersion: the write conflicts
			t.Fatal(err)
		}
	}
	h.resend()
	if n := len(h.mail.all()); n != 1 {
		t.Fatalf("no resend once the address has a request, got %d mails", n)
	}
	if s, _ := h.sub(); s.Status.Resends != 0 || s.Status.NextTokenHash != "" {
		t.Fatalf("nothing written: %+v", s.Status)
	}
}

// R1: with the original link expired and a resent one live, a resend never
// overwrites the only live link: the live one becomes the current link
// first, so a failed resend mail (or a stranger's resend) leaves it working.
func TestResendNeverOverwritesTheOnlyLiveLink(t *testing.T) {
	h := newSubHarness(t)
	h.emailed()
	h.now = h.now.Add(DefaultConfirmationTTL - 10*time.Minute)
	h.resend()
	_, second := tokenOf(t, h.mail)
	h.now = h.now.Add(11 * time.Minute) // the original expired; the resent link is the only live one
	h.mail.fail = true
	h.resend() // the gate allows it (interval passed); its mail fails
	s, _ := h.sub()
	if s.Status.TokenHash != hashOf(second) || s.Status.NextTokenHash == "" || s.Status.Resends != 2 {
		t.Fatalf("the live link was promoted before the new next was written: %+v", s.Status)
	}
	if got := h.check(second, "ada"); got != accessrequestv1alpha1.ResultAvailable {
		t.Fatalf("the previously-next link after a failed resend: %s", got)
	}
	if got := h.submit(second, "ada"); got != accessrequestv1alpha1.ResultFiled {
		t.Fatalf("and it files: %s", got)
	}
}

// R3: a link retired by a promotion or a clearing is answered Expired, but
// is not counted as a wrong token.
func TestRetiredLinksAreNotCountedAsMismatches(t *testing.T) {
	h := newSubHarness(t)
	old := h.emailed()
	h.now = h.now.Add(time.Minute)
	h.resend()
	_, fresh := tokenOf(t, h.mail)
	h.check(fresh, "ada") // promoted: old is retired
	if got := h.check(old, "ada"); got != accessrequestv1alpha1.ResultExpired {
		t.Fatalf("retired link: %s", got)
	}
	h.now = h.now.Add(DefaultResendInterval)
	h.resend()
	_, third := tokenOf(t, h.mail)
	h.check(fresh, "ada") // the current link used: the resent one is cleared and retired
	if got := h.check(third, "ada"); got != accessrequestv1alpha1.ResultExpired {
		t.Fatalf("cleared link: %s", got)
	}
	if s, _ := h.sub(); s.Status.Failures != 0 {
		t.Fatalf("retired links are not mismatches, got %d", s.Status.Failures)
	}
	if got := h.check("wrong-token-"+strings.Repeat("x", 3), "ada"); got != accessrequestv1alpha1.ResultExpired {
		t.Fatal("a wrong token is still expired")
	}
	if s, _ := h.sub(); s.Status.Failures != 1 {
		t.Fatalf("a wrong token is still counted, got %d", s.Status.Failures)
	}
}

// R4: a resend keeps the first send's time.
func TestResendKeepsTheFirstEmailSentAt(t *testing.T) {
	h := newSubHarness(t)
	h.emailed()
	first, _ := h.sub()
	h.now = h.now.Add(time.Hour)
	h.resend()
	s, _ := h.sub()
	if !s.Status.EmailSentAt.Equal(first.Status.EmailSentAt) || s.Status.LastResendAt == nil {
		t.Fatalf("emailSentAt %v -> %v", first.Status.EmailSentAt, s.Status.EmailSentAt)
	}
}

// With resend retracted the controller ignores its tickets: deleted, nothing sent or written.
func TestResendDisabledIgnoresTickets(t *testing.T) {
	h := newSubHarness(t)
	h.emailed()
	h.now = h.now.Add(time.Minute)
	h.rr.opts.ResendDisabled = true
	h.resend() // reconciles and asserts the ticket is gone
	if n := len(h.mail.all()); n != 1 {
		t.Fatalf("nothing sent, got %d mails", n)
	}
	if s, _ := h.sub(); s.Status.Resends != 0 || s.Status.NextTokenHash != "" {
		t.Fatalf("nothing written: %+v", s.Status)
	}
}
