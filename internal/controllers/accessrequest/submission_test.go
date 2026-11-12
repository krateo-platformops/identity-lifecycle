package accessrequest

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/krateo-platformops/audit"
	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	at "github.com/krateo-platformops/identity-lifecycle/internal/auditing/auditingtest"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/mail"
	"github.com/krateo-platformops/identity-lifecycle/internal/naming"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"
)

// fakeSender records the messages; fail makes the next sends fail.
type fakeSender struct {
	mu   sync.Mutex
	sent []sentMail
	fail bool
}

type sentMail struct{ to, subject, body string }

func (s *fakeSender) Send(_ context.Context, to, subject, body string) (mail.Write, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail {
		return mail.Write{}, &mail.Error{Stage: "connect"}
	}
	s.sent = append(s.sent, sentMail{to, subject, body})
	return mail.Write{Sent: true, Code: 250}, nil
}

func (s *fakeSender) Address() string { return "smtp.example.com:587" }

func (s *fakeSender) all() []sentMail {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]sentMail(nil), s.sent...)
}

var linkPattern = regexp.MustCompile(`https://cmp\.example\.com/request-access/confirm#s=([^&\s]+)&t=([A-Za-z0-9_-]{43})`)

// tokenOf is the token of the last confirmation email.
func tokenOf(t *testing.T, s *fakeSender) (sub, token string) {
	t.Helper()
	all := s.all()
	if len(all) == 0 {
		t.Fatal("no confirmation email")
	}
	m := linkPattern.FindStringSubmatch(all[len(all)-1].body)
	if m == nil {
		t.Fatalf("no confirmation link in the email:\n%s", all[len(all)-1].body)
	}
	name, _ := url.QueryUnescape(m[1])
	return name, m[2]
}

func hashOf(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

type subHarness struct {
	t     *testing.T
	kube  client.Client
	r     *SubmissionReconciler
	mail  *fakeSender
	audit *at.Harness
	now   time.Time
	key   types.NamespacedName
}

const subEmail = "ada@example.com"

func newSubmission() *accessrequestv1alpha1.AccessRequestSubmission {
	return &accessrequestv1alpha1.AccessRequestSubmission{
		ObjectMeta: metav1.ObjectMeta{Name: naming.SubmissionName(subEmail), Namespace: testNamespace, UID: "uid-submission", Generation: 1},
		Spec: accessrequestv1alpha1.AccessRequestSubmissionSpec{
			FirstName: "Ada", LastName: "Lovelace", Email: subEmail, Company: "AE", Country: "GB", Username: at.Affected,
			UseCase: "evaluate", ConsentProcessing: true, Source: accessrequestv1alpha1.SourcePortal,
		},
	}
}

func newSubHarness(t *testing.T, objs ...client.Object) *subHarness {
	t.Helper()
	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)
	_ = accessrequestv1alpha1.SchemeBuilder.AddToScheme(scheme)
	sub := newSubmission()
	kube := fake.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&accessrequestv1alpha1.AccessRequestSubmission{}, &accessrequestv1alpha1.AccessRequest{}).
		WithObjects(append([]client.Object{sub, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: testNamespace}}}, objs...)...).Build()
	ah := at.New(t, nil)
	h := &subHarness{t: t, kube: kube, mail: &fakeSender{}, audit: ah, now: time.Now(), key: client.ObjectKeyFromObject(sub)}
	h.r = NewSubmissionReconciler(kube, kube, h.mail, ConfirmationSettings{LinkBaseURL: "https://cmp.example.com/request-access/confirm"},
		logging.NewNopLogger(), &recordedEvents{}, ah.Emitter)
	h.r.tracer = ah.Tracer
	h.r.now = func() time.Time { return h.now }
	return h
}

func (h *subHarness) reconcile() (reconcile.Result, error) {
	return h.r.Reconcile(context.Background(), reconcile.Request{NamespacedName: h.key})
}

func (h *subHarness) mustReconcile() {
	h.t.Helper()
	if _, err := h.reconcile(); err != nil {
		h.t.Fatalf("reconcile: %v", err)
	}
}

func (h *subHarness) sub() (*accessrequestv1alpha1.AccessRequestSubmission, bool) {
	s := &accessrequestv1alpha1.AccessRequestSubmission{}
	err := h.kube.Get(context.Background(), h.key, s)
	if kerrors.IsNotFound(err) {
		return nil, false
	}
	if err != nil {
		h.t.Fatal(err)
	}
	return s, true
}

func (h *subHarness) present(tokenHash string) {
	h.t.Helper()
	c := &accessrequestv1alpha1.AccessRequestConfirmation{
		ObjectMeta: metav1.ObjectMeta{Name: h.key.Name, Namespace: h.key.Namespace},
		Spec:       accessrequestv1alpha1.AccessRequestConfirmationSpec{TokenHash: tokenHash},
	}
	if err := h.kube.Create(context.Background(), c); err != nil {
		h.t.Fatal(err)
	}
}

func (h *subHarness) request() (*accessrequestv1alpha1.AccessRequest, bool) {
	ar := &accessrequestv1alpha1.AccessRequest{}
	err := h.kube.Get(context.Background(), client.ObjectKey{Namespace: testNamespace, Name: naming.RequestName(subEmail)}, ar)
	if kerrors.IsNotFound(err) {
		return nil, false
	}
	if err != nil {
		h.t.Fatal(err)
	}
	return ar, true
}

func (h *subHarness) confirmationExists() bool {
	err := h.kube.Get(context.Background(), h.key, &accessrequestv1alpha1.AccessRequestConfirmation{})
	return err == nil
}

func TestSubmissionConfirmedBecomesARequest(t *testing.T) {
	h := newSubHarness(t)
	h.mustReconcile()
	if n := len(h.mail.all()); n != 1 || h.mail.all()[0].to != subEmail {
		t.Fatalf("want one confirmation email to the address, got %d", n)
	}
	name, token := tokenOf(t, h.mail)
	sub, _ := h.sub()
	if name != sub.Name || sub.Status.TokenHash != hashOf(token) || sub.Status.EmailSentAt == nil ||
		sub.Status.Phase != accessrequestv1alpha1.PhaseUnconfirmed {
		t.Fatalf("status %+v", sub.Status)
	}
	if exp := sub.Status.ExpiresAt.Sub(h.now); exp < 23*time.Hour || exp > 25*time.Hour {
		t.Fatalf("expiry %v, want 24h", exp)
	}
	b, _ := json.Marshal(sub)
	if strings.Contains(string(b), token) {
		t.Fatal("the token itself was stored")
	}
	if _, ok := h.request(); ok {
		t.Fatal("no request before the confirmation")
	}
	h.mustReconcile()
	if len(h.mail.all()) != 1 {
		t.Fatal("one email per submission")
	}

	h.present(hashOf(token))
	h.mustReconcile()
	ar, ok := h.request()
	if !ok {
		t.Fatal("the confirmed submission must become an AccessRequest")
	}
	if ar.Spec.Decision != accessrequestv1alpha1.DecisionPending || ar.Spec.Email != subEmail || ar.Spec.Username != at.Affected ||
		ar.Spec.Source != accessrequestv1alpha1.SourcePortal || len(ar.Annotations) != 0 {
		t.Fatalf("request %+v %v", ar.Spec, ar.Annotations)
	}
	if _, ok := h.sub(); ok || h.confirmationExists() {
		t.Fatal("the submission and the confirmation are deleted: the token is single-use")
	}

	recs := h.audit.Rec.Records()
	h.audit.AssertRecords(t, recs, 4, map[string]bool{"confirmation email sent": true, "access request filed": true,
		"confirmation deleted": true, "submission deleted": true})
	for _, r := range recs {
		for _, v := range at.Attrs(r) {
			if strings.Contains(v, token) || strings.Contains(v, subEmail) {
				t.Fatal("the token or the address reached a record")
			}
		}
	}
	if got := at.Pick(recs, auditActionConfirmationEmail, "create", audit.OutcomeSuccess); len(got) != 1 ||
		at.Attrs(got[0])[audit.KeyServerAddress] != "smtp.example.com:587" {
		t.Fatal("the email is one record naming the SMTP endpoint")
	}
}

func TestSubmissionWrongTokensDiscardIt(t *testing.T) {
	h := newSubHarness(t)
	h.mustReconcile()
	for i := 1; i <= DefaultConfirmationMaxFailures; i++ {
		h.present(hashOf("not-the-token"))
		h.mustReconcile()
		if h.confirmationExists() {
			t.Fatalf("attempt %d: the wrong confirmation must be deleted", i)
		}
		sub, ok := h.sub()
		if i < DefaultConfirmationMaxFailures && (!ok || sub.Status.Failures != int32(i)) {
			t.Fatalf("attempt %d: failures %v", i, sub)
		}
		if i == DefaultConfirmationMaxFailures && ok {
			t.Fatal("the submission is discarded at the maximum")
		}
	}
	if _, ok := h.request(); ok {
		t.Fatal("no request from wrong tokens")
	}
}

func TestSubmissionExpiresUnconfirmed(t *testing.T) {
	h := newSubHarness(t)
	res, err := h.reconcile()
	if err != nil || res.RequeueAfter < 23*time.Hour {
		t.Fatalf("requeued at the expiry: %v %v", res, err)
	}
	_, token := tokenOf(t, h.mail)
	h.now = h.now.Add(DefaultConfirmationTTL + time.Minute)
	h.present(hashOf(token)) // the right token, too late
	h.mustReconcile()
	if _, ok := h.sub(); ok {
		t.Fatal("expired: deleted")
	}
	if _, ok := h.request(); ok || h.confirmationExists() {
		t.Fatal("an expired link files nothing")
	}
}

func TestSubmissionForAnAddressWithARequest(t *testing.T) {
	existing := &accessrequestv1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{Name: naming.RequestName(subEmail), Namespace: testNamespace},
		Spec:       newRequest("someone").Spec,
	}
	h := newSubHarness(t, existing)
	h.mustReconcile()
	if len(h.mail.all()) != 0 {
		t.Fatal("no email when the address already has a request")
	}
	if _, ok := h.sub(); ok {
		t.Fatal("the submission is deleted")
	}
	if ar, _ := h.request(); ar.Spec.Username != "someone" {
		t.Fatal("the existing request is untouched")
	}
}

func TestSubmissionEmailFailureRetriesWithANewToken(t *testing.T) {
	h := newSubHarness(t)
	h.mail.fail = true
	if _, err := h.reconcile(); err == nil {
		t.Fatal("a failed email fails the reconcile (retried with backoff)")
	}
	sub, _ := h.sub()
	if sub.Status.EmailSentAt != nil || sub.GetCondition(TypeConfirmationEmail).Status != metav1.ConditionFalse {
		t.Fatalf("no emailSentAt, ConfirmationEmail False: %+v", sub.Status)
	}
	first := sub.Status.TokenHash
	expiry := sub.Status.ExpiresAt
	h.mail.fail = false
	h.mustReconcile()
	sub, _ = h.sub()
	_, token := tokenOf(t, h.mail)
	if sub.Status.TokenHash == first || sub.Status.TokenHash != hashOf(token) {
		t.Fatal("the retry sends a new token, and the stored hash is the sent one's")
	}
	if !sub.Status.ExpiresAt.Equal(expiry) {
		t.Fatal("a retry does not extend the expiry")
	}
}

func TestSubmissionConfirmationsBeforeTheEmailOrForNothing(t *testing.T) {
	t.Run("before the email", func(t *testing.T) {
		h := newSubHarness(t)
		h.mail.fail = true
		_, _ = h.reconcile()
		h.mail.fail = false
		// The stored hash exists but no email was accepted: a confirmation
		// cannot be genuine.
		sub, _ := h.sub()
		h.present(sub.Status.TokenHash)
		_, _ = h.reconcile()
		if _, ok := h.request(); ok || h.confirmationExists() {
			t.Fatal("a confirmation before the email is deleted and files nothing")
		}
	})
	t.Run("a confirmation of no submission", func(t *testing.T) {
		h := newSubHarness(t)
		other := types.NamespacedName{Namespace: testNamespace, Name: naming.SubmissionName("nobody@example.com")}
		c := &accessrequestv1alpha1.AccessRequestConfirmation{ObjectMeta: metav1.ObjectMeta{Name: other.Name, Namespace: other.Namespace},
			Spec: accessrequestv1alpha1.AccessRequestConfirmationSpec{TokenHash: hashOf("x")}}
		if err := h.kube.Create(context.Background(), c); err != nil {
			t.Fatal(err)
		}
		if _, err := h.r.Reconcile(context.Background(), reconcile.Request{NamespacedName: other}); err != nil {
			t.Fatal(err)
		}
		if err := h.kube.Get(context.Background(), other, &accessrequestv1alpha1.AccessRequestConfirmation{}); !kerrors.IsNotFound(err) {
			t.Fatalf("a stray confirmation is deleted, got %v", err)
		}
	})
	t.Run("a submission not named after its email", func(t *testing.T) {
		odd := newSubmission()
		odd.Name, odd.UID = "sub-chosen-by-hand", "uid-odd"
		h := newSubHarness(t, odd)
		key := client.ObjectKeyFromObject(odd)
		if _, err := h.r.Reconcile(context.Background(), reconcile.Request{NamespacedName: key}); err != nil {
			t.Fatal(err)
		}
		if err := h.kube.Get(context.Background(), key, &accessrequestv1alpha1.AccessRequestSubmission{}); !kerrors.IsNotFound(err) {
			t.Fatal("deleted, and no email for it")
		}
		if len(h.mail.all()) != 0 {
			t.Fatal("no email")
		}
	})
}

var _ = errors.New

// laggingCache is the manager's cached client as it is right after a status
// write: Get returns the submission as it was before (the informer has not
// seen the write yet); writes reach the apiserver.
type laggingCache struct {
	client.Client
	stale *accessrequestv1alpha1.AccessRequestSubmission
}

func (c *laggingCache) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if s, ok := obj.(*accessrequestv1alpha1.AccessRequestSubmission); ok && c.stale != nil && key == client.ObjectKeyFromObject(c.stale) {
		c.stale.DeepCopyInto(s)
		return nil
	}
	return c.Client.Get(ctx, key, obj, opts...)
}

// Live finding: each status write re-queues the submission while the cache
// still shows it without the sent email, and a reconcile that decided on the
// cache sent one email (and one new token) per stale read, so the link the
// requester opened no longer matched. Every decision reads the apiserver.
func TestSubmissionDecidesOnTheApiserverNotTheCache(t *testing.T) {
	h := newSubHarness(t)
	lag := &laggingCache{Client: h.kube, stale: newSubmission()}
	h.r.kube = lag // the reader stays the apiserver
	for range 3 {  // the status writes' own events, all seen through the stale cache
		h.mustReconcile()
	}
	if n := len(h.mail.all()); n != 1 {
		t.Fatalf("one confirmation email, got %d", n)
	}
	_, token := tokenOf(t, h.mail)
	h.present(hashOf(token))
	h.mustReconcile()
	if _, ok := h.request(); !ok {
		t.Fatal("the link from the only email confirms the request")
	}
}

// A status write that conflicts is redone on the status it re-read: it never
// replaces a newer status (a hash, a failure count) with an older one.
func TestSubmissionPersistKeepsTheNewerStatus(t *testing.T) {
	h := newSubHarness(t)
	h.mustReconcile() // the hash and the sent email
	fresh, _ := h.sub()
	stale := newSubmission() // the submission as an older read saw it
	stale.ResourceVersion = "1"
	if err := h.r.persist(context.Background(), stale, func(s *accessrequestv1alpha1.AccessRequestSubmission) {
		s.Status.Failures = 1
	}); err != nil {
		t.Fatal(err)
	}
	got, _ := h.sub()
	if got.Status.TokenHash != fresh.Status.TokenHash || got.Status.EmailSentAt == nil || got.Status.Failures != 1 {
		t.Fatalf("want the newer status plus the change, got %+v", got.Status)
	}
}
