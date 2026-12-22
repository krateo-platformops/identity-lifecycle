package accessrequest

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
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
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"k8s.io/apimachinery/pkg/util/uuid"

	"go.opentelemetry.io/otel/propagation"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/krateo-platformops/audit"
	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	at "github.com/krateo-platformops/identity-lifecycle/internal/auditing/auditingtest"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/authn"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp/idptest"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/mail"
	"github.com/krateo-platformops/identity-lifecycle/internal/naming"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"
)

// fakeSender records the messages; fail makes the next sends fail.
type fakeSender struct {
	mu   sync.Mutex
	sent []sentMail
	fail bool
	// tries counts every send, failed or not.
	tries int
}

type sentMail struct {
	to, subject, body string
	full              mail.Body
}

func (s *fakeSender) Send(_ context.Context, to, subject string, body mail.Body) (mail.Write, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tries++
	if s.fail {
		return mail.Write{}, &mail.Error{Stage: "connect"}
	}
	s.sent = append(s.sent, sentMail{to, subject, body.Text, body})
	return mail.Write{Sent: true, Code: 250}, nil
}

func (s *fakeSender) Address() string { return "smtp.example.com:587" }

func (s *fakeSender) triesSoFar() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tries
}

func (s *fakeSender) setFail(f bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fail = f
}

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
	cr    *ConfirmationReconciler
	rr    *ResendReconciler
	fk    *idptest.Keycloak
	authn *fakeAuthn
	mail  *fakeSender
	audit *at.Harness
	now   time.Time
	key   types.NamespacedName

	// failConfirmationStatus makes the confirmations' status writes fail.
	failConfirmationStatus bool
	// failRequestCreate makes the AccessRequest creates fail with it.
	failRequestCreate error
	// beforeSubStatus, when set, runs once just before the next submission status write
	// (a concurrent writer landing between a read and this write).
	beforeSubStatus func()
	// statusWrites lists the kinds whose status was written, in order.
	statusWrites []string
	// onSubUpdate, when set, sees every submission status write (old, new) as an informer would deliver it.
	onSubUpdate func(oldSub, newSub client.Object)
}

const subEmail = "ada@example.com"

func newSubmission() *accessrequestv1alpha1.AccessRequestSubmission {
	return &accessrequestv1alpha1.AccessRequestSubmission{
		ObjectMeta: metav1.ObjectMeta{Name: naming.SubmissionName(subEmail), Namespace: testNamespace, UID: "uid-submission", Generation: 1},
		Spec: accessrequestv1alpha1.AccessRequestSubmissionSpec{
			FirstName: "Ada", LastName: "Lovelace", Email: subEmail, Company: "AE", Country: "GB",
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
	h := &subHarness{t: t, mail: &fakeSender{}, now: time.Now(), key: client.ObjectKeyFromObject(sub)}
	kube := fake.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&accessrequestv1alpha1.AccessRequestSubmission{}, &accessrequestv1alpha1.AccessRequest{},
			&accessrequestv1alpha1.AccessRequestConfirmation{}).
		WithObjects(append([]client.Object{sub, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: testNamespace}}}, objs...)...).
		WithInterceptorFuncs(interceptor.Funcs{
			// The apiserver gives every created object a UID; the fake client does not.
			Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
				if _, ok := obj.(*accessrequestv1alpha1.AccessRequest); ok && h.failRequestCreate != nil {
					return h.failRequestCreate
				}
				if obj.GetUID() == "" {
					obj.SetUID(uuid.NewUUID())
				}
				return c.Create(ctx, obj, opts...)
			},
			SubResourceUpdate: func(ctx context.Context, c client.Client, s string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
				if _, ok := obj.(*accessrequestv1alpha1.AccessRequestConfirmation); ok && h.failConfirmationStatus {
					return errors.New("injected: confirmation status write failed")
				}
				if _, ok := obj.(*accessrequestv1alpha1.AccessRequestSubmission); ok && h.beforeSubStatus != nil {
					f := h.beforeSubStatus
					h.beforeSubStatus = nil
					f()
				}
				h.statusWrites = append(h.statusWrites, fmt.Sprintf("%T", obj))
				if _, ok := obj.(*accessrequestv1alpha1.AccessRequestSubmission); ok && h.onSubUpdate != nil {
					old := &accessrequestv1alpha1.AccessRequestSubmission{}
					_ = c.Get(ctx, client.ObjectKeyFromObject(obj), old)
					if err := c.SubResource(s).Update(ctx, obj, opts...); err != nil {
						return err
					}
					h.onSubUpdate(old, obj.DeepCopyObject().(client.Object))
					return nil
				}
				return c.SubResource(s).Update(ctx, obj, opts...)
			},
		}).Build()
	ah := at.New(t, nil)
	h.kube, h.audit = kube, ah
	settings := ConfirmationSettings{LinkBaseURL: "https://cmp.example.com/request-access/confirm"}
	h.r = NewSubmissionReconciler(kube, kube, h.mail, settings, logging.NewNopLogger(), &recordedEvents{}, ah.Emitter)
	h.r.tracer = ah.Tracer
	h.r.now = func() time.Time { return h.now }

	h.fk = idptest.New(t)
	h.authn = newFakeAuthn(t)
	tokenFile := filepath.Join(t.TempDir(), "authn-token")
	if err := os.WriteFile(tokenFile, []byte("projected-token-fixture\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gw := func() (idp.UserGateway, error) {
		return idp.NewKeycloak(idp.KeycloakOpts{BaseURL: h.fk.URL(), Realm: idptest.Realm, ClientID: idptest.ClientID,
			ClientSecret: idptest.ClientSecret}), nil
	}
	cr, err := NewConfirmationReconciler(kube, kube, gw, authn.New(authn.Config{URL: h.authn.srv.URL, TokenFile: tokenFile,
		Propagator: propagation.NewCompositeTextMapPropagator(propagation.TraceContext{}, propagation.Baggage{})}),
		settings, logging.NewNopLogger(), &recordedEvents{}, ah.Emitter, ah.MP)
	if err != nil {
		t.Fatal(err)
	}
	cr.tracer = ah.Tracer
	cr.now = func() time.Time { return h.now }
	h.cr = cr
	h.rr = NewResendReconciler(h.r)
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

func TestSubmissionEmailsTheLink(t *testing.T) {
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
	if body := h.mail.all()[0].body; !strings.Contains(body, "choose your username") || strings.Contains(body, "(username") {
		t.Fatalf("the email asks to choose the username, and names none:\n%s", body)
	}
	if _, ok := h.request(); ok {
		t.Fatal("no request before a username is chosen")
	}
	h.mustReconcile()
	if len(h.mail.all()) != 1 {
		t.Fatal("one email per submission")
	}
	recs := h.audit.Rec.Records()
	if got := at.Pick(recs, auditActionConfirmationEmail, "create", audit.OutcomeSuccess); len(got) != 1 ||
		at.Attrs(got[0])[audit.KeyServerAddress] != "smtp.example.com:587" {
		t.Fatal("the email is one record naming the SMTP endpoint")
	}
	for _, r := range recs {
		for _, v := range at.Attrs(r) {
			if strings.Contains(v, token) || strings.Contains(v, subEmail) {
				t.Fatal("the token or the address reached a record")
			}
		}
	}
}

func TestSubmissionExpiresUnconfirmed(t *testing.T) {
	h := newSubHarness(t)
	res, err := h.reconcile()
	if err != nil || res.RequeueAfter < 23*time.Hour {
		t.Fatalf("requeued at the expiry: %v %v", res, err)
	}
	h.now = h.now.Add(DefaultConfirmationTTL + time.Minute)
	h.mustReconcile()
	if _, ok := h.sub(); ok {
		t.Fatal("expired: deleted")
	}
}

// existingRequest is an AccessRequest for the submission's address in phase.
func existingRequest(phase, decision string) *accessrequestv1alpha1.AccessRequest {
	ar := &accessrequestv1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{Name: naming.RequestName(subEmail), Namespace: testNamespace},
		Spec:       newRequest("someone").Spec,
	}
	ar.Spec.Decision = decision
	ar.Status.Phase = phase
	return ar
}

func (h *subHarness) refile() {
	h.t.Helper()
	if err := h.kube.Create(context.Background(), newSubmission()); err != nil {
		h.t.Fatal(err)
	}
}

func (h *subHarness) mustBeDiscarded() {
	h.t.Helper()
	if _, ok := h.sub(); ok {
		h.t.Fatal("the submission is deleted")
	}
	if ar, _ := h.request(); ar.Spec.Username != "someone" {
		h.t.Fatal("the existing request is untouched")
	}
}

func TestRepeatSubmissionApprovedGetsAnAccountEmail(t *testing.T) {
	for _, phase := range []string{accessrequestv1alpha1.PhaseApproved, accessrequestv1alpha1.PhaseUserCreated,
		accessrequestv1alpha1.PhaseEmailQueued, accessrequestv1alpha1.PhaseOnboarded} {
		t.Run(phase, func(t *testing.T) {
			h := newSubHarness(t, existingRequest(phase, accessrequestv1alpha1.DecisionApproved))
			h.mustReconcile()
			got := h.mail.all()
			if len(got) != 1 || got[0].to != subEmail || got[0].subject != "You already have a Krateo account" {
				t.Fatalf("want one account email to the address, got %+v", got)
			}
			for _, want := range []string{"https://cmp.example.com/", "Forgot password?"} {
				if !strings.Contains(got[0].body, want) || !strings.Contains(got[0].full.HTML, want) {
					t.Fatalf("the email carries %q:\n%s", want, got[0].body)
				}
			}
			if n := strings.Count(got[0].body, "https://"); n != 1 {
				t.Fatalf("exactly one link, the portal sign-in, got %d:\n%s", n, got[0].body)
			}
			if strings.Contains(got[0].body, "reset-credentials") || strings.Contains(got[0].full.HTML, "reset-credentials") {
				t.Fatal("no direct reset-credentials URL")
			}
			if strings.Contains(got[0].body, "#s=") || strings.Contains(got[0].body, "Ada") {
				t.Fatal("no confirmation link and no requester text")
			}
			h.mustBeDiscarded()
			ar, _ := h.request()
			if _, ok := ar.Annotations[accessrequestv1alpha1.AnnotationRepeatNotice]; !ok {
				t.Fatal("the notice is recorded on the request")
			}
		})
	}
}

func TestRepeatSubmissionPendingGetsAReviewEmail(t *testing.T) {
	for _, phase := range []string{"", accessrequestv1alpha1.PhasePending, accessrequestv1alpha1.PhaseConflict,
		accessrequestv1alpha1.PhaseAwaitingPriorTrialChoice} {
		t.Run("phase="+phase, func(t *testing.T) {
			h := newSubHarness(t, existingRequest(phase, accessrequestv1alpha1.DecisionPending))
			h.mustReconcile()
			got := h.mail.all()
			if len(got) != 1 || got[0].to != subEmail || got[0].subject != "Your Krateo request is already being reviewed" {
				t.Fatalf("want one review email, got %+v", got)
			}
			if !strings.Contains(got[0].body, "https://cmp.example.com/") {
				t.Fatalf("the portal home is named:\n%s", got[0].body)
			}
			if strings.Contains(got[0].body, "reset-credentials") || strings.Contains(got[0].full.HTML, "reset-credentials") {
				t.Fatal("no password-reset link while the request is pending")
			}
			h.mustBeDiscarded()
		})
	}
}

func TestRepeatSubmissionRejectedStaysSilent(t *testing.T) {
	h := newSubHarness(t, existingRequest(accessrequestv1alpha1.PhaseRejected, accessrequestv1alpha1.DecisionRejected))
	h.mustReconcile()
	if len(h.mail.all()) != 0 {
		t.Fatal("no email for a rejected request")
	}
	h.mustBeDiscarded()
	if ar, _ := h.request(); ar.Annotations[accessrequestv1alpha1.AnnotationRepeatNotice] != "" {
		t.Fatal("nothing recorded")
	}
}

func TestRepeatSubmissionIsRateLimitedPerWindow(t *testing.T) {
	h := newSubHarness(t, existingRequest(accessrequestv1alpha1.PhaseOnboarded, accessrequestv1alpha1.DecisionApproved))
	h.mustReconcile()
	for i := 0; i < 3; i++ {
		h.now = h.now.Add(time.Hour)
		h.refile()
		h.mustReconcile()
		h.mustBeDiscarded()
	}
	if n := len(h.mail.all()); n != 1 {
		t.Fatalf("one email inside the window, got %d", n)
	}
	// The limit lives on the object: a fresh reconciler (a restart) honours it.
	h.r = NewSubmissionReconciler(h.kube, h.kube, h.mail, h.r.opts, logging.NewNopLogger(), &recordedEvents{}, h.audit.Emitter)
	h.r.tracer = h.audit.Tracer
	h.r.now = func() time.Time { return h.now }
	h.refile()
	h.mustReconcile()
	if n := len(h.mail.all()); n != 1 {
		t.Fatalf("a restart does not reset the window, got %d", n)
	}
	h.now = h.now.Add(DefaultRepeatNoticeWindow)
	h.refile()
	h.mustReconcile()
	if n := len(h.mail.all()); n != 2 {
		t.Fatalf("a second email after the window, got %d", n)
	}
	h.mustBeDiscarded()
}

func TestRepeatSubmissionNoticeOff(t *testing.T) {
	h := newSubHarness(t, existingRequest(accessrequestv1alpha1.PhaseOnboarded, accessrequestv1alpha1.DecisionApproved))
	h.r.opts.DisableRepeatNotice = true
	h.mustReconcile()
	if len(h.mail.all()) != 0 {
		t.Fatal("no email with the notice off")
	}
	h.mustBeDiscarded()
}

func TestRepeatSubmissionFailedSendReleasesTheWindow(t *testing.T) {
	h := newSubHarness(t, existingRequest(accessrequestv1alpha1.PhaseOnboarded, accessrequestv1alpha1.DecisionApproved))
	h.mail.fail = true
	if _, err := h.reconcile(); err == nil {
		t.Fatal("a failed send fails the reconcile (retried with backoff)")
	}
	if _, ok := h.sub(); !ok {
		t.Fatal("the submission is kept for the retry")
	}
	if ar, _ := h.request(); ar.Annotations[accessrequestv1alpha1.AnnotationRepeatNotice] != "" {
		t.Fatal("the window is released")
	}
	h.mail.fail = false
	h.mustReconcile()
	if len(h.mail.all()) != 1 {
		t.Fatal("the retry sends")
	}
}

func TestPortalURLOf(t *testing.T) {
	if portalURLOf("https://cmp.example.com/request-access/confirm") != "https://cmp.example.com/" {
		t.Fatal("portal home is the origin")
	}
}

func TestSignInURLConfiguredIsUsedVerbatimUnderAPrefix(t *testing.T) {
	s := ConfirmationSettings{LinkBaseURL: "https://cmp.example.com/cmp/request-access/confirm", PortalURL: "https://cmp.example.com/cmp/"}
	s.defaults()
	if s.PortalURL != "https://cmp.example.com/cmp/" {
		t.Fatalf("a configured sign-in URL is used verbatim, got %q", s.PortalURL)
	}
}

func TestSignInURLUnsetFallbackDropsThePathPrefix(t *testing.T) {
	s := ConfirmationSettings{LinkBaseURL: "https://cmp.example.com/cmp/request-access/confirm"}
	s.defaults()
	// Known limitation: the fallback keeps only scheme://host/, so a portal
	// under a prefix needs repeatNotice.signInUrl.
	if s.PortalURL != "https://cmp.example.com/" {
		t.Fatalf("the fallback is the origin only, got %q", s.PortalURL)
	}
}

func TestSubmissionEmailFailureRetriesWithANewToken(t *testing.T) {
	h := newSubHarness(t)
	h.mail.fail = true
	if res, err := h.reconcile(); err != nil || res.RequeueAfter <= 0 {
		t.Fatalf("a failed email is requeued at its stored time, not returned as an error (the runtime would retry at once): %v %v", res, err)
	}
	sub, _ := h.sub()
	if sub.Status.EmailSentAt != nil || sub.GetCondition(TypeConfirmationEmail).Status != metav1.ConditionFalse {
		t.Fatalf("no emailSentAt, ConfirmationEmail False: %+v", sub.Status)
	}
	first := sub.Status.TokenHash
	expiry := sub.Status.ExpiresAt
	h.mail.fail = false
	h.now = h.now.Add(DefaultEmailBackoffBase + time.Second)
	h.mustReconcile()
	sub, _ = h.sub()
	_, token := tokenOf(t, h.mail)
	if sub.Status.TokenHash == first || sub.Status.TokenHash != hashOf(token) {
		t.Fatal("the retry sends a new token, and the stored hash is the sent one's")
	}
	if sub.Status.ExpiresAt.Equal(expiry) || !sub.Status.ExpiresAt.Time.Equal(h.now.Add(DefaultConfirmationTTL).Truncate(time.Second)) {
		t.Fatalf("the link lives the TTL from the first successful send, as the mail says: %v then %v", expiry, sub.Status.ExpiresAt)
	}
}

func TestSubmissionNotNamedAfterItsEmail(t *testing.T) {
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
	if got := h.check(token, "ada"); got != accessrequestv1alpha1.ResultAvailable {
		t.Fatalf("the link from the only email works: got %s", got)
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

// A submission whose mail never goes out is deleted the TTL after it was made, and not kept alive by the retries.
func TestSubmissionWithoutAnyMailExpires(t *testing.T) {
	h := newSubHarness(t)
	h.mail.fail = true
	h.mustReconcile()
	h.now = h.now.Add(DefaultConfirmationTTL + time.Minute)
	h.mustReconcile()
	if _, ok := h.sub(); ok {
		t.Fatal("never sent, expired: deleted")
	}
}
