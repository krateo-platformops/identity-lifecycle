package accessrequest

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	at "github.com/krateo-platformops/identity-lifecycle/internal/auditing/auditingtest"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/authn"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm/hubspot"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp/idptest"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/option"
	"github.com/krateo-platformops/identity-lifecycle/internal/provisioning"
	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"
	"github.com/krateo-platformops/provider-runtime/pkg/reconciler"
	"github.com/krateo-platformops/provider-runtime/pkg/resource"
	prfake "github.com/krateo-platformops/provider-runtime/pkg/resource/fake"
	prtest "github.com/krateo-platformops/provider-runtime/pkg/test"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

// These tests drive provider-runtime's real Reconciler (finalizer, status
// writes, the Observe/Update mapping) over a fake API server, the fake
// Keycloak and a fake HubSpot, through the real Keycloak and HubSpot clients.

const (
	pollInterval   = 3 * time.Minute
	testNamespace  = "krateo-access-requests"
	testName       = "ar-test"
	testUID        = "uid-access-request"
	testAdmin      = "an-admin"
	hubspotTokenNS = "krateo-system"
)

// hubspotToken is the fake private-app token: the Token sentinel, so the
// audit checks prove it reaches no record.
var hubspotToken = at.Token

// fakeHubSpot is a stand-in for the Forms API and the CRM contacts API.
type fakeHubSpot struct {
	t   *testing.T
	srv *httptest.Server

	mu     sync.Mutex
	calls  map[string]int
	force  map[string]int
	bodies map[string][]byte
	paths  map[string]string
	// lookPresent makes the look-up find a contact (it finds none by default).
	lookPresent bool
	// subStatus is what the subscription status of the newsletter type answers: SUBSCRIBED, UNSUBSCRIBED, NOT_SPECIFIED or NO_ENTRY (the
	// default). An accepted subscription write sets it to SUBSCRIBED, unless subWriteKeeps is set (the write is accepted and has no effect).
	subStatus    string
	subWriteKeep bool
}

const (
	hsForm    = "form"
	hsContact = "contact"
	// hsLook is the look-up of the contact by its address, made before the copy is sent.
	hsLook = "look"
	// hsStatus is the read of the newsletter type's subscription status, hsSubscribe the write of the subscription.
	hsStatus    = "status"
	hsSubscribe = "subscribe"
)

func newFakeHubSpot(t *testing.T) *fakeHubSpot {
	f := &fakeHubSpot{t: t, calls: map[string]int{}, force: map[string]int{}, bodies: map[string][]byte{}, paths: map[string]string{}}
	f.srv = httptest.NewServer(f)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeHubSpot) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	kind := ""
	switch {
	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/submissions/v3/integration/submit/"):
		kind = hsForm
	case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/crm/v3/objects/contacts/"):
		kind = hsContact
		if r.Header.Get("Authorization") != "Bearer "+hubspotToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/crm/v3/objects/contacts/"):
		kind = hsLook
		if r.Header.Get("Authorization") != "Bearer "+hubspotToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/communication-preferences/2026-09/statuses/"):
		kind = hsStatus
		if r.Header.Get("Authorization") != "Bearer "+hubspotToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/communication-preferences/2026-09/statuses/"):
		kind = hsSubscribe
		if r.Header.Get("Authorization") != "Bearer "+hubspotToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
	default:
		f.t.Errorf("fake hubspot: unexpected %s %s", r.Method, r.URL)
		w.WriteHeader(http.StatusNotFound)
		return
	}
	f.calls[kind]++
	b, _ := io.ReadAll(r.Body)
	f.bodies[kind] = b
	f.paths[kind] = r.URL.RequestURI()
	if s := f.force[kind]; s != 0 {
		w.WriteHeader(s)
		return
	}
	if kind == hsStatus {
		w.Header().Set("Content-Type", "application/json")
		switch f.subStatus {
		case "", "NO_ENTRY":
			_, _ = w.Write([]byte(`{"status":"COMPLETE","numErrors":1,"results":[],"errors":[{"category":"OBJECT_NOT_FOUND","status":"error"}]}`))
		default:
			_, _ = w.Write([]byte(`{"status":"COMPLETE","results":[{"subscriptionId":42,"channel":"EMAIL","status":"` + f.subStatus + `"}]}`))
		}
		return
	}
	if kind == hsSubscribe {
		if !f.subWriteKeep {
			f.subStatus = "SUBSCRIBED"
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"COMPLETE","results":[]}`))
		return
	}
	if kind == hsLook {
		if !f.lookPresent {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"42","properties":{"createdate":"2020-01-01T00:00:00.000Z"}}`))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{}`))
}

func (f *fakeHubSpot) SetLookPresent(v bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lookPresent = v
}

func (f *fakeHubSpot) SetSubStatus(v string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.subStatus = v
}

func (f *fakeHubSpot) SubStatus() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.subStatus
}

func (f *fakeHubSpot) Calls(kind string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[kind]
}

// Total is the number of calls of every kind (look-ups, forms, contact writes, subscription reads and writes).
func (f *fakeHubSpot) Total() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		n += c
	}
	return n
}

func (f *fakeHubSpot) Force(kind string, status int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.force[kind] = status
}

func (f *fakeHubSpot) Body(kind string) []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.bodies[kind]
}

func (f *fakeHubSpot) Path(kind string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.paths[kind]
}

type harness struct {
	// onStatus, when set, sees every status write before it is made.
	onStatus func(client.Object)

	t  *testing.T
	fk *idptest.Keycloak
	hs *fakeHubSpot
	// hsTokenFile is the fake private-app token file the CRM provider reads.
	hsTokenFile string
	audit       *at.Harness
	kube        client.Client
	r           *reconciler.Reconciler
	c           *connector
	key         client.ObjectKey

	mu  sync.Mutex
	now time.Time

	// onPatch, when set, runs before every Patch and may fail it or edit the
	// object first (a concurrent writer).
	onPatch func(ctx context.Context, c client.WithWatch, obj client.Object) error

	// failStatus makes every status write fail (a crash before a persist).
	failStatus bool

	authn *fakeAuthn

	// gmPhase is the phase the stand-in GroupMembership controller answers a
	// created GroupMembership with ("" leaves it unobserved): Member by default,
	// as when the KOG reads the user in the group.
	gmPhase *string
	// onGMCreate, when set, runs before a GroupMembership is created.
	onGMCreate func(ctx context.Context)
}

// gmController is the stand-in for the GroupMembership controller and the
// KOG: it reports the created GroupMembership's phase, and for Member also
// the membership read from the identity provider.
func (h *harness) gmController(ctx context.Context, c client.Client, gm *groupmembershipv1alpha1.GroupMembership) error {
	phase := groupmembershipv1alpha1.PhaseMember
	if h.gmPhase != nil {
		phase = *h.gmPhase
	}
	if phase == "" {
		return nil
	}
	member := phase == groupmembershipv1alpha1.PhaseMember
	gm.Status.Phase = phase
	gm.Status.Member = &member
	if phase == groupmembershipv1alpha1.PhaseNotAdmitted {
		gm.SetConditions(commonv1.Condition{
			Type: groupmembershipv1alpha1.TypeAdmitted, Status: metav1.ConditionFalse,
			Reason: groupmembershipv1alpha1.ReasonNotAdmitted, Message: "admission denied: namespace not admitted",
		})
	}
	return c.Status().Update(ctx, gm)
}

// gmWaits makes the stand-in leave created GroupMemberships in this phase.
func (h *harness) gmWaits(phase string) { h.gmPhase = &phase }

// gmBecomesMember is the GroupMembership controller catching up: every
// GroupMembership still short of Member is reported a member.
func (h *harness) gmBecomesMember() {
	h.t.Helper()
	list := &groupmembershipv1alpha1.GroupMembershipList{}
	if err := h.kube.List(context.Background(), list); err != nil {
		h.t.Fatal(err)
	}
	for i := range list.Items {
		gm := &list.Items[i]
		member := true
		gm.Status.Phase, gm.Status.Member = groupmembershipv1alpha1.PhaseMember, &member
		if err := h.kube.Status().Update(context.Background(), gm); err != nil {
			h.t.Fatal(err)
		}
	}
}

// testIssuer is the realm issuer the controller passes as the claimant's.
const testIssuer = "https://keycloak.example.test/realms/" + idptest.Realm

// fakeAuthn answers authn's username check: available unless the name is
// taken (with its reason), or a forced error status and cause.
type fakeAuthn struct {
	srv   *httptest.Server
	mu    sync.Mutex
	taken map[string]string
	// claims holds the claim on a name_claimed name, compared with a
	// request's claimant byte for byte as authn does; lastClaimant is the
	// claimant of the last call (nil when none was sent).
	claims       map[string]authn.Claimant
	lastClaimant *authn.Claimant
	code         int
	cause        string
	calls        int
	hdr          http.Header
	// signedIn is what an authn >= 0.82.0 adds to a claimedBy "you" answer: "" leaves the field out (an older
	// authn), "true" and "false" send it.
	signedIn string
	// unsaid leaves claimedBy out, as an authn that does not say who holds a name.
	unsaid bool
	// before runs before each check is answered, under the lock: it may change claims.
	before func()
}

func newFakeAuthn(t *testing.T) *fakeAuthn {
	f := &fakeAuthn{taken: map[string]string{}, claims: map[string]authn.Claimant{}}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.calls++
		f.hdr = r.Header.Clone()
		var in struct {
			Username string
			Claimant *authn.Claimant
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		f.lastClaimant = in.Claimant
		if f.before != nil {
			f.before()
		}
		w.Header().Set("Content-Type", "application/json")
		if f.code != 0 {
			w.WriteHeader(f.code)
			_ = json.NewEncoder(w).Encode(map[string]any{"kind": "Status", "code": f.code, "reason": "Forbidden",
				"details": map[string]any{"causes": []map[string]string{{"reason": f.cause}}}})
			return
		}
		if reason, ok := f.taken[in.Username]; ok {
			answer := map[string]any{"available": false, "reason": reason}
			if in.Claimant != nil && reason == "name_claimed" && !f.unsaid {
				answer["claimedBy"] = "another"
				if c, ok := f.claims[in.Username]; ok && c == *in.Claimant {
					answer["claimedBy"] = "you"
					switch f.signedIn {
					case "true":
						answer["signedIn"] = true
					case "false":
						answer["signedIn"] = false
					}
				}
			}
			_ = json.NewEncoder(w).Encode(answer)
			return
		}
		_, _ = w.Write([]byte(`{"available":true}`))
	}))
	t.Cleanup(f.srv.Close)
	return f
}

// take makes authn answer the name unavailable for reason.
func (h *harness) take(username, reason string) {
	h.authn.mu.Lock()
	defer h.authn.mu.Unlock()
	h.authn.taken[username] = reason
}

// claim makes authn hold the name as claimed by the identity c (a sign-in).
func (h *harness) claim(username string, c authn.Claimant) {
	h.authn.mu.Lock()
	defer h.authn.mu.Unlock()
	h.authn.taken[username] = "name_claimed"
	h.authn.claims[username] = c
}

// authnFails forces authn's answer (0 restores the verdicts).
func (h *harness) authnFails(code int, cause string) {
	h.authn.mu.Lock()
	defer h.authn.mu.Unlock()
	h.authn.code, h.authn.cause = code, cause
}

type harnessOpt func(*option.AccessRequestOptions)

func withoutCRM(o *option.AccessRequestOptions) { o.CRM = nil }

func newRequest(username string) *accessrequestv1alpha1.AccessRequest {
	return &accessrequestv1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{Name: testName, Namespace: testNamespace, UID: testUID, Generation: 1},
		Spec: accessrequestv1alpha1.AccessRequestSpec{
			FirstName: "Ada", LastName: "Lovelace", Email: "ada@example.com", Company: "Analytical Engines",
			Country: "GB", Username: username, UseCase: "evaluate the platform",
			ConsentProcessing: true, ConsentNewsletter: true,
			Source: accessrequestv1alpha1.SourcePortal, Decision: accessrequestv1alpha1.DecisionPending,
		},
	}
}

// newHarness builds the harness with the request cr (newRequest when nil) and
// extra objects in the fake API server.
func newHarness(t *testing.T, cr *accessrequestv1alpha1.AccessRequest, objs []client.Object, opts ...harnessOpt) *harness {
	t.Helper()
	fk := idptest.New(t)
	hs := newFakeHubSpot(t)
	ah := at.New(t, nil)

	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{corev1.AddToScheme, rbacv1.AddToScheme, accessrequestv1alpha1.SchemeBuilder.AddToScheme, groupmembershipv1alpha1.SchemeBuilder.AddToScheme, userlifecyclev1alpha1.SchemeBuilder.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	if cr == nil {
		cr = newRequest("ada")
	}
	// The credentials are mounted files: the controller reads no Secret.
	dir := t.TempDir()
	write := func(name, v string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(v+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	all := append([]client.Object{cr}, objs...)
	h := &harness{t: t, fk: fk, hs: hs, audit: ah, key: client.ObjectKeyFromObject(cr), now: time.Now()}
	h.authn = newFakeAuthn(t)
	kube := prtest.TypedStatusWrites(fake.NewClientBuilder().
		WithScheme(scheme).
		WithStatusSubresource(&accessrequestv1alpha1.AccessRequest{}, &groupmembershipv1alpha1.GroupMembership{}, &accessrequestv1alpha1.CRMSubscriber{}).
		WithObjects(all...).
		WithInterceptorFuncs(interceptor.Funcs{
			Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
				gm, ok := obj.(*groupmembershipv1alpha1.GroupMembership)
				if ok && h.onGMCreate != nil {
					h.onGMCreate(ctx)
				}
				if ok && gm.UID == "" {
					// A real API server gives every object a uid; the fake does not, and the record of the create carries it.
					gm.UID = types.UID("uid-" + gm.Name)
				}
				if err := c.Create(ctx, obj, opts...); !ok || err != nil {
					if ok && err != nil {
						gm.UID = "" // a refused create has no uid: the API server made no object
					}
					return err
				}
				return h.gmController(ctx, c, gm)
			},
			Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
				if h.onPatch != nil {
					if err := h.onPatch(ctx, c, obj); err != nil {
						return err
					}
				}
				return c.Patch(ctx, obj, patch, opts...)
			},
			SubResourceUpdate: func(ctx context.Context, c client.Client, sub string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
				if h.failStatus {
					return errors.New("injected: status write failed")
				}
				if h.onStatus != nil {
					h.onStatus(obj)
				}
				return c.SubResource(sub).Update(ctx, obj, opts...)
			},
		}).
		Build())
	h.kube = kube

	h.hsTokenFile = write("hubspot-token", hubspotToken)
	o := option.AccessRequestOptions{
		EmailActions:       provisioning.DefaultMailActions,
		KeycloakBaseURL:    fk.URL(),
		KeycloakRealm:      idptest.Realm,
		KeycloakClient:     idptest.ClientID,
		KeycloakIssuer:     testIssuer,
		KeycloakSecretFile: write("keycloak-client-secret", idptest.ClientSecret),
		Authn:              option.AuthnOptions{URL: h.authn.srv.URL, TokenFile: write("authn-token", "projected-token-fixture")},
		CRM: hubspot.NewProvider(hubspot.Config{
			PortalID: "146", FormGUID: "form-guid", FormsBaseURL: hs.srv.URL, APIBaseURL: hs.srv.URL,
			ProcessingConsentText:        "I agree to the processing of my data.",
			NewsletterSubscriptionTypeID: 42, NewsletterConsentText: "Send me news.",
		}, h.hsTokenFile),
	}
	for _, f := range opts {
		f(&o)
	}

	c := newConnector(kube, kube, o, logging.NewNopLogger(), plumbingevent.NewNopRecorder(), ah.Emitter, ah.Excluded)
	c.tracer = ah.Tracer
	c.now = h.clock
	em, err := newEmailFailures(ah.MP)
	if err != nil {
		t.Fatal(err)
	}
	c.emails = em
	h.c = c
	h.r = reconciler.NewReconciler(&prfake.Manager{Client: kube, Scheme: scheme},
		resource.ManagedKind(accessrequestv1alpha1.AccessRequestGroupVersionKind),
		reconciler.WithExternalConnecter(c),
		reconciler.WithPollInterval(pollInterval),
		reconciler.WithPollIntervalHook(PollIntervalHook(h.clock)),
		reconciler.WithLogger(logging.NewNopLogger()),
	)
	return h
}

func (h *harness) clock() time.Time {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.now
}

func (h *harness) advance(d time.Duration) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.now = h.now.Add(d)
}

// settle lets the form submission's settle time pass, and reconciles.
func (h *harness) settle() {
	h.t.Helper()
	h.advance(copySettle + time.Second)
	h.reconcile()
}

func (h *harness) reconcileErr() (reconcile.Result, error) {
	h.t.Helper()
	return h.r.Reconcile(context.Background(), reconcile.Request{NamespacedName: h.key})
}

// reconcileKey reconciles another request of the harness.
func (h *harness) reconcileKey(key client.ObjectKey) (reconcile.Result, error) {
	h.t.Helper()
	return h.r.Reconcile(context.Background(), reconcile.Request{NamespacedName: key})
}

func (h *harness) reconcile() reconcile.Result {
	h.t.Helper()
	res, err := h.reconcileErr()
	if err != nil {
		h.t.Fatalf("reconcile: %v", err)
	}
	return res
}

func (h *harness) get() *accessrequestv1alpha1.AccessRequest {
	h.t.Helper()
	cr := &accessrequestv1alpha1.AccessRequest{}
	if err := h.kube.Get(context.Background(), h.key, cr); err != nil {
		h.t.Fatalf("get: %v", err)
	}
	return cr
}

// decide sets the decision as an administrator would, with the stamp the
// decided-by policy adds server-side in the same update (decided-by and
// decided-value); stamp false removes both.
func (h *harness) decide(decision string, stamp bool) {
	h.t.Helper()
	cr := h.get()
	cr.Spec.Decision = decision
	ann := cr.GetAnnotations()
	if ann == nil {
		ann = map[string]string{}
	}
	if stamp {
		ann[accessrequestv1alpha1.AnnotationDecidedBy] = testAdmin
		ann[accessrequestv1alpha1.AnnotationDecidedValue] = decision
	} else {
		delete(ann, accessrequestv1alpha1.AnnotationDecidedBy)
		delete(ann, accessrequestv1alpha1.AnnotationDecidedValue)
	}
	cr.SetAnnotations(ann)
	if err := h.kube.Update(context.Background(), cr); err != nil {
		h.t.Fatal(err)
	}
}

// redecide changes the decision and leaves the annotations as they are: an
// update the policy did not stamp (no policy installed, or one bypassed).
func (h *harness) redecide(decision string) {
	h.t.Helper()
	cr := h.get()
	cr.Spec.Decision = decision
	if err := h.kube.Update(context.Background(), cr); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) annotate(k, v string) {
	h.t.Helper()
	cr := h.get()
	ann := cr.GetAnnotations()
	if ann == nil {
		ann = map[string]string{}
	}
	ann[k] = v
	cr.SetAnnotations(ann)
	if err := h.kube.Update(context.Background(), cr); err != nil {
		h.t.Fatal(err)
	}
}

// keycloakWrites is every write the fake Keycloak received.
func (h *harness) keycloakWrites() int {
	return h.fk.Calls(idptest.CallCreateUser) + h.fk.Calls(idptest.CallActions)
}

// emailFailures is krateo.accessrequest.email.failures for reason.
func (h *harness) emailFailures(reason string) int64 {
	h.t.Helper()
	return h.audit.Counter(h.t, MetricEmailFailures, map[string]string{"reason": reason})
}

func (h *harness) ready() commonv1.Condition {
	return h.get().GetCondition(commonv1.TypeReady)
}
