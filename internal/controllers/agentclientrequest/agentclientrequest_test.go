package agentclientrequest

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/provider-runtime/pkg/logging"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/krateo-platformops/identity-lifecycle/apis"
	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	v1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/agentclientrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/option"
)

const ns = "krateo-access-requests"

var t0 = time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

func opts() option.AgentClientRequestOptions {
	return option.AgentClientRequestOptions{
		Namespace: ns, Interval: time.Minute, CleanupAfter: 168 * time.Hour,
		KOGRealm: "krateo", KOGConfigurationName: "keycloak-admin", KOGConfigurationNamespace: "krateo-system",
	}
}

type harness struct {
	t     *testing.T
	kube  client.Client
	r     *Reconciler
	state *realmState
	now   time.Time
}

func newEnv(t *testing.T, objs ...client.Object) *harness {
	t.Helper()
	s, err := apis.NewScheme()
	if err != nil {
		t.Fatal(err)
	}
	s.AddKnownTypeWithName(kogGVK, &unstructured.Unstructured{})
	kube := fake.NewClientBuilder().WithScheme(s).WithObjects(objs...).
		WithStatusSubresource(&v1alpha1.AgentClientRequest{}).Build()
	e := &harness{t: t, kube: kube, state: &realmState{}, now: t0}
	e.r = &Reconciler{kube: kube, opts: opts(), state: e.state, log: logging.NewNopLogger(), now: func() time.Time { return e.now }}
	return e
}

func request(clientID string, age time.Duration) *v1alpha1.AgentClientRequest {
	return &v1alpha1.AgentClientRequest{
		ObjectMeta: metav1.ObjectMeta{Name: RequestName(clientID), Namespace: ns, UID: "uid-1"},
		Spec: v1alpha1.AgentClientRequestSpec{ClientID: clientID, RegisteredAt: metav1.NewTime(t0.Add(-age)),
			Decision: v1alpha1.DecisionPending},
	}
}

func (e *harness) kog(r *v1alpha1.AgentClientRequest, mutate func(*unstructured.Unstructured)) *unstructured.Unstructured {
	u := buildKOG(r, ptr(opts()))
	u.SetUID("kog-1")
	if mutate != nil {
		mutate(u)
	}
	return u
}

func ptr[T any](v T) *T { return &v }

func mirrored(u *unstructured.Unstructured) {
	_ = unstructured.SetNestedField(u.Object, "id-1", "status", "id")
	_ = unstructured.SetNestedField(u.Object, "OpenClaw MCP", "status", "name")
	_ = unstructured.SetNestedStringSlice(u.Object, []string{"http://127.0.0.1:8989/oauth/callback"}, "status", "redirectUris")
	_ = unstructured.SetNestedStringSlice(u.Object, []string{"mcp"}, "status", "defaultClientScopes")
	_ = unstructured.SetNestedStringSlice(u.Object, []string{"offline_access"}, "status", "optionalClientScopes")
}

func kogReadyTrue(u *unstructured.Unstructured) {
	_ = unstructured.SetNestedSlice(u.Object, []any{map[string]any{"type": "Ready", "status": "True"}}, "status", "conditions")
}

func (e *harness) reconcile(r *v1alpha1.AgentClientRequest) (*v1alpha1.AgentClientRequest, ctrl.Result) {
	e.t.Helper()
	res, err := e.r.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(r)})
	if err != nil {
		e.t.Fatal(err)
	}
	var got v1alpha1.AgentClientRequest
	if err := e.kube.Get(context.Background(), client.ObjectKeyFromObject(r), &got); err != nil {
		e.t.Fatal(err)
	}
	return &got, res
}

func (e *harness) kogOf(r *v1alpha1.AgentClientRequest) *unstructured.Unstructured {
	u := newKOG()
	if err := e.kube.Get(context.Background(), client.ObjectKeyFromObject(r), u); err != nil {
		e.t.Fatal(err)
	}
	return u
}

func decide(r *v1alpha1.AgentClientRequest, decision, by string) {
	r.Spec.Decision = decision
	r.Annotations = map[string]string{
		accessrequestv1alpha1.AnnotationDecidedBy: by, accessrequestv1alpha1.AnnotationDecidedValue: decision}
}

func TestObservingUntilTheKOGCRMirrorsTheClient(t *testing.T) {
	r := request("c1", time.Hour)
	e := newEnv(t, r)
	got, _ := e.reconcile(r)
	if got.Status.Phase != v1alpha1.PhaseObserving {
		t.Fatalf("no KOG CR: want Observing, got %q", got.Status.Phase)
	}

	// A KOG CR that has not resolved the client (no status.id) is still Observing.
	if err := e.kube.Create(context.Background(), e.kog(r, nil)); err != nil {
		t.Fatal(err)
	}
	if got, _ = e.reconcile(r); got.Status.Phase != v1alpha1.PhaseObserving {
		t.Fatalf("KOG CR without status.id: want Observing, got %q", got.Status.Phase)
	}

	u := e.kogOf(r)
	mirrored(u)
	if err := e.kube.Update(context.Background(), u); err != nil {
		t.Fatal(err)
	}
	got, _ = e.reconcile(r)
	if got.Status.Phase != v1alpha1.PhasePending || got.Status.ClientName != "OpenClaw MCP" ||
		len(got.Status.RedirectURIs) != 1 || got.Status.DefaultClientScopes[0] != "mcp" || got.Status.OptionalClientScopes[0] != "offline_access" {
		t.Fatalf("want Pending with the client's details, got %+v", got.Status)
	}
}

func TestClientNameIsTruncated(t *testing.T) {
	r := request("c1", time.Hour)
	u := newEnv(t).kog(r, mirrored)
	_ = unstructured.SetNestedField(u.Object, strings.Repeat("é", 500), "status", "name")
	e := newEnv(t, r, u)
	got, _ := e.reconcile(r)
	if n := len([]rune(got.Status.ClientName)); n != 200 {
		t.Fatalf("want 200 characters, got %d", n)
	}
}

func TestApprovedEnablesThroughTheKOGCROnlyWithAnAttributedDecision(t *testing.T) {
	r := request("c1", time.Hour)
	e := newEnv(t, r)
	e.kube.Create(context.Background(), e.kog(r, mirrored)) //nolint:errcheck
	e.reconcile(r)

	// No stamp: nothing is written to the KOG CR.
	r.Spec.Decision = v1alpha1.DecisionApproved
	if err := e.kube.Update(context.Background(), withRV(e, r)); err != nil {
		t.Fatal(err)
	}
	got, _ := e.reconcile(r)
	if kogEnabled(e.kogOf(r)) || got.Status.Phase != v1alpha1.PhasePending {
		t.Fatalf("an unattributed approval must do nothing, got phase %q enabled %t", got.Status.Phase, kogEnabled(e.kogOf(r)))
	}
	for name, by := range map[string]string{"service account": "system:serviceaccount:krateo-system:x"} {
		cur := withRV(e, r)
		decide(cur, v1alpha1.DecisionApproved, by)
		if err := e.kube.Update(context.Background(), cur); err != nil {
			t.Fatal(err)
		}
		if _, _ = e.reconcile(r); kogEnabled(e.kogOf(r)) {
			t.Fatalf("%s: a ServiceAccount never decides", name)
		}
	}
	// A stale stamp (another decision's) attributes nothing.
	cur := withRV(e, r)
	decide(cur, v1alpha1.DecisionApproved, "alice")
	cur.Annotations[accessrequestv1alpha1.AnnotationDecidedValue] = v1alpha1.DecisionRejected
	if err := e.kube.Update(context.Background(), cur); err != nil {
		t.Fatal(err)
	}
	if e.reconcile(r); kogEnabled(e.kogOf(r)) {
		t.Fatal("a stale stamp must not be acted on")
	}

	cur = withRV(e, r)
	decide(cur, v1alpha1.DecisionApproved, "alice")
	if err := e.kube.Update(context.Background(), cur); err != nil {
		t.Fatal(err)
	}
	got, _ = e.reconcile(r)
	if !kogEnabled(e.kogOf(r)) || got.Status.DecidedBy != "alice" || got.Status.Phase == v1alpha1.PhaseEnabled {
		t.Fatalf("want enabled=true patched, decidedBy alice, not yet Enabled; got %+v", got.Status)
	}
	// The CR is Ready: the phase follows.
	u := e.kogOf(r)
	kogReadyTrue(u)
	if err := e.kube.Update(context.Background(), u); err != nil {
		t.Fatal(err)
	}
	// Ready alone proves nothing (no observedGeneration): the realm must show the write.
	e.state.set(idp.Snapshot{Untouched: []idp.Registration{{ClientID: "c1"}}})
	if got, _ = e.reconcile(r); got.Status.Phase == v1alpha1.PhaseEnabled {
		t.Fatal("Ready with no admin event after the decision must not read as Enabled")
	}
	e.state.set(idp.Snapshot{Touched: map[string]time.Time{"c1": t0.Add(-time.Hour)}})
	if got, _ = e.reconcile(r); got.Status.Phase == v1alpha1.PhaseEnabled {
		t.Fatal("an admin event from before the decision must not read as Enabled")
	}
	e.state.set(idp.Snapshot{Touched: map[string]time.Time{"c1": t0.Add(5 * time.Second)}})
	if got, _ = e.reconcile(r); got.Status.Phase != v1alpha1.PhaseEnabled {
		t.Fatalf("want Enabled, got %q", got.Status.Phase)
	}
}

func withRV(e *harness, r *v1alpha1.AgentClientRequest) *v1alpha1.AgentClientRequest {
	var cur v1alpha1.AgentClientRequest
	if err := e.kube.Get(context.Background(), client.ObjectKeyFromObject(r), &cur); err != nil {
		e.t.Fatal(err)
	}
	cur.Spec.Decision, cur.Annotations = r.Spec.Decision, r.Annotations
	return &cur
}

func TestRejectedLeavesTheClientDisabled(t *testing.T) {
	r := request("c1", time.Hour)
	e := newEnv(t, r)
	e.kube.Create(context.Background(), e.kog(r, mirrored)) //nolint:errcheck
	e.reconcile(r)
	cur := withRV(e, r)
	decide(cur, v1alpha1.DecisionRejected, "alice")
	if err := e.kube.Update(context.Background(), cur); err != nil {
		t.Fatal(err)
	}
	got, _ := e.reconcile(r)
	if got.Status.Phase != v1alpha1.PhaseRejected || kogEnabled(e.kogOf(r)) || got.Status.DecidedBy != "alice" {
		t.Fatalf("want Rejected, enabled false, decidedBy alice; got %+v", got.Status)
	}
}

func TestAKOGCRThatIsNotTheRequestsIsNeverPatched(t *testing.T) {
	r := request("c1", time.Hour)
	foreign := buildKOG(r, ptr(opts()))
	foreign.SetOwnerReferences(nil) // same name, but not created for this request
	mirrored(foreign)
	decide(r, v1alpha1.DecisionApproved, "alice")
	e := newEnv(t, r, foreign)
	e.state.set(idp.Snapshot{})
	got, _ := e.reconcile(r)
	if kogEnabled(e.kogOf(r)) || got.Status.Phase != v1alpha1.PhaseObserving {
		t.Fatalf("a CR this controller did not create must be ignored, got %+v", got.Status)
	}
}

func TestClientGoneIsTerminal(t *testing.T) {
	r := request("c1", time.Hour)
	e := newEnv(t, r)
	e.state.set(idp.Snapshot{Deleted: map[string]bool{"c1": true}})
	got, _ := e.reconcile(r)
	if got.Status.Phase != v1alpha1.PhaseClientGone {
		t.Fatalf("want ClientGone, got %q", got.Status.Phase)
	}
	cur := withRV(e, got)
	decide(cur, v1alpha1.DecisionApproved, "alice")
	e.kube.Update(context.Background(), cur)                  //nolint:errcheck
	e.kube.Create(context.Background(), e.kog(cur, mirrored)) //nolint:errcheck
	if got, _ = e.reconcile(r); got.Status.Phase != v1alpha1.PhaseClientGone || kogEnabled(e.kogOf(r)) {
		t.Fatalf("ClientGone does nothing more, got %+v", got.Status)
	}
}

func TestCleanupCandidate(t *testing.T) {
	cases := map[string]struct {
		age       time.Duration
		decision  string
		untouched bool
		want      bool
	}{
		"pending, old, untouched":                   {200 * time.Hour, v1alpha1.DecisionPending, true, true},
		"pending, young":                            {10 * time.Hour, v1alpha1.DecisionPending, true, false},
		"rejected, old, untouched":                  {200 * time.Hour, v1alpha1.DecisionRejected, true, true},
		"pending, old, touched by an administrator": {200 * time.Hour, v1alpha1.DecisionPending, false, false},
		"approved and enabled":                      {200 * time.Hour, v1alpha1.DecisionApproved, false, false},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			r := request("c1", c.age)
			e := newEnv(t, r)
			u := e.kog(r, mirrored)
			if c.decision == v1alpha1.DecisionApproved {
				_ = unstructured.SetNestedField(u.Object, true, "spec", "enabled")
				kogReadyTrue(u)
			}
			e.kube.Create(context.Background(), u) //nolint:errcheck
			snap := idp.Snapshot{}
			if c.untouched {
				snap.Untouched = []idp.Registration{{ClientID: "c1"}}
			}
			e.state.set(snap)
			cur := withRV(e, r)
			if c.decision != v1alpha1.DecisionPending {
				decide(cur, c.decision, "alice")
				e.kube.Update(context.Background(), cur) //nolint:errcheck
			}
			got, _ := e.reconcile(r)
			if got.Status.CleanupCandidate != c.want {
				t.Fatalf("want cleanupCandidate %t, got %t (phase %s)", c.want, got.Status.CleanupCandidate, got.Status.Phase)
			}
		})
	}
}

func TestObserveBeforeTheFirstSnapshotKeepsTheCandidateFlag(t *testing.T) {
	r := request("c1", 200*time.Hour)
	r.Status.CleanupCandidate = true
	e := newEnv(t, r)
	e.kube.Create(context.Background(), e.kog(r, mirrored)) //nolint:errcheck
	if got, _ := e.reconcile(r); !got.Status.CleanupCandidate {
		t.Fatal("no snapshot yet: the earlier answer stands")
	}
}

func TestRequestName(t *testing.T) {
	if got := RequestName("bd81e2a0-602d-463d-bf04-7e7088064555"); got != "acr-bd81e2a0-602d-463d-bf04-7e7088064555" {
		t.Fatal(got)
	}
	if got := RequestName("Not A Label/*"); !strings.HasPrefix(got, "acr-") || len(got) != 36 {
		t.Fatal(got)
	}
}

type fakeGW struct {
	snap idp.Snapshot
	err  error
}

func (f fakeGW) Snapshot(context.Context) (idp.Snapshot, error) { return f.snap, f.err }

func TestFilerFilesOneRequestAndOneKOGCRPerUntouchedRegistration(t *testing.T) {
	e := newEnv(t)
	w := make(wake, 10)
	f := &Filer{kube: e.kube, opts: opts(), state: e.state, wake: w, log: logging.NewNopLogger()}
	f.newGateway = func() (idp.SnapshotGateway, error) {
		return fakeGW{snap: idp.Snapshot{Untouched: []idp.Registration{{ClientID: "c1", RegisteredAt: t0.Add(-time.Hour)}}}}, nil
	}
	for range 2 { // idempotent
		if err := f.Once(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	var list v1alpha1.AgentClientRequestList
	if err := e.kube.List(context.Background(), &list); err != nil || len(list.Items) != 1 {
		t.Fatalf("want one request, got %d %v", len(list.Items), err)
	}
	req := list.Items[0]
	if req.Spec.ClientID != "c1" || req.Spec.Decision != v1alpha1.DecisionPending {
		t.Fatalf("unexpected request %+v", req.Spec)
	}
	u := newKOG()
	if err := e.kube.Get(context.Background(), client.ObjectKeyFromObject(&req), u); err != nil {
		t.Fatal(err)
	}
	spec, _, _ := unstructured.NestedMap(u.Object, "spec")
	if spec["clientId"] != "c1" || spec["enabled"] != false || spec["realm"] != "krateo" || !ours(u, &req) {
		t.Fatalf("unexpected KOG CR %+v", u.Object)
	}
}

func TestFilerKeepsTheLastAnswerWhenTheRealmCannotBeRead(t *testing.T) {
	e := newEnv(t)
	f := &Filer{kube: e.kube, opts: opts(), state: e.state, wake: make(wake, 1), log: logging.NewNopLogger()}
	f.newGateway = func() (idp.SnapshotGateway, error) { return fakeGW{err: errors.New("boom")}, nil }
	if err := f.Once(context.Background()); err == nil {
		t.Fatal("want the error")
	}
	if _, known := e.state.get("c1"); known {
		t.Fatal("a failed read must not claim a snapshot")
	}
}

var _ runtime.Object = (*unstructured.Unstructured)(nil)

// enabledRequest returns a request approved by alice and Enabled, its KOG CR
// enabled and Ready, and the realm's admin event after the approval.
func enabledRequest(t *testing.T) (*harness, *v1alpha1.AgentClientRequest) {
	t.Helper()
	r := request("c1", time.Hour)
	e := newEnv(t, r)
	e.kube.Create(context.Background(), e.kog(r, mirrored)) //nolint:errcheck
	e.reconcile(r)
	cur := withRV(e, r)
	decide(cur, v1alpha1.DecisionApproved, "alice")
	if err := e.kube.Update(context.Background(), cur); err != nil {
		t.Fatal(err)
	}
	e.reconcile(r)
	u := e.kogOf(r)
	kogReadyTrue(u)
	if err := e.kube.Update(context.Background(), u); err != nil {
		t.Fatal(err)
	}
	e.state.set(idp.Snapshot{Touched: map[string]time.Time{"c1": t0.Add(5 * time.Second)}})
	if got, _ := e.reconcile(r); got.Status.Phase != v1alpha1.PhaseEnabled {
		t.Fatalf("setup: want Enabled, got %q", got.Status.Phase)
	}
	return e, r
}

func TestRevokeDisablesTheClientAndKeepsTheApproval(t *testing.T) {
	e, r := enabledRequest(t)
	e.now = t0.Add(time.Hour)
	cur := withRV(e, r)
	decide(cur, v1alpha1.DecisionRevoked, "bob")
	if err := e.kube.Update(context.Background(), cur); err != nil {
		t.Fatal(err)
	}
	got, _ := e.reconcile(r)
	if kogEnabled(e.kogOf(r)) || got.Status.Phase != v1alpha1.PhaseEnabled {
		t.Fatalf("want enabled=false patched and not yet Revoked; got phase %q enabled %t", got.Status.Phase, kogEnabled(e.kogOf(r)))
	}
	// Ready alone (it predates the revoke) proves nothing; the old admin event neither.
	if got, _ = e.reconcile(r); got.Status.Phase == v1alpha1.PhaseRevoked {
		t.Fatal("an admin event from before the revoke must not read as Revoked")
	}
	e.state.set(idp.Snapshot{Touched: map[string]time.Time{"c1": t0.Add(time.Hour + 5*time.Second)}})
	got, _ = e.reconcile(r)
	if got.Status.Phase != v1alpha1.PhaseRevoked {
		t.Fatalf("want Revoked, got %q", got.Status.Phase)
	}
	if c := got.Status.GetCondition("Ready"); c.Status != "True" || c.Reason != v1alpha1.ReasonRevoked {
		t.Fatalf("want Ready=True reason Revoked, got %+v", c)
	}
	s := got.Status
	if s.DecidedBy != "alice" || s.DecidedAt == nil || !s.DecidedAt.Time.Equal(t0) {
		t.Fatalf("the approval must be kept; got decidedBy %q decidedAt %v", s.DecidedBy, s.DecidedAt)
	}
	if s.RevokedBy != "bob" || s.RevokedAt == nil || !s.RevokedAt.Time.Equal(t0.Add(time.Hour)) {
		t.Fatalf("want revokedBy bob and revokedAt set; got %q %v", s.RevokedBy, s.RevokedAt)
	}
}

func TestAnUnattributedOrStaleRevokeIsNotActedOn(t *testing.T) {
	e, r := enabledRequest(t)
	cur := withRV(e, r)
	cur.Spec.Decision = v1alpha1.DecisionRevoked // no stamp of this update
	cur.Annotations = nil
	if err := e.kube.Update(context.Background(), cur); err != nil {
		t.Fatal(err)
	}
	got, _ := e.reconcile(r)
	if !kogEnabled(e.kogOf(r)) || got.Status.Phase != v1alpha1.PhaseEnabled || got.Status.RevokedBy != "" || got.Status.RevokedAt != nil {
		t.Fatalf("an unattributed revoke must do nothing; got %+v", got.Status)
	}
	cur = withRV(e, r)
	decide(cur, v1alpha1.DecisionRevoked, "bob")
	cur.Annotations[accessrequestv1alpha1.AnnotationDecidedValue] = v1alpha1.DecisionApproved // the approval's stamp
	if err := e.kube.Update(context.Background(), cur); err != nil {
		t.Fatal(err)
	}
	got, _ = e.reconcile(r)
	if !kogEnabled(e.kogOf(r)) || got.Status.Phase != v1alpha1.PhaseEnabled || got.Status.RevokedAt != nil {
		t.Fatalf("a stale stamp must not be acted on; got %+v", got.Status)
	}
	cur = withRV(e, r)
	decide(cur, v1alpha1.DecisionRevoked, "system:serviceaccount:krateo-system:x")
	if err := e.kube.Update(context.Background(), cur); err != nil {
		t.Fatal(err)
	}
	if e.reconcile(r); !kogEnabled(e.kogOf(r)) {
		t.Fatal("a ServiceAccount never revokes")
	}
}

func TestARevokedCRThatIsEnabledAgainIsDisabledAgain(t *testing.T) {
	e, r := enabledRequest(t)
	cur := withRV(e, r)
	decide(cur, v1alpha1.DecisionRevoked, "bob")
	if err := e.kube.Update(context.Background(), cur); err != nil {
		t.Fatal(err)
	}
	e.reconcile(r)
	e.state.set(idp.Snapshot{Touched: map[string]time.Time{"c1": t0.Add(10 * time.Second)}})
	if got, _ := e.reconcile(r); got.Status.Phase != v1alpha1.PhaseRevoked {
		t.Fatalf("setup: want Revoked, got %q", got.Status.Phase)
	}
	u := e.kogOf(r)
	if err := unstructured.SetNestedField(u.Object, true, "spec", "enabled"); err != nil {
		t.Fatal(err)
	}
	if err := e.kube.Update(context.Background(), u); err != nil {
		t.Fatal(err)
	}
	got, _ := e.reconcile(r)
	if kogEnabled(e.kogOf(r)) || got.Status.Phase != v1alpha1.PhaseRevoked {
		t.Fatalf("want disabled again and still Revoked; got phase %q enabled %t", got.Status.Phase, kogEnabled(e.kogOf(r)))
	}
}

func TestARevokedRequestIsNeverACleanupCandidateAndClientGoneWins(t *testing.T) {
	e, r := enabledRequest(t)
	r.Spec.RegisteredAt = metav1.NewTime(t0.Add(-1000 * time.Hour))
	cur := withRV(e, r)
	cur.Spec.RegisteredAt = r.Spec.RegisteredAt
	decide(cur, v1alpha1.DecisionRevoked, "bob")
	if err := e.kube.Update(context.Background(), cur); err != nil {
		t.Fatal(err)
	}
	e.reconcile(r)
	// Even a snapshot that calls the client untouched (it cannot be) leaves it no candidate.
	e.state.set(idp.Snapshot{Untouched: []idp.Registration{{ClientID: "c1"}}, Touched: map[string]time.Time{"c1": t0.Add(10 * time.Second)}})
	got, _ := e.reconcile(r)
	if got.Status.Phase != v1alpha1.PhaseRevoked || got.Status.CleanupCandidate {
		t.Fatalf("want Revoked and no candidate; got %q %t", got.Status.Phase, got.Status.CleanupCandidate)
	}
	e.state.set(idp.Snapshot{Deleted: map[string]bool{"c1": true}})
	if got, _ = e.reconcile(r); got.Status.Phase != v1alpha1.PhaseClientGone {
		t.Fatalf("ClientGone must win, got %q", got.Status.Phase)
	}
}
