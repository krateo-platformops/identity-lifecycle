package accountinvitation

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/identity-lifecycle/apis/accountinvitation/v1alpha1"
	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/authn"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
	"github.com/krateo-platformops/identity-lifecycle/internal/provisioning"
)

const (
	ns      = "people"
	uid     = "uid-invitation"
	address = "ada@example.com"
)

var (
	errDown      = errors.New("no answer")
	errForbidden = errors.New("forbidden")
)

type account struct {
	id, username, email string
	uids                []string
	enabled             bool
	logouts             int
	links               []string // outside identity providers it is linked to
	creds               []string // the credentials somebody set
	joined              []string // the groups a membership put it in
	mailed              int      // mails the identity provider took for it
}

// world is the API server, the identity provider, authn and the GroupMembership
// controller around one invitation, with a clock the test moves. Every request the
// controller sends passes op, which can refuse it before or after its effect.
type world struct {
	t     *testing.T
	kube  client.Client
	now   time.Time
	opts  Settings
	calls []string // every request, in order

	accounts map[string]*account
	groups   map[string]bool
	mails    []time.Time
	asked    idp.ActionsEmail // what the last mail asked for
	// authn's answers.
	unavailable string // a reason; empty: available
	nameDown    bool   // no answer to a check without a claimant
	unsaid      bool   // an authn that does not say who holds a claimed name
	stale       int    // that many checks without a claimant still answer that the name is claimed
	nameChecks  int    // checks without a claimant
	signedIn    bool
	signedInAs  string        // the username authn holds then; empty: whatever it is asked for
	silent      bool          // an authn before 0.82.0: does not say signedIn
	reserving   authn.Outcome // the answer to a reserve; empty: it works
	releasing   authn.Outcome // the same for a release
	reservedFor string        // the subject the name is reserved for
	// down makes a kind of request fail until it is taken away.
	down map[string]bool
	// refuses is what such a request answers; nil: errDown.
	refuses error
	// trip fails the request with this number once, before or after its effect.
	trip  int
	after bool

	onDisable func()
	// made counts the accounts ever made: an id is never used twice.
	made int
	// breaks makes a failed mail a server error (500); otherwise a mail that fails without a
	// refusal gets no answer at all.
	breaks bool
	// disabledAt and deletedAt are when an account was last disabled and deleted.
	disabledAt, deletedAt time.Time
	// late: a create runs into the controller's timeout, and the account appears only
	// when the test calls appear.
	late   bool
	appear func()
	// before runs right before a request of this kind takes effect.
	before map[string]func()

	// audit takes the records; nil writes none.
	audit *audit.Emitter

	// holdGroups: a GroupMembership ends only when memberships plays its controller.
	holdGroups bool

	events []string
}

func newWorld(t *testing.T, change func(*v1alpha1.AccountInvitation)) *world {
	t.Helper()
	w := &world{t: t, now: time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC), accounts: map[string]*account{},
		groups: map[string]bool{"/team-a": true, "/team-b": true}, down: map[string]bool{},
		opts: Settings{Rules: GroupRules{Allowed: []string{"/team-a", "/team-b"}, Protected: []string{"admins"}},
			Realm: "r", Issuer: "https://idp.example.com/realms/r", PollInterval: time.Minute,
			Mail: idp.ActionsEmail{Actions: []string{idp.ActionVerifyEmail, idp.ActionUpdatePassword}}}}
	inv := &v1alpha1.AccountInvitation{
		ObjectMeta: metav1.ObjectMeta{Name: "ada", Namespace: ns, UID: uid, Generation: 1, CreationTimestamp: metav1.NewTime(w.now), Annotations: map[string]string{v1alpha1.AnnotationInvitedBy: "grace"}},
		Spec:       v1alpha1.AccountInvitationSpec{Username: "ada", Email: address, FirstName: "Ada", LastName: "Example", Groups: []string{"/team-a", "/team-b"}},
	}
	if change != nil {
		change(inv)
	}
	sch := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{v1alpha1.SchemeBuilder.AddToScheme, groupmembershipv1alpha1.SchemeBuilder.AddToScheme, corev1.AddToScheme, userlifecyclev1alpha1.SchemeBuilder.AddToScheme} {
		if err := add(sch); err != nil {
			t.Fatal(err)
		}
	}
	w.kube = fake.NewClientBuilder().WithScheme(sch).WithObjects(inv, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}).
		WithStatusSubresource(&v1alpha1.AccountInvitation{}, &groupmembershipv1alpha1.GroupMembership{}).Build()
	return w
}

func (w *world) op(kind string, effect func() error) error {
	w.calls = append(w.calls, kind)
	if f := w.before[kind]; f != nil {
		delete(w.before, kind)
		f()
	}
	hit := len(w.calls) == w.trip
	if w.down[kind] || hit && !w.after {
		if w.refuses != nil {
			return fmt.Errorf("user ada: %w", w.refuses)
		}
		return errDown
	}
	if err := effect(); err != nil {
		return err
	}
	if hit {
		return errDown
	}
	return nil
}

func (w *world) count(kind string) (n int) {
	for _, c := range w.calls {
		if c == kind {
			n++
		}
	}
	return n
}

// ---- the identity provider

func (w *world) add(username, email string, uids ...string) *account {
	w.made++
	a := &account{id: fmt.Sprintf("id-%d", w.made), username: username, email: email, uids: uids, enabled: true}
	w.accounts[a.id] = a
	return a
}

func (w *world) named(username string) *account {
	for _, a := range w.accounts {
		if a.username == username {
			return a
		}
	}
	return nil
}

func (w *world) LookupUserID(_ context.Context, username string) (id string, err error) {
	err = w.op("lookup", func() error {
		if a := w.named(username); a != nil {
			id = a.id
		}
		return nil
	})
	return id, err
}

func (w *world) UsersWithAttribute(_ context.Context, _, value string) (us []idp.User, err error) {
	err = w.op("search", func() error {
		for _, a := range w.accounts {
			if len(a.uids) == 1 && a.uids[0] == value {
				us = append(us, idp.User{ID: a.id, Username: a.username, Attributes: map[string][]string{AttributeInvitationUID: a.uids}})
			}
		}
		return nil
	})
	return us, err
}

func (w *world) CreateUser(_ context.Context, u idp.NewUser) (id string, wr idp.Write, err error) {
	if w.late {
		w.calls = append(w.calls, "create")
		w.appear = func() { w.add(u.Username, u.Email, u.Attributes[AttributeInvitationUID]...) }
		return "", idp.Write{Method: "POST"}, errDown
	}
	err = w.op("create", func() error {
		for _, a := range w.accounts {
			if a.username == u.Username || a.email == u.Email {
				return fmt.Errorf("409: %w", idp.ErrUserExists)
			}
		}
		id = w.add(u.Username, u.Email, u.Attributes[AttributeInvitationUID]...).id
		return nil
	})
	return id, idp.Write{Method: "POST"}, err
}

func (w *world) ExecuteActionsEmail(_ context.Context, id string, mail idp.ActionsEmail) (idp.Write, error) {
	w.asked = mail
	err := w.op("mail", func() error {
		if w.accounts[id] == nil {
			w.t.Fatalf("a mail for an account that does not exist: %q", id)
		}
		// Whatever happens: one mail for one account, for as long as it exists.
		if w.accounts[id].mailed++; w.accounts[id].mailed > 1 {
			w.t.Errorf("a second mail for one account: %+v", w.accounts[id])
		}
		if !w.accounts[id].enabled {
			w.t.Errorf("a mail for a disabled account: %+v", w.accounts[id])
		}
		w.mails = append(w.mails, w.now)
		return nil
	})
	if err != nil {
		if w.breaks {
			return idp.Write{Method: "PUT", Status: 500}, err
		}
		return idp.Write{Method: "PUT", Status: w.answered(err)}, err
	}
	return idp.Write{Method: "PUT", Status: 204}, nil
}

func (w *world) Disable(_ context.Context, username string) (idp.Write, error) {
	err := w.op("disable", func() error {
		if a := w.named(username); a != nil {
			a.enabled, w.disabledAt = false, w.now
		}
		if w.onDisable != nil {
			w.onDisable()
		}
		return nil
	})
	return idp.Write{Method: "PUT", Status: w.answered(err)}, err
}

func (w *world) Logout(_ context.Context, username string) (idp.Write, error) {
	err := w.op("logout", func() error {
		if a := w.named(username); a != nil {
			a.logouts++
		}
		return nil
	})
	return idp.Write{Method: "POST", Status: w.answered(err)}, err
}

// answered is the status of a request: 204, 403 for one that was refused and none for one that got no answer.
func (w *world) answered(err error) int {
	switch {
	case err == nil:
		return 204
	case errors.Is(err, errForbidden):
		return 403
	}
	return 0
}

func (w *world) AccountEnabled(_ context.Context, id string) (found, enabled bool, err error) {
	err = w.op("read", func() error {
		if a := w.accounts[id]; a != nil {
			found, enabled = true, a.enabled
		}
		return nil
	})
	return found, enabled, err
}

func (w *world) FederatedProviders(_ context.Context, id string) (links []string, err error) {
	err = w.op("links", func() error {
		if a := w.accounts[id]; a != nil {
			links = a.links
		}
		return nil
	})
	return links, err
}

func (w *world) Credentials(_ context.Context, id string) (creds []string, err error) {
	err = w.op("credentials", func() error {
		if a := w.accounts[id]; a != nil {
			creds = a.creds
		}
		return nil
	})
	return creds, err
}

// left are the memberships of this account that are still there.
func (w *world) left(a *account) (n int) {
	for _, gm := range w.gms() {
		if gm.Spec.ExpectedUserID == a.id {
			n++
		}
	}
	return n
}

// DeleteUser refuses what must never happen: deleting an account that is still open, or
// one whose memberships are still there.
func (w *world) DeleteUser(_ context.Context, id string) (idp.Write, error) {
	status := 204
	err := w.op("delete user", func() error {
		a := w.accounts[id]
		if a == nil {
			status = 404
			return nil
		}
		other := w.named(w.signedInAs) // who signed in is somebody else
		if a.enabled || a.logouts == 0 || w.left(a) != 0 || w.signedIn && (other == nil || other == a) {
			w.t.Errorf("deleted too early or without right: %+v, %d memberships, signed in %v", a, w.left(a), w.signedIn)
		}
		delete(w.accounts, id)
		w.deletedAt = w.now
		return nil
	})
	if err != nil {
		status = w.answered(err)
	}
	return idp.Write{Method: "DELETE", Status: status}, err
}

func (w *world) GroupExists(_ context.Context, path string) (ok bool, err error) {
	err = w.op("group", func() error { ok = w.groups[path]; return nil })
	return ok, err
}

// ---- authn

func (w *world) Address() string { return "https://authn.example.com" }

func (w *world) Check(_ context.Context, name string, c *authn.Claimant) (v authn.Verdict, wr authn.Write, err error) {
	err = w.op("check", func() error {
		if c != nil && !complete(*c) {
			return &authn.Error{Class: authn.ClassRejected, Status: 400, Cause: "InvalidRequestBody"}
		}
		signedIn := w.signedIn && (w.signedInAs == "" || w.signedInAs == name)
		if c == nil {
			w.nameChecks++
			if w.nameDown {
				return &authn.Error{Class: authn.ClassUnavailable, Status: 503, Cause: "Unavailable"}
			}
		}
		switch {
		// Without a claimant a claim is all that is said, whatever else holds the name.
		case c == nil && (signedIn || w.reservedFor != ""):
			v = authn.Verdict{Reason: authn.ReasonNameClaimed}
		case c == nil && w.stale > 0:
			w.stale--
			v = authn.Verdict{Reason: authn.ReasonNameClaimed}
		case c != nil && (signedIn || w.reservedFor != "" && w.reservedFor == c.Subject):
			v = authn.Verdict{Reason: authn.ReasonNameClaimed, ClaimedBy: authn.ClaimedByYou, SignedIn: authn.SignedInNo}
			if signedIn {
				v.SignedIn = authn.SignedInYes
			}
			if w.silent {
				v.SignedIn = authn.SignedInUnknown
			}
		case w.unavailable != "":
			v = authn.Verdict{Reason: w.unavailable}
			if c != nil && v.Reason == authn.ReasonNameClaimed && !w.unsaid {
				v.ClaimedBy = authn.ClaimedByAnother
			}
		default:
			v = authn.Verdict{Available: true}
		}
		return nil
	})
	return v, authn.Write{Method: "POST", Status: 200}, err
}

// complete is authn's own rule: a claimant that misses a field is a 400, on all three calls.
func complete(c authn.Claimant) bool { return c.Strategy != "" && c.Issuer != "" && c.Subject != "" }

func (w *world) Reserve(_ context.Context, name string, c authn.Claimant) (authn.Result, authn.Write) {
	res := authn.Result{Outcome: authn.Reserved, Username: name}
	if err := w.op("reserve", func() error {
		if !complete(c) {
			res.Outcome, res.Cause = authn.Misconfigured, "InvalidRequestBody"
			return nil
		}
		if w.reserving != "" {
			res.Outcome, res.Cause = w.reserving, "NameClaimed"
			return nil
		}
		w.reservedFor = c.Subject
		return nil
	}); err != nil {
		res.Outcome, res.Cause = authn.Unavailable, "Transport"
	}
	return res, authn.Write{Method: "POST"}
}

func (w *world) Release(_ context.Context, name string, c authn.Claimant) (authn.Result, authn.Write) {
	res := authn.Result{Outcome: authn.Released, Username: name}
	if err := w.op("release", func() error {
		switch {
		case !complete(c):
			res.Outcome, res.Cause = authn.Misconfigured, "InvalidRequestBody"
		case w.releasing != "":
			res.Outcome, res.Cause = w.releasing, "UsernameReserveNotAllowed"
		case w.signedIn && (w.signedInAs == "" || w.signedInAs == name):
			res.Outcome = authn.InUse
		case w.reservedFor == c.Subject:
			w.reservedFor = ""
		}
		return nil
	}); err != nil {
		res.Outcome, res.Cause = authn.Unavailable, "Transport"
	}
	return res, authn.Write{Method: "POST"}
}

// ---- the recorder

type recorder struct{ w *world }

func (r recorder) Event(_ runtime.Object, e plumbingevent.Event) {
	r.w.events = append(r.w.events, fmt.Sprintf("%+v", e))
}

func (r recorder) WithAnnotations(...string) plumbingevent.Recorder { return r }

// ---- driving

// reconciler is a fresh one each time: nothing but the stored status is remembered.
func (w *world) reconciler() *Reconciler {
	kube := interceptor.NewClient(w.kube.(client.WithWatch), interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, o client.Object, opts ...client.CreateOption) error {
			if w.holdGroups {
				o.SetFinalizers([]string{"test/leave"})
			}
			if o.GetUID() == "" {
				o.SetUID(types.UID("uid-of-" + o.GetName())) // as the API server does
			}
			return w.op("k8s create", func() error { return c.Create(ctx, o, opts...) })
		},
		Update: func(ctx context.Context, c client.WithWatch, o client.Object, opts ...client.UpdateOption) error {
			return w.op("k8s update", func() error { return c.Update(ctx, o, opts...) })
		},
		Delete: func(ctx context.Context, c client.WithWatch, o client.Object, opts ...client.DeleteOption) error {
			return w.op("k8s delete", func() error { return c.Delete(ctx, o, opts...) })
		},
		SubResourceUpdate: func(ctx context.Context, c client.Client, sub string, o client.Object, opts ...client.SubResourceUpdateOption) error {
			if inv, ok := o.(*v1alpha1.AccountInvitation); ok {
				w.written(inv)
			}
			return w.op("k8s status", func() error { return c.SubResource(sub).Update(ctx, o, opts...) })
		},
	})
	r := NewReconciler(&provisioning.Steps{Gateway: w, Address: "https://idp.example.com", Names: w, Reservations: w, Kube: kube, Reader: w.kube, Audit: w.audit}, w, w, w, w.opts, logging.NewNopLogger(), recorder{w})
	r.now = func() time.Time { return w.now }
	return r
}

func (w *world) get() *v1alpha1.AccountInvitation {
	inv := &v1alpha1.AccountInvitation{}
	if err := w.kube.Get(context.Background(), types.NamespacedName{Namespace: ns, Name: "ada"}, inv); err != nil {
		return nil
	}
	return inv
}

// pass reconciles once and checks what must hold after every pass.
func (w *world) pass() (reconcile.Result, error) {
	w.t.Helper()
	res, err := w.reconciler().Reconcile(context.Background(), reconcile.Request{NamespacedName: types.NamespacedName{Namespace: ns, Name: "ada"}})
	inv := w.get()
	if inv == nil {
		return res, err
	}
	st := inv.Status
	if st.NextAttemptAt != nil && st.Phase != v1alpha1.PhaseCreating {
		w.t.Errorf("a next attempt in phase %q", st.Phase)
	}
	if st.Phase == v1alpha1.PhaseFailed {
		a := w.accounts[st.KeycloakUserID]
		// Somebody may have deleted the account meanwhile: the message says so then, and the
		// id stays, because the withdrawal needs it.
		gone := a == nil && strings.HasSuffix(inv.GetCondition(commonv1.TypeReady).Message, "; the account no longer exists")
		if (st.KeycloakUserID != "") != (a != nil && !a.enabled || gone) {
			w.t.Errorf("failed with user id %q: want one only for an account, and that disabled", st.KeycloakUserID)
		}
		// Only a creation that never answered may hold a failed invitation without an account.
		if st.KeycloakUserID == "" && st.Replacement == nil && err == nil && len(inv.Finalizers) != 0 && w.appear == nil && w.trip == 0 {
			w.t.Error("failed without an account, but held by a finalizer")
		}
	}
	said := inv.GetCondition(commonv1.TypeReady).Message + strings.Join(w.events, "\n")
	for _, secret := range []string{address, "id-1", "id-2", "id-3", errDown.Error()} {
		if strings.Contains(said, secret) {
			w.t.Errorf("a message or an event says %q: %s", secret, said)
		}
	}
	return res, err
}

// written checks every status that is written.
func (w *world) written(inv *v1alpha1.AccountInvitation) {
	w.t.Helper()
	st, ready := inv.Status, inv.GetCondition(commonv1.TypeReady)
	over := !inv.DeletionTimestamp.IsZero() || st.Phase == v1alpha1.PhaseFailed || st.Phase == v1alpha1.PhaseWithdrawn
	if st.Replacement != nil && !over && ready.Status == metav1.ConditionFalse && ready.Reason != v1alpha1.ReasonReplacingAccount &&
		ready.Reason != v1alpha1.ReasonMailOutcomeUnknown && ready.Reason != v1alpha1.ReasonNotReplaced {
		w.t.Errorf("while the account is replaced the reason is %s (%s)", ready.Reason, ready.Message)
	}
	if st.ResendEffect == "" {
		w.t.Errorf("a status without resendEffect, phase %q", st.Phase)
	}
	if st.ResendEffect == "Replace" && (over || st.Replacement != nil || st.Phase == v1alpha1.PhaseSignedIn || st.KeycloakUserID == "") {
		w.t.Errorf("resendEffect %q in phase %q, replacement %+v", st.ResendEffect, st.Phase, st.Replacement)
	}
	if st.NotReplacedCause != "" && ready.Reason != v1alpha1.ReasonNotReplaced {
		w.t.Errorf("a cause %q with reason %s", st.NotReplacedCause, ready.Reason)
	}
	if st.AccountDisabled && ready.Reason != v1alpha1.ReasonSignedInDuringReplacement && ready.Reason != v1alpha1.ReasonNotReplaced {
		w.t.Errorf("accountDisabled with reason %s", ready.Reason)
	}
}

// memberships plays the GroupMembership controller and the KOG.
func (w *world) memberships() {
	for _, gm := range w.gms() {
		if !gm.DeletionTimestamp.IsZero() {
			gm.Finalizers = nil
			if err := w.kube.Update(context.Background(), gm); err != nil {
				w.t.Fatal(err)
			}
			continue
		}
		holder := w.named(gm.Spec.Username)
		why := commonv1.ConditionReason("")
		switch {
		case gm.Spec.ExpectedUserID == "":
			w.t.Fatalf("GroupMembership %s says nothing about whose it is", gm.Name)
		case holder == nil:
			why = groupmembershipv1alpha1.ReasonUserNotFound
		case holder.id != gm.Spec.ExpectedUserID:
			why = groupmembershipv1alpha1.ReasonUserIDMismatch
		case !w.groups[gm.Spec.Group]:
			why = groupmembershipv1alpha1.ReasonGroupNotFound
		}
		gm.Status.Member, gm.Status.Phase = ptr.To(why == ""), groupmembershipv1alpha1.PhaseMember
		gm.Status.Conditions = nil
		if why != "" {
			gm.Status.Phase = groupmembershipv1alpha1.PhasePending
			gm.Status.SetConditions(commonv1.Condition{Type: commonv1.TypeReady, Status: metav1.ConditionFalse, Reason: why})
		} else {
			holder.joined = append(holder.joined, gm.Spec.Group)
		}
		if err := w.kube.Status().Update(context.Background(), gm); err != nil {
			w.t.Fatal(err)
		}
	}
}

func (w *world) gms() (all []*groupmembershipv1alpha1.GroupMembership) {
	l := &groupmembershipv1alpha1.GroupMembershipList{}
	if err := w.kube.List(context.Background(), l, client.InNamespace(ns)); err != nil {
		w.t.Fatal(err)
	}
	for i := range l.Items {
		all = append(all, &l.Items[i])
	}
	return all
}

// until reconciles, with the time each pass asks for, until done.
func (w *world) until(what string, done func(*v1alpha1.AccountInvitation) bool) {
	w.t.Helper()
	for range 60 {
		if done(w.get()) {
			return
		}
		res, err := w.pass()
		w.memberships()
		if err != nil {
			w.now = w.now.Add(time.Second)
		} else {
			w.now = w.now.Add(res.RequeueAfter)
		}
	}
	w.t.Fatalf("never %s: %+v", what, w.get())
}

func phase(p string) func(*v1alpha1.AccountInvitation) bool {
	return func(inv *v1alpha1.AccountInvitation) bool { return inv != nil && inv.Status.Phase == p }
}

func gone(inv *v1alpha1.AccountInvitation) bool { return inv == nil }

func (w *world) annotate(k, v string) {
	inv := w.get()
	inv.Annotations[k] = v
	if err := w.kube.Update(context.Background(), inv); err != nil {
		w.t.Fatal(err)
	}
}

// delete asks for the deletion; from then on the clock counts from the API server's stamp.
func (w *world) delete() {
	if err := w.kube.Delete(context.Background(), w.get()); err != nil {
		w.t.Fatal(err)
	}
	if inv := w.get(); inv != nil {
		w.now = inv.DeletionTimestamp.Time
	}
}

// ends asserts the phase and the Ready reason after one pass.
func (w *world) ends(phase string, reason commonv1.ConditionReason) *v1alpha1.AccountInvitation {
	w.t.Helper()
	if _, err := w.pass(); err != nil {
		w.t.Fatal(err)
	}
	inv := w.get()
	if got := inv.GetCondition(commonv1.TypeReady); inv.Status.Phase != phase || got.Reason != reason {
		w.t.Fatalf("want %s/%s, got %s/%s: %s", phase, reason, inv.Status.Phase, got.Reason, got.Message)
	}
	return inv
}
