package accessrequest

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm/hubspot"
	"github.com/krateo-platformops/identity-lifecycle/internal/consent"
)

// The sequence that erases the contact of a refused person who ticked the newsletter and makes it again with only a name and the address.
// The CRM is a stand-in that behaves as measured: an erase takes the subscription with it and stays visible for a moment, a form makes a
// contact with a new id.

var errInjected = errors.New("injected failure")

type recContact struct {
	id, email string
	created   time.Time
	props     map[string]string // what the CRM holds besides: written by UpdateContact, or set by a test (lifecyclestage, num_associated_deals)
}

// recGateway is a small HubSpot: contacts by id and address, the subscription of an address, the form, the erase.
type recGateway struct {
	hubspot.Gateway
	mu       sync.Mutex
	now      func() time.Time
	contacts map[string]*recContact
	ghosts   map[string]*recGhost // erased contacts that are still visible for a few lookups
	sub      map[string]string
	nextID   int
	lag      int // how many lookups an erased contact stays visible for

	formStatus int // non-zero: the form is refused with this status
	marketing  string
	onCall     map[string]func() // one-shot hooks, run when a call of that kind comes in
	onStep     func(kind string) // runs on every call (it must take g.mu itself)

	calls                           []string
	erased, formsSent, subscribed   int // applied effects
	eraseCalls, formCalls, setCalls int
	submissions                     []hubspot.Submission
	failSet                         int      // the next subscriptions fail before their effect
	subscriptionTexts               []string // the explanation each subscription was set with
	lastErasedID                    string

	// interruptions: counting turns on the numbering of the calls; the failAt-th fails before its effect, or (failAfter, for a write) after
	// it, with the answer lost.
	counting     bool
	n, failAt    int
	failAfter    bool
	afterPending bool
	writeKinds   map[string]bool
	kindsInOrder []string
}

type recGhost struct {
	c    *recContact
	left int
}

func newRecGateway(now func() time.Time, form time.Time, email string) *recGateway {
	g := &recGateway{now: now, contacts: map[string]*recContact{}, ghosts: map[string]*recGhost{}, sub: map[string]string{}, nextID: 100, marketing: "true",
		onCall: map[string]func(){}, writeKinds: map[string]bool{"erase": true, "form": true, "setsub": true}}
	g.contacts["42"] = &recContact{id: "42", email: email, created: form.Add(time.Second)}
	g.sub[email] = "SUBSCRIBED"
	return g
}

// step counts the call, runs the hooks and says whether it fails before any effect (a lost answer is reported after the effect by lost()).
func (g *recGateway) step(kind string) error {
	g.mu.Lock()
	g.calls = append(g.calls, kind)
	hook := g.onCall[kind]
	delete(g.onCall, kind)
	step := g.onStep
	var err error
	if g.counting {
		g.n++
		g.kindsInOrder = append(g.kindsInOrder, kind)
		if g.n == g.failAt {
			if g.failAfter && g.writeKinds[kind] {
				g.afterPending = true
			} else {
				err = errInjected
			}
		}
	}
	g.mu.Unlock()
	if hook != nil {
		hook()
	}
	if step != nil {
		step(kind)
	}
	return err
}

func (g *recGateway) lost() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.afterPending {
		g.afterPending = false
		return errInjected
	}
	return nil
}

// lookup finds a contact: live first, then an erased one that is still visible (that uses one lookup of its window).
func (g *recGateway) lookup(match func(*recContact) bool) *recContact {
	for _, c := range g.contacts {
		if match(c) {
			return c
		}
	}
	for _, gh := range g.ghosts {
		if gh.left > 0 && match(gh.c) {
			gh.left--
			return gh.c
		}
	}
	return nil
}

func (g *recGateway) FindContact(_ context.Context, _ string, ref hubspot.ContactRef) (*hubspot.Contact, hubspot.Write, error) {
	if err := g.step("find"); err != nil {
		return nil, hubspot.Write{}, err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	c := g.lookup(func(x *recContact) bool {
		return (ref.ID != "" && x.id == ref.ID) || (ref.ID == "" && x.email == ref.Email)
	})
	if c == nil {
		return nil, hubspot.Write{}, nil
	}
	return &hubspot.Contact{ID: c.id, CreatedAt: c.created}, hubspot.Write{}, nil
}

func (g *recGateway) ReadContact(_ context.Context, _ string, ref hubspot.ContactRef, names []string) (*hubspot.Contact, hubspot.Write, error) {
	if err := g.step("read"); err != nil {
		return nil, hubspot.Write{}, err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	c := g.lookup(func(x *recContact) bool { return x.id == ref.ID })
	if c == nil {
		return nil, hubspot.Write{}, nil
	}
	ct := &hubspot.Contact{ID: c.id, CreatedAt: c.created, Props: map[string]string{}}
	for _, n := range names {
		switch n {
		case hubspot.PropertyEmail:
			ct.Props[n] = c.email
		case hubspot.PropertyLifecycleStage:
			ct.Props[n] = "lead"
			if v, ok := c.props[n]; ok {
				ct.Props[n] = v
			}
		case hubspot.PropertyAccess, hubspot.PropertyDealCount, hubspot.PropertyEmailOptOut:
			ct.Props[n] = c.props[n]
		case hubspot.PropertyMarketableStatus:
			ct.Props[n] = g.marketing
		}
	}
	return ct, hubspot.Write{}, nil
}

func (g *recGateway) Subscribed(_ context.Context, _, email string, _ int64) (hubspot.Subscription, hubspot.Write, error) {
	if err := g.step("subscribed"); err != nil {
		return hubspot.Subscription{}, hubspot.Write{}, err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	st := g.sub[email]
	if st == "" {
		st = "NO_ENTRY"
	}
	return hubspot.Subscription{Subscribed: st == "SUBSCRIBED", Status: st}, hubspot.Write{}, nil
}

func (g *recGateway) EraseContact(_ context.Context, _, id string) (hubspot.Write, error) {
	if err := g.step("erase"); err != nil {
		return hubspot.Write{}, err
	}
	g.mu.Lock()
	g.eraseCalls++
	if c, ok := g.contacts[id]; ok {
		delete(g.contacts, id)
		delete(g.sub, c.email) // the erase takes the subscription with it (measured)
		g.ghosts[id] = &recGhost{c: c, left: g.lag}
		g.erased++
		g.lastErasedID = id
	}
	g.mu.Unlock()
	if err := g.lost(); err != nil {
		return hubspot.Write{Method: http.MethodPost}, err
	}
	return hubspot.Write{Method: http.MethodPost, Status: 204}, nil
}

func (g *recGateway) SubmitForm(_ context.Context, s hubspot.Submission) (hubspot.Write, error) {
	if err := g.step("form"); err != nil {
		return hubspot.Write{}, err
	}
	g.mu.Lock()
	g.formCalls++
	if g.formStatus != 0 {
		st := g.formStatus
		g.mu.Unlock()
		return hubspot.Write{Method: http.MethodPost, Status: st}, fmt.Errorf("hubspot: submit form: unexpected status %d", st)
	}
	g.submissions = append(g.submissions, s)
	exists := false
	for _, c := range g.contacts {
		if c.email == s.Email {
			exists = true
		}
	}
	if !exists {
		g.nextID++
		id := fmt.Sprint(g.nextID)
		g.contacts[id] = &recContact{id: id, email: s.Email, created: g.now()}
		g.formsSent++
	}
	g.mu.Unlock()
	if err := g.lost(); err != nil {
		return hubspot.Write{Method: http.MethodPost}, err
	}
	return hubspot.Write{Method: http.MethodPost, Status: 200}, nil
}

func (g *recGateway) SetSubscription(_ context.Context, _, email string, _ int64, explanation string) (hubspot.Write, error) {
	if err := g.step("setsub"); err != nil {
		return hubspot.Write{}, err
	}
	g.mu.Lock()
	if g.failSet > 0 { // a failure before any effect
		g.failSet--
		g.mu.Unlock()
		return hubspot.Write{}, errInjected
	}
	g.setCalls++
	g.subscriptionTexts = append(g.subscriptionTexts, explanation)
	g.sub[email] = "SUBSCRIBED"
	g.subscribed++
	g.mu.Unlock()
	if err := g.lost(); err != nil {
		return hubspot.Write{Method: http.MethodPost}, err
	}
	return hubspot.Write{Method: http.MethodPost, Status: 200}, nil
}

// UpdateContact stores the properties on the live contact (by id, or by address): the real RecordOutcome writes the refusal through it.
func (g *recGateway) UpdateContact(_ context.Context, _ string, ref hubspot.ContactRef, props map[string]string) (hubspot.Write, error) {
	if err := g.step("update"); err != nil {
		return hubspot.Write{}, err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, c := range g.contacts {
		if (ref.ID != "" && c.id == ref.ID) || (ref.ID == "" && c.email == ref.Email) {
			if c.props == nil {
				c.props = map[string]string{}
			}
			for k, v := range props {
				c.props[k] = v
			}
			return hubspot.Write{Method: http.MethodPatch, Status: 200}, nil
		}
	}
	return hubspot.Write{Method: http.MethodPatch, Status: 404}, errors.New("hubspot: no such contact")
}

func (g *recGateway) FormsAddress() string { return "https://forms.example.invalid" }
func (g *recGateway) APIAddress() string   { return "https://api.example.invalid" }

func (g *recGateway) live() []*recContact {
	g.mu.Lock()
	defer g.mu.Unlock()
	var out []*recContact
	for _, c := range g.contacts {
		out = append(out, c)
	}
	return out
}

func (g *recGateway) count(kind string) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	n := 0
	for _, c := range g.calls {
		if c == kind {
			n++
		}
	}
	return n
}

// recHarness is the retention harness for a refused request whose subscribed contact the copy made, held by a recGateway, with a kube client
// that can lose a write.
type recHarness struct {
	*retHarness
	gw      *recGateway
	email   string
	kubeN   int
	kubeAt  int
	counted bool
	kinds   []string
}

func newRecHarness(t *testing.T, mutate func(*accessrequestv1alpha1.AccessRequest), cfgs ...func(*hubspot.Config)) *recHarness {
	t.Helper()
	form := at0(2 * retentionWindow)
	h := hsRetHarnessFor(t, accessrequestv1alpha1.DecisionRejected, accessrequestv1alpha1.CRMContactAbsent, &fakeGateway{}, form, true)
	cr := h.mustExist("old")
	if mutate != nil {
		mutate(cr)
		if err := h.kube.Update(context.Background(), cr); err != nil {
			t.Fatal(err)
		}
	}
	rh := &recHarness{retHarness: h, email: cr.Spec.Email}
	rh.gw = newRecGateway(func() time.Time { return h.now }, *form, rh.email)
	rh.gw.lag = 2
	cfg := hubspot.Config{NewsletterSubscriptionTypeID: 7, AfterRejection: hubspot.RemovalErase, AfterApproval: hubspot.RemovalErase, NewsletterConsentText: "I want the newsletter"}
	for _, f := range cfgs {
		f(&cfg)
	}
	h.ret.c.crm = hubspot.NewProviderOn(rh.gw, cfg, tokenPath(t))
	wc, ok := h.kube.(client.WithWatch)
	if !ok {
		t.Fatal("the harness client cannot be wrapped")
	}
	lose := func(kind string) error {
		if !rh.counted {
			return nil
		}
		rh.kubeN++
		rh.kinds = append(rh.kinds, kind)
		if rh.kubeN == rh.kubeAt {
			return errInjected
		}
		return nil
	}
	// The contact looks as in life: the refusal was written to it by the real RecordOutcome before the clean-up (access "rejected").
	if _, err := h.ret.c.crm.RecordOutcome(context.Background(), crmRequest(cr), crm.Outcome{Access: crm.AccessRejected, ContactBeforeCopy: crm.ContactAbsent}); err != nil {
		t.Fatal(err)
	}
	if got := rh.gw.contacts["42"].props[hubspot.PropertyAccess]; got != crm.AccessRejected {
		t.Fatalf("the refusal is not on the contact: access %q", got)
	}
	rh.gw.calls = nil
	h.ret.c.kube = interceptor.NewClient(wc, interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if err := lose("create"); err != nil {
				return err
			}
			if obj.GetUID() == "" { // as the API server does; the fake client does not
				obj.SetUID(types.UID("uid-" + nameToUID(obj.GetName())))
			}
			return c.Create(ctx, obj, opts...)
		},
		Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			if err := lose("delete"); err != nil {
				return err
			}
			return c.Delete(ctx, obj, opts...)
		},
		Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
			if err := lose("patch"); err != nil {
				return err
			}
			return c.Patch(ctx, obj, patch, opts...)
		},
		SubResourcePatch: func(ctx context.Context, c client.Client, sub string, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
			if err := lose("status"); err != nil {
				return err
			}
			return c.SubResource(sub).Patch(ctx, obj, patch, opts...)
		},
	})
	return rh
}

// checkInvariants: (A) a contact that we made and subscribed has an object; (B) the old object is never ended before the new one exists.
// Not for an approved request: an approved person is kept, and the new contact's object is ended at the end of the sequence on purpose.
func (h *recHarness) checkInvariants() {
	h.t.Helper()
	if cr, ok := h.get("old"); ok && cr.Spec.Decision == accessrequestv1alpha1.DecisionApproved {
		return
	}
	var newID string
	for _, c := range h.gw.live() {
		if c.id != "42" {
			newID = c.id
		}
	}
	if newID == "" {
		return
	}
	_, there := h.subscriber(newID)
	if o, ok := h.subscriber("42"); ok && o.Status.Result == accessrequestv1alpha1.CRMSubscriberRecreated && !there {
		if cr, ok := h.get("old"); ok && cr.Status.CRM != nil && cr.Status.CRM.RecreatePhase != accessrequestv1alpha1.CRMRecreateTaken {
			h.t.Fatal("the old object was ended before the object of the new contact exists")
		}
	}
	if h.gw.subscribed > 0 && !there {
		if cr, ok := h.get("old"); ok && cr.Status.CRM != nil && cr.Status.CRM.RecreatePhase != accessrequestv1alpha1.CRMRecreateTaken {
			h.t.Fatal("a contact we made is subscribed and has no object")
		}
	}
}

// cleanCallOrder is the order of the CRM calls of a run with nothing interrupted.
func cleanCallOrder(t *testing.T, lag int) []string {
	t.Helper()
	c := newRecHarness(t, nil)
	c.gw.lag = lag
	c.drive(30)
	return append([]string(nil), c.gw.kindsInOrder...)
}

// nth is the 1-based number of the n-th (counting from the first) call of the kind; the last one when last is set.
func nth(kinds []string, kind string, last bool) int {
	at := 0
	for i, k := range kinds {
		if k == kind {
			at = i + 1
			if !last {
				return at
			}
		}
	}
	return at
}

// pass is one sweep of the retention then one pass of the watcher (the watcher's own calls are not counted for the interruptions).
func (h *recHarness) pass() {
	h.t.Helper()
	h.gw.counting, h.counted = true, true
	_ = h.ret.sweep(context.Background())
	h.gw.counting, h.counted = false, false
	h.checkInvariants() // before the watcher: it deletes an ended object at once
	w := newSubscriberWatch(h.ret, 0)
	if w != nil {
		_ = w.pass(context.Background())
	}
}

// drive passes (each an hour and a bit later, past the back-off) until the request is gone and the old object has ended.
func (h *recHarness) drive(max int) int {
	h.t.Helper()
	for i := 1; i <= max; i++ {
		h.pass()
		h.now = h.now.Add(time.Hour + time.Minute)
		if _, ok := h.get("old"); !ok {
			if _, there := h.subscriber("42"); !there {
				return i
			}
		}
	}
	return max
}

func (r *recEvents) count(reason plumbingevent.Reason) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, e := range r.ev {
		if e.Reason == reason {
			n++
		}
	}
	return n
}

// assertSequenceDone is what the end of the sequence must look like, whatever was interrupted on the way.
func (h *recHarness) assertSequenceDone() {
	h.t.Helper()
	if cr, ok := h.get("old"); ok {
		h.t.Logf("the request is still there: status.crm %+v", cr.Status.CRM)
		h.t.Logf("conditions %+v", cr.Status.Conditions)
		for _, id := range []string{"42", "101", "102"} {
			if o, ok := h.subscriber(id); ok {
				h.t.Logf("object %s: spec %+v status %+v recreate %+v", id, o.Spec, o.Status, o.Status.Recreate)
			}
		}
		h.t.Logf("kubernetes writes %v; CRM calls %v; live %+v", h.kinds, h.gw.calls, h.gw.live())
	}
	h.mustBeDeleted("old")
	live := h.gw.live()
	if len(live) != 1 || live[0].id == "42" || live[0].email != h.email {
		h.t.Fatalf("live contacts: %+v, want exactly one new contact at the address", live)
	}
	if h.gw.sub[h.email] != "SUBSCRIBED" {
		h.t.Fatalf("subscription %q, want SUBSCRIBED", h.gw.sub[h.email])
	}
	if h.gw.erased != 1 || h.gw.lastErasedID != "42" {
		h.t.Fatalf("erased %d times (last %q), want once, the old contact", h.gw.erased, h.gw.lastErasedID)
	}
	if h.gw.formsSent != 1 || h.gw.subscribed != 1 {
		h.t.Fatalf("contacts made %d, subscriptions set %d, want one each", h.gw.formsSent, h.gw.subscribed)
	}
	for _, s := range h.gw.submissions {
		if s.Email != h.email || s.FirstName != "Ada" || s.LastName != "Lovelace" || s.Company != "" || s.Country != "" || s.Phone != "" || s.UseCase != "" || s.Username != "" ||
			s.ConsentNewsletter || s.ConsentProcessing || s.ProcessingKind != hubspot.ProcessingNotice {
			h.t.Fatalf("the form carried more than a name and the address (or a legal part): %+v", s)
		}
	}
	if _, ok := h.subscriber("42"); ok {
		h.t.Fatal("the object of the erased contact is still there")
	}
	o, ok := h.subscriber(live[0].id)
	if !ok || o.Spec.Removal != accessrequestv1alpha1.CRMSubscriberRemovalErase || o.Status.Result != "" || (o.Status.Recreate != nil && o.Status.Recreate.Phase != "") {
		h.t.Fatalf("the new contact is not watched as it must be: %+v ok=%v", o, ok)
	}
}

func hasRequestPhase(h *recHarness) string {
	cr, ok := h.get("old")
	if !ok || cr.Status.CRM == nil {
		return ""
	}
	return cr.Status.CRM.RecreatePhase
}

// ---------------------------------------------------------------------------------------------------------------------------------------

// The way through: the contact is erased by its id, made again with a name and the address only, the new contact has its object, the person
// is subscribed again, the old object ends, the request goes.
func TestARefusedSubscriberIsErasedAndMadeAgain(t *testing.T) {
	cat := consentCatalog()
	rec := consentRecordWithText(cat, true)
	h := newRecHarness(t, func(cr *accessrequestv1alpha1.AccessRequest) { cr.Spec.Consent = rec })
	h.ret.c.opts.Consent = cat
	h.gw.lag = 0
	// The order that matters: the old object is muted before the erase, the new object exists before the person is subscribed.
	h.gw.onCall["erase"] = func() {
		if o, ok := h.subscriber("42"); !ok || o.Status.Recreate == nil || o.Status.Recreate.Phase != accessrequestv1alpha1.CRMRecreateIntended {
			t.Error("the contact is erased before its object is muted")
		}
	}
	h.gw.onCall["setsub"] = func() {
		live := h.gw.live()
		if len(live) != 1 {
			t.Errorf("live contacts at the subscription: %+v", live)
			return
		}
		if _, ok := h.subscriber(live[0].id); !ok {
			t.Error("the person is subscribed before the object of the new contact exists")
		}
	}
	n := h.drive(12)
	h.assertSequenceDone()
	found := false
	h.sink.mu.Lock()
	for _, e := range append(append([]audit.Event(nil), h.sink.events...), h.sink.recorded...) {
		if e.Action == auditActionCRMCleanup && e.RecordPhase == audit.RecordPhaseResult && e.Message == bodyCRMRecreated {
			found = true
		}
	}
	h.sink.mu.Unlock()
	if !found {
		t.Fatalf("no result record of the cleanup says %q", bodyCRMRecreated)
	}
	live := h.gw.live()[0]
	o, _ := h.subscriber(live.id)
	if c := o.Spec.Consent; c == nil || c.Version != rec.Newsletter.Version || c.SHA256 != rec.Newsletter.SHA256 || c.Text != "EXAMPLE newsletter text" || c.At.Unix() != rec.Newsletter.At.Unix() {
		t.Fatalf("the consent of the tick is not on the new object: %+v", o.Spec.Consent)
	}
	if o.Status.Recreate == nil || o.Status.Recreate.Marketing != "true" {
		t.Fatalf("marketing not recorded: %+v", o.Status.Recreate)
	}
	if h.rec.count(reasonRecreateMarketing) != 0 {
		t.Fatal("a marketing contact must not raise the warning")
	}
	if n > 3 {
		t.Fatalf("took %d passes with a CRM that shows everything at once", n)
	}
	t.Logf("calls: %v", h.gw.calls)
}

func h0() time.Time { return time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC) }

// A marketing status that is not true, or not known, is said and nothing stops.
func TestANewContactThatIsNotAMarketingContactIsSaidAndNothingStops(t *testing.T) {
	for _, m := range []string{"false", ""} {
		h := newRecHarness(t, nil)
		h.gw.lag, h.gw.marketing = 0, m
		h.drive(12)
		h.assertSequenceDone()
		if h.rec.count(reasonRecreateMarketing) != 1 {
			t.Fatalf("marketing %q: want one warning, got %d", m, h.rec.count(reasonRecreateMarketing))
		}
		o, _ := h.subscriber(h.gw.live()[0].id)
		want := m
		if m == "" {
			want = "unknown"
		}
		if o.Status.Recreate == nil || o.Status.Recreate.Marketing != want {
			t.Fatalf("marketing %q: object says %+v", m, o.Status.Recreate)
		}
	}
}

// An interruption between ANY two steps, a lost answer of any write, the erased contact still visible for the next two reads (by id and by
// address): the next passes end the same way, and nothing is erased or subscribed twice.
func TestEveryInterruptionOfTheSequenceEndsTheSame(t *testing.T) {
	clean := newRecHarness(t, nil)
	clean.drive(30)
	clean.assertSequenceDone()
	if clean.gw.n == 0 || clean.kubeN == 0 {
		t.Fatal("nothing was counted")
	}
	gwCalls, kinds, kubeWrites := clean.gw.n, append([]string(nil), clean.gw.kindsInOrder...), clean.kubeN
	t.Logf("a clean run makes %d CRM calls and %d Kubernetes writes", gwCalls, kubeWrites)
	for k := 1; k <= gwCalls; k++ {
		modes := []bool{false}
		if clean.gw.writeKinds[kinds[k-1]] {
			modes = append(modes, true)
		}
		for _, after := range modes {
			k, after := k, after
			t.Run(fmt.Sprintf("crm call %d (%s) lost, answer lost after the effect: %v", k, kinds[k-1], after), func(t *testing.T) {
				h := newRecHarness(t, nil)
				h.gw.failAt, h.gw.failAfter = k, after
				h.drive(60)
				h.assertSequenceDone()
			})
		}
	}
	for j := 1; j <= kubeWrites; j++ {
		j := j
		t.Run(fmt.Sprintf("kubernetes write %d lost", j), func(t *testing.T) {
			h := newRecHarness(t, nil)
			h.kubeAt = j
			h.drive(60)
			h.assertSequenceDone()
		})
	}
}

// A step that is retried: the form is sent again only when its answer was lost, never when it was taken.
func TestTheFormIsNotSentTwice(t *testing.T) {
	h := newRecHarness(t, nil)
	h.gw.lag = 0
	h.drive(12)
	if h.gw.formCalls != 1 || h.gw.eraseCalls != 1 || h.gw.setCalls != 1 {
		t.Fatalf("form calls %d, erase calls %d, subscription calls %d, want one each", h.gw.formCalls, h.gw.eraseCalls, h.gw.setCalls)
	}
}

// R1. The mute and the watcher's announcement are written with the optimistic lock: when the watcher has read the object before the mute,
// its write after it is a conflict and nothing is erased by it; and when its announcement came first, the claim does not mute and nothing is erased.
func TestTheMuteAndTheWatchersAnnouncementNeverBothWin(t *testing.T) {
	// The watcher read the object, then the claim muted it, then the watcher writes its announcement from what it had read.
	h := newRecHarness(t, nil)
	h.gw.lag = 0
	ctx := context.Background()
	if err := watchContact(ctx, h.kube, testNamespace, hubspot.Name, "42", accessrequestv1alpha1.CRMSubscriberRemovalErase, h.now.Add(-48*time.Hour)); err != nil {
		t.Fatal(err)
	}
	stale, _ := h.subscriber("42")
	cr := h.mustExist("old")
	s := &recreation{r: h.ret, cr: cr, rc: h.ret.c.crm.(*hubspot.Provider), keeper: h.ret.c.crm.(*hubspot.Provider)}
	cr.Status.CRM = &accessrequestv1alpha1.CRMStatus{RetentionContactID: "42"}
	if err := s.claim(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.muteOldObject(ctx); err != nil {
		t.Fatal(err)
	}
	w := newSubscriberWatch(h.ret, 0)
	h.now = h.now.Add(48 * time.Hour)
	w.remove(ctx, stale, h.now) // acts on what it read before the mute
	if o, _ := h.subscriber("42"); o.Status.IntentAt != nil || o.Status.Recreate == nil || o.Status.Recreate.Phase != accessrequestv1alpha1.CRMRecreateIntended {
		t.Fatalf("the watcher's announcement crossed the mute: %+v", o.Status)
	}
	if h.gw.erased != 0 {
		t.Fatal("the watcher erased a contact that the sequence had claimed")
	}

	// The watcher's announcement came first: the claim finds it, mutes nothing and the request goes on the ordinary way.
	h = newRecHarness(t, nil)
	h.gw.lag = 0
	if err := watchContact(ctx, h.kube, testNamespace, hubspot.Name, "42", accessrequestv1alpha1.CRMSubscriberRemovalErase, h.now.Add(-48*time.Hour)); err != nil {
		t.Fatal(err)
	}
	o, _ := h.subscriber("42")
	at := metav1.NewTime(h.now)
	base := o.DeepCopy()
	o.Status.IntentAt, o.Status.RequestID = &at, "r1"
	if err := h.kube.Status().Patch(ctx, o, client.MergeFrom(base)); err != nil {
		t.Fatal(err)
	}
	cr = h.mustExist("old")
	cr.Status.CRM = &accessrequestv1alpha1.CRMStatus{RetentionContactID: "42"}
	s = &recreation{r: h.ret, cr: cr, rc: h.ret.c.crm.(*hubspot.Provider), keeper: h.ret.c.crm.(*hubspot.Provider)}
	if err := s.claim(ctx); err != nil {
		t.Fatal(err)
	}
	err := s.muteOldObject(ctx)
	var ab *recreateAbandoned
	if !errors.As(err, &ab) {
		t.Fatalf("mute after the watcher's announcement: %v, want the sequence abandoned", err)
	}
	if o, _ := h.subscriber("42"); o.Status.Recreate != nil {
		t.Fatal("a contact whose removal the watcher announced was muted")
	}
	if cr.Status.CRM.RecreatePhase != "" || h.gw.erased != 0 {
		t.Fatal("the sequence went on after the watcher's announcement")
	}
}

// R2. After an erase whose answer was lost the contact still answers and its address reads "no entry": that is never "unsubscribed".
func TestNoEntryWhileTheContactIsStillThereIsWaitedForNeverReadAsUnsubscribed(t *testing.T) {
	h := newRecHarness(t, nil)
	h.gw.lag = 3
	h.gw.failAt, h.gw.failAfter = nth(cleanCallOrder(t, h.gw.lag), "erase", false), true
	h.pass()
	if hasRequestPhase(h) != accessrequestv1alpha1.CRMRecreateIntended {
		t.Fatalf("after a lost erase answer the phase is %q, want Intended", hasRequestPhase(h))
	}
	h.gw.failAt = 0
	h.now = h.now.Add(time.Hour + time.Minute)
	h.pass() // the contact is visible, its address reads no entry: unclear, wait
	if p := hasRequestPhase(h); p != accessrequestv1alpha1.CRMRecreateIntended {
		t.Fatalf("a contact that still answers with no subscription moved the phase to %q (read as unsubscribed or as erased)", p)
	}
	if h.gw.formCalls != 0 {
		t.Fatal("a form was sent while the contact still answered")
	}
	h.drive(30)
	h.assertSequenceDone()

	// the person really unsubscribed before the erase: the phase is cleared first and the ordinary way erases; nobody is made again.
	h = newRecHarness(t, nil)
	h.gw.lag = 0
	h.gw.sub[h.email] = "UNSUBSCRIBED"
	h.drive(12)
	h.mustBeDeleted("old")
	if h.gw.formCalls != 0 || len(h.gw.live()) != 0 {
		t.Fatalf("an unsubscribed person was made again: forms %d, live %d", h.gw.formCalls, len(h.gw.live()))
	}
}

// R3. The erased contact still answers by address for a few seconds: it is not the new contact, and the new id is never the old one.
func TestTheErasedContactStillAnsweringByAddressIsNotTheNewContact(t *testing.T) {
	h := newRecHarness(t, nil)
	h.gw.lag = 3
	h.drive(30)
	h.assertSequenceDone()
	cr := &recreation{r: h.ret}
	if err := cr.storePhase(context.Background(), accessrequestv1alpha1.CRMRecreateCreated, "42", "42"); err == nil {
		t.Fatal("storePhase accepted a new id that equals the old one")
	}
}

// R4. A contact that is somebody else's never gets a watcher with the removal erase and is never written to.
func TestSomebodyElsesContactGetsNoWatcherAndNoWrite(t *testing.T) {
	h := newRecHarness(t, nil)
	h.gw.lag = 0
	taken := false
	// Somebody makes the address between our erase and our read of it.
	h.gw.onStep = func(kind string) {
		h.gw.mu.Lock()
		defer h.gw.mu.Unlock()
		if kind == "find" && h.gw.erased == 1 && !taken {
			taken = true
			h.gw.nextID++
			id := fmt.Sprint(h.gw.nextID)
			h.gw.contacts[id] = &recContact{id: id, email: h.email, created: h.now}
		}
	}
	h.drive(20)
	h.mustBeDeleted("old")
	if h.gw.formCalls != 0 {
		t.Fatalf("a form was sent although somebody else's contact was there: %d", h.gw.formCalls)
	}
	live := h.gw.live()
	if len(live) != 1 || live[0].id == "42" {
		t.Fatalf("live contacts %+v", live)
	}
	if _, ok := h.subscriber(live[0].id); ok {
		t.Fatal("somebody else's contact got a watcher (with the removal erase)")
	}
	if _, ok := h.subscriber("42"); ok {
		t.Fatal("the old object is still there")
	}
	if h.gw.sub[h.email] != "SUBSCRIBED" {
		t.Fatalf("a contact with no entry was not subscribed: %q", h.gw.sub[h.email])
	}
}

// R4 (the other half). Our own form's contact whose answer was lost is ours (created at or after the time stored before the form was sent),
// watched; a contact older than that time is somebody else's, even when a form time is stored.
func TestAContactCreatedAfterOurFormIsOursAndAnOlderOneIsNot(t *testing.T) {
	h := newRecHarness(t, nil)
	h.gw.lag = 0
	h.gw.failAt, h.gw.failAfter = nth(cleanCallOrder(t, h.gw.lag), "form", false), true
	h.drive(30)
	h.assertSequenceDone() // the answer of the form was lost, the contact exists and was made after the stored time: ours, watched

	// A contact that is older than the stored time of the form: somebody else's (no watcher).
	h = newRecHarness(t, nil)
	h.gw.lag = 0
	h.gw.failAt = nth(cleanCallOrder(t, h.gw.lag), "form", false)
	h.pass() // the form fails before it is sent; formSentAt is stored
	h.gw.failAt = 0
	h.gw.mu.Lock()
	h.gw.nextID++
	id := fmt.Sprint(h.gw.nextID)
	h.gw.contacts[id] = &recContact{id: id, email: h.email, created: h.now.Add(-time.Hour)}
	h.gw.mu.Unlock()
	h.now = h.now.Add(time.Hour + time.Minute)
	h.drive(20)
	h.mustBeDeleted("old")
	if _, ok := h.subscriber(id); ok {
		t.Fatal("a contact older than our form got a watcher")
	}
}

// R5. A mute without a request does not last for ever.
func TestAMuteWithoutARequestIsLiftedAfterAnHour(t *testing.T) {
	for _, tc := range []struct {
		phase string
		want  string
	}{
		{accessrequestv1alpha1.CRMRecreateIntended, "unmuted"},
		{accessrequestv1alpha1.CRMRecreateErased, "alert"},
		{accessrequestv1alpha1.CRMRecreateCreated, "ended"},
	} {
		h := newRecHarness(t, nil)
		ctx := context.Background()
		if err := h.kube.Delete(ctx, h.mustExist("old")); err != nil {
			t.Fatal(err)
		}
		if err := watchContact(ctx, h.kube, testNamespace, hubspot.Name, "42", accessrequestv1alpha1.CRMSubscriberRemovalErase, h.now.Add(-time.Hour)); err != nil {
			t.Fatal(err)
		}
		o, _ := h.subscriber("42")
		base := o.DeepCopy()
		at := metav1.NewTime(h.now)
		o.Status.Recreate = &accessrequestv1alpha1.CRMSubscriberRecreate{Phase: tc.phase, At: &at}
		if err := h.kube.Status().Patch(ctx, o, client.MergeFrom(base)); err != nil {
			t.Fatal(err)
		}
		w := newSubscriberWatch(h.ret, 0)
		h.now = h.now.Add(59 * time.Minute)
		_ = w.pass(ctx)
		if o, _ := h.subscriber("42"); o == nil || o.Status.Recreate == nil || o.Status.Result != "" || h.rec.count(reasonRecreateStuck) != 0 {
			t.Fatalf("%s: something happened within the hour: %+v", tc.phase, o)
		}
		h.now = h.now.Add(2 * time.Minute)
		_ = w.pass(ctx)
		o, there := h.subscriber("42")
		switch tc.want {
		case "unmuted":
			if !there || o.Status.Recreate != nil || o.Status.Result != "" {
				t.Fatalf("%s: the mute was not lifted: %+v", tc.phase, o)
			}
		case "alert":
			if h.rec.count(reasonRecreateStuck) != 1 || !there || o.Status.Recreate == nil {
				t.Fatalf("%s: want one alert and the object kept, alerts %d", tc.phase, h.rec.count(reasonRecreateStuck))
			}
			_ = w.pass(ctx)
			if h.rec.count(reasonRecreateStuck) != 1 {
				t.Fatalf("%s: the alert came twice within the hour", tc.phase)
			}
		case "ended":
			if there && o.Status.Result == "" {
				t.Fatalf("%s: the old object was not ended: %+v", tc.phase, o)
			}
		}
	}
	// With a request that holds the sequence nothing is lifted.
	h := newRecHarness(t, func(cr *accessrequestv1alpha1.AccessRequest) {})
	ctx := context.Background()
	cr := h.mustExist("old")
	cr.Status.CRM.RecreatePhase, cr.Status.CRM.RecreateOldContactID, cr.Status.CRM.Provider = accessrequestv1alpha1.CRMRecreateIntended, "42", hubspot.Name
	if err := h.kube.Status().Update(ctx, cr); err != nil {
		t.Fatal(err)
	}
	_ = watchContact(ctx, h.kube, testNamespace, hubspot.Name, "42", accessrequestv1alpha1.CRMSubscriberRemovalErase, h.now.Add(-time.Hour))
	o, _ := h.subscriber("42")
	base := o.DeepCopy()
	at := metav1.NewTime(h.now.Add(-2 * time.Hour))
	o.Status.Recreate = &accessrequestv1alpha1.CRMSubscriberRecreate{Phase: accessrequestv1alpha1.CRMRecreateIntended, At: &at}
	_ = h.kube.Status().Patch(ctx, o, client.MergeFrom(base))
	_ = newSubscriberWatch(h.ret, 0).pass(ctx)
	if o, _ := h.subscriber("42"); o.Status.Recreate == nil {
		t.Fatal("a mute that a request holds was lifted")
	}
}

// The watcher leaves a muted contact alone, however due, and still finishes an object that has a result.
func TestTheWatcherSkipsAMutedObjectAndFinishesAnEndedOne(t *testing.T) {
	h := newRecHarness(t, nil)
	ctx := context.Background()
	_ = watchContact(ctx, h.kube, testNamespace, hubspot.Name, "42", accessrequestv1alpha1.CRMSubscriberRemovalErase, h.now.Add(-72*time.Hour))
	o, _ := h.subscriber("42")
	base := o.DeepCopy()
	at := metav1.NewTime(h.now)
	o.Status.Recreate = &accessrequestv1alpha1.CRMSubscriberRecreate{Phase: accessrequestv1alpha1.CRMRecreateErased, At: &at}
	_ = h.kube.Status().Patch(ctx, o, client.MergeFrom(base))
	h.gw.counting = false
	_ = newSubscriberWatch(h.ret, 0).pass(ctx)
	if len(h.gw.calls) != 0 {
		t.Fatalf("the watcher called the CRM for a muted object: %v", h.gw.calls)
	}
	o, _ = h.subscriber("42")
	base = o.DeepCopy()
	o.Status.Result = accessrequestv1alpha1.CRMSubscriberRecreated
	_ = h.kube.Status().Patch(ctx, o, client.MergeFrom(base))
	_ = newSubscriberWatch(h.ret, 0).pass(ctx)
	if _, there := h.subscriber("42"); there {
		t.Fatal("an object with a result was not finished although its phase is set")
	}
}

// R6. The decision can change: a request approved before the erase is not erased; one approved after it goes on to the end.
func TestARequestApprovedInTheMiddleIsNotErased(t *testing.T) {
	h := newRecHarness(t, nil)
	h.gw.lag = 0
	h.gw.onCall["subscribed"] = func() {
		cr := h.mustExist("old")
		cr.Spec.Decision = accessrequestv1alpha1.DecisionApproved
		if err := h.kube.Update(context.Background(), cr); err != nil {
			t.Fatal(err)
		}
	}
	h.pass()
	if h.gw.erased != 0 || h.gw.eraseCalls != 0 {
		t.Fatalf("a request approved before the erase had its contact erased (%d)", h.gw.eraseCalls)
	}
	if p := hasRequestPhase(h); p != "" {
		t.Fatalf("the phase %q was not cleared", p)
	}
	if o, ok := h.subscriber("42"); ok && o.Status.Recreate != nil {
		t.Fatal("the mute was not taken off")
	}
}

func TestARequestApprovedAfterTheEraseGoesOnToTheEnd(t *testing.T) {
	h := newRecHarness(t, nil)
	h.gw.lag = 0
	// Decided the way the reconciler does it (stamp, phase, new date), and continued by the SWEEP, never by a direct call of the cleanup: the
	// sweep skips a request inside its window, except one whose sequence is open.
	h.gw.onCall["form"] = func() {
		h.redecide(accessrequestv1alpha1.DecisionApproved, testAdmin+"-2", accessrequestv1alpha1.PhaseEmailQueued)
	}
	h.sweeps(6)
	h.mustExist("old")
	if h.gw.erased != 1 || h.gw.formsSent != 1 || h.gw.sub[h.email] != "SUBSCRIBED" {
		t.Fatalf("erased %d, made %d, subscription %q: the sequence did not go on to the end", h.gw.erased, h.gw.formsSent, h.gw.sub[h.email])
	}
	if o, ok := h.subscriber(h.gw.live()[0].id); ok && o.Status.Result == "" && o.Status.Recreate != nil && o.Status.Recreate.Phase != "" {
		t.Fatalf("an approved person's contact is muted: %+v", o.Status)
	}
}

// R7. A setting changed in the middle.
func TestASettingChangedInTheMiddleOfTheSequence(t *testing.T) {
	// archive instead of erase while the phase is Intended (a restart with another setting): the phase is cleared and the mute taken off; the
	// ordinary way follows. The first pass stops at the erase.
	h := newRecHarness(t, nil)
	h.gw.lag = 0
	h.gw.failAt = nth(cleanCallOrder(t, h.gw.lag), "erase", false)
	h.pass()
	if hasRequestPhase(h) != accessrequestv1alpha1.CRMRecreateIntended {
		t.Fatalf("phase %q, want Intended", hasRequestPhase(h))
	}
	h.gw.failAt = 0
	h.ret.c.crm = hubspot.NewProviderOn(h.gw, hubspot.Config{NewsletterSubscriptionTypeID: 7, AfterRejection: hubspot.RemovalArchive, AfterApproval: hubspot.RemovalArchive, NewsletterConsentText: "x"}, tokenPath(t))
	h.now = h.now.Add(time.Hour + time.Minute)
	h.pass()
	if h.gw.eraseCalls != 0 {
		t.Fatalf("a contact was erased although the setting says archive now (%d)", h.gw.eraseCalls)
	}
	if hasRequestPhase(h) != "" {
		t.Fatalf("phase %q not cleared", hasRequestPhase(h))
	}
	if o, ok := h.subscriber("42"); ok && o.Status.Recreate != nil {
		t.Fatal("the mute was not taken off")
	}

	// the CRM switched off while the phase is Erased: the request is kept, never recorded as done
	h = newRecHarness(t, nil)
	h.gw.lag = 0
	h.gw.failAt = nth(cleanCallOrder(t, h.gw.lag), "form", false)
	h.pass() // the form call fails: the contact is erased, not made again
	if hasRequestPhase(h) != accessrequestv1alpha1.CRMRecreateErased {
		t.Fatalf("phase %q, want Erased", hasRequestPhase(h))
	}
	saved := h.ret.c.crm
	h.ret.c.crm = nil
	h.now = h.now.Add(2 * time.Hour)
	_ = h.ret.sweep(context.Background())
	cr := h.mustExist("old")
	if cr.Status.CRM.RetentionDoneAt != nil || cr.Status.CRM.RecreatePhase != accessrequestv1alpha1.CRMRecreateErased {
		t.Fatalf("a request whose contact is erased and not made again was released: %+v", cr.Status.CRM)
	}
	if c := cr.GetCondition(accessrequestv1alpha1.TypeRetentionBlocked); c.Status != metav1.ConditionTrue {
		t.Fatalf("condition %+v", c)
	}
	h.ret.c.crm = saved

	// the newsletter type removed while the phase is Erased: held with an alert, nothing is recorded as done
	h.ret.c.crm = hubspot.NewProviderOn(h.gw, hubspot.Config{AfterRejection: hubspot.RemovalErase, AfterApproval: hubspot.RemovalErase}, tokenPath(t))
	h.now = h.now.Add(2 * time.Hour)
	_ = h.ret.sweep(context.Background())
	cr = h.mustExist("old")
	if cr.Status.CRM.RetentionDoneAt != nil || cr.Status.CRM.RecreatePhase != accessrequestv1alpha1.CRMRecreateErased {
		t.Fatalf("the request was released without the newsletter type: %+v", cr.Status.CRM)
	}
	if h.rec.count(reasonRecreateStuck) == 0 {
		t.Fatal("no alert although the contact cannot be made again")
	}
}

// R8. The form is refused: said at once, in the condition and as an event, and the request stays.
func TestARefusedFormIsSaidAtOnce(t *testing.T) {
	h := newRecHarness(t, nil)
	h.gw.lag = 0
	h.gw.formStatus = http.StatusBadRequest
	h.pass()
	if h.rec.count(reasonRecreateFormDenied) != 1 {
		t.Fatalf("form refused: %d warnings at once, want 1", h.rec.count(reasonRecreateFormDenied))
	}
	cr := h.mustExist("old")
	st := cr.Status.CRM
	if st.RecreatePhase != accessrequestv1alpha1.CRMRecreateErased || st.RetentionDoneAt != nil {
		t.Fatalf("status %+v", st)
	}
	if c := cr.GetCondition(accessrequestv1alpha1.TypeRetentionBlocked); c.Status != metav1.ConditionTrue || !strings.Contains(c.Message, "form") {
		t.Fatalf("condition %+v", c)
	}
	// somebody changes the form: the next pass makes the contact and ends
	h.gw.formStatus = 0
	h.now = h.now.Add(time.Hour + time.Minute)
	h.drive(12)
	h.assertSequenceDone()
}

// The second request of the same person: the contact existed before it (so it is not "made by us" by the date rule) but a watching object of
// ours exists: the same way. The consent of the old object stays when the new request does not tick.
func TestASecondRefusedRequestOfAWatchedContactIsMadeAgainWithTheOldConsent(t *testing.T) {
	h := newRecHarness(t, func(cr *accessrequestv1alpha1.AccessRequest) {
		cr.Spec.ConsentNewsletter = false
	})
	h.gw.lag = 0
	cr := h.mustExist("old")
	cr.Status.CRM.ContactBeforeCopy = accessrequestv1alpha1.CRMContactPresent
	if err := h.kube.Status().Update(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	old := &accessrequestv1alpha1.ConsentRecord{Version: "2026-11/en", SHA256: consent.Hash("the first text"), Text: "the first text", At: metav1.NewTime(h0())}
	if err := watchContactWith(context.Background(), h.kube, testNamespace, hubspot.Name, "42", accessrequestv1alpha1.CRMSubscriberRemovalErase, h.now.Add(-time.Hour), old); err != nil {
		t.Fatal(err)
	}
	h.drive(12)
	h.assertSequenceDone()
	o, _ := h.subscriber(h.gw.live()[0].id)
	if o.Spec.Consent == nil || o.Spec.Consent.Version != "2026-11/en" || o.Spec.Consent.Text != "the first text" {
		t.Fatalf("the old object's consent was not kept: %+v", o.Spec.Consent)
	}
}

var _ = kerrors.IsNotFound
