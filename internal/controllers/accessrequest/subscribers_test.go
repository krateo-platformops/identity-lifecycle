package accessrequest

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	kerrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm/hubspot"
)

// Newsletter subscribers kept after a refusal: the cleanup that keeps one, the watcher that reads it once a day and removes it after the
// unsubscribe, and the ends of the watching.

// subGateway is the eraseGateway that can also read the properties of a contact and names the subscription status it is told to.
type subGateway struct {
	*eraseGateway
	props    map[string]string
	archived bool
	// status is what the subscription read names; unclear makes it an unclear answer.
	status  string
	unclear bool
}

func (g *subGateway) ReadContact(_ context.Context, _ string, ref hubspot.ContactRef, names []string) (*hubspot.Contact, hubspot.Write, error) {
	g.rec("read", ref.ID)
	if g.contact == nil {
		return nil, hubspot.Write{}, nil
	}
	ct := &hubspot.Contact{ID: ref.ID, CreatedAt: g.contact.CreatedAt, Archived: g.archived, Props: map[string]string{}}
	for _, n := range names {
		ct.Props[n] = g.props[n]
	}
	return ct, hubspot.Write{}, nil
}

func (g *subGateway) Subscribed(_ context.Context, _, _ string, _ int64) (hubspot.Subscription, hubspot.Write, error) {
	g.rec("subscribed", "")
	if g.unclear {
		return hubspot.Subscription{}, hubspot.Write{}, &crm.UnclearError{Reason: "stand-in"}
	}
	st := g.status
	if st == "" && g.subscribed {
		st = "SUBSCRIBED"
	}
	return hubspot.Subscription{Subscribed: st == "SUBSCRIBED", Status: st}, hubspot.Write{}, nil
}

// subscriberHarness is the retention harness for a request with the given decision, whose contact is held by a subGateway.
func subscriberHarness(t *testing.T, decision, before string, mutate func(*subGateway), cfgs ...func(*hubspot.Config)) (*retHarness, *subGateway) {
	t.Helper()
	form := at0(2 * retentionWindow)
	sg := &subGateway{
		eraseGateway: &eraseGateway{fakeGateway: &fakeGateway{contact: &hubspot.Contact{ID: "42", CreatedAt: form.Add(time.Second)}, subscribed: true}},
		props:        map[string]string{hubspot.PropertyEmail: "ada@example.com", hubspot.PropertyLifecycleStage: "lead", hubspot.PropertyCompany: "Analytical Engines", hubspot.PropertyCountry: "GB"},
	}
	if mutate != nil {
		mutate(sg)
	}
	h := hsRetHarnessFor(t, decision, before, sg.fakeGateway, form, true, cfgs...)
	cfg := hubspot.Config{NewsletterSubscriptionTypeID: 7, AfterRejection: hubspot.RemovalArchive, AfterApproval: hubspot.RemovalArchive}
	for _, f := range cfgs {
		f(&cfg)
	}
	h.ret.c.crm = hubspot.NewProviderOn(sg, cfg, tokenPath(t))
	return h, sg
}

func (h *retHarness) subscriber(contactID string) (*accessrequestv1alpha1.CRMSubscriber, bool) {
	h.t.Helper()
	o := &accessrequestv1alpha1.CRMSubscriber{}
	err := h.kube.Get(context.Background(), client.ObjectKey{Namespace: testNamespace, Name: subscriberName(hubspot.Name, contactID)}, o)
	if kerrors.IsNotFound(err) {
		return nil, false
	}
	if err != nil {
		h.t.Fatal(err)
	}
	return o, true
}

func (h *retHarness) watch(contactID, removal string) {
	h.t.Helper()
	if err := watchContact(context.Background(), h.kube, testNamespace, hubspot.Name, contactID, removal, h.now); err != nil {
		h.t.Fatal(err)
	}
}

func (h *retHarness) watcher() *subscriberWatch {
	h.t.Helper()
	w := newSubscriberWatch(h.ret, 0)
	if w == nil {
		h.t.Fatal("no watcher")
	}
	return w
}

func (h *retHarness) pass(w *subscriberWatch) {
	h.t.Helper()
	if err := w.pass(context.Background()); err != nil {
		h.t.Fatal(err)
	}
}

func count(gw *fakeGateway, kind string) int {
	n := 0
	for _, k := range strings.Split(gw.kinds(), ",") {
		if k == kind {
			n++
		}
	}
	return n
}

// The cleanup of a refused request whose contact is kept for the newsletter writes the watching object BEFORE it is recorded as done, empties
// its own standard fields, removes nothing, and the object holds no name and no address.
func TestARefusedSubscribersCleanupWritesTheWatchingObject(t *testing.T) {
	h, sg := subscriberHarness(t, accessrequestv1alpha1.DecisionRejected, accessrequestv1alpha1.CRMContactAbsent, nil)
	h.sweep()
	h.mustBeDeleted("old")
	if n := count(sg.fakeGateway, "archive") + count(sg.fakeGateway, "erase"); n != 0 {
		t.Fatalf("a subscriber's contact is not removed: %s", sg.kinds())
	}
	o, ok := h.subscriber("42")
	if !ok || o.Spec.ContactID != "42" || o.Spec.Removal != accessrequestv1alpha1.CRMSubscriberRemovalArchive || o.Spec.Provider != hubspot.Name {
		t.Fatalf("the watching object: %+v, found %v", o, ok)
	}
	raw, _ := json.Marshal(o)
	for _, bad := range []string{"@", "example.com", "Ada", "Lovelace", "Analytical", "user-old"} {
		if strings.Contains(string(raw), bad) {
			t.Fatalf("the object carries %q: %s", bad, raw)
		}
	}
	if v, ok := sg.updated[hubspot.PropertyCompany]; !ok || v != "" {
		t.Fatalf("the request's own company is emptied: %v", sg.updated)
	}
	if body := h.sink.result(auditActionCRMCleanup).Message; body != bodyCRMKeptSubscriber {
		t.Fatalf("audit result %q", body)
	}
}

// The setting keep watches nothing.
func TestTheSettingKeepWatchesNoSubscriber(t *testing.T) {
	h, _ := subscriberHarness(t, accessrequestv1alpha1.DecisionRejected, accessrequestv1alpha1.CRMContactAbsent, nil, func(c *hubspot.Config) { c.AfterRejection = hubspot.RemovalKeep })
	h.sweep()
	h.mustBeDeleted("old")
	if _, ok := h.subscriber("42"); ok {
		t.Fatal("an object watches a contact that the setting keeps")
	}
}

// A refused request whose contact is watched already (the same person asked again and was refused again) is kept like the first time; without
// the watching it stays a contact that existed before, cleared as always.
func TestARefusedAgainWhileWatchedIsKeptLikeTheFirstTime(t *testing.T) {
	h, sg := subscriberHarness(t, accessrequestv1alpha1.DecisionRejected, accessrequestv1alpha1.CRMContactPresent, nil)
	h.watch("42", hubspot.RemovalArchive)
	h.sweep()
	h.mustBeDeleted("old")
	if v, ok := sg.updated[hubspot.PropertyCompany]; !ok || v != "" {
		t.Fatalf("the second request's own company is emptied: %v", sg.updated)
	}
	if h.sink.result(auditActionCRMCleanup).Message != bodyCRMKeptSubscriber {
		t.Fatalf("audit result %q", h.sink.result(auditActionCRMCleanup).Message)
	}
	if _, ok := h.subscriber("42"); !ok {
		t.Fatal("the watching must stay")
	}

	h, sg = subscriberHarness(t, accessrequestv1alpha1.DecisionRejected, accessrequestv1alpha1.CRMContactPresent, nil)
	h.sweep()
	if _, ok := sg.updated[hubspot.PropertyCompany]; ok {
		t.Fatalf("a contact that existed before and is not watched keeps its standard fields: %v", sg.updated)
	}
	if _, ok := h.subscriber("42"); ok {
		t.Fatal("nothing watches it")
	}
}

// The history that matters most: refused first, APPROVED on a later request. The approved request ends the watching, at once when its
// outcome is written and at the latest in its own cleanup, and no look took place in between.
func TestAnApprovedRequestEndsTheWatchingWithoutALook(t *testing.T) {
	// At its cleanup.
	h, _ := subscriberHarness(t, accessrequestv1alpha1.DecisionApproved, accessrequestv1alpha1.CRMContactPresent, nil)
	h.watch("42", hubspot.RemovalErase)
	h.sweep()
	h.mustBeDeleted("old")
	if _, ok := h.subscriber("42"); ok {
		t.Fatal("an approved person's contact is still watched after its cleanup")
	}

	// At its outcome update: only when an object exists is the CRM asked for the contact's id.
	h, sg := subscriberHarness(t, accessrequestv1alpha1.DecisionApproved, accessrequestv1alpha1.CRMContactPresent, nil)
	keeper := h.ret.c.crm.(crm.SubscriberKeeper)
	ctx := context.Background()
	ended, err := endWatchingOfRequest(ctx, h.kube, h.kube, keeper, hubspot.Name, testNamespace, crm.Request{Email: "ada@example.com"})
	if err != nil || ended || sg.kinds() != "" {
		t.Fatalf("with no object nothing is asked of the CRM: ended %v, error %v, calls %q", ended, err, sg.kinds())
	}
	h.watch("42", hubspot.RemovalErase)
	ended, err = endWatchingOfRequest(ctx, h.kube, h.kube, keeper, hubspot.Name, testNamespace, crm.Request{Email: "ada@example.com"})
	if err != nil || !ended {
		t.Fatalf("ended %v, error %v", ended, err)
	}
	if _, ok := h.subscriber("42"); ok {
		t.Fatal("the object is still there")
	}
}

// The watcher: not before its day, subscribed means a day on, an unclear answer removes nothing, an unsubscribe removes the contact by its
// id after an announced intent and the object goes once the result is accepted.
func TestTheWatcherRemovesAfterTheUnsubscribeAndNeverOnAnUnclearAnswer(t *testing.T) {
	h, sg := subscriberHarness(t, accessrequestv1alpha1.DecisionRejected, accessrequestv1alpha1.CRMContactAbsent, nil)
	h.watch("42", hubspot.RemovalArchive)
	w := h.watcher()

	h.pass(w)
	if sg.kinds() != "" {
		t.Fatalf("looked before its day: %s", sg.kinds())
	}
	h.now = h.now.Add(DefaultSubscriberLookEvery + time.Minute)
	sg.status = "SUBSCRIBED"
	h.pass(w)
	o, _ := h.subscriber("42")
	if count(sg.fakeGateway, "read") != 1 || o.Status.NextLookAt == nil || !o.Status.NextLookAt.After(h.now) || o.Status.Failures != 0 {
		t.Fatalf("a subscribed look: calls %s, status %+v", sg.kinds(), o.Status)
	}

	h.now = h.now.Add(DefaultSubscriberLookEvery + time.Minute)
	sg.status = "NOT_SPECIFIED"
	h.pass(w)
	o, ok := h.subscriber("42")
	if !ok || o.Status.Failures != 1 || o.Status.UnclearSince == nil || count(sg.fakeGateway, "archive") != 0 {
		t.Fatalf("an unclear look removes nothing: %+v, found %v, calls %s", o, ok, sg.kinds())
	}
	h.now = h.now.Add(2 * time.Hour)
	sg.unclear = true
	h.pass(w)
	if _, ok := h.subscriber("42"); !ok || count(sg.fakeGateway, "archive") != 0 {
		t.Fatalf("an unreadable answer removes nothing: %s", sg.kinds())
	}

	h.now = h.now.Add(2 * time.Hour)
	sg.unclear, sg.status = false, "UNSUBSCRIBED"
	h.pass(w)
	if count(sg.fakeGateway, "archive") != 1 {
		t.Fatalf("the unsubscribe: %s", sg.kinds())
	}
	if _, ok := h.subscriber("42"); ok {
		t.Fatal("the object stays after its result")
	}
	if body := h.sink.result(auditActionCRMCleanup).Message; body != bodySubscriberArchive {
		t.Fatalf("audit result %q", body)
	}
}

// An intent the audit sink does not accept removes nothing.
func TestTheWatcherRemovesNothingWithoutTheIntentConfirmed(t *testing.T) {
	h, sg := subscriberHarness(t, accessrequestv1alpha1.DecisionRejected, accessrequestv1alpha1.CRMContactAbsent, func(g *subGateway) { g.status = "UNSUBSCRIBED" })
	h.watch("42", hubspot.RemovalErase)
	h.sink.confirm = false
	h.now = h.now.Add(DefaultSubscriberLookEvery + time.Minute)
	h.pass(h.watcher())
	if count(sg.fakeGateway, "erase") != 0 {
		t.Fatalf("removed without a confirmed intent: %s", sg.kinds())
	}
	o, ok := h.subscriber("42")
	if !ok || o.Status.IntentAt != nil {
		t.Fatalf("the object: %+v, found %v", o, ok)
	}
	h.sink.confirm = true
	h.now = h.now.Add(2 * time.Hour)
	h.pass(h.watcher())
	if count(sg.fakeGateway, "erase") != 1 {
		t.Fatalf("with the intent confirmed: %s", sg.kinds())
	}
}

// A contact that became more than ours ends the watching for good and is not removed.
func TestTheWatcherEndsForGoodWhenTheContactIsAdopted(t *testing.T) {
	for name, props := range map[string]map[string]string{
		"approved request": {hubspot.PropertyAccess: "approved"},
		"customer":         {hubspot.PropertyLifecycleStage: "customer"},
		"deal":             {hubspot.PropertyDealCount: "1"},
	} {
		t.Run(name, func(t *testing.T) {
			h, sg := subscriberHarness(t, accessrequestv1alpha1.DecisionRejected, accessrequestv1alpha1.CRMContactAbsent, func(g *subGateway) {
				g.status = "UNSUBSCRIBED"
				for k, v := range props {
					g.props[k] = v
				}
			})
			h.watch("42", hubspot.RemovalErase)
			h.now = h.now.Add(DefaultSubscriberLookEvery + time.Minute)
			h.pass(h.watcher())
			if count(sg.fakeGateway, "erase")+count(sg.fakeGateway, "archive") != 0 {
				t.Fatalf("removed: %s", sg.kinds())
			}
			if _, ok := h.subscriber("42"); ok {
				t.Fatal("the object stays")
			}
			if body := h.sink.result(auditActionCRMCleanup).Message; body != bodySubscriberAdopted {
				t.Fatalf("audit result %q", body)
			}
		})
	}
}

// A request being handled postpones; a contact in the recycle bin keeps being looked at when the removal is an erase.
func TestTheWatcherPostponesAndGoesOnForAnArchivedContactUnderErase(t *testing.T) {
	h, sg := subscriberHarness(t, accessrequestv1alpha1.DecisionRejected, accessrequestv1alpha1.CRMContactAbsent, func(g *subGateway) {
		g.status = "UNSUBSCRIBED"
		g.props[hubspot.PropertyAccess] = "rejected"
	})
	h.watch("42", hubspot.RemovalErase)
	h.now = h.now.Add(DefaultSubscriberLookEvery + time.Minute)
	w := h.watcher()
	h.pass(w)
	if o, ok := h.subscriber("42"); !ok || count(sg.fakeGateway, "erase") != 0 || o.Status.Failures != 0 {
		t.Fatalf("a request being handled postpones: %+v, %v", o, ok)
	}
	// The request's cleanup cleared its properties, and the contact has been archived by hand meanwhile.
	delete(sg.props, hubspot.PropertyAccess)
	sg.archived = true
	h.now = h.now.Add(DefaultSubscriberLookEvery + time.Minute)
	h.pass(w)
	if count(sg.fakeGateway, "erase") != 1 {
		t.Fatalf("an archived contact under erase is erased after the unsubscribe: %s", sg.kinds())
	}
}

// A contact that is gone ends the watching with nothing to remove.
func TestTheWatcherEndsWhenTheContactIsGone(t *testing.T) {
	h, sg := subscriberHarness(t, accessrequestv1alpha1.DecisionRejected, accessrequestv1alpha1.CRMContactAbsent, nil)
	h.watch("42", hubspot.RemovalArchive)
	sg.contact = nil
	h.now = h.now.Add(DefaultSubscriberLookEvery + time.Minute)
	h.pass(h.watcher())
	if _, ok := h.subscriber("42"); ok {
		t.Fatal("the object stays")
	}
	if body := h.sink.result(auditActionCRMCleanup).Message; body != bodySubscriberGone {
		t.Fatalf("audit result %q", body)
	}
}

// However many are due, one wake-up reads at most subscriberLooksPerTick of them, the longest overdue first.
func TestTheWatcherReadsAtMostALimitedNumberPerTick(t *testing.T) {
	h, sg := subscriberHarness(t, accessrequestv1alpha1.DecisionRejected, accessrequestv1alpha1.CRMContactAbsent, func(g *subGateway) { g.status = "SUBSCRIBED" })
	for i := 0; i < subscriberLooksPerTick+5; i++ {
		h.watch(fmt.Sprintf("%d", 1000+i), hubspot.RemovalArchive)
	}
	h.now = h.now.Add(DefaultSubscriberLookEvery + time.Minute)
	h.pass(h.watcher())
	if got := count(sg.fakeGateway, "read"); got != subscriberLooksPerTick {
		t.Fatalf("%d reads in one tick, want %d", got, subscriberLooksPerTick)
	}
	h.pass(h.watcher())
	if got := count(sg.fakeGateway, "read"); got != subscriberLooksPerTick+5 {
		t.Fatalf("%d reads after the second tick, want %d", got, subscriberLooksPerTick+5)
	}
}

func TestSubscriberNameIsDerivedFromTheContactAndNotTheAddress(t *testing.T) {
	a, b := subscriberName("hubspot", "42"), subscriberName("hubspot", "43")
	if a == b || !strings.HasPrefix(a, "sub-") || len(a) != 44 || a != subscriberName("hubspot", "42") || a == subscriberName("other", "42") {
		t.Fatalf("%q %q", a, b)
	}
}
