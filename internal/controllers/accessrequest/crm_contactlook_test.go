package accessrequest

import (
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
)

// The first look by the person's address comes five minutes after the copy and finds no contact: the condition says so, nothing is
// sent again, no failure is counted, and the words carry neither the address nor "lost".
func TestAContactNotSeenIsShownByTheConditionAndSendsNothingAgain(t *testing.T) {
	h := newHarness(t, nil, nil)
	h.reconcile() // the look-up before the copy, and the copy
	if h.hs.Calls(hsForm) != 1 || h.hs.Calls(hsLook) != 1 {
		t.Fatalf("precondition: forms %d, look-ups %d", h.hs.Calls(hsForm), h.hs.Calls(hsLook))
	}
	h.advance(contactFirstLook - time.Minute)
	h.reconcile()
	if h.hs.Calls(hsLook) != 1 {
		t.Fatalf("a look before the first gap is over: %d look-ups", h.hs.Calls(hsLook))
	}
	// The copy itself reserves a minute for the outcome (copySettle in nextAttemptAt): that time is there before the look and the look leaves it.
	beforeNext := h.get().Status.CRM.NextAttemptAt
	h.advance(time.Minute + time.Second)
	h.reconcile()
	if h.hs.Calls(hsLook) != 2 {
		t.Fatalf("the first look after five minutes: %d look-ups", h.hs.Calls(hsLook))
	}
	cr := h.get()
	c := cr.GetCondition(accessrequestv1alpha1.TypeCRMSynced)
	if c.Status != "False" || c.Reason != accessrequestv1alpha1.ReasonContactNotSeen ||
		!strings.Contains(c.Message, "the CRM accepted the copy at ") || !strings.Contains(c.Message, "no contact was found by the person's address 5 minutes later") {
		t.Fatalf("condition %+v", c)
	}
	if strings.Contains(c.Message, "lost") || strings.Contains(c.Message, "example.com") || strings.Contains(c.Message, "@") {
		t.Fatalf("the message names the address or says lost: %q", c.Message)
	}
	st := cr.Status.CRM
	if st.Failures != 0 || !reflect.DeepEqual(st.NextAttemptAt, beforeNext) || st.ContactSeenAt != nil || st.ContactCheckedAt == nil || h.hs.Calls(hsForm) != 1 {
		t.Fatalf("status %+v, forms %d: no failure, nextAttemptAt as the copy left it, no second form", st, h.hs.Calls(hsForm))
	}
}

// Three passes with no contact between two looks are no status change at all: the condition is not set to "synced" and back.
func TestPassesBetweenTwoLooksChangeNothing(t *testing.T) {
	h := newHarness(t, nil, nil)
	h.reconcile()
	h.advance(contactFirstLook + time.Second)
	h.reconcile() // the look
	after := h.get().Status
	for i := 0; i < 3; i++ {
		h.advance(10 * time.Second)
		h.reconcile()
		if got := h.get().Status; !reflect.DeepEqual(got, after) {
			t.Fatalf("pass %d changed the status:\nbefore %+v\nafter  %+v", i+1, after, got)
		}
	}
	if h.hs.Calls(hsLook) != 2 {
		t.Fatalf("%d look-ups", h.hs.Calls(hsLook))
	}
	// the next look is a status change of its own: the message names the new number of minutes
	h.advance(10 * time.Minute)
	h.reconcile()
	if h.hs.Calls(hsLook) != 3 || reflect.DeepEqual(h.get().Status, after) {
		t.Fatalf("the second look: %d look-ups", h.hs.Calls(hsLook))
	}
}

// The gap grows, and the looks end for good 24 hours after the copy.
func TestTheLooksGrowApartAndEndAfterTwentyFourHours(t *testing.T) {
	h := newHarness(t, nil, nil)
	h.reconcile()
	copied := h.get().Status.CRM.CopiedAt.Time
	var last time.Time
	for i := 0; i < 2*26*2; i++ { // twenty-six hours in half-hour steps and a poll between
		h.advance(30 * time.Minute)
		h.reconcile()
		if c := h.get().Status.CRM.ContactCheckedAt; c != nil {
			last = c.Time
		}
	}
	if last.IsZero() || !last.Before(copied.Add(contactLookEnd)) {
		t.Fatalf("the last look at %s, copy at %s: none at or after %s", last, copied, contactLookEnd)
	}
	looks := h.hs.Calls(hsLook) - 1
	if looks < 10 || looks > 40 {
		t.Fatalf("%d looks in a day", looks)
	}
	// after the end: no more reads, and the condition stays as it was
	before := h.hs.Calls(hsLook)
	st := h.get().Status
	h.advance(5 * time.Hour)
	h.reconcile()
	if h.hs.Calls(hsLook) != before || !reflect.DeepEqual(h.get().Status.CRM, st.CRM) {
		t.Fatal("a look or a change after the end of the period")
	}
	if c := h.get().GetCondition(accessrequestv1alpha1.TypeCRMSynced); c.Reason != accessrequestv1alpha1.ReasonContactNotSeen {
		t.Fatalf("the condition does not stay: %+v", c)
	}
}

// The gap itself: five minutes at first, then half the time since the copy, never over an hour.
func TestTheNextLookIsDueAfterAGapThatGrows(t *testing.T) {
	copied := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	at := func(d time.Duration) *time.Time { x := copied.Add(d); return &x }
	for _, c := range []struct {
		name    string
		checked *time.Time
		want    time.Duration
		ok      bool
	}{
		{"never looked", nil, 5 * time.Minute, true},
		{"looked at 5 min", at(5 * time.Minute), 10 * time.Minute, true},
		{"looked at 40 min", at(40 * time.Minute), 60 * time.Minute, true},
		{"looked at 3 h: the gap stops at an hour", at(3 * time.Hour), 4 * time.Hour, true},
		{"the next would be at the end", at(23*time.Hour + 30*time.Minute), 0, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			st := &accessrequestv1alpha1.CRMStatus{}
			st.CopiedAt = metaTime(copied)
			if c.checked != nil {
				st.ContactCheckedAt = metaTime(*c.checked)
			}
			due, ok := contactLookAt(st)
			if ok != c.ok || (ok && !due.Equal(copied.Add(c.want))) {
				t.Fatalf("due %s ok %v, want +%s ok %v", due.Sub(copied), ok, c.want, c.ok)
			}
		})
	}
	for name, st := range map[string]*accessrequestv1alpha1.CRMStatus{
		"no copy":         {},
		"contact seen":    {CopiedAt: metaTime(copied), ContactSeenAt: metaTime(copied)},
		"outcome written": {CopiedAt: metaTime(copied), Access: "approved"},
		"cleanup done":    {CopiedAt: metaTime(copied), RetentionDoneAt: metaTime(copied)},
		"cleanup begun":   {CopiedAt: metaTime(copied), CleanupStartedBy: "retention"},
	} {
		if _, ok := contactLookAt(st); ok {
			t.Errorf("%s: a look is wanted", name)
		}
	}
}

// A contact that is seen ends the looks and the condition goes back to "synced".
func TestAContactSeenLaterEndsTheLooks(t *testing.T) {
	h := newHarness(t, nil, nil)
	h.reconcile()
	h.advance(contactFirstLook + time.Second)
	h.reconcile()
	if c := h.get().GetCondition(accessrequestv1alpha1.TypeCRMSynced); c.Reason != accessrequestv1alpha1.ReasonContactNotSeen {
		t.Fatalf("precondition: %+v", c)
	}
	h.hs.SetLookPresent(true)
	h.advance(10 * time.Minute)
	h.reconcile()
	st := h.get().Status.CRM
	if st.ContactSeenAt == nil || h.get().GetCondition(accessrequestv1alpha1.TypeCRMSynced).Reason == accessrequestv1alpha1.ReasonContactNotSeen {
		t.Fatalf("seen: %+v, condition %+v", st, h.get().GetCondition(accessrequestv1alpha1.TypeCRMSynced))
	}
	looks := h.hs.Calls(hsLook)
	h.advance(2 * time.Hour)
	h.reconcile()
	if h.hs.Calls(hsLook) != looks {
		t.Fatal("a look after the contact was seen")
	}
}

// A look that is not answered is a look: no condition, no failure, and not repeated at every pass.
func TestALookThatIsNotAnsweredIsNotRepeatedAtEveryPass(t *testing.T) {
	h := newHarness(t, nil, nil)
	h.reconcile()
	h.hs.Force(hsLook, http.StatusServiceUnavailable)
	h.advance(contactFirstLook + time.Second)
	h.reconcile()
	for i := 0; i < 3; i++ {
		h.advance(10 * time.Second)
		h.reconcile()
	}
	st := h.get().Status.CRM
	if h.hs.Calls(hsLook) != 2 || st.ContactCheckedAt == nil || st.Failures != 0 || h.get().GetCondition(accessrequestv1alpha1.TypeCRMSynced).Reason == accessrequestv1alpha1.ReasonContactNotSeen {
		t.Fatalf("look-ups %d, status %+v", h.hs.Calls(hsLook), st)
	}
}

// Once an outcome was written the contact is known to be there: no look.
func TestNoLookAfterTheOutcomeWasWritten(t *testing.T) {
	h := newHarness(t, nil, nil)
	h.reconcile()
	h.decide(accessrequestv1alpha1.DecisionApproved, true)
	h.reconcile()
	h.advance(copySettle + time.Second)
	h.reconcile()
	if h.hs.Calls(hsContact) != 1 {
		t.Fatalf("precondition: the outcome update, %d calls", h.hs.Calls(hsContact))
	}
	looks := h.hs.Calls(hsLook)
	h.advance(30 * time.Minute)
	h.reconcile()
	if h.hs.Calls(hsLook) != looks {
		t.Fatal("a look after the outcome was written")
	}
}

// With the CRM copy off nothing is read.
func TestNoLookWithTheCopyOff(t *testing.T) {
	h := newHarness(t, nil, nil, withoutCRM)
	h.reconcile()
	h.advance(contactFirstLook + time.Hour)
	h.reconcile()
	if h.hs.Calls(hsLook) != 0 || h.hs.Calls(hsForm) != 0 {
		t.Fatalf("look-ups %d, forms %d", h.hs.Calls(hsLook), h.hs.Calls(hsForm))
	}
}

func metaTime(t time.Time) *metav1.Time { return &metav1.Time{Time: t} }
