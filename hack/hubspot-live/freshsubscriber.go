package main

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm/hubspot"
)

// Section "freshsubscriber": a MEASUREMENT of an alternative, nothing of it is in the product. After "keptsubscriber" the old values of
// company, country and use case are still in the contact's history, and the form submission is still listed. After an erase both are
// gone. The alternative: a refused person who ticked the newsletter is erased for good, the contact is made again with only a name and the
// address, and the subscription is set again with the product key.
//
// Only contacts this request created are erased (the set-up creates them; nobody who was in HubSpot before is touched).
//
// Person A (ticked, then refused):
//  1. the copy (a form with no legal part, newsletter ticked), the newsletter step subscribes; the history of company, country and use
//     case and the listed form submission before (controls);
//  2. the erase by id: result, and how many seconds until the contact is not found by address and by id (read every 5 s, up to 3 minutes);
//  3. what the subscription of the address says while the contact is not there;
//  4. the contact is made again with only name and address (set-up key): does HubSpot take the address again, after how many seconds,
//     with which answers meanwhile; is it a new id;
//  5. the newsletter step with the product key: result, write, which key (a missing right is named); subscribed afterwards;
//  6. the history of company, country and use case on the new contact, and whether the old form submission is listed.
//
// Person B (had unsubscribed BEFORE): the contact is made, the address unsubscribes, the contact is erased and made again, and the step
// runs. Control: the person must NOT become subscribed. A FAIL here means that an erase takes the unsubscribe with it.
//
// Addresses made: 2.
const freshSec = "freshsubscriber"

func (s *suite) scenarioFreshSubscriber(ctx context.Context) {
	const sec = freshSec
	n, done, err := s.noticeFlowFor(hubspot.RemovalErase, hubspot.RemovalKeep)
	if err != nil {
		s.rep.fail(sec, "set-up key file", err.Error())
		return
	}
	defer done()
	s.freshPersonA(ctx, n)
	s.freshPersonB(ctx, n)
	s.rep.info(sec, "addresses made by this section", "2")
}

// erased erases the contact by id (the removal the watcher uses) and says how long HubSpot takes to stop finding it.
func (s *suite) erased(ctx context.Context, n *noticeFlow, name, email, id string) bool {
	res, err := n.ctrl.Remove(ctx, id, hubspot.RemovalErase)
	t := pollUntil(ctx, 5*time.Second, 3*time.Minute, s.goneByAddress(email), s.goneByID(id))
	s.rep.check(freshSec, name+": the erase by id", err == nil && res == crm.ResultErased && t[0] >= 0 && t[1] >= 0,
		fmt.Sprintf("result %q, error %v; seconds until it is not found: by address %s, by id %s", res, errOrNil(err), goneText(t[0], 3*time.Minute), goneText(t[1], 3*time.Minute)))
	return err == nil && res == crm.ResultErased && t[0] >= 0
}

// recreate makes the contact again with only a first name, a last name and the address (set-up key), trying every 5 s for up to 3 minutes,
// and returns the new contact, the seconds until HubSpot took the address and the answers it gave meanwhile.
func (s *suite) recreate(ctx context.Context, name, email, label string) (*hubspot.Contact, time.Duration, string) {
	start := time.Now()
	var answers []string
	for {
		st, b, _ := s.admin.do(ctx, "POST", "/crm/v3/objects/contacts", map[string]any{"properties": map[string]string{"email": email, "firstname": "Live", "lastname": label}})
		if st == 201 || st == 200 {
			answers = append(answers, fmt.Sprint(st))
			ct := s.waitContact(ctx, email, 60*time.Second)
			return ct, time.Since(start), strings.Join(answers, ",")
		}
		answers = append(answers, fmt.Sprintf("%d %s", st, strings.TrimSpace(errText(b))))
		if time.Since(start) >= 3*time.Minute || ctx.Err() != nil {
			return nil, time.Since(start), strings.Join(answers, ", ")
		}
		time.Sleep(5 * time.Second)
	}
}

func (s *suite) freshPersonA(ctx context.Context, n *noticeFlow) {
	const name = "person A (ticked, refused, erased for good)"
	email := s.newEmail("fsa")
	r := n.request(email, "fsa", true)
	_, ct, ok := n.copy(ctx, name, r)
	if !ok {
		return
	}
	res, w, key, err := n.step(ctx, name, r)
	s.rep.check(freshSec, name+": the newsletter step subscribes", err == nil && res == crm.NewsletterSet && w.Sent(), fmt.Sprintf("by the %s: result %q, error %v", key, res, errOrNil(err)))
	got, gerr := s.waitSubscribed(ctx, email, true, 60*time.Second)
	s.rep.check(freshSec, name+": subscribed before the erase (control)", gerr == nil && got, fmt.Sprintf("subscribed %v, error %v", got, errOrNil(gerr)))
	props := []string{"company", "country", hubspot.PropertyUseCase}
	if h, st := s.historyOf(ctx, ct.ID, props); h != nil {
		s.rep.info(freshSec, name+": before the erase, history of company, country, use case", historyText(h, props))
	} else {
		s.rep.info(freshSec, name+": before the erase, history of company, country, use case", fmt.Sprintf("not read (status %d)", st))
	}
	sub, sst := s.waitSubmission(ctx, s.formNone, email, 60*time.Second)
	s.rep.info(freshSec, name+": before the erase, the form submission", submissionText(sub, sst))
	oldID := ct.ID

	if !s.erased(ctx, n, name, email, oldID) {
		return
	}
	after, _, serr := s.gw.Subscribed(ctx, s.ctrlTok, email, s.typeID)
	s.rep.info(freshSec, name+": while the contact is not there, the subscription of the address", fmt.Sprintf("status %q, subscribed %v, error %v", after.Status, after.Subscribed, errOrNil(serr)))

	fresh, took, answers := s.recreate(ctx, name, email, "fsa")
	if fresh == nil {
		s.rep.fail(freshSec, name+": HubSpot takes the address again", fmt.Sprintf("not within %s; answers: %s", took.Round(time.Second), answers))
		return
	}
	s.rep.info(freshSec, name+": HubSpot takes the address again after", fmt.Sprintf("%d s (answers: %s)", int(took.Round(time.Second).Seconds()), answers))
	s.rep.info(freshSec, name+": the new contact has a new id", yesNo(fresh.ID != oldID))

	res, w, key, err = n.step(ctx, name+" (again)", r)
	s.rep.info(freshSec, name+": the newsletter step on the new contact", fmt.Sprintf("by the %s: result %q, write %s %d, error %v", key, res, w.Method, w.Status, errOrNil(err)))
	got, gerr = s.waitSubscribed(ctx, email, true, 60*time.Second)
	s.rep.check(freshSec, name+": subscribed again", gerr == nil && got, fmt.Sprintf("subscribed %v, error %v", got, errOrNil(gerr)))
	if h, st := s.historyOf(ctx, fresh.ID, props); h != nil {
		s.rep.info(freshSec, name+": the new contact, history of company, country, use case", historyText(h, props))
	} else {
		s.rep.info(freshSec, name+": the new contact, history of company, country, use case", fmt.Sprintf("not read (status %d)", st))
	}
	sub, sst = s.readSubmission(ctx, s.formNone, email)
	s.rep.info(freshSec, name+": after the erase, the old form submission", submissionText(sub, sst))
}

// historyText says, per property, whether a value is there now and how many entries of the history carry a value.
func historyText(h map[string]propRead, props []string) string {
	var l []string
	for _, p := range props {
		r := h[p]
		l = append(l, fmt.Sprintf("%s: current value %s, %d entries, %d with a value", p, yesNo(r.Current), r.Entries, r.Valued))
	}
	return strings.Join(l, "; ")
}

func (s *suite) freshPersonB(ctx context.Context, n *noticeFlow) {
	const name = "person B (had unsubscribed before)"
	email := s.newEmail("fsb")
	if err := s.createContact(ctx, email); err != nil {
		s.rep.fail(freshSec, name+": set-up", err.Error())
		return
	}
	s.rep.info(freshSec, name+": the person's own unsubscribe (set-up key)", s.unsubscribe(ctx, email))
	if got, uerr := s.waitSubscribed(ctx, email, false, 60*time.Second); got || uerr != nil {
		s.rep.info(freshSec, name+": unsubscribed before the erase (control)", fmt.Sprintf("no clear 'not subscribed' answer (%v, error %v): the rows after it are skipped", got, errOrNil(uerr)))
		return
	}
	sub, _, _ := s.gw.Subscribed(ctx, s.ctrlTok, email, s.typeID)
	s.rep.info(freshSec, name+": before the erase, the subscription", fmt.Sprintf("status %q", sub.Status))
	ct := s.waitContact(ctx, email, 60*time.Second)
	if ct == nil {
		s.rep.fail(freshSec, name+": set-up", "no contact within 60 s")
		return
	}
	if !s.erased(ctx, n, name, email, ct.ID) {
		return
	}
	after, _, serr := s.gw.Subscribed(ctx, s.ctrlTok, email, s.typeID)
	s.rep.info(freshSec, name+": while the contact is not there, the subscription of the address", fmt.Sprintf("status %q, subscribed %v, error %v", after.Status, after.Subscribed, errOrNil(serr)))
	fresh, took, answers := s.recreate(ctx, name, email, "fsb")
	if fresh == nil {
		s.rep.fail(freshSec, name+": HubSpot takes the address again", fmt.Sprintf("not within %s; answers: %s", took.Round(time.Second), answers))
		return
	}
	s.rep.info(freshSec, name+": HubSpot takes the address again after", fmt.Sprintf("%d s (answers: %s)", int(took.Round(time.Second).Seconds()), answers))
	r := n.request(email, "fsb", true)
	res, w, key, err := n.step(ctx, name, r)
	s.rep.info(freshSec, name+": the newsletter step on the new contact", fmt.Sprintf("by the %s: result %q, a write was sent: %v, error %v", key, res, w.Sent(), errOrNil(err)))
	final, _, ferr := s.gw.Subscribed(ctx, s.ctrlTok, email, s.typeID)
	s.rep.check(freshSec, name+": the person does not become subscribed", ferr == nil && !final.Subscribed,
		fmt.Sprintf("status %q, subscribed %v, error %v (a FAIL means that the erase took the unsubscribe with it, and the step subscribed the person again)", final.Status, final.Subscribed, errOrNil(ferr)))
}
