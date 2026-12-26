package main

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm/hubspot"
)

// Section "subscribers": a refused person who ticked the newsletter stays a subscriber; the contact is kept, its own standard fields are
// emptied, and a later look removes it once the person has unsubscribed, unless it became more than ours.
//
// What it shows, in this order:
//  1. the fields the form wrote (company, country, phone) read back, with what HubSpot makes of them (case, spacing);
//  2. a rejection keeps the ticked contact (keptsubscriber), empties our properties and the three standard fields, leaves name and address,
//     and does not touch a field somebody changed meanwhile;
//  3. a look says subscribed, then unsubscribed after the unsubscribe; the removal archives or erases by id;
//  4. an opt-out of all mail (the unsubscribe-from-all call of the communication preferences API) counts as an unsubscribe;
//  5. what ends the watching: a stage beyond lead, an approved or active request on the contact; a request being handled only postpones;
//  6. a contact in the recycle bin under the removal erase is still looked at and then erased;
//  7. the sequence of the removal erase for a refused subscriber (the provider's single steps, in the controller's order): the refusal is
//     written by the real RecordOutcome first (access "rejected" is on the contact), the cleanup asks for the sequence (makeagain), the
//     look says subscribed in spite of that marker, the contact is erased by id, made again with a first name, a last name and the address,
//     the address is subscribed again, and the product key reads hs_marketable_status of the new contact.
//
// Addresses made: 6. Not shown here (stand-in tests only): a merged contact's old id (a 404 or the survivor), the rate headers of the read.
const subscribersSec = "subscribers"

// unsubscribeAllPath is the call that unsubscribes an address from all email (communication preferences API, version 2026-09, scope
// communication_preferences.write); it takes no body.
func unsubscribeAllPath(email string) string {
	return "/communication-preferences/2026-09/statuses/" + url.PathEscape(email) + "/unsubscribe-all?channel=EMAIL"
}

// pollUntil asks each probe every `every`, until it says true or `limit` has passed (the first ask is at once). It returns, per probe, the
// time until it said true, or a negative time when it never did.
func pollUntil(ctx context.Context, every, limit time.Duration, probes ...func(context.Context) bool) []time.Duration {
	start := time.Now()
	res := make([]time.Duration, len(probes))
	for i := range res {
		res[i] = -1
	}
	for {
		open := false
		for i, p := range probes {
			if res[i] >= 0 {
				continue
			}
			if p(ctx) {
				res[i] = time.Since(start)
			} else {
				open = true
			}
		}
		if !open || time.Since(start) >= limit || ctx.Err() != nil {
			return res
		}
		time.Sleep(every)
	}
}

// goneText says how long a probe took, or that it never said true within limit.
func goneText(d, limit time.Duration) string {
	if d < 0 {
		return fmt.Sprintf("still there after %d s", int(limit.Seconds()))
	}
	return fmt.Sprintf("%d s", int(d.Round(time.Second).Seconds()))
}

// goneByAddress and goneByID say that the contact is not found (a failed read is not "gone").
func (s *suite) goneByAddress(email string) func(context.Context) bool {
	return func(ctx context.Context) bool {
		ct, _, err := s.gw.FindContact(ctx, s.ctrlTok, hubspot.ContactRef{Email: email})
		return err == nil && ct == nil
	}
}

func (s *suite) goneByID(id string) func(context.Context) bool {
	return func(ctx context.Context) bool {
		ct, _, err := s.gw.FindContact(ctx, s.ctrlTok, hubspot.ContactRef{ID: id})
		return err == nil && ct == nil
	}
}

func (s *suite) scenarioSubscribers(ctx context.Context) {
	const sec = subscribersSec
	keeperOf := func(p crm.Provider) crm.SubscriberKeeper {
		k, _ := p.(crm.SubscriberKeeper)
		return k
	}
	arch, era := keeperOf(s.provArchive), keeperOf(s.provErase)
	if arch == nil || era == nil {
		s.rep.fail(sec, "keeper", "the provider does not keep subscribers")
		return
	}
	patch := func(id string, props map[string]string) int {
		st, _, _ := s.admin.do(ctx, "PATCH", "/crm/v3/objects/contacts/"+url.PathEscape(id), map[string]any{"properties": props})
		return st
	}
	// made copies a ticked request, waits until the contact is there and subscribed, and returns it with the time of the copy.
	made := func(label string, p crm.Provider) (*hubspot.Contact, time.Time, string, bool) {
		email := s.newEmail(label)
		at, err := s.copyRequest(ctx, p, email, label, true)
		if err != nil {
			s.rep.fail(sec, label+": copy", err.Error())
			return nil, at, email, false
		}
		ct := s.waitContact(ctx, email, 120*time.Second)
		if ct == nil {
			s.rep.fail(sec, label+": the copy made a contact", "no contact within 120 s")
			return nil, at, email, false
		}
		got, err := s.waitSubscribed(ctx, email, true, 90*time.Second)
		if err != nil || !got {
			s.rep.info(sec, label+": subscribed", fmt.Sprintf("not seen as subscribed (%v, error %v): the rows after it are skipped", got, errOrNil(err)))
			return ct, at, email, false
		}
		return ct, at, email, true
	}
	rejected := func(p crm.Provider, email string, at time.Time) (string, error) {
		return p.Cleanup(ctx, crm.Request{Email: email, Company: "Example Co", Country: "IT"},
			crm.Origin{Decision: crm.DecisionRejected, ContactBeforeCopy: s.before[email], Portal: true, CopiedAt: &at})
	}

	// 1, 2 and 3: kept, fields emptied, look, unsubscribe, archive.
	ct, at, email, ok := made("ska", s.provArchive)
	if ok {
		before, _ := s.contactProps(ctx, ct.ID, "company", "country", "phone", "firstname")
		s.rep.info(sec, "what the form wrote (read back)", fmt.Sprintf("company %q, country %q, phone %q, firstname %q (sent: %q, %q, none, %q)", before["company"], before["country"], before["phone"], before["firstname"], "Example Co", "IT", "Live"))
		res, err := rejected(s.provArchive, email, at)
		after, _ := s.contactProps(ctx, ct.ID, "company", "country", "firstname", "lastname", "email", hubspot.PropertyAccess, hubspot.PropertyUsername)
		s.rep.check(sec, "a rejection keeps a subscriber and empties the fields it wrote", err == nil && res == crm.ResultKeptSubscriber && after != nil &&
			after["company"] == "" && after["country"] == "" && after["firstname"] != "" && after["email"] != "" && after[hubspot.PropertyAccess] == "" && after[hubspot.PropertyUsername] == "",
			fmt.Sprintf("result %q, error %v; company %q, country %q, firstname set %v, email set %v", res, errOrNil(err), after["company"], after["country"], after["firstname"] != "", after["email"] != ""))
		id, ierr := arch.ContactID(ctx, crm.Request{Email: email})
		s.rep.check(sec, "the contact's id is found by address", ierr == nil && id == ct.ID, fmt.Sprintf("id found %v, error %v", id == ct.ID, errOrNil(ierr)))
		st, lerr := arch.Look(ctx, ct.ID, hubspot.RemovalArchive)
		s.rep.check(sec, "a look at a subscriber says subscribed", lerr == nil && st == crm.SubscriberSubscribed, fmt.Sprintf("%q, error %v", st, errOrNil(lerr)))
		s.rep.info(sec, "unsubscribe by API", s.unsubscribe(ctx, email))
		if gone, uerr := s.waitSubscribed(ctx, email, false, 90*time.Second); gone || uerr != nil {
			s.rep.info(sec, "after the unsubscribe", fmt.Sprintf("no clear 'not subscribed' answer (%v, error %v): the removal is skipped", gone, errOrNil(uerr)))
		} else {
			st, lerr = arch.Look(ctx, ct.ID, hubspot.RemovalArchive)
			s.rep.check(sec, "a look after the unsubscribe says unsubscribed", lerr == nil && st == crm.SubscriberUnsubscribed, fmt.Sprintf("%q, error %v", st, errOrNil(lerr)))
			res, rerr := arch.Remove(ctx, ct.ID, hubspot.RemovalArchive)
			gone, _ := s.found(ctx, email)
			s.rep.check(sec, "the removal archives by id", rerr == nil && res == crm.ResultArchived && gone == nil, fmt.Sprintf("result %q, error %v, contact still found by address: %v", res, errOrNil(rerr), gone != nil))
			lk, aerr := arch.Look(ctx, ct.ID, hubspot.RemovalArchive)
			s.rep.check(sec, "a look at an archived contact under archive says gone", aerr == nil && lk == crm.SubscriberGone, fmt.Sprintf("%q, error %v", lk, errOrNil(aerr)))
		}
	}

	// A field somebody changed meanwhile stays; the erase removes by id after the unsubscribe.
	ct, at, email, ok = made("skb", s.provErase)
	if ok {
		stt := patch(ct.ID, map[string]string{"company": "Changed Co"})
		res, err := rejected(s.provErase, email, at)
		after, _ := s.contactProps(ctx, ct.ID, "company", "country")
		s.rep.check(sec, "a field somebody changed meanwhile is not emptied", stt/100 == 2 && err == nil && res == crm.ResultKeptSubscriber && after["company"] == "Changed Co" && after["country"] == "",
			fmt.Sprintf("patch answered %d, result %q, error %v, company %q, country %q", stt, res, errOrNil(err), after["company"], after["country"]))
		s.rep.info(sec, "unsubscribe by API", s.unsubscribe(ctx, email))
		if gone, uerr := s.waitSubscribed(ctx, email, false, 90*time.Second); !gone && uerr == nil {
			res, rerr := era.Remove(ctx, ct.ID, hubspot.RemovalErase)
			// HubSpot may take time to finish an erase: read by address and by id every 5 s, up to 3 minutes, and say how long each took. A
			// FAIL only if one of them still finds the contact after that.
			t := pollUntil(ctx, 5*time.Second, 3*time.Minute, s.goneByAddress(email), s.goneByID(ct.ID))
			s.rep.info(sec, "the erased contact, seconds until it is not found", "by address: "+goneText(t[0], 3*time.Minute)+"; by id: "+goneText(t[1], 3*time.Minute))
			s.rep.check(sec, "the removal under erase erases by id", rerr == nil && res == crm.ResultErased && t[0] >= 0 && t[1] >= 0,
				fmt.Sprintf("result %q, error %v, gone by address %v, gone by id %v", res, errOrNil(rerr), t[0] >= 0, t[1] >= 0))
		}
	}

	// 4: an opt-out of all mail counts as an unsubscribe. The way HubSpot documents for it is the unsubscribe-from-all call of the
	// communication preferences API (the property hs_email_optout is not written by a PATCH: it answers 400). If the call is not taken,
	// the row says NOT MEASURED, and the opt-out is covered by the stand-in only.
	ct, _, email, ok = made("skc", s.provArchive)
	if ok {
		stt, b, _ := s.admin.do(ctx, "POST", unsubscribeAllPath(email), nil)
		if stt/100 != 2 {
			s.rep.info(sec, "an opt-out of all mail counts as an unsubscribe", fmt.Sprintf("NOT MEASURED: the unsubscribe-from-all call answered %d %s; this case is covered by the stand-in only", stt, errText(b)))
		} else {
			t := pollUntil(ctx, 5*time.Second, 90*time.Second, func(ctx context.Context) bool {
				st, lerr := arch.Look(ctx, ct.ID, hubspot.RemovalArchive)
				return lerr == nil && st == crm.SubscriberUnsubscribed
			})
			s.rep.check(sec, "an opt-out of all mail counts as an unsubscribe", t[0] >= 0, fmt.Sprintf("unsubscribe-from-all answered %d; the look said unsubscribed: %s", stt, goneText(t[0], 90*time.Second)))
		}
	}

	// 5: what ends the watching, and what only postpones.
	ct, _, email, ok = made("skd", s.provArchive)
	if ok {
		s.unsubscribe(ctx, email)
		stt := patch(ct.ID, map[string]string{hubspot.PropertyAccess: "rejected"})
		st, lerr := arch.Look(ctx, ct.ID, hubspot.RemovalArchive)
		s.rep.check(sec, "a request being handled only postpones", stt/100 == 2 && lerr == nil && st == crm.SubscriberBusy, fmt.Sprintf("patch answered %d, look %q, error %v", stt, st, errOrNil(lerr)))
		stt = patch(ct.ID, map[string]string{hubspot.PropertyAccess: "approved"})
		st, lerr = arch.Look(ctx, ct.ID, hubspot.RemovalArchive)
		s.rep.check(sec, "an approved request ends the watching", stt/100 == 2 && lerr == nil && st == crm.SubscriberAdopted, fmt.Sprintf("patch answered %d, look %q, error %v", stt, st, errOrNil(lerr)))
		stt = patch(ct.ID, map[string]string{hubspot.PropertyAccess: "", hubspot.PropertyLifecycleStage: "customer"})
		st, lerr = arch.Look(ctx, ct.ID, hubspot.RemovalArchive)
		s.rep.check(sec, "a stage beyond lead ends the watching", stt/100 == 2 && lerr == nil && st == crm.SubscriberAdopted, fmt.Sprintf("patch answered %d, look %q, error %v", stt, st, errOrNil(lerr)))
	}

	// 6: a contact in the recycle bin under erase is still looked at, then erased.
	ct, _, email, ok = made("ske", s.provErase)
	if ok {
		s.rep.info(sec, "unsubscribe by API", s.unsubscribe(ctx, email))
		if gone, uerr := s.waitSubscribed(ctx, email, false, 90*time.Second); !gone && uerr == nil {
			_, aerr := era.Remove(ctx, ct.ID, hubspot.RemovalArchive)
			st, lerr := era.Look(ctx, ct.ID, hubspot.RemovalErase)
			s.rep.check(sec, "an archived contact under erase is still looked at", aerr == nil && lerr == nil && st == crm.SubscriberUnsubscribed, fmt.Sprintf("archive error %v, look %q, error %v", errOrNil(aerr), st, errOrNil(lerr)))
			res, rerr := era.Remove(ctx, ct.ID, hubspot.RemovalErase)
			s.rep.check(sec, "and then erased by id", rerr == nil && res == crm.ResultErased, fmt.Sprintf("result %q, error %v", res, errOrNil(rerr)))
		}
	}

	// 7: erase and make again.
	ct, at, email, ok = made("skf", s.provErase)
	if ok {
		req := crm.Request{Email: email, FirstName: "Live", LastName: "skf", Company: "Example Co", Country: "IT", ConsentNewsletter: true,
			NewsletterConsentText: "EXAMPLE newsletter text (live)"}
		now := time.Now()
		_, oerr := s.provErase.RecordOutcome(ctx, req, crm.Outcome{Access: crm.AccessRejected, DecidedAt: &now, ContactBeforeCopy: s.before[email]})
		props, _ := s.contactProps(ctx, ct.ID, hubspot.PropertyAccess)
		s.rep.check(sec, "the refusal is written to the contact by the real outcome update", oerr == nil && props[hubspot.PropertyAccess] == crm.AccessRejected,
			fmt.Sprintf("error %v, access %q", errOrNil(oerr), props[hubspot.PropertyAccess]))
		res, err := s.provErase.Cleanup(ctx, req, crm.Origin{Decision: crm.DecisionRejected, ContactBeforeCopy: s.before[email], Portal: true, CopiedAt: &at, CanRecreate: true})
		s.rep.check(sec, "the cleanup of a refused subscriber asks for the sequence", err == nil && res == crm.ResultMakeAgain, fmt.Sprintf("result %q (want %q), error %v", res, crm.ResultMakeAgain, errOrNil(err)))
		if rc, isRc := s.provErase.(crm.Recreater); isRc && err == nil && res == crm.ResultMakeAgain {
			s.recreateSteps(ctx, sec, "a refused subscriber", rc, req, ct.ID)
		}
	}
	s.rep.info(sec, "addresses made by this section", "6")
}

// recreateSteps runs the provider's steps of the sequence in the controller's order for a contact that is refused and subscribed, and checks
// each. It returns the new contact (nil when there is none).
func (s *suite) recreateSteps(ctx context.Context, sec, name string, rc crm.Recreater, r crm.Request, oldID string) *hubspot.Contact {
	look, lerr := rc.RecreateLook(ctx, oldID)
	s.rep.check(sec, name+": the look of the sequence says subscribed although the contact carries the refusal's marker", lerr == nil && look == crm.SubscriberSubscribed, fmt.Sprintf("%q, error %v", look, errOrNil(lerr)))
	if lerr != nil || look != crm.SubscriberSubscribed {
		return nil
	}
	eerr := rc.EraseContact(ctx, oldID)
	t := pollUntil(ctx, 5*time.Second, 3*time.Minute, s.goneByAddress(r.Email), s.goneByID(oldID))
	s.rep.check(sec, name+": the contact is erased by id", eerr == nil && t[0] >= 0 && t[1] >= 0,
		fmt.Sprintf("error %v; seconds until it is not found: by address %s, by id %s", errOrNil(eerr), goneText(t[0], 3*time.Minute), goneText(t[1], 3*time.Minute)))
	if eerr != nil {
		return nil
	}
	start := time.Now()
	var answers []string
	var fresh *crm.RecreateContact
	for {
		if merr := rc.MakeAgain(ctx, r); merr != nil {
			answers = append(answers, merr.Error())
		} else {
			answers = append(answers, "accepted")
			if c, cerr := rc.ContactByAddress(ctx, r); cerr == nil && c != nil && c.ID != oldID {
				fresh = c
				break
			}
		}
		if time.Since(start) >= 3*time.Minute || ctx.Err() != nil {
			break
		}
		time.Sleep(5 * time.Second)
	}
	s.rep.check(sec, name+": the contact is made again by a form with a first name, a last name and the address (a new id)", fresh != nil,
		fmt.Sprintf("after %s; answers: %s", time.Since(start).Round(time.Second), strings.Join(answers, ", ")))
	if fresh == nil {
		return nil
	}
	res, serr := rc.Subscribe(ctx, r)
	s.rep.check(sec, name+": the address is subscribed again", serr == nil && (res == crm.NewsletterSet || res == crm.NewsletterAlready), fmt.Sprintf("result %q, error %v", res, errOrNil(serr)))
	got, gerr := s.waitSubscribed(ctx, r.Email, true, 60*time.Second)
	s.rep.check(sec, name+": subscribed afterwards", gerr == nil && got, fmt.Sprintf("subscribed %v, error %v", got, errOrNil(gerr)))
	m := rc.Marketing(ctx, fresh.ID)
	s.rep.check(sec, "the product key reads hs_marketable_status of the new contact", m == "true" || m == "false", fmt.Sprintf("marketing %q (unknown: the key cannot read it, or the property has no value)", m))
	ct, _ := s.found(ctx, r.Email)
	return ct
}
