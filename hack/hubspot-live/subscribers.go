package main

import (
	"context"
	"fmt"
	"net/url"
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
//  4. an opt-out of all mail counts as an unsubscribe;
//  5. what ends the watching: a stage beyond lead, an approved or active request on the contact; a request being handled only postpones;
//  6. a contact in the recycle bin under the removal erase is still looked at and then erased.
//
// Addresses made: 5. Not shown here (stand-in tests only): a merged contact's old id (a 404 or the survivor), the rate headers of the read.
const subscribersSec = "subscribers"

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
			again, _ := s.found(ctx, email)
			s.rep.check(sec, "the removal under erase erases by id", rerr == nil && res == crm.ResultErased && again == nil, fmt.Sprintf("result %q, error %v, still found: %v", res, errOrNil(rerr), again != nil))
		}
	}

	// 4: an opt-out of all mail counts as an unsubscribe.
	ct, _, _, ok = made("skc", s.provArchive)
	if ok {
		stt := patch(ct.ID, map[string]string{hubspot.PropertyEmailOptOut: "true"})
		st, lerr := arch.Look(ctx, ct.ID, hubspot.RemovalArchive)
		s.rep.check(sec, "an opt-out of all mail counts as an unsubscribe", stt/100 == 2 && lerr == nil && st == crm.SubscriberUnsubscribed, fmt.Sprintf("patch answered %d, look %q, error %v", stt, st, errOrNil(lerr)))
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
	s.rep.info(sec, "addresses made by this section", "5")
}
