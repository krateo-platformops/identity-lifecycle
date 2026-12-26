package main

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm/hubspot"
)

// Section "readback" (3 made-up addresses): what can still be read from HubSpot AFTER a cleanup, for a person who stays (an approved
// request under keep: the properties we wrote are emptied), for a person who is erased (a rejected request under erase), and for a refused
// person who ticked the newsletter (its contact is erased and made again by the provider's steps of the sequence, the refusal written to it by
// the real outcome update first; the history of the new contact is read as for a person who was erased).
//
// Two things are read, each before and after the cleanup, and only recorded as rows (a yes is a finding, not a failure; the only checks are
// the controls: before the cleanup the current values are there, after it the emptied ones are empty):
//  1. the history of the properties the controller wrote and of the phone number (GET a contact with propertiesWithHistory): is an old
//     value still in the history, and for an erased person is the contact readable at all;
//  2. the submitted form (the Forms API's list of submissions of the form, scope `forms`): is the submission still there with its values.
//
// The log names counts, yes/no and property names only: never a value, an address, an id or an account number.

// submissionPages is how many pages (50 submissions each, newest first) are read to find one made-up address.
const submissionPages = 6

// madeUpPhone is a number of the range that is reserved for fiction (a US area code with 555-01xx).
const madeUpPhone = "+12025550143"

// propRead is what a read with history shows for one property.
type propRead struct {
	Current bool // the current value is set (not empty)
	Entries int  // the entries of the history
	Valued  int  // of them, the entries that carry a value
}

// readHistory reads the answer of GET /crm/v3/objects/contacts/{id}?properties=...&propertiesWithHistory=...: the current value and the
// history of each name asked.
func readHistory(b []byte, names []string) map[string]propRead {
	m := jsonOf(b)
	cur, _ := m["properties"].(map[string]any)
	hist, _ := m["propertiesWithHistory"].(map[string]any)
	out := map[string]propRead{}
	for _, n := range names {
		var r propRead
		if v, ok := cur[n]; ok && v != nil && fmt.Sprint(v) != "" {
			r.Current = true
		}
		if l, ok := hist[n].([]any); ok {
			r.Entries = len(l)
			for _, e := range l {
				if em, ok := e.(map[string]any); ok && str(em, "value") != "" {
					r.Valued++
				}
			}
		}
		out[n] = r
	}
	return out
}

// submissionRead is what one submission of a form shows: whether it is there, and which fields carry a value (names only).
type submissionRead struct {
	Found    bool
	Fields   []string // the names of the fields with a value, sorted
	HasEmail bool
}

// findSubmission looks for the submission of an address in a page of the answer of GET /form-integrations/v1/submissions/forms/{guid}:
// results[].values[] are {name, value}.
func findSubmission(page []byte, email string) submissionRead {
	results, _ := jsonOf(page)["results"].([]any)
	for _, r := range results {
		rm, _ := r.(map[string]any)
		values, _ := rm["values"].([]any)
		match := false
		var names []string
		for _, v := range values {
			vm, _ := v.(map[string]any)
			name, val := str(vm, "name"), str(vm, "value")
			if name == "email" && strings.EqualFold(val, email) {
				match = true
			}
			if val != "" {
				names = append(names, name)
			}
		}
		if match {
			sort.Strings(names)
			return submissionRead{Found: true, Fields: names, HasEmail: true}
		}
	}
	return submissionRead{}
}

// nextAfter is the cursor of the next page of a list answer, "" at the end.
func nextAfter(page []byte) string {
	p, _ := jsonOf(page)["paging"].(map[string]any)
	n, _ := p["next"].(map[string]any)
	return str(n, "after")
}

// readSubmission pages through the submissions of the form, newest first, up to submissionPages pages. The status is the last one read (200
// when the list could be read; 403 is "not checkable with these rights").
func (s *suite) readSubmission(ctx context.Context, guid, email string) (submissionRead, int) {
	after := ""
	for i := 0; i < submissionPages; i++ {
		p := "/form-integrations/v1/submissions/forms/" + url.PathEscape(guid) + "?limit=50"
		if after != "" {
			p += "&after=" + url.QueryEscape(after)
		}
		st, b, err := s.admin.do(ctx, "GET", p, nil)
		if err != nil {
			return submissionRead{}, 0
		}
		if st != 200 {
			return submissionRead{}, st
		}
		if r := findSubmission(b, email); r.Found {
			return r, st
		}
		if after = nextAfter(b); after == "" {
			return submissionRead{}, st
		}
	}
	return submissionRead{}, 200
}

// waitSubmission reads again for up to d while the submission is not listed yet (the list may lag behind the submission).
func (s *suite) waitSubmission(ctx context.Context, guid, email string, d time.Duration) (submissionRead, int) {
	deadline := time.Now().Add(d)
	for {
		r, st := s.readSubmission(ctx, guid, email)
		if r.Found || st != 200 || time.Now().After(deadline) || ctx.Err() != nil {
			return r, st
		}
		time.Sleep(10 * time.Second)
	}
}

// historyOf reads a contact by id with the history of the properties. The status is HubSpot's (0 for a transport error).
func (s *suite) historyOf(ctx context.Context, id string, names []string) (map[string]propRead, int) {
	p := "/crm/v3/objects/contacts/" + url.PathEscape(id) + "?properties=" + strings.Join(names, ",") + "&propertiesWithHistory=" + strings.Join(names, ",")
	st, b, err := s.admin.do(ctx, "GET", p, nil)
	if err != nil || st != 200 {
		return nil, st
	}
	return readHistory(b, names), st
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// readbackProps are the properties read: the four the controller writes, and the phone number.
var readbackProps = []string{hubspot.PropertyUseCase, hubspot.PropertyUsername, hubspot.PropertyAccess, hubspot.PropertyDecidedAt, "phone"}

func (s *suite) scenarioReadback(ctx context.Context) {
	const sec = "readback"
	s.readbackPerson(ctx, sec, "a person who stays (approved, keep)", crm.DecisionApproved, "rbk")
	s.readbackPerson(ctx, sec, "a person who is erased (rejected, erase)", crm.DecisionRejected, "rbe")
	s.readbackSubscriber(ctx, sec)
	s.rep.info(sec, "addresses made by this section", "3")
}

// readbackBefore sets the made-up phone number on the contact and reads it before the cleanup: the controls (the current value of each
// property is there) and the submitted form. It returns false when the measurement cannot be made.
func (s *suite) readbackBefore(ctx context.Context, sec, name, formGUID, email string, ct *hubspot.Contact, props []string) bool {
	// A phone number is not a field of the live forms: it is set on the contact (a made-up number), so there is a value and a history for it.
	st, _, _ := s.admin.do(ctx, "PATCH", "/crm/v3/objects/contacts/"+url.PathEscape(ct.ID), map[string]any{"properties": map[string]string{"phone": madeUpPhone}})
	s.rep.info(sec, name+": a made-up phone number set on the contact", fmt.Sprintf("status %d", st))
	time.Sleep(3 * time.Second)
	before, st := s.historyOf(ctx, ct.ID, props)
	if before == nil {
		s.rep.fail(sec, name+": read with history before the cleanup", fmt.Sprintf("status %d: the measurement cannot be made", st))
		return false
	}
	for _, p := range props {
		s.rep.check(sec, name+": before the cleanup, the current value of "+p+" is there (control)", before[p].Current, fmt.Sprintf("history entries %d", before[p].Entries))
	}
	subBefore, sst := s.waitSubmission(ctx, formGUID, email, 60*time.Second)
	s.rep.info(sec, name+": the submitted form, before the cleanup (control)", submissionText(subBefore, sst))
	return true
}

// readbackStays reads a contact that stays after the cleanup, and the submitted form.
func (s *suite) readbackStays(ctx context.Context, sec, name, formGUID, email string, ct *hubspot.Contact, props, emptied []string) {
	after, st := s.historyOf(ctx, ct.ID, props)
	if after == nil {
		s.rep.fail(sec, name+": read with history after the cleanup", fmt.Sprintf("status %d", st))
	} else {
		s.readbackAfter(sec, name, props, after, emptied)
	}
	subAfter, sst := s.readSubmission(ctx, formGUID, email)
	s.rep.info(sec, name+": the submitted form, after the cleanup", submissionText(subAfter, sst))
}

func (s *suite) readbackPerson(ctx context.Context, sec, name, decision, label string) {
	stays := decision == crm.DecisionApproved
	email, ct, at, ok := s.created(ctx, sec, name, s.provMixed, label, false)
	if !ok {
		return
	}
	if err := s.outcomeOf(ctx, s.provMixed, email, label); err != nil {
		s.rep.fail(sec, name+": outcome", err.Error())
		return
	}
	if !s.readbackBefore(ctx, sec, name, s.formExplicit, email, ct, readbackProps) {
		return
	}
	// The cleanup the controller runs.
	want := crm.ResultCleared
	if !stays {
		want = crm.ResultErased
	}
	res, err := s.cleanupAs(ctx, s.provMixed, email, at, decision)
	s.rep.check(sec, name+": cleanup", err == nil && res == want, fmt.Sprintf("result %q (want %q), error %v", res, want, errOrNil(err)))
	if err != nil || res != want {
		return
	}
	if stays {
		s.readbackStays(ctx, sec, name, s.formExplicit, email, ct, readbackProps, readbackProps[:4])
		return
	}
	var found *hubspot.Contact
	deadline := time.Now().Add(90 * time.Second)
	for {
		found, _ = s.found(ctx, email)
		if found == nil || time.Now().After(deadline) {
			break
		}
		time.Sleep(5 * time.Second)
	}
	s.rep.info(sec, name+": after the erase, found by address", yesNo(found != nil))
	byID, _, _ := s.gw.FindContact(ctx, s.ctrlTok, hubspot.ContactRef{ID: ct.ID})
	s.rep.info(sec, name+": after the erase, found by object id (product key)", yesNo(byID != nil))
	after, st := s.historyOf(ctx, ct.ID, readbackProps)
	if after == nil {
		s.rep.info(sec, name+": after the erase, a read with history by object id (set-up key)", fmt.Sprintf("status %d: nothing to read", st))
	} else {
		s.readbackAfter(sec, name, readbackProps, after, nil)
	}
	subAfter, sst := s.readSubmission(ctx, s.formExplicit, email)
	s.rep.info(sec, name+": the submitted form, after the cleanup", submissionText(subAfter, sst))
}

// readbackSubscriber: a refused person who ticked the newsletter under a notice. The copy is a form with no legal part, the newsletter step
// subscribes the person, the rejection (erase after a rejection) keeps the contact because it is subscribed (result keptsubscriber: it stays
// under watch for the newsletter) and empties the properties the controller wrote and the three standard fields the form wrote (company,
// country, phone). The controls: subscribed before and after, and the six current values the request wrote empty after (the phone number, set by hand, stays: the request sent none). The history of each is a row.
func (s *suite) readbackSubscriber(ctx context.Context, sec string) {
	const name = "a refused person who ticked the newsletter (erased and made again)"
	n, done, nerr := s.noticeFlowFor(hubspot.RemovalErase, hubspot.RemovalKeep)
	if nerr != nil {
		s.rep.fail(sec, "set-up key file", nerr.Error())
		return
	}
	defer done()
	email := s.newEmail("rbs")
	r := n.request(email, "rbs", true)
	at, ct, ok := n.copy(ctx, name, r)
	if !ok {
		return
	}
	res, w, key, err := n.step(ctx, name, r)
	s.rep.check(sec, name+": the newsletter step subscribes", err == nil && res == crm.NewsletterSet && w.Sent(), fmt.Sprintf("by the %s: result %q, error %v", key, res, errOrNil(err)))
	got, gerr := s.waitSubscribed(ctx, email, true, 60*time.Second)
	s.rep.check(sec, name+": subscribed before the cleanup (control)", gerr == nil && got, fmt.Sprintf("subscribed %v, error %v", got, errOrNil(gerr)))
	now := time.Now()
	if _, err := n.ctrl.RecordOutcome(ctx, r, crm.Outcome{Access: crm.AccessRejected, DecidedAt: &now, ContactBeforeCopy: s.before[email]}); err != nil {
		s.rep.fail(sec, name+": outcome update", err.Error())
		return
	}
	props := append(append([]string(nil), readbackProps...), "company", "country")
	if !s.readbackBefore(ctx, sec, name, s.formNone, email, ct, props) {
		return
	}
	// The refusal is on the contact (written by the real outcome update above); the cleanup asks for the sequence that erases the contact and
	// makes it again, and the provider's steps are run in the controller's order.
	cres, cerr := n.ctrl.Cleanup(ctx, r, crm.Origin{Decision: crm.DecisionRejected, ContactBeforeCopy: s.before[email], Portal: true, CopiedAt: &at, CanRecreate: true})
	s.rep.check(sec, name+": the cleanup asks for the sequence (result makeagain)", cerr == nil && cres == crm.ResultMakeAgain, fmt.Sprintf("result %q (want %q), error %v", cres, crm.ResultMakeAgain, errOrNil(cerr)))
	var rc crm.Recreater = n.ctrl
	if cerr != nil || cres != crm.ResultMakeAgain {
		return
	}
	fresh := s.recreateSteps(ctx, sec, name, rc, r, ct.ID)
	if fresh == nil {
		return
	}
	// What the sequence leaves: a new contact; the history of the old one, the old form submission and the old values are gone with the erase.
	// Nothing here fails for a yes (the rows are the findings).
	after, _ := s.historyOf(ctx, fresh.ID, props)
	s.readbackAfter(sec, name, props, after, nil)
}

// readbackAfter records the read after the cleanup: the controls (each property in emptied has an empty current value) and the findings (the
// history of every property, and the current value of the others, the phone number among them). emptied nil is a person who was erased: only
// rows. Nothing here fails for a yes.
func (s *suite) readbackAfter(sec, name string, props []string, after map[string]propRead, emptied []string) {
	for _, p := range props {
		r := after[p]
		switch {
		case emptied == nil:
			s.rep.info(sec, name+": after the erase, the current value of "+p+" is there", yesNo(r.Current))
		case slices.Contains(emptied, p):
			s.rep.check(sec, name+": after the cleanup, the current value of "+p+" is empty (control)", !r.Current, "")
		default:
			s.rep.info(sec, name+": after the cleanup, the current value of "+p+" is there", yesNo(r.Current)+" (the controller does not write or clear it: not in its list of cleared properties)")
		}
		s.rep.info(sec, name+": after the cleanup, history readable for "+p, fmt.Sprintf("%s (%d entries, %d with a value)", yesNo(r.Valued > 0), r.Entries, r.Valued))
	}
}

func submissionText(r submissionRead, status int) string {
	switch {
	case status == 403:
		return "not checkable with these rights (status 403)"
	case status != 200:
		return fmt.Sprintf("not checkable: status %d", status)
	case !r.Found:
		return fmt.Sprintf("submission listed: no (the newest %d submissions were read)", submissionPages*50)
	}
	return fmt.Sprintf("submission listed: yes, %d fields with a value: %s", len(r.Fields), strings.Join(r.Fields, ","))
}
