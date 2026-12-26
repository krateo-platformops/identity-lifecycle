package main

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm/hubspot"
)

// Section "marketable": a MEASUREMENT, nothing of it is in the product. HubSpot's knowledge base says that a contact made by the forms tool is a
// marketing contact by default, that one made by an integration or the API is a non-marketing contact by default, and that marketing mail only
// goes to marketing contacts. A contact that is erased and made again (the alternative measured by "freshsubscriber") is only worth it if the
// new contact counts as a marketing contact. The section measures it, for the way that should work (a form submission with only a name and the
// address) and, as the comparison, the contacts API with the product key.
//
// The property that says it is not guessed: the account's list of contact properties is read and every property whose name or label speaks of
// "marketable" or "marketing contact" is listed (type, whether a value can be written, values) and read on the contacts. No such property
// (the plan has no marketing contacts): then the status cannot be measured here, and the section says so.
//
// Person A, made again by a FORM SUBMISSION, and person B, made again through the contacts API with the product key (comparison). Each:
//  1. the product's copy (ticked), the newsletter step, the status properties and the lifecycle fields on the old contact;
//  2. the erase by id, and at once (the moment the contact is gone by address) the contact made again with only a name and the address:
//     the answer, the seconds until HubSpot took it, the new id;
//  3. the status properties at once and after 60 s, the lifecycle and source fields the creation set by itself;
//  4. the newsletter step with the product key, subscribed afterwards, the history of company, country and use case, and what the list of
//     form submissions shows for the address.
//
// Person C: a contact that never existed before, made by a form submission with only a name and the address (control for A).
//
// Addresses made: 3.
const marketableSec = "marketable"

// the fields a creation sets by itself, read next to the status properties.
var creationFields = []string{"lifecyclestage", "hs_lead_status", "hs_analytics_source", "hs_object_source_label", "createdate"}

func (s *suite) scenarioMarketable(ctx context.Context) {
	const sec = marketableSec
	names := s.marketableDefinition(ctx)
	props := append(append([]string{}, names...), creationFields...)

	n, done, err := s.noticeFlowFor(hubspot.RemovalErase, hubspot.RemovalKeep)
	if err != nil {
		s.rep.fail(sec, "set-up key file", err.Error())
		return
	}
	defer done()
	read := func(label, id, when string) {
		p, code := s.contactProps(ctx, id, props...)
		if p == nil {
			s.rep.info(sec, label+": "+when, fmt.Sprintf("not read (status %d)", code))
			return
		}
		s.rep.info(sec, label+": "+when, propsText(p, props))
	}
	remade := func(person, label string, byForm bool) {
		email := s.newEmail("mk" + label)
		r := n.request(email, "mk"+label, true)
		_, old, ok := n.copy(ctx, person, r)
		if !ok {
			return
		}
		res, w, key, serr := n.step(ctx, person, r)
		s.rep.info(sec, person+": the newsletter step on the old contact", fmt.Sprintf("by the %s: result %q, write %s %d, error %v", key, res, w.Method, w.Status, errOrNil(serr)))
		read(person+": the old contact", old.ID, "now")
		if !s.erased(ctx, n, person, email, old.ID) {
			return
		}
		start := time.Now()
		var fresh *hubspot.Contact
		if byForm {
			var answers []string
			for {
				st, rb := s.rawSubmit(ctx, s.formNone, formBody(email, "mk"+label))
				if st == 200 {
					answers = append(answers, "200")
					fresh = s.waitContact(ctx, email, 120*time.Second)
					break
				}
				answers = append(answers, fmt.Sprintf("%d %s", st, strings.TrimSpace(errText(rb))))
				if time.Since(start) >= 3*time.Minute || ctx.Err() != nil {
					break
				}
				time.Sleep(5 * time.Second)
			}
			s.rep.info(sec, person+": the form submission for the address that was just erased", fmt.Sprintf("answers: %s; a contact after %d s: %v", strings.Join(answers, ", "), int(time.Since(start).Seconds()), yesNo(fresh != nil)))
		} else {
			var answers []string
			for {
				st, rb, _ := s.ctrl.do(ctx, "POST", "/crm/v3/objects/contacts", map[string]any{"properties": map[string]string{"email": email, "firstname": "Live", "lastname": "mk" + label}})
				if st == 200 || st == 201 {
					answers = append(answers, strconv.Itoa(st))
					fresh = s.waitContact(ctx, email, 60*time.Second)
					break
				}
				answers = append(answers, fmt.Sprintf("%d %s", st, strings.TrimSpace(errText(rb))))
				if st == 403 || time.Since(start) >= 3*time.Minute || ctx.Err() != nil {
					break // a missing right does not come by waiting
				}
				time.Sleep(5 * time.Second)
			}
			s.rep.info(sec, person+": the contacts API with the product key", fmt.Sprintf("answers: %s; a contact after %d s: %v", strings.Join(answers, ", "), int(time.Since(start).Seconds()), yesNo(fresh != nil)))
		}
		if fresh == nil {
			s.rep.info(sec, person+": the contact is made again", "NO contact (see the answers above): the rows after it are skipped")
			return
		}
		s.rep.info(sec, person+": a new id", yesNo(fresh.ID != old.ID))
		read(person+": the new contact", fresh.ID, "at once")
		res, w, key, serr = n.step(ctx, person+" (again)", r)
		s.rep.info(sec, person+": the newsletter step on the new contact", fmt.Sprintf("by the %s: result %q, write %s %d, error %v", key, res, w.Method, w.Status, errOrNil(serr)))
		got, gerr := s.waitSubscribed(ctx, email, true, 60*time.Second)
		s.rep.info(sec, person+": subscribed after the step", fmt.Sprintf("%v, error %v", got, errOrNil(gerr)))
		select {
		case <-time.After(60 * time.Second):
		case <-ctx.Done():
		}
		read(person+": the new contact", fresh.ID, "after 60 s")
		hist := []string{"company", "country", hubspot.PropertyUseCase}
		if h, st := s.historyOf(ctx, fresh.ID, hist); h != nil {
			s.rep.info(sec, person+": the new contact, history of company, country, use case", historyText(h, hist))
		} else {
			s.rep.info(sec, person+": the new contact, history", fmt.Sprintf("not read (status %d)", st))
		}
		sub, sst := s.readSubmission(ctx, s.formNone, email)
		s.rep.info(sec, person+": the list of form submissions for the address", submissionText(sub, sst))
	}
	remade("person A (made again by a form submission)", "a", true)
	remade("person B (made again through the API, product key)", "b", false)

	ce := s.newEmail("mkc")
	st, rb := s.rawSubmit(ctx, s.formNone, formBody(ce, "mkc"))
	if st != 200 {
		s.rep.info(sec, "person C (a new address, by a form submission)", fmt.Sprintf("refused: status %d %s", st, errText(rb)))
		return
	}
	if ct := s.waitContact(ctx, ce, 60*time.Second); ct != nil {
		read("person C (a new address, by a form submission)", ct.ID, "at once")
		select {
		case <-time.After(60 * time.Second):
		case <-ctx.Done():
		}
		read("person C (a new address, by a form submission)", ct.ID, "after 60 s")
	}
}

// formBody is a submission of the form with only a name and the address.
func formBody(email, label string) map[string]any {
	return map[string]any{
		"submittedAt": strconv.FormatInt(time.Now().UnixMilli(), 10),
		"fields": []map[string]string{
			{"objectTypeId": "0-1", "name": "email", "value": email}, {"objectTypeId": "0-1", "name": "firstname", "value": "Live"},
			{"objectTypeId": "0-1", "name": "lastname", "value": label},
		},
	}
}

// propsText says every property asked for, and that one that did not come back has no value (or the account does not know it).
func propsText(p map[string]string, names []string) string {
	var l []string
	for _, k := range names {
		if v, ok := p[k]; ok {
			l = append(l, fmt.Sprintf("%s=%q", k, v))
		} else {
			l = append(l, k+" not returned")
		}
	}
	return strings.Join(l, "; ")
}

// isMarketingProperty reports whether a property of the account speaks of the marketing status: by its name or its label.
func isMarketingProperty(name, label string) bool {
	n, l := strings.ToLower(name), strings.ToLower(label)
	return strings.Contains(n, "marketable") || strings.Contains(l, "marketing contact") || strings.Contains(l, "marketable")
}

// marketableDefinition reads the account's contact properties, says which speak of the marketing status (type, whether a value can be
// written, the values) and returns their names. None: the status cannot be measured in this account, and it says so.
func (s *suite) marketableDefinition(ctx context.Context) []string {
	st, b, err := s.admin.do(ctx, "GET", "/crm/v3/properties/contacts", nil)
	if err != nil || st != 200 {
		s.rep.info(marketableSec, "the account's contact properties", fmt.Sprintf("not read (status %d): the status cannot be measured here", st))
		return nil
	}
	var names []string
	res, _ := jsonOf(b)["results"].([]any)
	for _, r := range res {
		m, ok := r.(map[string]any)
		if !ok || !isMarketingProperty(str(m, "name"), str(m, "label")) {
			continue
		}
		var vals []string
		if opts, ok := m["options"].([]any); ok {
			for _, o := range opts {
				if om, ok := o.(map[string]any); ok {
					vals = append(vals, str(om, "value"))
				}
			}
		}
		sort.Strings(vals)
		ro := "?"
		if md, ok := m["modificationMetadata"].(map[string]any); ok {
			ro = fmt.Sprint(md["readOnlyValue"])
		}
		names = append(names, str(m, "name"))
		s.rep.info(marketableSec, "property "+str(m, "name"), fmt.Sprintf("label %q, type %q, read-only value %s, values %v", str(m, "label"), str(m, "type"), ro, vals))
	}
	if len(names) == 0 {
		s.rep.info(marketableSec, "a property for the marketing status", "NONE in the account's list of contact properties (the plan may have no marketing contacts): the status cannot be measured here, the rows below show the other fields only")
	}
	sort.Strings(names)
	return names
}
