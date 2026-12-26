package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm/hubspot"
)

// The section "notice": a request whose first tick was a NOTICE, run through the controller's OWN provider code with the product key:
// the copy (a form with no legal part, also with the newsletter ticked), the newsletter step (read, then write only when nothing is
// subscribed or unsubscribed), the outcome update (the legal basis of the contact), and the rejection (the unticked person is erased,
// the ticked one is kept and cleared). The product key has exactly the three documented rights; the step also needs
// communication_preferences.write. A 403 for the product key is reported as "right missing" and the behaviour is then shown with the
// set-up key, every such row labelled as such.
//
// Addresses made: 4 (an unticked person, a ticked one, one who had unsubscribed before, and one whose newsletter text is 4096 characters).

const (
	noticeFlowSec = "notice flow"
	liveNotice    = "EXAMPLE notice text (live test)"
	liveNewsText  = "EXAMPLE newsletter text (live test)"
	// the value HubSpot's property hs_legal_basis takes for "a text that was read, for a lead" (read from the account's definition)
	liveLeadBasis = "Legitimate interest – prospect/lead"
)

type noticeFlow struct {
	s *suite
	// ctrl runs with the product key, setup with the set-up key (only used to show what the step does when the product key lacks the
	// right); both reject by erase and keep after an approval.
	ctrl, setup *hubspot.Provider
	missing     string // the right the product key lacks, once a 403 named it
}

// noticeFlowFor is a noticeFlow whose providers remove as the two settings say (after a rejection, after an approval). The returned function
// removes the set-up key's temporary file.
func (s *suite) noticeFlowFor(rejection, approval string) (*noticeFlow, func(), error) {
	cfg := s.cfg
	cfg.FormGUID = s.formNone // a form with no legal part: what a notice needs
	cfg.ProcessingConsentText = ""
	cfg.NewsletterConsentText = liveNewsText
	cfg.AfterRejection, cfg.AfterApproval = rejection, approval
	f, err := os.CreateTemp("", "hs-setup-token-*")
	if err != nil {
		return nil, func() {}, errors.New("cannot create the token file for the set-up key")
	}
	remove := func() {
		if err := os.Remove(f.Name()); err != nil {
			s.rep.fail(noticeFlowSec, "set-up key file", "the file with the set-up key was not removed: "+err.Error())
		}
	}
	err = f.Chmod(0o600)
	if err == nil {
		_, err = f.WriteString(s.admin.token)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		remove()
		return nil, func() {}, errors.New("cannot write the token file for the set-up key")
	}
	n := &noticeFlow{
		s:     s,
		ctrl:  hubspot.NewProviderOn(hubspot.New(cfg), cfg, s.tokenFile),
		setup: hubspot.NewProviderOn(hubspot.New(cfg), cfg, f.Name()),
	}
	return n, remove, nil
}

func (s *suite) scenarioNoticeFlow(ctx context.Context) {
	const sec = noticeFlowSec
	n, done, err := s.noticeFlowFor(hubspot.RemovalErase, hubspot.RemovalKeep)
	if err != nil {
		s.rep.fail(sec, "set-up key file", err.Error())
		return
	}
	defer done()
	n.unticked(ctx)
	n.ticked(ctx)
	n.unsubscribedBefore(ctx)
	n.longText(ctx)
	s.rep.info(sec, "addresses made by this section", "4")
}

func (n *noticeFlow) request(email, label string, tick bool) crm.Request {
	return crm.Request{
		Email: email, FirstName: "Live", LastName: label, Company: "Example Co", Country: "IT", Username: "live-" + label, UseCase: "live test",
		ConsentProcessing: true, ConsentNewsletter: tick, ProcessingKind: hubspot.ProcessingNotice,
		ProcessingConsentText: liveNotice, NewsletterConsentText: liveNewsText,
	}
}

// copy asks the question before the copy, keeps the answer, and sends the notice copy (the controller's own order); it returns the
// time as the controller stores it.
func (n *noticeFlow) copy(ctx context.Context, name string, r crm.Request) (time.Time, *hubspot.Contact, bool) {
	s := n.s
	if err := n.ctrl.CanCopy(r); err != nil {
		s.rep.fail(noticeFlowSec, name+": copy", "the copy cannot be formed: "+err.Error())
		return time.Time{}, nil, false
	}
	present, err := n.ctrl.ContactBeforeCopy(ctx, r)
	if err != nil {
		s.rep.fail(noticeFlowSec, name+": look-up before the copy", err.Error())
		return time.Time{}, nil, false
	}
	if s.before == nil {
		s.before = map[string]string{}
	}
	if _, kept := s.before[r.Email]; !kept {
		s.before[r.Email] = crm.ContactAbsent
		if present {
			s.before[r.Email] = crm.ContactPresent
		}
	}
	raw := time.Now()
	if _, err := n.ctrl.CopyRequest(ctx, r); err != nil {
		s.rep.fail(noticeFlowSec, name+": copy", "the form submission failed: "+err.Error())
		return time.Time{}, nil, false
	}
	ct := s.waitContact(ctx, r.Email, 120*time.Second)
	s.rep.check(noticeFlowSec, name+": the copy made a contact", ct != nil, fmt.Sprintf("a form with no legal part, newsletter ticked %v; the answer before the copy: %s", r.ConsentNewsletter, s.before[r.Email]))
	return raw.Truncate(time.Second), ct, ct != nil
}

// step runs the newsletter step with the product key. A 403 is "right missing": the step is then run with the set-up key, labelled.
func (n *noticeFlow) step(ctx context.Context, name string, r crm.Request) (res string, w crm.Write, key string, err error) {
	if n.missing == "" {
		res, w, err = n.ctrl.SetNewsletter(ctx, r)
		var mr *crm.MissingRightError
		if !errors.As(err, &mr) {
			return res, w, "product key", err
		}
		n.missing = mr.Right
		n.s.rep.info(noticeFlowSec, name+": the product key", "RIGHT MISSING: "+mr.Right+" (the product key has the three documented rights only). The documentation must name this fourth right for a notice with the newsletter; the rows that follow show the step with the SET-UP KEY, labelled")
	}
	res, w, err = n.setup.SetNewsletter(ctx, r)
	return res, w, "set-up key (the product key lacks " + n.missing + ")", err
}

func (n *noticeFlow) props(ctx context.Context, ct *hubspot.Contact) string {
	p, st := n.s.contactProps(ctx, ct.ID, hubspot.PropertyLegalBasis)
	if p == nil {
		return fmt.Sprintf("(not read: status %d)", st)
	}
	return p[hubspot.PropertyLegalBasis]
}

func (n *noticeFlow) unticked(ctx context.Context) {
	s := n.s
	const name = "unticked"
	email := s.newEmail("nunt")
	r := n.request(email, "nunt", false)
	at, ct, ok := n.copy(ctx, name, r)
	if !ok {
		return
	}
	s.rep.check(noticeFlowSec, name+": the controller does not call it a subscriber", func() bool { g, err := s.subscribed(ctx, email); return err == nil && !g }(), "its own check (a contact with no entry: no entry is not subscribed)")
	lb := n.props(ctx, ct)
	s.rep.check(noticeFlowSec, name+": HubSpot shows no consent and no legal basis", lb == "", fmt.Sprintf("hs_legal_basis %q", lb))
	_, _, serr := n.ctrl.SetNewsletter(ctx, r)
	s.rep.check(noticeFlowSec, name+": there is no newsletter step without the tick", !n.ctrl.NewsletterStepNeeded(r) && serr != nil, "NewsletterStepNeeded is false and SetNewsletter makes no call for it")
	if _, err := n.ctrl.RecordOutcome(ctx, r, crm.Outcome{Access: crm.AccessApproved, DecidedAt: &at, ContactBeforeCopy: s.before[email]}); err != nil {
		s.rep.fail(noticeFlowSec, name+": outcome update", err.Error())
	} else {
		lb = n.props(ctx, ct)
		s.rep.check(noticeFlowSec, name+": the outcome update sets the legal basis (a contact this request created)", lb == liveLeadBasis, fmt.Sprintf("hs_legal_basis %q", lb))
	}
	res, err := n.ctrl.Cleanup(ctx, r, crm.Origin{Decision: crm.DecisionRejected, ContactBeforeCopy: s.before[email], Portal: true, CopiedAt: &at})
	s.rep.check(noticeFlowSec, name+": a rejection erases it", err == nil && res == crm.ResultErased, fmt.Sprintf("result %q, error %v", res, errOrNil(err)))
}

func (n *noticeFlow) ticked(ctx context.Context) {
	s := n.s
	const name = "ticked"
	email := s.newEmail("ntick")
	r := n.request(email, "ntick", true)
	at, ct, ok := n.copy(ctx, name, r)
	if !ok {
		return
	}
	lb := n.props(ctx, ct)
	s.rep.check(noticeFlowSec, name+": right after the copy HubSpot shows no consent (nothing was subscribed by the form)", lb == "", fmt.Sprintf("hs_legal_basis %q", lb))
	res, w, key, err := n.step(ctx, name, r)
	s.rep.check(noticeFlowSec, name+": the step sets the subscription", err == nil && res == crm.NewsletterSet && w.Sent() && w.Status == 200, fmt.Sprintf("by the %s: result %q, write %s %d, error %v", key, res, w.Method, w.Status, errOrNil(err)))
	got, gerr := s.waitSubscribed(ctx, email, true, 60*time.Second)
	s.rep.check(noticeFlowSec, name+": the controller's own check now says subscribed", gerr == nil && got, fmt.Sprintf("subscribed %v, error %v", got, errOrNil(gerr)))
	sub, _, serr := s.gw.Subscribed(ctx, s.ctrlTok, email, s.typeID)
	s.rep.check(noticeFlowSec, name+": the legal basis HubSpot recorded with it is CONSENT_WITH_NOTICE", serr == nil && sub.LegalBasis == hubspot.LegalBasisConsentWithNotice, fmt.Sprintf("status %q, legal basis %q, error %v", sub.Status, sub.LegalBasis, errOrNil(serr)))
	s.rep.info(noticeFlowSec, name+": the explanation HubSpot stored", n.explanation(ctx, email))
	res2, w2, _, err2 := n.step(ctx, name+" (again)", r)
	s.rep.check(noticeFlowSec, name+": the step run again reads first and sends nothing", err2 == nil && res2 == crm.NewsletterAlready && !w2.Sent(), fmt.Sprintf("result %q, a write was sent: %v, error %v", res2, w2.Sent(), errOrNil(err2)))
	if _, err := n.ctrl.RecordOutcome(ctx, r, crm.Outcome{Access: crm.AccessApproved, ContactBeforeCopy: s.before[email]}); err != nil {
		s.rep.fail(noticeFlowSec, name+": outcome update", err.Error())
	}
	cres, cerr := n.ctrl.Cleanup(ctx, r, crm.Origin{Decision: crm.DecisionRejected, ContactBeforeCopy: s.before[email], Portal: true, CopiedAt: &at})
	after, _ := s.found(ctx, email)
	s.rep.check(noticeFlowSec, name+": a rejection keeps the ticked person for the newsletter and empties our properties", cerr == nil && cres == crm.ResultKeptSubscriber && after != nil, fmt.Sprintf("result %q, contact still there: %v, error %v", cres, after != nil, errOrNil(cerr)))
}

// explanation reads the status answer raw and says whether the explanation of the newsletter type equals the text the step sent.
func (n *noticeFlow) explanation(ctx context.Context, email string) string {
	s := n.s
	st, b, err := s.admin.do(ctx, "GET", "/communication-preferences/2026-09/statuses/"+url.PathEscape(email)+"?channel=EMAIL", nil)
	if err != nil || st != 200 {
		return fmt.Sprintf("not read (status %d)", st)
	}
	e, found := explanationOf(b, s.typeID)
	if found {
		return fmt.Sprintf("the answer carries an explanation of %d characters, equal to the text sent: %v", len(e), e == liveNewsText)
	}
	return "the type is not in the answer"
}

// explanationOf reads the explanation of the subscription type in a status answer. The id is a JSON number: it is read as one and
// compared as an integer (a float printed with fmt would give "1.234567e+06" for an id of seven digits).
func explanationOf(body []byte, typeID int64) (string, bool) {
	var d struct {
		Results []map[string]any `json:"results"`
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := dec.Decode(&d); err != nil {
		return "", false
	}
	for _, r := range d.Results {
		var id int64
		switch v := r["subscriptionId"].(type) {
		case json.Number:
			n, err := v.Int64()
			if err != nil {
				continue
			}
			id = n
		case string:
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				continue
			}
			id = n
		default:
			continue
		}
		if id == typeID {
			return str(r, "legalBasisExplanation"), true
		}
	}
	return "", false
}

func (n *noticeFlow) unsubscribedBefore(ctx context.Context) {
	s := n.s
	const name = "unsubscribed earlier"
	email := s.newEmail("nunsub")
	if err := s.createContact(ctx, email); err != nil {
		s.rep.fail(noticeFlowSec, name+": set-up", err.Error())
		return
	}
	s.rep.info(noticeFlowSec, name+": the person's own unsubscribe (set-up key)", s.unsubscribe(ctx, email))
	r := n.request(email, "nunsub", true)
	at, _, ok := n.copy(ctx, name, r)
	if !ok {
		return
	}
	res, w, key, err := n.step(ctx, name, r)
	s.rep.check(noticeFlowSec, name+": the step leaves the person alone", err == nil && res == crm.NewsletterLeftAlone && !w.Sent(), fmt.Sprintf("by the %s: result %q, a write was sent: %v, error %v", key, res, w.Sent(), errOrNil(err)))
	sub, _, serr := s.gw.Subscribed(ctx, s.ctrlTok, email, s.typeID)
	s.rep.check(noticeFlowSec, name+": the person is still unsubscribed", serr == nil && sub.Status == "UNSUBSCRIBED", fmt.Sprintf("status %q, error %v", sub.Status, errOrNil(serr)))
	cres, cerr := n.ctrl.Cleanup(ctx, r, crm.Origin{Decision: crm.DecisionRejected, ContactBeforeCopy: s.before[email], Portal: true, CopiedAt: &at})
	after, _ := s.found(ctx, email)
	s.rep.check(noticeFlowSec, name+": a rejection keeps a person who was there before and clears our properties", cerr == nil && cres == crm.ResultCleared && after != nil, fmt.Sprintf("result %q, contact still there: %v, error %v", cres, after != nil, errOrNil(cerr)))
}

// longText sends a newsletter text of 4096 characters (the most the values allow) as the explanation: HubSpot's reference names no maximum.
func (n *noticeFlow) longText(ctx context.Context) {
	s := n.s
	const name = "a newsletter text of 4096 characters"
	email := s.newEmail("nlong")
	r := n.request(email, "nlong", true)
	r.NewsletterConsentText = strings.Repeat("Ä é\n", 1024) // 4096 characters with umlauts, accents and line breaks, as 4096 runes
	r.NewsletterConsentText = string([]rune(r.NewsletterConsentText)[:4096])
	if _, _, ok := n.copy(ctx, name, r); !ok {
		return
	}
	res, w, key, err := n.step(ctx, name, r)
	s.rep.info(noticeFlowSec, name+": the step", fmt.Sprintf("by the %s: result %q, write %s %d, error %v (HubSpot's reference names no maximum length for the explanation; a refusal here is a limit that is not documented)", key, res, w.Method, w.Status, errOrNil(err)))
}
