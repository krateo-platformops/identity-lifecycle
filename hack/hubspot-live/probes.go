package main

// Two probes that settle what the matrix could not.
//
// scenarioCopyPath: the one submission that went through the controller's own copy path was accepted and no contact appeared, while every
// raw submission of the matrix got its contact. The matrix sent only the address and two names; the controller's body also carries
// company, country, a use-case field and a page context. The same body is sent raw and through the copy path, in both orders, and then
// with one part left out at a time, and HubSpot's answer and the status of the contact search are printed for each.
//
// statusNotice: a person who ticked the newsletter under a NOTICE (no consent to process): the form is sent without any legal part and
// the subscription is set through the status API with the basis CONSENT_WITH_NOTICE and the newsletter text as the explanation.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm/hubspot"
)

// How long the copy-path probe waits for each contact, and how often it asks.
var copyPathWait, copyPathPoll = 120 * time.Second, 4 * time.Second

// A contact that has not appeared by then is waited for in the background, up to copyPathLate, with one search a minute whose HTTP status is
// kept; the scenarios that follow go on meanwhile and the result is printed at the end.
var copyPathLate, copyPathLatePoll = 15 * time.Minute, time.Minute

// bodyVariant returns the body with some parts left out: the context, the named fields, the communications.
func bodyVariant(body []byte, dropContext bool, dropFields []string, dropComms bool) []byte {
	var m map[string]any
	if json.Unmarshal(body, &m) != nil {
		return body
	}
	if dropContext {
		delete(m, "context")
	}
	if len(dropFields) > 0 {
		var keep []any
		drop := map[string]bool{}
		for _, f := range dropFields {
			drop[f] = true
		}
		fs, _ := m["fields"].([]any)
		for _, f := range fs {
			if fm, ok := f.(map[string]any); ok && drop[fmt.Sprint(fm["name"])] {
				continue
			}
			keep = append(keep, f)
		}
		m["fields"] = keep
	}
	if dropComms {
		if lc, ok := m["legalConsentOptions"].(map[string]any); ok {
			if c, ok := lc["consent"].(map[string]any); ok {
				delete(c, "communications")
			}
		}
	}
	out, _ := json.Marshal(m)
	return out
}

type probeSend struct {
	name, email, answer string
	control             bool // a path the product takes: the contact must appear
	seenAfter           time.Duration
	seen                bool
	lastStatus          int
	lastErr             string
}

// scenarioCopyPath returns a function that waits for the late contacts, prints their rows and must be called once before the clean-up.
func (s *suite) scenarioCopyPath(ctx context.Context) (finish func()) {
	const sec = "copy path"
	cl := hubspot.New(s.cfg)
	full := func(email string) []byte {
		b, _ := cl.SubmissionBody(hubspot.Submission{Email: email, FirstName: "Live", LastName: "cp", Company: "Example Co", Country: "IT",
			UseCase: "live test", ConsentProcessing: true, ConsentNewsletter: true}, time.Now())
		return b
	}
	var sends []*probeSend
	start := time.Now()
	raw := func(name string, mut func([]byte) []byte) {
		email := s.newEmail("cp")
		var m map[string]any
		b := mut(full(email))
		_ = json.Unmarshal(b, &m)
		st, rb := s.rawSubmit(ctx, s.formExplicit, m)
		sends = append(sends, &probeSend{name: name, email: email, answer: fmt.Sprintf("raw: status %d %s", st, errText(rb))})
	}
	copyPath := func(name string) {
		email := s.newEmail("cp")
		_, err := s.copyRequest(ctx, s.provArchive, email, "cp", true)
		ans := "copy path: accepted"
		if err != nil {
			ans = "copy path: " + redact(err.Error())
		}
		sends = append(sends, &probeSend{name: name, email: email, answer: ans, control: true})
	}
	same := func(b []byte) []byte { return b }
	copyPath("order 1, first: the controller's copy path")
	raw("order 1, then: the same body, raw", same)
	raw("order 2, first: the same body, raw", same)
	copyPath("order 2, then: the controller's copy path")
	raw("the body without the page context", func(b []byte) []byte { return bodyVariant(b, true, nil, false) })
	raw("the body without company and country", func(b []byte) []byte { return bodyVariant(b, false, []string{"company", "country"}, false) })
	raw("the body without the use-case field", func(b []byte) []byte { return bodyVariant(b, false, []string{hubspot.PropertyUseCase}, false) })
	raw("the body with only address and names, as the matrix sends", func(b []byte) []byte {
		return bodyVariant(b, true, []string{"company", "country", hubspot.PropertyUseCase}, false)
	})
	raw("the body without the newsletter answer", func(b []byte) []byte { return bodyVariant(b, false, nil, true) })

	// One round of searches after the other: every address is asked every few seconds until it is found or the time is up.
	for {
		open := 0
		for _, p := range sends {
			if p.seen {
				continue
			}
			ct, w, err := cl.FindContact(ctx, s.ctrlTok, hubspot.ContactRef{Email: p.email})
			p.lastStatus, p.lastErr = w.Status, ""
			if err != nil {
				p.lastErr = redact(err.Error())
			}
			if err == nil && ct != nil {
				p.seen, p.seenAfter = true, time.Since(start)
				continue
			}
			open++
		}
		if open == 0 || time.Since(start) >= copyPathWait || ctx.Err() != nil {
			break
		}
		time.Sleep(copyPathPoll)
	}
	late := make(chan struct{})
	var lateLog []string // written only by the goroutine, read after it is done
	go func() {
		defer close(late)
		for time.Since(start) < copyPathLate && ctx.Err() == nil {
			open := 0
			for _, p := range sends {
				if !p.seen {
					open++
				}
			}
			if open == 0 {
				return
			}
			time.Sleep(copyPathLatePoll)
			var st []string
			for _, p := range sends {
				if p.seen {
					continue
				}
				ct, w, err := cl.FindContact(ctx, s.ctrlTok, hubspot.ContactRef{Email: p.email})
				p.lastStatus, p.lastErr = w.Status, ""
				if err != nil {
					p.lastErr = redact(err.Error())
				}
				if err == nil && ct != nil {
					p.seen, p.seenAfter = true, time.Since(start)
				}
				st = append(st, fmt.Sprintf("%s: %d", p.name, p.lastStatus))
			}
			lateLog = append(lateLog, fmt.Sprintf("%s after the first send: search status %s", time.Since(start).Round(time.Second), strings.Join(st, ", ")))
		}
	}()
	return func() {
		<-late
		s.copyPathRows(sends, lateLog)
	}
}

func (s *suite) copyPathRows(sends []*probeSend, lateLog []string) {
	const sec = "copy path"
	var missing []string
	for _, p := range sends {
		res := fmt.Sprintf("NOT WITHIN %s; last search status %d%s", copyPathLate, p.lastStatus, noteIf(p.lastErr))
		if p.seen {
			res = fmt.Sprintf("contact found %d seconds after the first send", int(p.seenAfter.Seconds()))
		} else {
			missing = append(missing, p.name)
		}
		line := p.answer + " | " + res
		if p.control {
			s.rep.check(sec, p.name, p.seen, line)
		} else {
			s.rep.info(sec, p.name, line)
		}
	}
	if len(lateLog) > 0 {
		s.rep.info(sec, "searches while waiting", strings.Join(lateLog, " | "))
	}
	if len(missing) == 0 {
		s.rep.info(sec, "difference", "every send got its contact: the copy path's body is not what keeps the contact away")
	} else {
		s.rep.info(sec, "difference", "no contact for: "+strings.Join(missing, "; "))
	}
}

// statusNotice measures the way for a newsletter tick under a notice: no legal part in the form, the subscription set through the
// status API afterwards.
func (n *noticeRun) statusNotice(ctx context.Context) {
	s := n.s
	const sec = "newsletter under a notice, by the status API"
	text := s.cfg.NewsletterConsentText
	if text == "" {
		text = "Newsletter."
	}
	set := func(a *api, email string) (int, string) {
		st, b, err := a.do(ctx, "POST", "/communication-preferences/2026-09/statuses/"+url.PathEscape(email), map[string]any{
			"channel": "EMAIL", "subscriptionId": s.typeID, "statusState": "SUBSCRIBED", "legalBasis": "CONSENT_WITH_NOTICE", "legalBasisExplanation": text})
		if err != nil {
			return 0, "not answered: " + redact(err.Error())
		}
		msg := fmt.Sprintf("status %d", st)
		if st < 200 || st >= 300 {
			msg += " " + errText(b)
			if m := missingScopes(b); len(m) > 0 {
				msg += " | missing right: " + strings.Join(m, ", ")
			}
		}
		return st, msg
	}
	person := func(label string) (string, string) { // an address with a contact made by a form with no legal part
		email := s.newEmail(label)
		st, rb := s.rawSubmit(ctx, s.formNone, map[string]any{"submittedAt": strconv.FormatInt(time.Now().UnixMilli(), 10), "fields": s.noticeFields(email)})
		if st != 200 {
			return "", fmt.Sprintf("the form refused: status %d %s", st, errText(rb))
		}
		if s.waitContact(ctx, email, 60*time.Second) == nil {
			return "", "the form was accepted but no contact appeared"
		}
		return email, ""
	}
	afterwards := func(email string) string {
		time.Sleep(n.wait())
		sub, _, err := s.gw.Subscribed(ctx, s.ctrlTok, email, s.typeID)
		var found []string
		if ct := s.waitContact(ctx, email, 5*time.Second); ct != nil {
			props, st := s.contactPropsOf(ctx, s.admin, ct.ID, n.names...)
			ents, un := s.statusEntries(ctx, email)
			bs, unk := basesOf(ents)
			propFound := consentFindings(props, nil)
			found = append(found, fmt.Sprintf("hs_legal_basis %q (contact read: status %d)", props["hs_legal_basis"], st),
				"consent shown by a contact property: "+listOrNone(propFound), "status bases found: "+listOrNone(bs))
			if len(unk) > 0 {
				found = append(found, "NOT IN OUR LIST: "+strings.Join(unk, ", "))
			}
			if len(un) > 0 {
				found = append(found, "reads not answered: "+strings.Join(un, "; "))
			}
		}
		return fmt.Sprintf("the controller's own check: subscribed %v, error %v | %s", sub.Subscribed, errOrNil(err), strings.Join(found, " | "))
	}
	// Not ticked: no such call is made. The form is sent with no legal part and nothing else; the status is only read.
	if email, why := person("nn"); email == "" {
		s.rep.info(sec, "newsletter not ticked", why)
	} else {
		n.notTicked = email
		s.rep.info(sec, "newsletter not ticked", "no status call is made for this person | afterwards: "+afterwards(email))
	}
	for _, k := range []struct {
		who string
		a   *api
	}{{"set-up key", s.admin}, {"product key", s.ctrl}} {
		email, why := person("ns")
		if email == "" {
			s.rep.info(sec, k.who, why)
			continue
		}
		st, msg := set(k.a, email)
		line := "the call with the " + k.who + ": " + msg
		if st >= 200 && st < 300 {
			line += " | afterwards: " + afterwards(email)
		}
		s.rep.info(sec, k.who, line)
	}
	// A person who unsubscribed earlier: is the same call able to subscribe them again?
	email, why := person("nu")
	if email == "" {
		s.rep.info(sec, "a person who unsubscribed earlier", why)
		return
	}
	if st, _ := set(s.admin, email); st < 200 || st >= 300 {
		s.rep.info(sec, "a person who unsubscribed earlier", "the first subscription was not accepted: nothing to unsubscribe")
		return
	}
	un := s.unsubscribe(ctx, email)
	gone, uerr := s.waitSubscribed(ctx, email, false, 90*time.Second)
	if gone || uerr != nil {
		s.rep.info(sec, "a person who unsubscribed earlier", fmt.Sprintf("no clear 'not subscribed' after the unsubscribe (%s; subscribed %v, error %v)", un, gone, errOrNil(uerr)))
		return
	}
	st, msg := set(s.admin, email)
	again := ""
	if st >= 200 && st < 300 {
		again = " | afterwards: " + afterwards(email)
	}
	s.rep.info(sec, "a person who unsubscribed earlier", "unsubscribed ("+un+"); the same call again: "+msg+again+" | if the controller's check says subscribed, the call overrides an unsubscribe: the product must never make it for such a person")
}

func listOrNone(l []string) string {
	if len(l) == 0 {
		return "none"
	}
	return strings.Join(l, "; ")
}
