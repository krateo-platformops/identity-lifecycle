package main

// Two probes.
//
// scenarioContext: in run 4 every submission whose body carried the page context (pageUri, pageName) was accepted with 200 and made no
// contact, within 15 minutes, while the same body without it made one in seconds. The same body is sent with each part of the context on
// its own, with both, and with a pageUri of another reserved name, and the controller's own copy path is sent without any context.
//
// statusNotice: a person who ticked the newsletter under a NOTICE (no consent to process): the form is sent without any legal part and
// the subscription is set through the status API with the basis CONSENT_WITH_NOTICE and the newsletter text as the explanation.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm/hubspot"
)

// How long the copy-path probe waits for each contact, and how often it asks.
var copyPathWait, copyPathPoll = 120 * time.Second, 4 * time.Second // two minutes are enough: a contact comes in seconds or not at all

// A contact that has not appeared by then is waited for in the background, up to copyPathLate, with one search a minute whose HTTP status is
// kept; the scenarios that follow go on meanwhile and the result is printed at the end.
var copyPathLate, copyPathLatePoll = 120 * time.Second, time.Minute

type probeSend struct {
	name, email, answer string
	control             bool // a path the product takes: the contact must appear
	seenAfter           time.Duration
	seen                bool
	lastStatus          int
	lastErr             string
}

// scenarioContext returns a function that waits for the late contacts, prints their rows and must be called once before the clean-up.
func (s *suite) scenarioContext(ctx context.Context) (finish func()) {
	cl := hubspot.New(s.cfg)
	// The product no longer sends a page context: the probe adds the parts to the raw body itself.
	bodyWith := func(uri, name, email string) map[string]any {
		b, _ := cl.SubmissionBody(hubspot.Submission{Email: email, FirstName: "Live", LastName: "cp", Company: "Example Co", Country: "IT",
			UseCase: "live test", ConsentProcessing: true, ConsentNewsletter: true}, time.Now())
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		c := map[string]string{}
		if uri != "" {
			c["pageUri"] = uri
		}
		if name != "" {
			c["pageName"] = name
		}
		if len(c) > 0 {
			m["context"] = c
		}
		return m
	}
	var sends []*probeSend
	start := time.Now()
	raw := func(name, uri, pageName string) {
		email := s.newEmail("cp")
		st, rb := s.rawSubmit(ctx, s.formExplicit, bodyWith(uri, pageName, email))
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
	copyPath("the controller's copy path, no page context")
	raw("the same body, raw, no page context", "", "")
	raw("page context: pageUri only", "https://example.com/request-access", "")
	raw("page context: pageName only", "", "Request access")
	raw("page context: pageUri and pageName", "https://example.com/request-access", "Request access")
	raw("page context: pageUri of another reserved name", "https://portal.example.org/request-access", "")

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
	const sec = "page context"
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
			props, un0 := n.allProps(ctx, ct.ID)
			read := "all properties read"
			if len(un0) > 0 {
				read = strings.Join(un0, "; ")
			}
			ents, un := s.statusEntries(ctx, email)
			bs, unk := basesOf(ents)
			propFound := consentFindings(props, nil)
			found = append(found, fmt.Sprintf("hs_legal_basis %q (%s)", props["hs_legal_basis"], read),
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

var (
	emailRe = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+`)
	idRe    = regexp.MustCompile(`\d{3,}`)
)

// describeStatusErrors prints the shape of the errors[] of a status answer: category, subCategory, status, the keys of the context, and the
// message with addresses and ids replaced by <text>. Nothing else of the answer is shown.
func describeStatusErrors(b []byte) string {
	var d struct {
		Errors []struct {
			Category    string         `json:"category"`
			SubCategory any            `json:"subCategory"`
			Status      any            `json:"status"`
			Message     string         `json:"message"`
			Context     map[string]any `json:"context"`
		} `json:"errors"`
	}
	if json.Unmarshal(b, &d) != nil || len(d.Errors) == 0 {
		return ""
	}
	var out []string
	for i, e := range d.Errors {
		keys := make([]string, 0, len(e.Context))
		for k := range e.Context {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		msg := idRe.ReplaceAllString(emailRe.ReplaceAllString(e.Message, "<text>"), "<text>")
		if len(msg) > 300 {
			msg = msg[:300]
		}
		out = append(out, fmt.Sprintf("error %d: category %q, subCategory %v, status %v, context keys [%s], message %q", i+1, e.Category, e.SubCategory, e.Status, strings.Join(keys, ","), msg))
	}
	return " | " + strings.Join(out, " | ")
}
