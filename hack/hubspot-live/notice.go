package main

// The notice cells: what HubSpot does with a request whose first tick is a NOTICE ("I have read"), not a consent. For each way a copy
// can be sent without asking for a consent, the program makes a made-up person and then looks everywhere HubSpot lets it look: is a
// contact made, is a consent shown anywhere, is anybody subscribed, and where is the notice's text stored (only its length and a short
// hash are ever printed, never the text). A cell is usable for a notice only if HubSpot nowhere records a consent and nobody is
// subscribed without a tick.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const noticeSec = "notice cells"

// How long the cells wait for HubSpot to write the subscription status and the properties after the contact exists (the tests shorten them).
var noticeSettle, noticeSettleAfterSet = 8 * time.Second, 3 * time.Second

// noticeText is the made-up notice a cell sends; it never contains the word the detector looks for.
const noticeText = "Test notice text, made up for the live run: it only says that the person has read a notice."

// longNotice returns a text of exactly n characters (not bytes) with umlauts, accents and line breaks.
func longNotice(n int) string {
	const unit = "Ärger über schöne Fußgängerzonen, café crème brûlée, año nuevo.\nZweite Zeile mit Zeilenumbruch.\r\nDritte Zeile. "
	r := []rune(unit)
	out := make([]rune, 0, n)
	for len(out) < n {
		out = append(out, r[len(out)%len(r)])
	}
	return string(out)
}

// fingerprint describes a text without showing it: its length in characters and the start of its SHA-256.
func fingerprint(s string) string {
	sum := sha256.Sum256([]byte(s))
	return fmt.Sprintf("%d characters, sha256 %s", utf8.RuneCountInString(s), hex.EncodeToString(sum[:])[:12])
}

func normText(s string) string {
	return strings.Join(strings.Fields(strings.ReplaceAll(s, "\r\n", "\n")), " ")
}

// textPlace says whether hay carries the text: "whole", "start only" (its first 40 characters), or "".
func textPlace(hay, text string) string {
	h, t := normText(hay), normText(text)
	if t == "" || h == "" {
		return ""
	}
	if strings.Contains(h, t) {
		return "whole"
	}
	r := []rune(t)
	if len(r) > 40 && strings.Contains(h, string(r[:40])) {
		return "start only"
	}
	return ""
}

// textLocations lists the places (sorted) whose string carries the text.
func textLocations(places map[string]string, text string) []string {
	if strings.TrimSpace(text) == "" {
		return nil
	}
	var out []string
	for where, hay := range places {
		if p := textPlace(hay, text); p != "" {
			out = append(out, where+" ("+p+")")
		}
	}
	sort.Strings(out)
	return out
}

// A statusEntry is one subscription status HubSpot shows for an address, from either subscription API.
type statusEntry struct{ API, ID, Status, Basis, Explanation string }

// consentFindings lists where HubSpot shows a CONSENT: a contact property that is about consent and is not empty, a property whose short
// value says consent, a subscription status whose legal basis is consent with notice.
func consentFindings(props map[string]string, st []statusEntry) []string {
	var out []string
	names := make([]string, 0, len(props))
	for k := range props {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		v := props[k]
		if strings.TrimSpace(v) == "" {
			continue
		}
		switch {
		case strings.Contains(strings.ToLower(k), "consent"):
			out = append(out, "contact property "+k)
		case len(v) < 120 && strings.Contains(strings.ToLower(v), "consent"):
			out = append(out, "contact property "+k+" (its value says consent)")
		}
	}
	for _, x := range st {
		if strings.EqualFold(x.Basis, "CONSENT_WITH_NOTICE") {
			out = append(out, "subscription status ("+x.API+") with legal basis "+x.Basis)
		}
	}
	return out
}

// subscribedIn lists the subscription statuses that say SUBSCRIBED, whichever type.
func subscribedIn(st []statusEntry) []string {
	var out []string
	for _, x := range st {
		if strings.EqualFold(x.Status, "SUBSCRIBED") {
			out = append(out, "subscription status ("+x.API+") SUBSCRIBED")
		}
	}
	return out
}

// A cellResult is everything one cell found.
type cellResult struct {
	name       string
	refused    string
	made       bool
	consent    []string
	subscribed []string
	textIn     []string
	note       string
}

// usable is the hard criterion: the contact was made, HubSpot nowhere records a consent, and nobody is subscribed.
func (c cellResult) usable() bool {
	return c.refused == "" && c.made && len(c.consent) == 0 && len(c.subscribed) == 0
}

func yn(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func listIf(l []string) string {
	if len(l) == 0 {
		return ""
	}
	return " [" + strings.Join(l, "; ") + "]"
}

// line is the last line of a cell.
func (c cellResult) line() string {
	if c.refused != "" {
		return "refused by HubSpot: " + c.refused + " | contact made: no | consent shown by HubSpot: no | subscription: no | usable: no" + noteIf(c.note)
	}
	where := "stored nowhere readable"
	if len(c.textIn) > 0 {
		where = strings.Join(c.textIn, ", ")
	}
	return fmt.Sprintf("contact made: %s | consent shown by HubSpot: %s%s | subscription: %s%s | notice text: %s | usable: %s%s",
		yn(c.made), yn(len(c.consent) > 0), listIf(c.consent), yn(len(c.subscribed) > 0), listIf(c.subscribed), where, yn(c.usable()), noteIf(c.note))
}

func noteIf(n string) string {
	if n == "" {
		return ""
	}
	return " | " + n
}

// optionValues reads the option values out of a property definition; readOnly is HubSpot's own flag.
func optionValues(b []byte) (values []string, readOnly bool) {
	var d struct {
		Options []struct {
			Value  string `json:"value"`
			Hidden bool   `json:"hidden"`
		} `json:"options"`
		Meta struct {
			ReadOnly bool `json:"readOnlyValue"`
		} `json:"modificationMetadata"`
	}
	if json.Unmarshal(b, &d) != nil {
		return nil, false
	}
	for _, o := range d.Options {
		if o.Value != "" && !o.Hidden {
			values = append(values, o.Value)
		}
	}
	return values, d.Meta.ReadOnly
}

// optionPairs lists the options of a property definition as HubSpot writes them: "value (label)", whole, hidden ones marked.
func optionPairs(b []byte) []string {
	var d struct {
		Options []struct {
			Value  string `json:"value"`
			Label  string `json:"label"`
			Hidden bool   `json:"hidden"`
		} `json:"options"`
	}
	if json.Unmarshal(b, &d) != nil {
		return nil
	}
	var out []string
	for _, o := range d.Options {
		x := fmt.Sprintf("%q (label %q)", o.Value, o.Label)
		if o.Hidden {
			x += " [hidden]"
		}
		out = append(out, x)
	}
	return out
}

// shown prints a value of hs_legal_basis: whole when it is one of the property's options (HubSpot's own strings), else only its length.
func (s *suite) shown(v string) string {
	if v == "" {
		return "empty"
	}
	for _, o := range s.legalOptions {
		if o == v {
			return strconv.Quote(v)
		}
	}
	return fmt.Sprintf("a value that is not an option (%d characters)", utf8.RuneCountInString(v))
}

// legalBasisDefinition reads the definition of the contact property hs_legal_basis FIRST, before any contact is made, and prints it:
// every option as HubSpot writes it, and whether the property is read-only. A read-only property ends the cells that set it.
func (s *suite) legalBasisDefinition(ctx context.Context) {
	const sec = "hs_legal_basis"
	st, b, err := s.admin.do(ctx, "GET", "/crm/v3/properties/contacts/hs_legal_basis", nil)
	if err != nil || st != 200 {
		s.rep.info(sec, "definition", fmt.Sprintf("could not be read (status %d %s): no cell sets or reads it by option", st, errText(b)))
		return
	}
	s.legalOptions, s.legalReadOnly = optionValues(b)
	s.legalKnown = true
	s.rep.info(sec, "definition: options", strings.Join(optionPairs(b), "; "))
	s.rep.info(sec, "definition: read-only", yn(s.legalReadOnly)+" (modificationMetadata.readOnlyValue)")
}

// A noticeSpec is one cell.
type noticeSpec struct {
	name    string
	guid    string
	legal   map[string]any // legalConsentOptions of the submission; nil: none is sent
	text    string         // the notice text the submission carries (to find where it is stored)
	exists  bool           // the person already has a contact
	twice   bool           // the same person submits twice
	basis   string         // set the contact's legal basis afterwards, by the product key
	control string         // "refused": HubSpot must refuse; "detected": a consent must be seen (the detector works)
}

type noticeRun struct {
	s     *suite
	names []string // the contact property names of the account
}

// propertyNames lists the contact properties of the account (set-up key); the fallback is the one property the cells need.
func (n *noticeRun) propertyNames(ctx context.Context) []string {
	st, b, err := n.s.admin.do(ctx, "GET", "/crm/v3/properties/contacts", nil)
	if err == nil && st == 200 {
		var d struct {
			Results []struct {
				Name string `json:"name"`
			} `json:"results"`
		}
		if json.Unmarshal(b, &d) == nil {
			var out []string
			for _, r := range d.Results {
				if r.Name != "" {
					out = append(out, r.Name)
				}
			}
			if len(out) > 0 {
				return out
			}
		}
	}
	n.s.rep.info(noticeSec, "property list", fmt.Sprintf("the contact properties could not be listed (status %d): only hs_legal_basis is read back", st))
	return []string{"hs_legal_basis"}
}

// allProps reads every property of the contact that has a value (set-up key), in groups of 80 names.
func (n *noticeRun) allProps(ctx context.Context, id string) map[string]string {
	out := map[string]string{}
	for i := 0; i < len(n.names); i += 80 {
		j := i + 80
		if j > len(n.names) {
			j = len(n.names)
		}
		props, _ := n.s.contactPropsOf(ctx, n.s.admin, id, n.names[i:j]...)
		for k, v := range props {
			out[k] = v
		}
	}
	return out
}

// contactPropsOf is contactProps with the key of the caller.
func (s *suite) contactPropsOf(ctx context.Context, a *api, id string, names ...string) (map[string]string, int) {
	st, b, err := a.do(ctx, "GET", "/crm/v3/objects/contacts/"+url.PathEscape(id)+"?properties="+strings.Join(names, ","), nil)
	if err != nil || st != 200 {
		return nil, st
	}
	out := map[string]string{}
	if p, ok := jsonOf(b)["properties"].(map[string]any); ok {
		for k, v := range p {
			if v != nil {
				out[k] = fmt.Sprint(v)
			}
		}
	}
	return out, st
}

// statusEntries reads every subscription status of the address from both subscription APIs, with the product key (the controller's own).
func (s *suite) statusEntries(ctx context.Context, email string) []statusEntry {
	var out []statusEntry
	st, b, _ := s.ctrl.do(ctx, "GET", "/communication-preferences/v3/status/email/"+url.PathEscape(email), nil)
	if st == 200 {
		var d struct {
			S []map[string]any `json:"subscriptionStatuses"`
		}
		_ = json.Unmarshal(b, &d)
		for _, x := range d.S {
			out = append(out, statusEntry{"v3", str(x, "id"), str(x, "status"), str(x, "legalBasis"), str(x, "legalBasisExplanation")})
		}
	}
	st, b, _ = s.ctrl.do(ctx, "GET", "/communication-preferences/2026-09/statuses/"+url.PathEscape(email)+"?channel=EMAIL", nil)
	if st == 200 {
		var d struct {
			R []map[string]any `json:"results"`
		}
		_ = json.Unmarshal(b, &d)
		for _, x := range d.R {
			out = append(out, statusEntry{"2026-09", str(x, "subscriptionId"), str(x, "status"), str(x, "legalBasis"), str(x, "legalBasisExplanation")})
		}
	}
	return out
}

// submissionValues reads the form's submissions back (set-up key, scope forms) and returns the values of the one with this address,
// and whether it was found; status is the HTTP status of the read.
func (s *suite) submissionValues(ctx context.Context, guid, email string) (values map[string]string, found bool, status int) {
	st, b, err := s.admin.do(ctx, "GET", "/form-integrations/v1/submissions/forms/"+guid+"?limit=50", nil)
	if err != nil || st != 200 {
		return nil, false, st
	}
	var d struct {
		Results []struct {
			Values []struct {
				Name  string `json:"name"`
				Value string `json:"value"`
			} `json:"values"`
		} `json:"results"`
	}
	_ = json.Unmarshal(b, &d)
	for _, r := range d.Results {
		mine := false
		for _, v := range r.Values {
			if v.Name == "email" && strings.EqualFold(v.Value, email) {
				mine = true
			}
		}
		if !mine {
			continue
		}
		out := map[string]string{}
		for _, v := range r.Values {
			out["form submission value "+v.Name] = v.Value
		}
		return out, true, st
	}
	return nil, false, st
}

func (s *suite) noticeFields(email string) []map[string]string {
	return []map[string]string{
		{"objectTypeId": "0-1", "name": "email", "value": email}, {"objectTypeId": "0-1", "name": "firstname", "value": "Live"},
		{"objectTypeId": "0-1", "name": "lastname", "value": "Notice"},
	}
}

// cell runs one cell and reads everything back.
func (n *noticeRun) cell(ctx context.Context, sp noticeSpec) cellResult {
	s := n.s
	res := cellResult{name: sp.name}
	email := s.newEmail("nt")
	if sp.exists {
		if err := s.createContact(ctx, email); err != nil {
			res.refused = "the existing contact could not be made: " + redact(err.Error())
			return res
		}
	}
	submit := func() (int, []byte) {
		body := map[string]any{"submittedAt": strconv.FormatInt(time.Now().UnixMilli(), 10), "fields": s.noticeFields(email)}
		if sp.legal != nil {
			body["legalConsentOptions"] = sp.legal
		}
		return s.rawSubmit(ctx, sp.guid, body)
	}
	st, rb := submit()
	if st != 200 {
		res.refused = fmt.Sprintf("status %d %s", st, errText(rb))
		return res
	}
	ct := s.waitContact(ctx, email, 60*time.Second)
	if ct == nil {
		res.note = "accepted (200) but no contact appeared within 60 s"
		return res
	}
	res.made = true
	if sp.twice {
		st2, _ := submit()
		res.note = noteJoin(res.note, fmt.Sprintf("second submission by the same person: status %d", st2))
	}
	time.Sleep(noticeSettle) // the subscription status and the properties are written a little after the contact
	if sp.basis != "" {
		// What the product code would do: ONE update with the outcome's own properties and the legal basis, by the product key, on a
		// contact the form has just made. First what HubSpot holds of the basis between the form and the update.
		before, _ := s.contactPropsOf(ctx, s.admin, ct.ID, "hs_legal_basis")
		msg := "after the form, hs_legal_basis is " + s.shown(before["hs_legal_basis"])
		pst, pb, _ := s.ctrl.do(ctx, "PATCH", "/crm/v3/objects/contacts/"+ct.ID, map[string]any{"properties": map[string]string{
			hubspot.PropertyAccess: "approved", hubspot.PropertyUsername: "live-notice",
			hubspot.PropertyDecidedAt: strconv.FormatInt(time.Now().UnixMilli(), 10), "hs_legal_basis": sp.basis}})
		msg += fmt.Sprintf("; one update by the product key with the outcome properties and the basis: status %d", pst)
		if pst != 200 {
			msg += " " + errText(pb)
			if m := missingScopes(pb); len(m) > 0 {
				msg += " missing: " + strings.Join(m, ", ")
			}
		}
		got, gst := s.contactPropsOf(ctx, s.ctrl, ct.ID, "hs_legal_basis", hubspot.PropertyAccess)
		switch {
		case gst != 200:
			msg += fmt.Sprintf("; read back by the product key: status %d", gst)
		case got["hs_legal_basis"] == sp.basis:
			msg += "; read back by the product key: the same value; our outcome property: " + yn(got[hubspot.PropertyAccess] == "approved")
		default:
			msg += "; read back by the product key: " + s.shown(got["hs_legal_basis"]) + "; our outcome property: " + yn(got[hubspot.PropertyAccess] == "approved")
		}
		res.note = noteJoin(res.note, msg)
		time.Sleep(noticeSettleAfterSet)
	}
	props := n.allProps(ctx, ct.ID)
	ents := s.statusEntries(ctx, email)
	places := map[string]string{}
	for k, v := range props {
		places["contact property "+k] = v
	}
	for _, x := range ents {
		places["subscription status ("+x.API+") explanation"] = x.Explanation
	}
	vals, found, sst := s.submissionValues(ctx, sp.guid, email)
	for k, v := range vals {
		places[k] = v
	}
	res.note = noteJoin(res.note, fmt.Sprintf("form submissions read back: status %d, this one found: %s", sst, yn(found)))
	res.consent = consentFindings(props, ents)
	res.subscribed = subscribedIn(ents)
	if subs, err := s.subscribed(ctx, email); err == nil && subs && len(res.subscribed) == 0 {
		res.subscribed = append(res.subscribed, "the controller's own check says subscribed")
	}
	res.textIn = textLocations(places, sp.text)
	return res
}

func noteJoin(a, b string) string {
	if a == "" {
		return b
	}
	return a + "; " + b
}

// scenarioNotice runs every cell and prints, for each, a last line, and at the end the table of the usable ones.
func (s *suite) scenarioNotice(ctx context.Context) {
	sec := noticeSec
	n := &noticeRun{s: s}
	n.names = n.propertyNames(ctx)

	// The legal basis property was read first (legalBasisDefinition): its options are HubSpot's own and each is tried afterwards.
	options := s.legalOptions
	if s.legalReadOnly {
		options = nil
		s.rep.info(sec, "d: set afterwards", "cell d is over: HubSpot says the property is read-only")
	}

	li := func(basis string, withType bool, text string) map[string]any {
		m := map[string]any{"value": true, "legalBasis": basis, "text": text}
		if withType {
			m["subscriptionTypeId"] = s.typeID
		}
		return map[string]any{"legitimateInterest": m}
	}
	long := longNotice(4096)
	specs := []noticeSpec{
		{name: "a: the form has no legal part, nothing is sent for it", guid: s.formNone},
		{name: "legalBasis CUSTOMER, form without legal part", guid: s.formNone, legal: li("CUSTOMER", true, noticeText), text: noticeText},
		{name: "legalBasis LEAD, form without legal part", guid: s.formNone, legal: li("LEAD", true, noticeText), text: noticeText},
		{name: "legalBasis CUSTOMER, legitimate-interest form", guid: s.formLeg, legal: li("CUSTOMER", true, noticeText), text: noticeText},
		{name: "legalBasis LEAD, legitimate-interest form", guid: s.formLeg, legal: li("LEAD", true, noticeText), text: noticeText},
		{name: "control: a legalBasis HubSpot does not allow", guid: s.formNone, legal: li("PROSPECT", true, noticeText), text: noticeText, control: "refused"},
		{name: "no newsletter configured: legitimate interest without a subscription type", guid: s.formNone, legal: li("LEAD", false, noticeText), text: noticeText},
		{name: "no newsletter configured: consent block without any communications, nothing ticked", guid: s.formNone,
			legal: map[string]any{"consent": map[string]any{"consentToProcess": false, "text": noticeText}}, text: noticeText},
		{name: "a long text: 4096 characters with umlauts, accents and line breaks", guid: s.formNone, legal: li("LEAD", true, long), text: long},
		{name: "control: 4097 characters", guid: s.formNone, legal: li("LEAD", true, longNotice(4097)), text: longNotice(4097)},
		{name: "the person already has a contact, no legal part", guid: s.formNone, exists: true},
		{name: "the person already has a contact, legalBasis LEAD", guid: s.formNone, legal: li("LEAD", true, noticeText), text: noticeText, exists: true},
		{name: "the same person submits twice, no legal part", guid: s.formNone, twice: true},
		{name: "the same person submits twice, legalBasis LEAD", guid: s.formNone, legal: li("LEAD", true, noticeText), text: noticeText, twice: true},
		{name: "control: a real consent and a newsletter tick (the detector must see them)", guid: s.formExplicit, control: "detected", text: noticeText,
			legal: map[string]any{"consent": map[string]any{"consentToProcess": true, "text": noticeText,
				"communications": []map[string]any{{"value": true, "subscriptionTypeId": s.typeID, "text": "Newsletter."}}}}},
	}
	for _, o := range options {
		specs = append(specs, noticeSpec{name: "d: no legal part, then the legal basis " + o + " set by the product key", guid: s.formNone, basis: o})
	}

	type verdict struct {
		name   string
		usable bool
	}
	var table []verdict
	for _, sp := range specs {
		if ctx.Err() != nil {
			break
		}
		r := n.cell(ctx, sp)
		extra := ""
		if sp.text != "" && r.made {
			extra = " | the text sent: " + fingerprint(sp.text)
		}
		switch sp.control {
		case "refused":
			s.rep.check(sec, sp.name, r.refused != "", r.line()+extra)
		case "detected":
			s.rep.check(sec, sp.name, !r.usable() && (len(r.consent) > 0 || len(r.subscribed) > 0), r.line()+extra)
		default:
			s.rep.info(sec, sp.name, r.line()+extra)
		}
		if sp.control == "" {
			table = append(table, verdict{sp.name, r.usable()})
		}
	}
	var yes []string
	for _, v := range table {
		s.rep.info(sec, "usable for a notice: "+v.name, yn(v.usable))
		if v.usable {
			yes = append(yes, v.name)
		}
	}
	if len(yes) == 0 {
		s.rep.info(sec, "usable for a notice: summary", "none of the cells")
	} else {
		s.rep.info(sec, "usable for a notice: summary", strings.Join(yes, "; "))
	}
}

// scenarioBasisKept measures what mattered for people who were there before: a contact that already has another legal basis must not
// have it changed by the form alone. For each variant of the submission, a contact is made with a basis (an option that says customer when
// the account has one), the form is sent for the same address, and the basis is read again.
func (s *suite) scenarioBasisKept(ctx context.Context) {
	const sec = "existing legal basis kept"
	if !s.legalKnown || s.legalReadOnly || len(s.legalOptions) == 0 {
		s.rep.info(sec, "skipped", "the property's definition is not known, or it is read-only: no contact can be made with a basis")
		return
	}
	pre := s.legalOptions[0]
	for _, o := range s.legalOptions {
		if strings.Contains(strings.ToLower(o), "customer") {
			pre = o
			break
		}
	}
	tick := func(v bool) []map[string]any {
		return []map[string]any{{"value": v, "subscriptionTypeId": s.typeID, "text": "Newsletter."}}
	}
	li := map[string]any{"value": true, "legalBasis": "LEAD", "subscriptionTypeId": s.typeID, "text": noticeText}
	variants := []struct {
		name  string
		legal map[string]any
	}{
		{"a: no legal part", nil},
		{"b1: consent block, processing and newsletter not ticked", map[string]any{"consent": map[string]any{"consentToProcess": false, "text": noticeText, "communications": tick(false)}}},
		{"c1: legitimate interest alone", map[string]any{"legitimateInterest": li}},
		{"c2: legitimate interest and a newsletter answer not ticked", map[string]any{"legitimateInterest": li, "consent": map[string]any{"consentToProcess": false, "text": noticeText, "communications": tick(false)}}},
	}
	for _, v := range variants {
		email := s.newEmail("kb")
		st, b, err := s.admin.do(ctx, "POST", "/crm/v3/objects/contacts", map[string]any{"properties": map[string]string{
			"email": email, "firstname": "Live", "lastname": "Before", "hs_legal_basis": pre}})
		if err != nil || (st != 200 && st != 201) {
			s.rep.info(sec, v.name, fmt.Sprintf("the contact with a basis could not be made: status %d %s", st, errText(b)))
			continue
		}
		id := str(jsonOf(b), "id")
		body := map[string]any{"submittedAt": strconv.FormatInt(time.Now().UnixMilli(), 10), "fields": s.noticeFields(email)}
		if v.legal != nil {
			body["legalConsentOptions"] = v.legal
		}
		fst, fb := s.rawSubmit(ctx, s.formNone, body)
		if fst != 200 {
			s.rep.info(sec, v.name, fmt.Sprintf("the form refused the submission: status %d %s | the basis cannot have changed", fst, errText(fb)))
			continue
		}
		time.Sleep(noticeSettle)
		after, gst := s.contactPropsOf(ctx, s.admin, id, "hs_legal_basis")
		switch {
		case gst != 200:
			s.rep.info(sec, v.name, fmt.Sprintf("the contact could not be read again: status %d", gst))
		case after["hs_legal_basis"] == pre:
			s.rep.info(sec, v.name, "the basis is the same after the form: "+s.shown(pre)+" | usable for people who were there before: yes")
		default:
			s.rep.info(sec, v.name, "THE FORM CHANGED THE BASIS: before "+s.shown(pre)+", after "+s.shown(after["hs_legal_basis"])+" | usable for people who were there before: NO")
		}
	}
}
