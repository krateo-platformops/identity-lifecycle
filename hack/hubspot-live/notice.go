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

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm/hubspot"
)

const noticeSec = "notice cells"

// How long the cells wait for HubSpot to write the subscription status and the properties after the contact exists (the tests shorten them).
var noticeSettle, noticeSettleAfterSet = 8 * time.Second, 3 * time.Second

// The controls measure how long a trace takes to become visible: they poll every noticeMeasurePoll for up to noticeMeasureMax, and every
// other cell then waits at least twice the longest time measured, and never less than noticeSettle.
var noticeMeasurePoll, noticeMeasureMax = 4 * time.Second, 120 * time.Second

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
		if isConsentBasis(x.Basis) {
			out = append(out, "subscription status ("+x.API+") with legal basis "+x.Basis)
		}
	}
	return out
}

// isConsentBasis: the status bases that say consent. PROCESS_AND_STORE ("process and store the person's data") is the one that sounds
// most like a consent to process, so it counts as one.
func isConsentBasis(b string) bool {
	return strings.EqualFold(b, "CONSENT_WITH_NOTICE") || strings.EqualFold(b, "PROCESS_AND_STORE")
}

// knownBases are the status legal bases the documentation lists; any other found is printed.
var knownBases = map[string]bool{"CONSENT_WITH_NOTICE": true, "LEGITIMATE_INTEREST_CLIENT": true, "LEGITIMATE_INTEREST_OTHER": true,
	"LEGITIMATE_INTEREST_PQL": true, "NON_GDPR": true, "PERFORMANCE_OF_CONTRACT": true, "PROCESS_AND_STORE": true}

// basesOf lists every status basis found, and those that are not in the documented list.
func basesOf(st []statusEntry) (found, unknown []string) {
	seen := map[string]bool{}
	for _, x := range st {
		if x.Basis == "" || seen[x.Basis] {
			continue
		}
		seen[x.Basis] = true
		found = append(found, x.Basis)
		if !knownBases[strings.ToUpper(x.Basis)] {
			unknown = append(unknown, x.Basis)
		}
	}
	sort.Strings(found)
	sort.Strings(unknown)
	return
}

// statusSig identifies a status line by its API, type, status and basis.
func statusSig(x statusEntry) string { return x.API + "|" + x.ID + "|" + x.Status + "|" + x.Basis }

// idString is an id as text, whether HubSpot wrote it as a string or as a JSON number (fmt.Sprint would turn a large number into 1.2e+07).
func idString(m map[string]any, k string) string {
	switch v := m[k].(type) {
	case nil:
		return ""
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	case json.Number:
		return v.String()
	}
	return fmt.Sprint(m[k])
}

// subscribedIn lists the subscription statuses that say SUBSCRIBED, whichever type. A line of the legacy v3 API that is the same as a line
// the control (a contact made only through the contacts API, never through a form) shows is not counted: the legacy API may say SUBSCRIBED
// for "has not opted out". A line of the 2026-09 API always counts.
func subscribedIn(st []statusEntry, baseline map[string]bool) []string {
	var out []string
	for _, x := range st {
		if x.API == "v3" && baseline[statusSig(x)] {
			continue
		}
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
	unread     []string // reads HubSpot did not answer: what they would have shown is unknown
	blindCons  bool     // the controls showed no consent to process anywhere: "no consent" proves nothing
	blindSub   bool     // the controls showed no subscription: "nobody subscribed" proves nothing
	seen       bool     // a control: its trace became visible
	seenAfter  time.Duration
}

// verdict is yes, no or UNDECIDED. Yes is proof: the contact was made, every read was answered, the controls showed that a consent and a
// subscription would have been seen, and none was. A consent or a subscription found is no, whatever else was not read.
func (c cellResult) verdict() string {
	switch {
	case c.refused != "" || !c.made:
		return "no"
	case len(c.consent) > 0 || len(c.subscribed) > 0:
		return "no"
	case len(c.unread) > 0 || c.blindCons || c.blindSub:
		return "UNDECIDED"
	}
	return "yes"
}

// usable is the hard criterion; only the verdict "yes" is usable.
func (c cellResult) usable() bool { return c.verdict() == "yes" }

// why says what an UNDECIDED verdict lacks.
func (c cellResult) why() string {
	var w []string
	if c.blindCons {
		w = append(w, "HubSpot showed no consent in the control: not visible")
	}
	if c.blindSub {
		w = append(w, "HubSpot showed no subscription in the control: not visible")
	}
	w = append(w, c.unread...)
	return strings.Join(w, "; ")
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
		return "refused by HubSpot: " + c.refused + " | contact made: no | consent shown by HubSpot: - | subscription: - | usable: no" + noteIf(c.note)
	}
	where := "stored nowhere readable"
	if len(c.textIn) > 0 {
		where = strings.Join(c.textIn, ", ")
	}
	cons, sub := yn(len(c.consent) > 0), yn(len(c.subscribed) > 0)
	if len(c.consent) == 0 && c.blindCons {
		cons = "not visible"
	}
	if len(c.subscribed) == 0 && c.blindSub {
		sub = "not visible"
	}
	if len(c.unread) > 0 {
		if len(c.consent) == 0 {
			cons += " (some reads not answered)"
		}
		if len(c.subscribed) == 0 {
			sub += " (some reads not answered)"
		}
	}
	v := c.verdict()
	if v == "UNDECIDED" {
		v += " (" + c.why() + ")"
	}
	return fmt.Sprintf("contact made: %s | consent shown by HubSpot: %s%s | subscription: %s%s | notice text: %s | usable: %s%s",
		yn(c.made), cons, listIf(c.consent), sub, listIf(c.subscribed), where, v, noteIf(c.note))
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
	control string         // "refused": HubSpot must refuse; "consent", "subscription", "both": the controls that show what the detector can see
	want    string         // a control: poll until this trace is visible ("consent", "subscription", "both")
}

type noticeRun struct {
	s             *suite
	names         []string // the contact property names of the account
	namesFallback bool     // the list could not be read: only hs_legal_basis is read back, so no cell can be decided
	blindCons     bool     // control (i) did not show a consent
	blindSub      bool     // control (ii) did not show a subscription
	measured      time.Duration
	notTicked     string          // the address of the person who did not tick the newsletter (a test reads it)
	v3Baseline    map[string]bool // the v3 status lines of a contact made only through the contacts API
}

// wait is how long a cell waits for HubSpot to write its traces: twice the longest time a control needed, never less than noticeSettle.
func (n *noticeRun) wait() time.Duration {
	if d := 2 * n.measured; d > noticeSettle {
		return d
	}
	return noticeSettle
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
	n.s.rep.info(noticeSec, "property list", fmt.Sprintf("the contact properties could not be listed (status %d): only hs_legal_basis is read back, so no cell can be decided", st))
	n.namesFallback = true
	return []string{"hs_legal_basis"}
}

// allProps reads every property of the contact that has a value (set-up key), in groups of 80 names. A read that was not answered with
// 200 is reported in unread: the properties it would have shown are unknown.
func (n *noticeRun) allProps(ctx context.Context, id string) (out map[string]string, unread []string) {
	out = map[string]string{}
	for _, g := range nameGroups(n.names, 1500) {
		props, st := n.s.contactPropsOf(ctx, n.s.admin, id, g...)
		if st != 200 {
			unread = append(unread, fmt.Sprintf("contact properties not read (status %d)", st))
			continue
		}
		for k, v := range props {
			out[k] = v
		}
	}
	return out, unread
}

// nameGroups splits property names into groups whose comma-joined length stays under max characters: the names go into the address line
// and HubSpot answers 431 (request header fields too large) for a long one.
func nameGroups(names []string, max int) [][]string {
	var out [][]string
	var cur []string
	n := 0
	for _, x := range names {
		if len(cur) > 0 && n+len(x)+1 > max {
			out = append(out, cur)
			cur, n = nil, 0
		}
		cur = append(cur, x)
		n += len(x) + 1
	}
	if len(cur) > 0 {
		out = append(out, cur)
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
// A read that was not answered is reported in unread. A 404 means "none" only for an API that answered 200 before (in a control).
func (s *suite) statusEntries(ctx context.Context, email string) (out []statusEntry, unread []string) {
	apis := []struct{ name, path, key string }{
		{"v3", "/communication-preferences/v3/status/email/" + url.PathEscape(email), "subscriptionStatuses"},
		{"2026-09", "/communication-preferences/2026-09/statuses/" + url.PathEscape(email) + "?channel=EMAIL", "results"},
	}
	for _, a := range apis {
		st, b, err := s.ctrl.do(ctx, "GET", a.path, nil)
		switch {
		case err != nil:
			unread = append(unread, "subscription status ("+a.name+") not read: "+redact(err.Error()))
			continue
		case st == 404 && s.apiOK[a.name]:
			continue // this API has answered before: the address has no status
		case st != 200:
			unread = append(unread, fmt.Sprintf("subscription status (%s) not read (status %d%s)", a.name, st, scopeNote(b)))
			continue
		}
		if s.apiOK == nil {
			s.apiOK = map[string]bool{}
		}
		s.apiOK[a.name] = true
		var d map[string][]map[string]any
		_ = json.Unmarshal(b, &d)
		for _, x := range d[a.key] {
			id := idString(x, "id")
			if a.name == "2026-09" {
				id = idString(x, "subscriptionId")
			}
			out = append(out, statusEntry{a.name, id, str(x, "status"), str(x, "legalBasis"), str(x, "legalBasisExplanation")})
		}
	}
	return out, unread
}

// scopeNote names the scopes a 403 asks for.
func scopeNote(b []byte) string {
	if m := missingScopes(b); len(m) > 0 {
		return ", missing: " + strings.Join(m, ", ")
	}
	return ""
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
	t0 := time.Now()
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
	res.blindCons, res.blindSub = n.blindCons, n.blindSub
	if sp.want == "" {
		time.Sleep(n.wait()) // the subscription status and the properties are written a little after the contact
	}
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
		time.Sleep(maxDur(noticeSettleAfterSet, n.wait()))
	}
	var o observation
	if sp.want != "" {
		// A control: poll until its trace is visible, to measure how long HubSpot needs.
		for {
			o = n.observe(ctx, email, ct.ID)
			res.seen = traceSeen(sp.want, o)
			res.seenAfter = time.Since(t0)
			if res.seen || res.seenAfter >= noticeMeasureMax || ctx.Err() != nil {
				break
			}
			time.Sleep(noticeMeasurePoll)
		}
		if res.seen {
			if res.seenAfter > n.measured {
				n.measured = res.seenAfter
			}
			res.note = noteJoin(res.note, fmt.Sprintf("the trace was visible %s after the submission", res.seenAfter.Round(time.Second)))
		} else {
			res.note = noteJoin(res.note, fmt.Sprintf("the trace was NOT visible within %s", res.seenAfter.Round(time.Second)))
		}
	} else {
		o = n.observe(ctx, email, ct.ID)
	}
	places := map[string]string{}
	for k, v := range o.props {
		places["contact property "+k] = v
	}
	for _, x := range o.ents {
		places["subscription status ("+x.API+") explanation"] = x.Explanation
	}
	vals, found, sst := s.submissionValues(ctx, sp.guid, email)
	for k, v := range vals {
		places[k] = v
	}
	res.note = noteJoin(res.note, fmt.Sprintf("form submissions read back: status %d, this one found: %s", sst, yn(found)))
	if f, u := basesOf(o.ents); len(f) > 0 {
		res.note = noteJoin(res.note, "status legal bases found: "+strings.Join(f, ", "))
		if len(u) > 0 {
			res.note = noteJoin(res.note, "NOT IN OUR LIST: "+strings.Join(u, ", "))
		}
	}
	res.consent, res.subscribed, res.unread = o.consent, o.subscribed, o.unread
	res.textIn = textLocations(places, sp.text)
	return res
}

// An observation is everything read about one address and contact, and what could not be read.
type observation struct {
	props      map[string]string
	ents       []statusEntry
	consent    []string
	subscribed []string
	unread     []string
}

// observe reads the contact's properties, both subscription APIs and the controller's own check.
func (n *noticeRun) observe(ctx context.Context, email, id string) observation {
	var o observation
	if n.namesFallback {
		o.unread = append(o.unread, "the property list was not read, only hs_legal_basis")
	}
	var un []string
	o.props, un = n.allProps(ctx, id)
	o.unread = append(o.unread, un...)
	o.ents, un = n.s.statusEntries(ctx, email)
	o.unread = append(o.unread, un...)
	o.consent = consentFindings(o.props, o.ents)
	o.subscribed = subscribedIn(o.ents, n.v3Baseline)
	subs, err := n.s.subscribed(ctx, email)
	switch {
	case err != nil:
		o.unread = append(o.unread, "the controller's own check not answered: "+redact(err.Error()))
	case subs && len(o.subscribed) == 0:
		o.subscribed = append(o.subscribed, "the controller's own check says subscribed")
	}
	return o
}

// traceSeen says whether the trace a control sends is visible.
func traceSeen(want string, o observation) bool {
	switch want {
	case "consent":
		return len(o.consent) > 0
	case "subscription":
		return len(o.subscribed) > 0
	}
	return len(o.consent) > 0 && len(o.subscribed) > 0
}

func maxDur(a, b time.Duration) time.Duration {
	if a > b {
		return a
	}
	return b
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
	s.legalSetting(ctx)
	n.runControls(ctx)
	s.noticeWait = n.wait() // the section on people who were there before waits as long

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
	}
	for _, o := range options {
		specs = append(specs, noticeSpec{name: "d: no legal part, then the legal basis " + o + " set by the product key", guid: s.formNone, basis: o})
	}

	type verdict struct {
		name string
		v    string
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
		if sp.control == "refused" {
			s.rep.check(sec, sp.name, r.refused != "", r.line()+extra)
		} else {
			s.rep.info(sec, sp.name, r.line()+extra)
		}
		if sp.control == "" {
			table = append(table, verdict{sp.name, r.verdict()})
		}
	}
	var yes []string
	if n.blindCons {
		s.rep.info(sec, "MOST IMPORTANT", "HubSpot showed no consent to process anywhere in control (i): no cell can say 'no consent', every cell is UNDECIDED at best")
	}
	for _, v := range table {
		s.rep.info(sec, "usable for a notice: "+v.name, v.v)
		if v.v == "yes" {
			yes = append(yes, v.name)
		}
	}
	if len(yes) == 0 {
		s.rep.info(sec, "usable for a notice: summary", "none of the cells is proven usable (only a verdict yes counts; UNDECIDED does not)")
	} else {
		s.rep.info(sec, "usable for a notice: summary", strings.Join(yes, "; "))
	}
	n.statusNotice(ctx)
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
		time.Sleep(maxDur(noticeSettle, s.noticeWait))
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

// runControls sends the three controls first and measures how long each trace takes to become visible: (i) consentToProcess true with no
// newsletter, which must be seen as a consent (and where is printed); (ii) a newsletter tick only, which must be seen as a subscription;
// (iii) both. If (i) shows no consent anywhere, HubSpot shows no consent to process at all and every cell is undecided.
func (n *noticeRun) runControls(ctx context.Context) {
	s := n.s
	sec := noticeSec
	tick := []map[string]any{{"value": true, "subscriptionTypeId": s.typeID, "text": "Newsletter."}}
	proc := func(v bool, comm []map[string]any) map[string]any {
		c := map[string]any{"consentToProcess": v, "text": noticeText}
		if comm != nil {
			c["communications"] = comm
		}
		return map[string]any{"consent": c}
	}
	ctl := []noticeSpec{
		{name: "control (i): consentToProcess true, no newsletter (a consent must be seen)", guid: s.formExplicit, legal: proc(true, nil), want: "consent", control: "consent"},
		{name: "control (ii): a newsletter tick only (HubSpot is expected to refuse it)", guid: s.formExplicit, legal: proc(false, tick), want: "subscription", control: "subscription"},
		{name: "control (iii): both", guid: s.formExplicit, legal: proc(true, tick), want: "both", control: "both"},
	}
	n.runContactsControl(ctx)
	for _, sp := range ctl {
		r := n.cell(ctx, sp)
		var found []string
		found = append(found, r.consent...)
		found = append(found, r.subscribed...)
		line := r.line()
		if len(found) > 0 {
			line += " | seen at: " + strings.Join(found, "; ")
		}
		switch sp.control {
		case "consent":
			n.blindCons = !r.seen
			if !r.seen {
				s.rep.info(sec, sp.name, line)
				s.rep.info(sec, "MOST IMPORTANT", "after consentToProcess true HubSpot shows NO consent to process anywhere that this program can read: every cell says 'not visible', never 'no consent'")
			} else {
				s.rep.ok(sec, sp.name, line)
			}
		case "subscription":
			// HubSpot refuses a newsletter tick without a consent to process, by design: what it answered is printed, nothing is checked.
			s.rep.info(sec, sp.name, line)
		default:
			// The subscription control is the way that works: consent to process true and the tick.
			n.blindSub = len(r.subscribed) == 0
			s.rep.check(sec, sp.name, r.seen, line)
		}
	}
	s.rep.info(sec, "wait of every cell", fmt.Sprintf("twice the longest trace time measured (%s), never less than %s: %s", n.measured.Round(time.Second), noticeSettle, n.wait()))
}

// legalSetting prints what a status update WITHOUT a legal basis, for a made-up address, answers. It draws no conclusion about the
// account's data privacy setting: an accepted update does not prove that the setting is off.
func (s *suite) legalSetting(ctx context.Context) {
	email := s.newEmail("lb")
	const name = "status update without a legal basis"
	st, b, err := s.admin.do(ctx, "POST", "/communication-preferences/2026-09/statuses/"+url.PathEscape(email), map[string]any{
		"channel": "EMAIL", "subscriptionId": s.typeID, "statusState": "SUBSCRIBED"})
	switch {
	case err != nil:
		s.rep.info(noticeSec, name, "not answered: "+redact(err.Error()))
	case st >= 200 && st < 300:
		s.rep.info(noticeSec, name, fmt.Sprintf("an update without a legal basis was accepted (status %d); this says nothing about the account's setting; made-up address, unsubscribed again: %s", st, s.unsubscribe(ctx, email)))
	default:
		s.rep.info(noticeSec, name, fmt.Sprintf("an update without a legal basis was refused (status %d %s%s); this alone does not name the setting", st, errText(b), scopeNote(b)))
	}
}

// runContactsControl makes a contact only through the contacts API, never through a form, and reads it in both subscription APIs. The
// legacy v3 lines it shows are the baseline: a cell counts as subscribed only by the 2026-09 API or by a v3 line that differs.
func (n *noticeRun) runContactsControl(ctx context.Context) {
	s := n.s
	const name = "control (0): a contact made only through the contacts API"
	email := s.newEmail("ctl0")
	if err := s.createContact(ctx, email); err != nil {
		s.rep.info(noticeSec, name, "the contact could not be made: "+redact(err.Error())+" | no baseline: every v3 line counts")
		return
	}
	time.Sleep(n.wait())
	ents, unread := s.statusEntries(ctx, email)
	var lines []string
	for _, x := range ents {
		lines = append(lines, fmt.Sprintf("%s id %s %s basis %q", x.API, x.ID, x.Status, x.Basis))
	}
	if len(unread) > 0 {
		s.rep.info(noticeSec, name, "not every read was answered ("+strings.Join(unread, "; ")+") | no baseline: every v3 line counts | seen: "+strings.Join(lines, "; "))
		return
	}
	n.v3Baseline = map[string]bool{}
	same := 0
	for _, x := range ents {
		if x.API == "v3" && strings.EqualFold(x.Status, "SUBSCRIBED") {
			n.v3Baseline[statusSig(x)] = true
			same++
		}
	}
	s.rep.info(noticeSec, name, fmt.Sprintf("%d status lines, %d of them v3 lines that say SUBSCRIBED: those are not counted as a subscription in any cell; 2026-09 lines always count | seen: %s", len(ents), same, strings.Join(lines, "; ")))
}
