package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm/hubspot"
)

func TestLongNoticeHasExactlyTheCharactersAndTheKindsOfCharacter(t *testing.T) {
	for _, n := range []int{4096, 4097} {
		s := longNotice(n)
		if got := utf8.RuneCountInString(s); got != n {
			t.Fatalf("%d characters wanted, %d made", n, got)
		}
	}
	s := longNotice(4096)
	for _, want := range []string{"ä", "ü", "ß", "é", "ñ", "\n", "\r\n"} {
		if !strings.Contains(s, want) {
			t.Fatalf("the long text lacks %q", want)
		}
	}
	if len(s) <= 4096 {
		t.Fatal("the text must be longer in bytes than in characters")
	}
}

func TestFingerprintNeverCarriesTheText(t *testing.T) {
	f := fingerprint("a secret notice")
	if strings.Contains(f, "secret") || !strings.Contains(f, "15 characters") || !strings.Contains(f, "sha256 ") {
		t.Fatalf("fingerprint %q", f)
	}
}

func TestTextPlaceFindsTheWholeTextAndItsStartOnly(t *testing.T) {
	text := longNotice(300)
	for _, c := range []struct{ hay, want string }{
		{"before " + text + " after", "whole"},
		{strings.ReplaceAll(text, "\n", "\r\n"), "whole"}, // line breaks differ, the words are the same
		{string([]rune(text)[:100]), "start only"},
		{"something else entirely", ""},
		{"", ""},
	} {
		if got := textPlace(c.hay, text); got != c.want {
			t.Errorf("textPlace(%.20q) = %q, want %q", c.hay, got, c.want)
		}
	}
	if got := textPlace("anything", ""); got != "" {
		t.Errorf("an empty text is nowhere: %q", got)
	}
}

func TestConsentFindingsSeeOnlyAConsent(t *testing.T) {
	none := consentFindings(map[string]string{"email": "a@example.com", "hs_legal_basis": "", "hs_consent_x": " "}, []statusEntry{{"v3", "1", "NOT_SPECIFIED", "", ""}})
	if len(none) != 0 {
		t.Fatalf("nothing is a consent here: %v", none)
	}
	got := consentFindings(
		map[string]string{"hs_legal_basis": "Freely given consent from contact", "hs_consent_x": "yes", "note": strings.Repeat("consent ", 40)},
		[]statusEntry{{"2026-09", "1", "SUBSCRIBED", "CONSENT_WITH_NOTICE", ""}})
	joined := strings.Join(got, "; ")
	for _, want := range []string{"hs_legal_basis (its value says consent)", "hs_consent_x", "CONSENT_WITH_NOTICE"} {
		if !strings.Contains(joined, want) {
			t.Errorf("%q not found in %q", want, joined)
		}
	}
	if strings.Contains(joined, "contact property note") {
		t.Errorf("a long free text is not read as a consent: %q", joined)
	}
}

func TestOptionValues(t *testing.T) {
	v, ro := optionValues([]byte(`{"options":[{"value":"A"},{"value":"B","hidden":true},{"value":""},{"value":"C"}],"modificationMetadata":{"readOnlyValue":true}}`))
	if strings.Join(v, ",") != "A,C" || !ro {
		t.Fatalf("%v %v", v, ro)
	}
	if v, _ := optionValues([]byte("nonsense")); v != nil {
		t.Fatalf("unreadable: %v", v)
	}
}

func TestACellIsUsableOnlyWithoutAConsentAndWithoutASubscription(t *testing.T) {
	ok := cellResult{made: true}
	if !ok.usable() {
		t.Fatal("a contact with nothing recorded is usable")
	}
	for name, c := range map[string]cellResult{
		"refused":    {made: false, refused: "status 400"},
		"no contact": {made: false},
		"consent":    {made: true, consent: []string{"x"}},
		"subscribed": {made: true, subscribed: []string{"y"}},
	} {
		if c.usable() {
			t.Errorf("%s is not usable", name)
		}
	}
	if l := ok.line(); !strings.Contains(l, "contact made: yes") || !strings.Contains(l, "consent shown by HubSpot: no") ||
		!strings.Contains(l, "subscription: no") || !strings.Contains(l, "stored nowhere readable") || !strings.Contains(l, "usable: yes") {
		t.Fatalf("the last line: %s", l)
	}
	if l := (cellResult{refused: "status 400 x"}).line(); !strings.Contains(l, "refused by HubSpot") || !strings.Contains(l, "usable: no") {
		t.Fatalf("the last line of a refused cell: %s", l)
	}
}

// standIn is a small HubSpot: it takes the submission, makes the contact, records a consent and a subscription only when the
// submission carries a ticked communication, keeps the legitimate-interest text in the subscription's explanation when asked to,
// and refuses a legalBasis it does not know.
type standIn struct {
	mu          sync.Mutex
	contacts    map[string]map[string]string // email -> properties
	subs        map[string]bool
	explained   map[string]string
	v3Always    bool                        // the v3 status API says SUBSCRIBED for everybody
	idNum       int64                       // when set, the subscription id is written as this JSON number
	subPosts    map[string][]map[string]any // the SUBSCRIBED status calls received, by address
	dropContext bool                        // a submission that carries a page context is accepted and makes no contact
	hideFor     time.Duration               // a contact is not found until this long after it was made
	born        map[string]time.Time        // when each contact was made
	noConsent   bool                        // the stand-in never shows a consent to process
	v3Status    int                         // when set, the v3 status API answers with this status
	needBasis   bool                        // a status update without a legal basis is refused
	overwrite   bool                        // a submission with a legitimate-interest part changes the basis of a contact that was there
	keepText    bool                        // the stand-in keeps a legitimate-interest text in the explanation of the status
	failBasis   bool                        // the stand-in refuses to set a legal basis afterwards
	ids         map[string]string           // object id -> email
	idOf        map[string]string           // email -> object id
}

func (f *standIn) typeID() any {
	if f.idNum != 0 {
		return f.idNum
	}
	return "5"
}

func newStandIn() *standIn {
	return &standIn{contacts: map[string]map[string]string{}, subs: map[string]bool{}, explained: map[string]string{}, ids: map[string]string{}, idOf: map[string]string{}}
}

// ensure makes the contact of the address when it has none and returns its object id.
func (f *standIn) ensure(email string) string {
	if f.contacts[email] == nil {
		f.contacts[email] = map[string]string{"createdate": "2026-01-01T00:00:00.000Z"}
		if f.born == nil {
			f.born = map[string]time.Time{}
		}
		f.born[email] = time.Now()
	}
	if f.idOf[email] == "" {
		id := itoa(len(f.ids) + 2001)
		f.idOf[email], f.ids[id] = id, email
	}
	return f.idOf[email]
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}

func (f *standIn) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	b, _ := io.ReadAll(r.Body)
	p := r.URL.Path
	emailOf := func(prefix string) string {
		e := strings.TrimPrefix(p, prefix)
		return strings.ToLower(e)
	}
	write := func(code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	switch {
	case r.Method == "POST" && strings.HasPrefix(p, "/submissions/v3/integration/submit/"):
		var in struct {
			Fields []map[string]string `json:"fields"`
			Legal  map[string]any      `json:"legalConsentOptions"`
			Ctx    map[string]any      `json:"context"`
		}
		_ = json.Unmarshal(b, &in)
		if f.dropContext && len(in.Ctx) > 0 {
			write(200, map[string]string{"inlineMessage": "ok"}) // accepted, and no contact is ever made
			return
		}
		email := ""
		for _, x := range in.Fields {
			if x["name"] == "email" {
				email = strings.ToLower(x["value"])
			}
		}
		if li, ok := in.Legal["legitimateInterest"].(map[string]any); ok {
			if bs, _ := li["legalBasis"].(string); bs != "CUSTOMER" && bs != "LEAD" {
				write(400, map[string]string{"message": "bad", "errorType": "INVALID_LEGAL_OPTION_FORMAT"})
				return
			}
			if f.keepText {
				f.explained[email], _ = li["text"].(string)
			}
		}
		consentSeen := false
		if c, ok := in.Legal["consent"].(map[string]any); ok {
			consentSeen = c["consentToProcess"] == true && !f.noConsent
			if comm, ok := c["communications"].([]any); ok {
				for _, x := range comm {
					if m, ok := x.(map[string]any); ok && m["value"] == true {
						f.subs[email] = true
					}
				}
			}
		}
		had := f.contacts[email] != nil
		f.ensure(email)
		if _, ok := in.Legal["legitimateInterest"]; ok && f.overwrite && had {
			f.contacts[email]["hs_legal_basis"] = "Basis_A"
		}
		if f.subs[email] || consentSeen {
			f.contacts[email]["hs_consent_x"] = "yes"
		}
		write(200, map[string]string{"inlineMessage": "ok"})
	case r.Method == "POST" && p == "/crm/v3/objects/contacts":
		var in struct {
			Properties map[string]string `json:"properties"`
		}
		_ = json.Unmarshal(b, &in)
		email := strings.ToLower(in.Properties["email"])
		id := f.ensure(email)
		if v := in.Properties["hs_legal_basis"]; v != "" {
			f.contacts[email]["hs_legal_basis"] = v
		}
		write(201, map[string]string{"id": id})
	case r.Method == "GET" && p == "/crm/v3/properties/contacts":
		write(200, map[string]any{"results": []map[string]string{{"name": "hs_legal_basis"}, {"name": "hs_consent_x"}, {"name": "email"}}})
	case r.Method == "GET" && p == "/crm/v3/properties/contacts/hs_legal_basis":
		write(200, map[string]any{"options": []map[string]any{{"value": "Basis_A"}, {"value": "Basis_B"}}, "modificationMetadata": map[string]bool{"readOnlyValue": false}})
	case r.Method == "GET" && strings.HasPrefix(p, "/crm/v3/objects/contacts/"):
		key := strings.ToLower(strings.TrimPrefix(p, "/crm/v3/objects/contacts/"))
		if e, ok := f.ids[key]; ok {
			key = e
		}
		props := f.contacts[key]
		if f.hideFor > 0 && time.Since(f.born[key]) < f.hideFor {
			props = nil
		}
		if props == nil {
			write(404, map[string]string{"message": "not found"})
			return
		}
		write(200, map[string]any{"id": f.idOf[key], "properties": props})
	case r.Method == "PATCH" && strings.HasPrefix(p, "/crm/v3/objects/contacts/"):
		if f.failBasis {
			write(403, map[string]any{"message": "no", "context": map[string][]string{"requiredScopes": {"some.scope"}}})
			return
		}
		var in struct {
			Properties map[string]string `json:"properties"`
		}
		_ = json.Unmarshal(b, &in)
		id := strings.TrimPrefix(p, "/crm/v3/objects/contacts/")
		for k, v := range in.Properties {
			f.contacts[f.ids[id]][k] = v
		}
		write(200, map[string]string{"id": id})
	case r.Method == "POST" && strings.HasPrefix(p, "/communication-preferences/2026-09/statuses/"):
		var in map[string]any
		_ = json.Unmarshal(b, &in)
		if in["legalBasis"] == nil && f.needBasis {
			write(400, map[string]string{"message": "a legal basis is required"})
			return
		}
		switch in["statusState"] {
		case "SUBSCRIBED":
			if f.subPosts == nil {
				f.subPosts = map[string][]map[string]any{}
			}
			f.subPosts[emailOf("/communication-preferences/2026-09/statuses/")] = append(f.subPosts[emailOf("/communication-preferences/2026-09/statuses/")], in)
			f.subs[emailOf("/communication-preferences/2026-09/statuses/")] = true
		case "UNSUBSCRIBED":
			delete(f.subs, emailOf("/communication-preferences/2026-09/statuses/"))
		}
		write(200, map[string]string{"status": "ok"})
	case r.Method == "GET" && strings.HasPrefix(p, "/communication-preferences/v3/status/email/") && f.v3Status != 0:
		write(f.v3Status, map[string]any{"message": "no", "context": map[string][]string{"requiredScopes": {"communication_preferences.read"}}})
	case r.Method == "GET" && strings.HasPrefix(p, "/communication-preferences/v3/status/email/"):
		e := emailOf("/communication-preferences/v3/status/email/")
		st := "NOT_SPECIFIED"
		if f.subs[e] {
			st = "SUBSCRIBED"
		}
		if f.v3Always {
			st = "SUBSCRIBED" // the legacy API says SUBSCRIBED for "has not opted out", form or no form
		}
		write(200, map[string]any{"subscriptionStatuses": []map[string]any{{"id": f.typeID(), "status": st, "legalBasis": "", "legalBasisExplanation": f.explained[e]}}})
	case r.Method == "GET" && strings.HasPrefix(p, "/communication-preferences/2026-09/statuses/"):
		e := emailOf("/communication-preferences/2026-09/statuses/")
		st, basis := "NOT_SPECIFIED", ""
		if f.subs[e] {
			st, basis = "SUBSCRIBED", "CONSENT_WITH_NOTICE"
		}
		write(200, map[string]any{"status": "COMPLETE", "numErrors": 0, "results": []map[string]any{{"subscriptionId": f.typeID(), "status": st, "legalBasis": basis, "legalBasisExplanation": f.explained[e]}}})
	case r.Method == "GET" && strings.HasPrefix(p, "/form-integrations/v1/submissions/forms/"):
		var res []map[string]any
		for e := range f.contacts {
			res = append(res, map[string]any{"values": []map[string]string{{"name": "email", "value": e}, {"name": "firstname", "value": "Live"}}})
		}
		write(200, map[string]any{"results": res})
	default:
		t := "unexpected " + r.Method + " " + p
		write(500, map[string]string{"message": t})
	}
}

func noticeSuite(t *testing.T, f *standIn) *suite {
	t.Helper()
	noticeSettle, noticeSettleAfterSet = time.Millisecond, time.Millisecond
	noticeMeasurePoll, noticeMeasureMax = time.Millisecond, 30*time.Millisecond
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return &suite{
		admin: newAPI(srv.URL, "adm"), ctrl: newAPI(srv.URL, "prod"), acc: account{PortalID: 1}, domain: "example.com", run: "t",
		forms: srv.URL, apiBase: srv.URL, rep: &report{}, typeID: 5, ctrlTok: "prod",
		gw:       hubspot.New(hubspot.Config{APIBaseURL: srv.URL}),
		formNone: "gn", formLeg: "gl", formExplicit: "ge",
	}
}

func liBody(basis, text string) map[string]any {
	return map[string]any{"legitimateInterest": map[string]any{"value": true, "legalBasis": basis, "subscriptionTypeId": 5, "text": text}}
}

func TestACellWithANoticeAndNoTickIsUsableAndSaysWhereTheTextIsStored(t *testing.T) {
	f := newStandIn()
	f.keepText = true
	s := noticeSuite(t, f)
	n := &noticeRun{s: s, names: []string{"hs_legal_basis", "hs_consent_x", "email"}}
	r := n.cell(context.Background(), noticeSpec{name: "x", guid: "gn", legal: liBody("LEAD", noticeText), text: noticeText})
	if !r.made || !r.usable() {
		t.Fatalf("a notice without a tick must be usable: %s", r.line())
	}
	if len(r.textIn) != 2 || !strings.Contains(strings.Join(r.textIn, ","), "subscription status (v3) explanation (whole)") {
		t.Fatalf("the text is kept in the status explanation of both APIs: %v", r.textIn)
	}
	if strings.Contains(r.line(), noticeText) {
		t.Fatal("the last line must never carry the text")
	}
	f.keepText = false
	r = n.cell(context.Background(), noticeSpec{name: "y", guid: "gn", legal: liBody("LEAD", noticeText), text: noticeText})
	if !strings.Contains(r.line(), "stored nowhere readable") {
		t.Fatalf("a text kept nowhere says so: %s", r.line())
	}
}

func TestACellWithATickedNewsletterIsNotUsable(t *testing.T) {
	s := noticeSuite(t, newStandIn())
	n := &noticeRun{s: s, names: []string{"hs_legal_basis", "hs_consent_x", "email"}}
	ticked := map[string]any{"consent": map[string]any{"consentToProcess": true, "text": noticeText,
		"communications": []map[string]any{{"value": true, "subscriptionTypeId": 5, "text": "n"}}}}
	r := n.cell(context.Background(), noticeSpec{name: "c", guid: "ge", legal: ticked})
	if r.usable() || len(r.consent) == 0 || len(r.subscribed) == 0 {
		t.Fatalf("a consent and a subscription must be seen: %s", r.line())
	}
}

func TestARefusedSubmissionIsTheLastLineAndNotUsable(t *testing.T) {
	s := noticeSuite(t, newStandIn())
	n := &noticeRun{s: s, names: []string{"hs_legal_basis"}}
	r := n.cell(context.Background(), noticeSpec{name: "bad", guid: "gn", legal: liBody("PROSPECT", noticeText)})
	if r.refused == "" || r.usable() || !strings.Contains(r.line(), "INVALID_LEGAL_OPTION_FORMAT") {
		t.Fatalf("%s", r.line())
	}
}

func TestThePersonWhoAlreadyHasAContactAndTheSecondSubmission(t *testing.T) {
	s := noticeSuite(t, newStandIn())
	n := &noticeRun{s: s, names: []string{"hs_legal_basis", "email"}}
	r := n.cell(context.Background(), noticeSpec{name: "e", guid: "gn", exists: true})
	if !r.made || !r.usable() {
		t.Fatalf("an existing contact: %s", r.line())
	}
	r = n.cell(context.Background(), noticeSpec{name: "t", guid: "gn", twice: true})
	if !r.made || !strings.Contains(r.note, "second submission by the same person: status 200") {
		t.Fatalf("twice: %s", r.line())
	}
}

func TestTheLegalBasisSetAfterwardsIsReportedAcceptedOrRefusedWithTheMissingRight(t *testing.T) {
	f := newStandIn()
	s := noticeSuite(t, f)
	n := &noticeRun{s: s, names: []string{"hs_legal_basis", "email"}}
	r := n.cell(context.Background(), noticeSpec{name: "d", guid: "gn", basis: "Basis_A"})
	if !strings.Contains(r.note, "after the form, hs_legal_basis is empty") || !strings.Contains(r.note, "the basis: status 200") ||
		!strings.Contains(r.note, "read back by the product key: the same value; our outcome property: yes") {
		t.Fatalf("accepted and readable: %s", r.note)
	}
	f.failBasis = true
	r = n.cell(context.Background(), noticeSpec{name: "d2", guid: "gn", basis: "Basis_B"})
	if !strings.Contains(r.note, "status 403") || !strings.Contains(r.note, "missing: some.scope") {
		t.Fatalf("refused with the missing right: %s", r.note)
	}
}

func TestTheScenarioRunsEveryCellAndPrintsTheTableAndKeepsTheControlsHonest(t *testing.T) {
	f := newStandIn()
	s := noticeSuite(t, f)
	s.legalBasisDefinition(context.Background())
	s.scenarioNotice(context.Background())
	var rows []string
	for _, r := range s.rep.rows {
		if r.section == "hs_legal_basis" || strings.HasPrefix(r.section, "newsletter under a notice") {
			continue
		}
		if r.section != noticeSec {
			t.Fatalf("a row of another section: %v", r)
		}
		if r.status == "FAIL" {
			t.Fatalf("a control failed: %s: %s", r.name, r.text)
		}
		rows = append(rows, r.name)
	}
	all := strings.Join(rows, "\n")
	for _, want := range []string{
		"legalBasis CUSTOMER, form without legal part", "legalBasis LEAD, legitimate-interest form", "control: a legalBasis HubSpot does not allow",
		"no newsletter configured: legitimate interest without a subscription type", "a long text: 4096 characters", "control: 4097 characters",
		"the person already has a contact", "the same person submits twice", "control (i): consentToProcess true", "control (ii): a newsletter tick only", "control (iii): both",
		"status update without a legal basis", "control (0): a contact made only through the contacts API",
		"d: no legal part, then the legal basis Basis_A set by the product key", "d: no legal part, then the legal basis Basis_B set by the product key",
		"usable for a notice: summary",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("no row for %q", want)
		}
	}
}

func TestTheFormAloneMustNotChangeTheBasisOfAPersonWhoWasThere(t *testing.T) {
	for _, overwrite := range []bool{false, true} {
		f := newStandIn()
		f.overwrite = overwrite
		s := noticeSuite(t, f)
		s.legalOptions, s.legalKnown = []string{"Basis_A", "Existing_customer"}, true
		s.scenarioBasisKept(context.Background())
		changed := 0
		for _, r := range s.rep.rows {
			if strings.Contains(r.text, "THE FORM CHANGED THE BASIS") {
				changed++
				if !strings.Contains(r.text, `before "Existing_customer"`) || !strings.Contains(r.text, "NO") {
					t.Errorf("the row names what changed: %s", r.text)
				}
			} else if !strings.Contains(r.text, "usable for people who were there before: yes") {
				t.Errorf("a variant without a verdict: %s: %s", r.name, r.text)
			}
		}
		want := 0
		if overwrite {
			want = 2 // c1 and c2 carry a legitimate-interest part
		}
		if changed != want || len(s.rep.rows) != 4 {
			t.Errorf("overwrite=%v: %d variants changed the basis (want %d) in %d rows", overwrite, changed, want, len(s.rep.rows))
		}
	}
}

func TestAReadOnlyBasisEndsTheCellsThatSetItAndSaysSo(t *testing.T) {
	s := noticeSuite(t, newStandIn())
	s.legalOptions, s.legalReadOnly, s.legalKnown = []string{"Basis_A"}, true, true
	s.scenarioNotice(context.Background())
	over := false
	for _, r := range s.rep.rows {
		if strings.HasPrefix(r.name, "d: no legal part, then") {
			t.Errorf("a cell that sets a read-only property: %s", r.name)
		}
		over = over || strings.Contains(r.text, "cell d is over")
	}
	if !over {
		t.Error("the report must say that cell d is over")
	}
	s2 := noticeSuite(t, newStandIn())
	s2.legalOptions, s2.legalKnown, s2.legalReadOnly = []string{"Basis_A"}, true, true
	s2.scenarioBasisKept(context.Background())
	if len(s2.rep.rows) != 1 || !strings.Contains(s2.rep.rows[0].text, "read-only") {
		t.Errorf("the kept-basis cells are skipped: %v", s2.rep.rows)
	}
}

func TestTheDefinitionIsReadFirstAndPrintedWholeWithTheReadOnlyFlag(t *testing.T) {
	s := noticeSuite(t, newStandIn())
	s.legalBasisDefinition(context.Background())
	if !s.legalKnown || s.legalReadOnly || strings.Join(s.legalOptions, ",") != "Basis_A,Basis_B" {
		t.Fatalf("%v %v %v", s.legalKnown, s.legalReadOnly, s.legalOptions)
	}
	if len(s.rep.rows) != 2 || !strings.Contains(s.rep.rows[0].text, `"Basis_A" (label`) || !strings.Contains(s.rep.rows[1].text, "no (modificationMetadata.readOnlyValue)") {
		t.Fatalf("%v", s.rep.rows)
	}
}

func TestAFailedReadMakesTheCellUndecidedNeverUsable(t *testing.T) {
	for _, code := range []int{403, 429, 500} {
		f := newStandIn()
		f.v3Status = code
		s := noticeSuite(t, f)
		n := &noticeRun{s: s, names: []string{"hs_legal_basis", "hs_consent_x", "email"}}
		r := n.cell(context.Background(), noticeSpec{name: "x", guid: "gn"})
		if r.verdict() != "UNDECIDED" || r.usable() || len(r.unread) == 0 {
			t.Errorf("status %d: want UNDECIDED, got %s: %s", code, r.verdict(), r.line())
		}
		if code == 403 && !strings.Contains(r.line(), "missing: communication_preferences.read") {
			t.Errorf("the missing scope is named: %s", r.line())
		}
	}
}

func TestAConsentOrASubscriptionFoundIsNoEvenWhenAnotherReadFailed(t *testing.T) {
	f := newStandIn()
	f.v3Status = 403
	s := noticeSuite(t, f)
	n := &noticeRun{s: s, names: []string{"hs_legal_basis", "hs_consent_x", "email"}}
	ticked := map[string]any{"consent": map[string]any{"consentToProcess": true, "text": noticeText,
		"communications": []map[string]any{{"value": true, "subscriptionTypeId": 5, "text": "n"}}}}
	r := n.cell(context.Background(), noticeSpec{name: "c", guid: "ge", legal: ticked})
	if r.verdict() != "no" {
		t.Fatalf("a trace found is no: %s", r.line())
	}
}

func TestWithoutThePropertyListNoCellCanBeDecided(t *testing.T) {
	s := noticeSuite(t, newStandIn())
	n := &noticeRun{s: s, names: []string{"hs_legal_basis"}, namesFallback: true}
	r := n.cell(context.Background(), noticeSpec{name: "x", guid: "gn"})
	if r.verdict() != "UNDECIDED" {
		t.Fatalf("%s", r.line())
	}
}

func TestA404CountsAsNoneOnlyForAnApiThatAnsweredBefore(t *testing.T) {
	s := noticeSuite(t, newStandIn())
	s.ctrl = newAPI(s.apiBase, "prod")
	// an address the stand-in does not know answers 200 with no entry; a 404 is simulated by an API that never answered
	_, un := s.statusEntries(context.Background(), "nobody@example.com")
	if len(un) != 0 || !s.apiOK["v3"] || !s.apiOK["2026-09"] {
		t.Fatalf("answered 200: %v %v", un, s.apiOK)
	}
}

func TestWhenTheControlShowsNoConsentNoCellSaysYesAndTheLineIsPrintedFirst(t *testing.T) {
	f := newStandIn()
	f.noConsent = true
	s := noticeSuite(t, f)
	s.legalBasisDefinition(context.Background())
	s.scenarioNotice(context.Background())
	var important, summary string
	for _, r := range s.rep.rows {
		if r.name == "MOST IMPORTANT" && important == "" {
			important = r.text
		}
		if r.name == "usable for a notice: summary" {
			summary = r.text
		}
		if strings.HasPrefix(r.name, "usable for a notice: ") && r.name != "usable for a notice: summary" && r.text == "yes" {
			t.Errorf("a cell says yes with no consent visible: %s", r.name)
		}
	}
	if !strings.Contains(important, "NO consent to process") || !strings.Contains(summary, "none of the cells") {
		t.Fatalf("important %q, summary %q", important, summary)
	}
}

func TestTheControlsAreMeasuredFirstAndTheSummaryListsOnlyYes(t *testing.T) {
	s := noticeSuite(t, newStandIn())
	s.legalBasisDefinition(context.Background())
	s.scenarioNotice(context.Background())
	var names []string
	for _, r := range s.rep.rows {
		if r.section == noticeSec {
			names = append(names, r.name)
		}
		if r.status == "FAIL" {
			t.Errorf("%s: %s", r.name, r.text)
		}
	}
	if len(names) < 6 || names[0] != "status update without a legal basis" || !strings.HasPrefix(names[1], "control (0)") ||
		!strings.HasPrefix(names[2], "control (i)") || !strings.HasPrefix(names[3], "control (ii)") || !strings.HasPrefix(names[4], "control (iii)") {
		t.Fatalf("the order: %v", names[:6])
	}
	for _, r := range s.rep.rows {
		if r.name == "control (i): consentToProcess true, no newsletter (a consent must be seen)" && !strings.Contains(r.text, "seen at:") {
			t.Errorf("the control says where: %s", r.text)
		}
	}
}

func TestTheStatusUpdateWithoutALegalBasisPrintsTheAnswerAndNoConclusionAboutTheSetting(t *testing.T) {
	for _, refuse := range []bool{true, false} {
		f := newStandIn()
		f.needBasis = refuse
		s := noticeSuite(t, f)
		s.legalSetting(context.Background())
		got := s.rep.rows[0].text
		want := "was accepted"
		if refuse {
			want = "was refused"
		}
		if !strings.Contains(got, want) || strings.Contains(got, "ON") || strings.Contains(got, "OFF") {
			t.Errorf("refuse=%v: %s", refuse, got)
		}
	}
}

func TestPROCESSANDSTOREIsAConsentAndUnknownBasesArePrinted(t *testing.T) {
	st := []statusEntry{{"v3", "1", "SUBSCRIBED", "PROCESS_AND_STORE", ""}, {"v3", "2", "NOT_SPECIFIED", "SOMETHING_NEW", ""}}
	if len(consentFindings(map[string]string{}, st)) != 1 {
		t.Fatal("PROCESS_AND_STORE counts as a consent")
	}
	f, u := basesOf(st)
	if len(f) != 2 || len(u) != 1 || u[0] != "SOMETHING_NEW" {
		t.Fatalf("%v %v", f, u)
	}
}

func TestA404IsUnreadUntilTheApiAnsweredAndNoneAfterwards(t *testing.T) {
	f := newStandIn()
	f.v3Status = 404
	s := noticeSuite(t, f)
	if _, un := s.statusEntries(context.Background(), "x@example.com"); len(un) != 1 || !strings.Contains(un[0], "(v3)") {
		t.Fatalf("a 404 from an API that never answered is not 'none': %v", un)
	}
	s.apiOK = map[string]bool{"v3": true}
	if _, un := s.statusEntries(context.Background(), "x@example.com"); len(un) != 0 {
		t.Fatalf("a 404 from an API that answered in a control is none: %v", un)
	}
}

func TestAStatusCellReadsANumericSubscriptionId(t *testing.T) {
	f := newStandIn()
	f.idNum = 12345678 // fmt.Sprint of this as a float64 is 1.2345678e+07
	s := noticeSuite(t, f)
	s.typeID = 12345678
	f.subs["a@example.com"] = true
	v3, v26 := s.statusCells(context.Background(), "a@example.com")
	if !strings.HasPrefix(v3, "SUBSCRIBED") || !strings.HasPrefix(v26, "SUBSCRIBED") {
		t.Fatalf("v3 %q, 2026-09 %q", v3, v26)
	}
	if got := idString(map[string]any{"id": float64(12345678)}, "id"); got != "12345678" {
		t.Fatalf("%q", got)
	}
}

func TestAV3LineThatTheContactsApiControlAlsoShowsIsNotASubscription(t *testing.T) {
	f := newStandIn()
	f.v3Always = true
	s := noticeSuite(t, f)
	n := &noticeRun{s: s, names: []string{"hs_legal_basis", "hs_consent_x", "email"}}
	n.runContactsControl(context.Background())
	if len(n.v3Baseline) == 0 {
		t.Fatal("the control shows v3 lines that say SUBSCRIBED: they are the baseline")
	}
	r := n.cell(context.Background(), noticeSpec{name: "x", guid: "gn"})
	if len(r.subscribed) != 0 || r.verdict() != "yes" {
		t.Fatalf("a v3 line like the control's is not a subscription: %s", r.line())
	}
	ticked := map[string]any{"consent": map[string]any{"consentToProcess": true, "text": noticeText,
		"communications": []map[string]any{{"value": true, "subscriptionTypeId": 5, "text": "n"}}}}
	r = n.cell(context.Background(), noticeSpec{name: "t", guid: "ge", legal: ticked})
	if len(r.subscribed) == 0 || r.verdict() != "no" {
		t.Fatalf("the 2026-09 line still counts: %s", r.line())
	}
	// without the baseline the same untouched contact is "subscribed" by the v3 line
	n2 := &noticeRun{s: s, names: []string{"hs_legal_basis", "email"}}
	if r := n2.cell(context.Background(), noticeSpec{name: "y", guid: "gn"}); len(r.subscribed) == 0 {
		t.Fatalf("with no baseline every v3 line counts: %s", r.line())
	}
}

func TestControlTwoIsOnlyInformationAndTheSubscriptionControlIsTheOneThatWorks(t *testing.T) {
	s := noticeSuite(t, newStandIn())
	n := &noticeRun{s: s, names: []string{"hs_legal_basis", "hs_consent_x", "email"}}
	n.runControls(context.Background())
	for _, r := range s.rep.rows {
		if strings.HasPrefix(r.name, "control (ii)") && r.status != "INFO" {
			t.Errorf("control (ii) is information: %s %s", r.status, r.text)
		}
	}
	if n.blindSub || n.blindCons {
		t.Error("the stand-in shows a consent and a subscription")
	}
}

func TestTheErrorsOfAStatusAnswerAreShownByShapeWithAddressesAndIdsHidden(t *testing.T) {
	b := []byte(`{"status":"COMPLETE","numErrors":1,"errors":[{"category":"VALIDATION_ERROR","subCategory":"NOT_FOUND","status":"404","message":"No entry for a@example.com and subscription 12345678","context":{"emails":["a@example.com"],"ids":["1"]}}]}`)
	got := describeStatusErrors(b)
	for _, w := range []string{`category "VALIDATION_ERROR"`, "subCategory NOT_FOUND", "status 404", "context keys [emails,ids]", "<text>"} {
		if !strings.Contains(got, w) {
			t.Errorf("%q missing from %s", w, got)
		}
	}
	if strings.Contains(got, "a@example.com") || strings.Contains(got, "12345678") {
		t.Errorf("an address or an id is shown: %s", got)
	}
	if describeStatusErrors([]byte(`{"status":"COMPLETE","results":[]}`)) != "" {
		t.Error("no errors, nothing shown")
	}
}

func TestPropertyNamesGoIntoTheAddressLineInGroupsThatStayShort(t *testing.T) {
	var names []string
	for i := 0; i < 400; i++ {
		names = append(names, "hs_some_long_property_name_"+itoa(i))
	}
	g := nameGroups(names, 1500)
	total := 0
	for _, x := range g {
		if l := len(strings.Join(x, ",")); l > 1500 {
			t.Errorf("a group of %d characters", l)
		}
		total += len(x)
	}
	if total != 400 || len(g) < 2 {
		t.Fatalf("%d names in %d groups", total, len(g))
	}
}

func TestTheBudgetStopsTheProgramAtFiftyAddresses(t *testing.T) {
	s := noticeSuite(t, newStandIn())
	defer func() {
		if r := recover(); r != errBudget || len(s.emails) != addressBudget {
			t.Fatalf("recovered %v after %d addresses", r, len(s.emails))
		}
	}()
	for i := 0; i < addressBudget+1; i++ {
		s.newEmail("x")
	}
	t.Fatal("the 51st address was made")
}

func TestSectionsDefaultToTheSmallRunAndIgnoreUnknownNames(t *testing.T) {
	d := sectionsFromEnv("")
	if !d["context"] || !d["removal"] || !d["rights"] || d["legal"] || d["notice"] {
		t.Fatalf("%v", d)
	}
	o := sectionsFromEnv("notice, nonsense ,legal")
	if len(o) != 2 || !o["notice"] || !o["legal"] {
		t.Fatalf("%v", o)
	}
}

func TestAContextThatKeepsTheContactAwayIsNamedByTheProbe(t *testing.T) {
	copyPathWait, copyPathPoll = 5*time.Millisecond, time.Millisecond
	copyPathLate, copyPathLatePoll = 50*time.Millisecond, 10*time.Millisecond
	f := newStandIn()
	f.dropContext = true
	s := probeSuite(t, f)
	s.scenarioContext(context.Background())()
	var diff string
	for _, r := range s.rep.rows {
		if r.name == "difference" {
			diff = r.text
		}
		if strings.HasPrefix(r.name, "the controller's copy path") && r.status == "FAIL" {
			t.Errorf("the copy path without context must get its contact: %s", r.text)
		}
	}
	for _, w := range []string{"pageUri only", "pageName only", "pageUri and pageName", "another reserved name"} {
		if !strings.Contains(diff, w) {
			t.Errorf("%q must be named as without contact: %s", w, diff)
		}
	}
	if strings.Contains(diff, "no page context") {
		t.Errorf("a body without context got its contact: %s", diff)
	}
}

func TestTheStatusNoticeProbeRunsWithBothKeysAndThePersonWhoUnsubscribed(t *testing.T) {
	f := newStandIn()
	f.needBasis = true // HubSpot does not catch a missing basis for us (it accepted one even with the setting on): the call must carry one
	s := noticeSuite(t, f)
	s.cfg = hubspot.Config{NewsletterConsentText: "Newsletter."}
	n := &noticeRun{s: s, names: []string{"hs_legal_basis", "hs_consent_x", "email"}}
	n.statusNotice(context.Background())
	got := map[string]string{}
	for _, r := range s.rep.rows {
		got[r.name] = r.text
	}
	for _, k := range []string{"set-up key", "product key"} {
		if !strings.Contains(got[k], "status 200") || !strings.Contains(got[k], "subscribed true") || !strings.Contains(got[k], "hs_legal_basis \"\"") {
			t.Errorf("%s: %s", k, got[k])
		}
	}
	if n.notTicked == "" || len(f.subPosts[strings.ToLower(n.notTicked)]) != 0 {
		t.Errorf("no status call for a person who did not tick: %q %v", n.notTicked, f.subPosts[strings.ToLower(n.notTicked)])
	}
	if !strings.Contains(got["newsletter not ticked"], "no status call is made") || !strings.Contains(got["newsletter not ticked"], "subscribed false") {
		t.Errorf("%s", got["newsletter not ticked"])
	}
	calls := 0
	for e, l := range f.subPosts {
		for _, in := range l {
			calls++
			if in["legalBasis"] != "CONSENT_WITH_NOTICE" || strings.TrimSpace(fmt.Sprint(in["legalBasisExplanation"])) == "" {
				t.Errorf("a subscription call for %s carries no legal basis or no explanation: %v", e, in)
			}
		}
	}
	if calls < 3 {
		t.Errorf("both keys and the person who unsubscribed: %d calls", calls)
	}
	if !strings.Contains(got["a person who unsubscribed earlier"], "the same call again: status 200") {
		t.Errorf("%s", got["a person who unsubscribed earlier"])
	}
}

// The late search runs beside the other scenarios and shares the client: the probe is run with a contact that appears late, and under
// -race its goroutine and the main one must not share a write.
// probeSuite is a suite whose provider talks to the stand-in.
func probeSuite(t *testing.T, f *standIn) *suite {
	s := noticeSuite(t, f)
	s.cfg = hubspot.Config{PortalID: "1", FormGUID: "ge", FormsBaseURL: s.forms, APIBaseURL: s.apiBase, ProcessingConsentText: "I agree.",
		NewsletterSubscriptionTypeID: 5, NewsletterConsentText: "Newsletter."}
	s.gw = hubspot.New(s.cfg)
	f2, err := os.CreateTemp(t.TempDir(), "tok")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f2.WriteString("prod")
	_ = f2.Close()
	s.tokenFile = f2.Name()
	s.provArchive = hubspot.NewProviderOn(s.gw, s.cfg, s.tokenFile)
	return s
}

// The late search runs beside the other scenarios and shares the client; under -race its goroutine and the main one must not share a write.
func TestTheContactProbeWaitsForALateContactInTheBackgroundAndPrintsWhenItCame(t *testing.T) {
	copyPathWait, copyPathPoll = 5*time.Millisecond, time.Millisecond
	copyPathLate, copyPathLatePoll = 3*time.Second, 20*time.Millisecond
	f := newStandIn()
	f.hideFor = 300 * time.Millisecond
	s := probeSuite(t, f)
	finish := s.scenarioContext(context.Background())
	for i := 0; i < 20; i++ {
		_, _, _ = s.gw.Subscribed(context.Background(), s.ctrlTok, "x@example.com", s.typeID)
		time.Sleep(10 * time.Millisecond)
	}
	finish()
	var diff string
	found := 0
	for _, r := range s.rep.rows {
		if r.section != "page context" {
			continue
		}
		if r.status == "FAIL" {
			t.Errorf("%s: %s", r.name, r.text)
		}
		if r.name == "difference" {
			diff = r.text
		}
		if strings.Contains(r.text, "seconds after the first send") {
			found++
		}
	}
	if found != 6 || !strings.Contains(diff, "every send got its contact") {
		t.Fatalf("found %d, difference %q", found, diff)
	}
}

// The explanation is found by the subscription type's id, which HubSpot sends as a JSON number: an id of seven digits must not be
// printed as "1.234567e+06" and so missed.
func TestExplanationOfFindsATypeWhoseIdIsANumber(t *testing.T) {
	body := []byte(`{"results":[{"subscriptionId":1111111,"legalBasisExplanation":"other"},{"subscriptionId":1234567,"legalBasisExplanation":"the text"}]}`)
	if e, ok := explanationOf(body, 1234567); !ok || e != "the text" {
		t.Fatalf("got %q, %v", e, ok)
	}
	if _, ok := explanationOf(body, 42); ok {
		t.Fatal("a type that is not in the answer was found")
	}
	if e, ok := explanationOf([]byte(`{"results":[{"subscriptionId":"7","legalBasisExplanation":"x"}]}`), 7); !ok || e != "x" {
		t.Fatalf("an id sent as a string: %q, %v", e, ok)
	}
	if _, ok := explanationOf([]byte(`not json`), 1); ok {
		t.Fatal("an unreadable answer was taken as found")
	}
}
