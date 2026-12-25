package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm/hubspot"
)

// propertyMarker is the description of every property this program creates: a later run recognises its own leftovers by it.
const propertyMarker = "hubspot-live test property (safe to delete)"

type row struct{ section, name, status, text string }

type report struct{ rows []row }

func (r *report) add(sec, name, status, text string) {
	r.rows = append(r.rows, row{sec, name, status, text})
}
func (r *report) ok(sec, name, text string)   { r.add(sec, name, "OK", text) }
func (r *report) fail(sec, name, text string) { r.add(sec, name, "FAIL", text) }
func (r *report) info(sec, name, text string) { r.add(sec, name, "INFO", text) }
func (r *report) failed() bool {
	for _, x := range r.rows {
		if x.status == "FAIL" {
			return true
		}
	}
	return false
}

// check is ok or fail by the condition.
func (r *report) check(sec, name string, cond bool, text string) {
	if cond {
		r.ok(sec, name, text)
	} else {
		r.fail(sec, name, text)
	}
}

type suite struct {
	admin, ctrl *api
	acc         account
	domain      string
	forms       string
	apiBase     string
	run         string
	rep         *report
	tokenFile   string
	ctrlTok     string

	seq     int
	emails  []string // every address used: the clean-up erases what is left under them
	ids     []string // contacts known by id only
	formIDs []string // forms created (ids)
	props   []string // properties created (names)

	typeID                          int64
	formExplicit, formNone, formLeg string
	cfg                             hubspot.Config
	gw                              *hubspot.Client
	provArchive, provErase          crm.Provider
	provMixed                       crm.Provider      // erase after a rejection, keep after an approval
	before                          map[string]string // the answer to "did HubSpot hold the address before the copy", per address
	existA, existE                  string
	erasedEmail, erasedID           string
	rawCopyAt                       map[string]time.Time // the copy's time before the call, with its fractions, by address
	legalOptions                    []string             // the option values of the contact property hs_legal_basis, read first
	legalReadOnly, legalKnown       bool
	noticeWait                      time.Duration   // how long a notice cell waits for HubSpot's traces, measured by the controls
	apiOK                           map[string]bool // subscription APIs that answered 200 at least once (in a control)
}

// addressBudget is the most made-up addresses one run may use: the program stops when the next one would be the 51st.
const addressBudget = 50

// errBudget is what the program panics with when the budget is used up; the recover in main reports it and the clean-up still runs.
var errBudget = errors.New("the budget of made-up addresses is used up")

func (s *suite) newEmail(label string) string {
	if len(s.emails) >= addressBudget {
		panic(errBudget)
	}
	s.seq++
	e := fmt.Sprintf("krateo-live-%s-%s-%d@%s", s.run, label, s.seq, s.domain)
	s.emails = append(s.emails, e)
	return e
}

func (s *suite) token() string {
	b, _ := os.ReadFile(s.tokenFile) // #nosec G304 -- the path is the temporary file this program created itself (os.CreateTemp, mode 0600)
	return strings.TrimSpace(string(b))
}

func jsonOf(b []byte) map[string]any {
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	return m
}

func str(m map[string]any, k string) string {
	if v, ok := m[k]; ok && v != nil {
		return fmt.Sprint(v)
	}
	return ""
}

// ---- set-up ----------------------------------------------------------------------------------------------------------

func (s *suite) setup(ctx context.Context) error {
	const sec = "set-up"
	// A contact under the reserved domain: does HubSpot take the address at all?
	s.existA = s.newEmail("exista")
	if err := s.createContact(ctx, s.existA); err != nil {
		return fmt.Errorf("HubSpot refused an address under the reserved domain %s (%v); no real address is used instead", s.domain, err)
	}
	s.rep.ok(sec, "reserved domain", "HubSpot accepts a contact under "+s.domain)
	s.existE = s.newEmail("existe")
	if err := s.createContact(ctx, s.existE); err != nil {
		return err
	}
	// The product key must belong to the same account: it finds the contact the set-up key just made. Another account, or a refusal,
	// ends the program before any controller code runs.
	pst, pb, perr := s.ctrl.do(ctx, "GET", "/crm/v3/objects/contacts/"+url.PathEscape(s.existA)+"?idProperty=email", nil)
	if perr != nil || pst != 200 {
		extra := ""
		if m := missingScopes(pb); len(m) > 0 {
			extra = " (the key lacks: " + strings.Join(m, ", ") + ")"
		}
		return fmt.Errorf("the product key cannot find a contact the set-up key made (status %d%s): it is another account or lacks the documented rights; nothing more is done", pst, extra)
	}
	s.rep.ok(sec, "product key", "belongs to the same account and can find a contact")
	// The properties the controller writes.
	for _, p := range []struct{ name, typ, field string }{
		{hubspot.PropertyAccess, "string", "text"}, {hubspot.PropertyUsername, "string", "text"},
		{hubspot.PropertyUseCase, "string", "text"}, {hubspot.PropertyDecidedAt, "datetime", "date"},
	} {
		st, b, err := s.admin.do(ctx, "POST", "/crm/v3/properties/contacts", map[string]any{
			"name": p.name, "label": p.name, "type": p.typ, "fieldType": p.field, "groupName": "contactinformation", "description": propertyMarker})
		switch {
		case err != nil:
			return err
		case st == 201 || st == 200:
			s.props = append(s.props, p.name)
			s.rep.ok(sec, "property "+p.name, "created")
		case st == 409:
			// Made by an earlier run of this program (it carries its marker): ours, removed at the end. Otherwise not ours: kept.
			gst, gb, _ := s.admin.do(ctx, "GET", "/crm/v3/properties/contacts/"+p.name, nil)
			if gst == 200 && str(jsonOf(gb), "description") == propertyMarker {
				s.props = append(s.props, p.name)
				s.rep.info(sec, "property "+p.name, "left by an earlier run: taken over, removed at the end")
			} else {
				s.rep.info(sec, "property "+p.name, "existed already and is not ours: kept at the end")
			}
		default:
			return fmt.Errorf("property %s: status %d %s", p.name, st, errText(b))
		}
	}
	// The newsletter subscription type: one that exists (a type cannot be created by the API; EXPECTED).
	if id := os.Getenv("HUBSPOT_SUBSCRIPTION_TYPE_ID"); id != "" {
		n, err := strconv.ParseInt(id, 10, 64)
		if err != nil {
			return errors.New("HUBSPOT_SUBSCRIPTION_TYPE_ID is not a number")
		}
		s.typeID = n
	} else {
		st, b, err := s.admin.do(ctx, "GET", "/communication-preferences/2026-09/definitions", nil)
		if err != nil || st != 200 {
			return fmt.Errorf("the subscription types could not be read: status %d %s", st, errText(b))
		}
		var d struct {
			Status string `json:"status"`
			Defs   []struct {
				ID     json.Number `json:"id"` // a string in the dated answer
				Name   string      `json:"name"`
				Active bool        `json:"isActive"`
			} `json:"results"`
		}
		_ = json.Unmarshal(b, &d)
		if d.Status != "COMPLETE" {
			return fmt.Errorf("the subscription types answer is not complete (status %q): set HUBSPOT_SUBSCRIPTION_TYPE_ID", d.Status)
		}
		for _, x := range d.Defs {
			if n, err := x.ID.Int64(); err == nil && x.Active && !strings.EqualFold(x.Name, "One to One") {
				s.typeID = n
				break
			}
		}
		if s.typeID == 0 {
			return errors.New("the account has no usable subscription type (set HUBSPOT_SUBSCRIPTION_TYPE_ID)")
		}
	}
	s.rep.info(sec, "subscription type", "a type of the account is used as the newsletter (id withheld from the report)")
	// The forms.
	var err error
	if s.formExplicit, err = s.createForm(ctx, "explicit", map[string]any{
		"type": "explicit_consent_to_process", "privacyText": "Test notice.", "consentToProcessText": "I agree to the processing of my data.",
		"consentToProcessCheckboxLabel": "I agree", "communicationConsentText": "Newsletter.",
		"communicationsCheckboxes": []map[string]any{{"subscriptionTypeId": s.typeID, "label": "Newsletter", "required": false}},
	}); err != nil {
		return err
	}
	if s.formNone, err = s.createForm(ctx, "none", map[string]any{"type": "none"}); err != nil {
		return err
	}
	if s.formLeg, err = s.createForm(ctx, "legit", map[string]any{
		"type": "legitimate_interest", "lawfulBasis": "lead", "privacyText": "Test notice.", "subscriptionTypeIds": []int64{s.typeID},
	}); err != nil {
		return err
	}
	s.ctrlTok = s.token()
	s.cfg = hubspot.Config{
		PortalID: strconv.FormatInt(s.acc.PortalID, 10), FormGUID: s.formExplicit, FormsBaseURL: s.forms, APIBaseURL: s.apiBase,
		ProcessingConsentText: "I agree to the processing of my data.", NewsletterSubscriptionTypeID: s.typeID,
		NewsletterConsentText: "Newsletter.", // no page context: HubSpot kept the contact of every submission that carried one away (run 4)
		AfterRejection:        hubspot.RemovalArchive, AfterApproval: hubspot.RemovalArchive,
	}
	s.gw = hubspot.New(s.cfg)
	s.provArchive = hubspot.NewProviderOn(s.gw, s.cfg, s.tokenFile)
	ecfg := s.cfg
	ecfg.AfterRejection, ecfg.AfterApproval = hubspot.RemovalErase, hubspot.RemovalErase
	s.provErase = hubspot.NewProviderOn(hubspot.New(ecfg), ecfg, s.tokenFile)
	mcfg := s.cfg
	mcfg.AfterRejection, mcfg.AfterApproval = hubspot.RemovalErase, hubspot.RemovalKeep
	s.provMixed = hubspot.NewProviderOn(hubspot.New(mcfg), mcfg, s.tokenFile)
	return nil
}

func (s *suite) createContact(ctx context.Context, email string) error {
	st, b, err := s.admin.do(ctx, "POST", "/crm/v3/objects/contacts", map[string]any{"properties": map[string]string{"email": email, "firstname": "Live", "lastname": "Existing"}})
	if err != nil {
		return err
	}
	if st != 201 && st != 200 {
		return fmt.Errorf("status %d %s", st, errText(b))
	}
	return nil
}

func (s *suite) createForm(ctx context.Context, kind string, legal map[string]any) (string, error) {
	field := func(name, label, typ string, req bool) map[string]any {
		f := map[string]any{"objectTypeId": "0-1", "name": name, "label": label, "required": req, "hidden": false, "fieldType": typ, "dependentFields": []any{}}
		if typ == "email" {
			f["validation"] = map[string]any{"blockedEmailDomains": []string{}, "useDefaultBlockList": false}
		}
		return f
	}
	// One field per group: HubSpot refuses a group with more than three.
	var groups []map[string]any
	for _, f := range []map[string]any{
		field("email", "Email", "email", true), field("firstname", "First name", "single_line_text", false),
		field("lastname", "Last name", "single_line_text", false), field("company", "Company", "single_line_text", false),
		field("country", "Country", "single_line_text", false), field(hubspot.PropertyUseCase, "Use case", "single_line_text", false),
	} {
		groups = append(groups, map[string]any{"groupType": "default_group", "richTextType": "text", "fields": []map[string]any{f}})
	}
	// Every property that HubSpot's published specification of the forms API marks as required is sent, at every level: the API answers 400
	// ("Some required fields were not set") for a missing one, also where the documentation page speaks of a default.
	now := time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	body := map[string]any{
		"formType": "hubspot", "name": "krateo-live-" + s.run + "-" + kind, "createdAt": now, "updatedAt": now, "archived": false,
		"configuration": map[string]any{
			"language": "en", "createNewContactForNewEmail": true, "editable": true, "archivable": true, "recaptchaEnabled": false,
			"notifyContactOwner": false, "notifyRecipients": []string{}, "lifecycleStages": []any{}, "cloneable": true,
			"allowLinkToResetKnownValues": false, "prePopulateKnownValues": false,
			"postSubmitAction": map[string]any{"type": "thank_you", "value": "Thank you."},
		},
		"displayOptions": map[string]any{
			"renderRawHtml": false, "theme": "default_style", "submitButtonText": "Send",
			"style": map[string]any{
				"fontFamily": "arial, helvetica, sans-serif", "backgroundWidth": "100%", "labelTextColor": "#33475b", "labelTextSize": "11px",
				"helpTextColor": "#7C98B6", "helpTextSize": "11px", "legalConsentTextColor": "#33475b", "legalConsentTextSize": "14px",
				"submitColor": "#ff7a59", "submitAlignment": "left", "submitFontColor": "#ffffff", "submitSize": "12px",
			},
		},
		"fieldGroups":         groups,
		"legalConsentOptions": legal,
	}
	st, b, err := s.admin.do(ctx, "POST", "/marketing/v3/forms", body)
	if err != nil {
		return "", err
	}
	if st != 201 && st != 200 {
		return "", fmt.Errorf("form %s: status %d %s", kind, st, errText(b))
	}
	id := str(jsonOf(b), "id")
	if id == "" {
		return "", fmt.Errorf("form %s: no id in the answer", kind)
	}
	s.formIDs = append(s.formIDs, id)
	s.rep.ok("set-up", "form "+kind, "created by the API (legalConsentOptions type "+str(legal, "type")+")")
	return id, nil
}

// ---- read-backs --------------------------------------------------------------------------------------------------------

// waitContact polls for the contact by address: a form submission is processed asynchronously.
func (s *suite) waitContact(ctx context.Context, email string, d time.Duration) *hubspot.Contact {
	deadline := time.Now().Add(d)
	for {
		ct, _, err := s.gw.FindContact(ctx, s.ctrlTok, hubspot.ContactRef{Email: email})
		if err == nil && ct != nil {
			return ct
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return nil
		}
		time.Sleep(3 * time.Second)
	}
}

func (s *suite) contactProps(ctx context.Context, id string, names ...string) (map[string]string, int) {
	st, b, err := s.admin.do(ctx, "GET", "/crm/v3/objects/contacts/"+url.PathEscape(id)+"?properties="+strings.Join(names, ","), nil)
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

func (s *suite) found(ctx context.Context, email string) (*hubspot.Contact, error) {
	ct, _, err := s.gw.FindContact(ctx, s.ctrlTok, hubspot.ContactRef{Email: email})
	return ct, err
}

// subscribed asks the controller's own check. An unclear answer is an error here too.
func (s *suite) subscribed(ctx context.Context, email string) (bool, error) {
	sub, _, err := s.gw.Subscribed(ctx, s.ctrlTok, email, s.typeID)
	return sub.Subscribed, err
}

func (s *suite) waitSubscribed(ctx context.Context, email string, want bool, d time.Duration) (bool, error) {
	deadline := time.Now().Add(d)
	for {
		got, err := s.subscribed(ctx, email)
		if err == nil && got == want {
			return got, nil
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return got, err
		}
		time.Sleep(3 * time.Second)
	}
}

// ---- scenarios -----------------------------------------------------------------------------------------------------------

func (s *suite) created(ctx context.Context, sec, name string, p crm.Provider, label string, newsletter bool) (string, *hubspot.Contact, time.Time, bool) {
	email := s.newEmail(label)
	at, err := s.copyRequest(ctx, p, email, label, newsletter)
	if err != nil {
		s.rep.fail(sec, name+": copy", "the form submission failed: "+err.Error())
		return email, nil, at, false
	}
	ct := s.waitContact(ctx, email, 120*time.Second)
	if ct == nil {
		s.rep.fail(sec, name+": copy", "the form submission was accepted but no contact appeared within 120 s")
		return email, nil, at, false
	}
	s.rep.info(sec, name+": copy", fmt.Sprintf("accepted; the contact appeared, createdate minus the copy time taken before the call: %s, minus the same cut to the second as the controller stores it (what the cleanup is handed): %s", ct.CreatedAt.Sub(s.rawCopyAt[email]).Round(time.Millisecond), ct.CreatedAt.Sub(at).Round(time.Millisecond)))
	return email, ct, at, true
}

func (s *suite) scenarioArchive(ctx context.Context) {
	const sec = "archive"
	email, ct, at, ok := s.created(ctx, sec, "a new person", s.provArchive, "arch", false)
	if !ok {
		return
	}
	if err := s.outcomeOf(ctx, s.provArchive, email, "arch"); err != nil {
		s.rep.fail(sec, "outcome", err.Error())
	}
	res, err := s.cleanupOf(ctx, s.provArchive, email, at)
	s.rep.check(sec, "cleanup of a contact this request created", err == nil && res == crm.ResultArchived, fmt.Sprintf("result %q, error %v", res, errOrNil(err)))
	after, ferr := s.found(ctx, email)
	s.rep.check(sec, "after the archive HubSpot finds no contact by address", ferr == nil && after == nil, "the contact is archived (restorable in HubSpot for 90 days, EXPECTED, not tested)")
	byID, _, _ := s.gw.FindContact(ctx, s.ctrlTok, hubspot.ContactRef{ID: ct.ID})
	s.rep.info(sec, "after the archive, by object id with archived=true", fmt.Sprintf("found in the recycle bin: %v (the cleanup depends on this to tell 'archived' from 'never existed' by the stored id)", byID != nil && byID.Archived))
	res2, err2 := s.cleanupOf(ctx, s.provArchive, email, at)
	s.rep.check(sec, "a second cleanup of the same request", err2 == nil && res2 == crm.ResultNotFound, fmt.Sprintf("result %q (the controller then reports removedearlier when an intent was accepted before)", res2))
	s.ids = append(s.ids, ct.ID)
	// MEASURED: what the erase endpoint answers for an id that is archived.
	st, b, err := s.admin.do(ctx, "POST", hubspot.ErasePath, map[string]string{"objectId": ct.ID})
	s.rep.info(sec, "erase of an ARCHIVED contact, by id", fmt.Sprintf("status %d %s %v", st, errText(b), errOrNil(err)))
}

func (s *suite) scenarioErase(ctx context.Context) {
	const sec = "erase"
	email, ct, at, ok := s.created(ctx, sec, "a new person", s.provErase, "erase", false)
	if !ok {
		return
	}
	if err := s.outcomeOf(ctx, s.provErase, email, "erase"); err != nil {
		s.rep.fail(sec, "outcome", err.Error())
	}
	res, err := s.cleanupOf(ctx, s.provErase, email, at)
	s.rep.check(sec, "cleanup of a contact this request created", err == nil && res == crm.ResultErased, fmt.Sprintf("result %q, error %v", res, errOrNil(err)))
	s.erasedEmail, s.erasedID = email, ct.ID
	var after *hubspot.Contact
	deadline := time.Now().Add(90 * time.Second)
	for {
		after, _ = s.found(ctx, email)
		if after == nil || time.Now().After(deadline) {
			break
		}
		time.Sleep(5 * time.Second)
	}
	s.rep.info(sec, "after the erase, by address", fmt.Sprintf("contact found: %v (HubSpot may take up to 30 days to complete an erase: READ in its knowledge base, not measured here)", after != nil))
	byID, _, _ := s.gw.FindContact(ctx, s.ctrlTok, hubspot.ContactRef{ID: ct.ID})
	s.rep.info(sec, "after the erase, by object id", fmt.Sprintf("contact found: %v", byID != nil))
	// MEASURED: a second erase of the same id and of an id that never existed. Never by address.
	st, b, err := s.admin.do(ctx, "POST", hubspot.ErasePath, map[string]string{"objectId": ct.ID})
	s.rep.info(sec, "second erase of the same id", fmt.Sprintf("status %d %s %v", st, errText(b), errOrNil(err)))
	st, b, err = s.admin.do(ctx, "POST", hubspot.ErasePath, map[string]string{"objectId": "9" + ct.ID})
	s.rep.info(sec, "erase of an id that does not exist", fmt.Sprintf("status %d %s %v", st, errText(b), errOrNil(err)))
	res2, err2 := s.cleanupOf(ctx, s.provErase, email, at)
	s.rep.info(sec, "the controller's cleanup run again for the same request", fmt.Sprintf("result %q, error %v", res2, errOrNil(err2)))
}

// scenarioHandArchived: somebody archives a contact by hand before an erase cleanup. By address it cannot be found; by the stored id it can.
func (s *suite) scenarioHandArchived(ctx context.Context) {
	const sec = "archived by hand, then erase"
	email, ct, at, ok := s.created(ctx, sec, "a new person", s.provErase, "hand", false)
	if !ok {
		return
	}
	st, b, _ := s.admin.do(ctx, "DELETE", "/crm/v3/objects/contacts/"+ct.ID, nil)
	s.rep.info(sec, "archive by hand (API)", fmt.Sprintf("status %d %s", st, errText(b)))
	s.ids = append(s.ids, ct.ID)
	res, err := s.cleanupOf(ctx, s.provErase, email, at)
	s.rep.check(sec, "cleanup by address, no stored id", err == nil && res == crm.ResultNotFoundRecoverable, fmt.Sprintf("result %q, error %v", res, errOrNil(err)))
	copied := at
	res, err = s.provErase.Cleanup(ctx, crm.Request{Email: email}, crm.Origin{Decision: crm.DecisionRejected, ContactBeforeCopy: s.before[email], Portal: true, CopiedAt: &copied, ContactID: ct.ID})
	s.rep.info(sec, "cleanup by the stored id", fmt.Sprintf("result %q, error %v (erased = HubSpot erases an archived contact by its id; an error = it does not, and the request would be held)", res, errOrNil(err)))
}

// scenarioDecisions: erase after a rejection and keep after an approval, for a new person, a person who was there before, and a person whose
// earlier contact sits in the recycle bin (which HubSpot cannot find by address).
func (s *suite) scenarioDecisions(ctx context.Context) {
	const sec = "settings by decision"
	// A new person: rejected is erased, approved is kept (cleared).
	for _, d := range []struct{ decision, want string }{{crm.DecisionRejected, crm.ResultErased}, {crm.DecisionApproved, crm.ResultCleared}} {
		name := "a new person, " + d.decision + " (erase after a rejection, keep after an approval)"
		email, ct, at, ok := s.created(ctx, sec, name, s.provMixed, "mix"+d.decision, false)
		if !ok {
			continue
		}
		s.rep.check(sec, name+": asked before the copy", s.before[email] == crm.ContactAbsent, fmt.Sprintf("answer stored before the copy: %q", s.before[email]))
		if err := s.outcomeOf(ctx, s.provMixed, email, "mix"+d.decision); err != nil {
			s.rep.fail(sec, name+": outcome", err.Error())
		}
		res, err := s.cleanupAs(ctx, s.provMixed, email, at, d.decision)
		after, _ := s.found(ctx, email)
		s.rep.check(sec, name+": result", err == nil && res == d.want, fmt.Sprintf("result %q (want %q), error %v", res, d.want, errOrNil(err)))
		if d.want == crm.ResultCleared {
			props, _ := s.contactProps(ctx, ct.ID, hubspot.PropertyAccess, hubspot.PropertyUsername)
			s.rep.check(sec, name+": the contact is there and our properties are empty", after != nil && props[hubspot.PropertyAccess] == "" && props[hubspot.PropertyUsername] == "", fmt.Sprintf("contact still there: %v", after != nil))
		} else {
			s.erasedID = ct.ID
		}
	}
	// A person who was there before: kept, whatever the createdate says, because the answer stored before the copy is "present".
	email := s.newEmail("mixpre")
	if err := s.createContact(ctx, email); err != nil {
		s.rep.fail(sec, "a person there before: set-up", err.Error())
	} else if s.waitContact(ctx, email, 60*time.Second) == nil {
		s.rep.fail(sec, "a person there before: set-up", "the contact is not found")
	} else {
		time.Sleep(3 * time.Second)
		at, err := s.copyRequest(ctx, s.provMixed, email, "mixpre", false)
		if err != nil {
			s.rep.fail(sec, "a person there before: copy", err.Error())
		} else {
			s.rep.check(sec, "a person there before: asked before the copy", s.before[email] == crm.ContactPresent, fmt.Sprintf("answer stored before the copy: %q", s.before[email]))
			time.Sleep(5 * time.Second)
			res, err := s.cleanupAs(ctx, s.provMixed, email, at, crm.DecisionRejected)
			again, _ := s.found(ctx, email)
			s.rep.check(sec, "a person there before, rejected, erase: kept and cleared", err == nil && res == crm.ResultCleared && again != nil, fmt.Sprintf("result %q, contact still there: %v, error %v", res, again != nil, errOrNil(err)))
		}
	}
	// A person whose earlier contact is in the recycle bin: HubSpot cannot find it by address, so the answer stored before the copy is "absent".
	// What the form then does (a new contact, or the old one restored) is measured. If the old one comes back its createdate is old, and the
	// date rule keeps it.
	email = s.newEmail("mixbin")
	if err := s.createContact(ctx, email); err != nil {
		s.rep.fail(sec, "a person in the recycle bin: set-up", err.Error())
		return
	}
	old := s.waitContact(ctx, email, 60*time.Second)
	if old == nil {
		s.rep.fail(sec, "a person in the recycle bin: set-up", "the contact is not found")
		return
	}
	s.ids = append(s.ids, old.ID)
	st, b, _ := s.admin.do(ctx, "DELETE", "/crm/v3/objects/contacts/"+old.ID, nil)
	s.rep.info(sec, "a person in the recycle bin: archive by API", fmt.Sprintf("status %d %s", st, errText(b)))
	time.Sleep(3 * time.Second)
	at, err := s.copyRequest(ctx, s.provMixed, email, "mixbin", false)
	if err != nil {
		s.rep.fail(sec, "a person in the recycle bin: copy", err.Error())
		return
	}
	s.rep.info(sec, "a person in the recycle bin: asked before the copy", fmt.Sprintf("answer stored before the copy: %q (HubSpot cannot find an archived contact by address)", s.before[email]))
	ct := s.waitContact(ctx, email, 120*time.Second)
	if ct == nil {
		s.rep.info(sec, "a person in the recycle bin: the copy", "no contact appeared within 120 s")
		return
	}
	restored := ct.ID == old.ID
	s.rep.info(sec, "a person in the recycle bin: what the form did", fmt.Sprintf("the old contact came back: %v; createdate minus the copy time: %s", restored, ct.CreatedAt.Sub(at).Round(time.Second)))
	time.Sleep(5 * time.Second)
	res, err := s.cleanupAs(ctx, s.provMixed, email, at, crm.DecisionRejected)
	want := crm.ResultErased
	if restored {
		want = crm.ResultCleared // its createdate is old: the date rule keeps it
	}
	s.rep.check(sec, "a person in the recycle bin: the cleanup", err == nil && res == want, fmt.Sprintf("result %q (want %q for this case), error %v", res, want, errOrNil(err)))
}

func (s *suite) scenarioExisting(ctx context.Context) {
	const sec = "existing contact"
	for _, m := range []struct {
		mode  string
		prov  crm.Provider
		email string
	}{{"archive", s.provArchive, s.existA}, {"erase", s.provErase, s.existE}} {
		name := m.mode + ": a contact that existed before"
		time.Sleep(3 * time.Second)
		at, err := s.copyRequest(ctx, m.prov, m.email, "exist"+m.mode, false)
		if err != nil {
			s.rep.fail(sec, name, "copy: "+err.Error())
			continue
		}
		ct := s.waitContact(ctx, m.email, 60*time.Second)
		if ct == nil {
			s.rep.fail(sec, name, "the contact is not found")
			continue
		}
		if err := s.outcomeOf(ctx, m.prov, m.email, "exist"+m.mode); err != nil {
			s.rep.fail(sec, name, "outcome: "+err.Error())
			continue
		}
		before, _ := s.contactProps(ctx, ct.ID, hubspot.PropertyAccess)
		res, err := s.cleanupOf(ctx, m.prov, m.email, at)
		s.rep.check(sec, name+": result", err == nil && res == crm.ResultCleared, fmt.Sprintf("result %q, error %v; createdate is %s before the copy", res, errOrNil(err), at.Sub(ct.CreatedAt).Round(time.Second)))
		again, _ := s.found(ctx, m.email)
		props, _ := s.contactProps(ctx, ct.ID, hubspot.PropertyAccess, hubspot.PropertyUsername, hubspot.PropertyUseCase)
		s.rep.check(sec, name+": it stays and our properties are empty", again != nil && props[hubspot.PropertyAccess] == "" && props[hubspot.PropertyUsername] == "" && before[hubspot.PropertyAccess] != "",
			fmt.Sprintf("contact still there: %v; %s before: %q, after: %q", again != nil, hubspot.PropertyAccess, before[hubspot.PropertyAccess], props[hubspot.PropertyAccess]))
	}
}

// scenarioSubscriber returns whether the first subscriber was reported as subscribed by the controller's own check.
func (s *suite) scenarioSubscriber(ctx context.Context) bool {
	const sec = "newsletter subscriber"
	first := true
	for _, m := range []struct {
		mode string
		prov crm.Provider
		want string
	}{{"archive", s.provArchive, crm.ResultArchived}, {"erase", s.provErase, crm.ResultErased}} {
		name := m.mode + ": a subscriber"
		email, _, at, ok := s.created(ctx, sec, name, m.prov, "sub"+m.mode, true)
		if !ok {
			if first {
				return false
			}
			continue
		}
		got, err := s.waitSubscribed(ctx, email, true, 90*time.Second)
		sub, _, serr := s.gw.Subscribed(ctx, s.ctrlTok, email, s.typeID)
		s.rep.check(sec, name+": the controller's subscription check sees the subscription", err == nil && got,
			fmt.Sprintf("Subscribed() = %v, error %v; status %q, legal basis %q (read from the answer, not used for the decision), error of the last read: %v. If this fails, the check would let a subscriber's contact be removed in real life", got, errOrNil(err), sub.Status, sub.LegalBasis, errOrNil(serr)))
		if !got {
			if first {
				return false
			}
			continue
		}
		first = false
		res, err := s.cleanupOf(ctx, m.prov, email, at)
		again, _ := s.found(ctx, email)
		s.rep.check(sec, name+": kept for the newsletter (own fields emptied)", err == nil && res == crm.ResultKeptSubscriber && again != nil, fmt.Sprintf("result %q, contact still there: %v, error %v", res, again != nil, errOrNil(err)))
		un := s.unsubscribe(ctx, email)
		s.rep.info(sec, name+": unsubscribe by API", un)
		still, uerr := s.waitSubscribed(ctx, email, false, 90*time.Second)
		if still || uerr != nil {
			s.rep.info(sec, name+": after the unsubscribe", fmt.Sprintf("no clear 'not subscribed' answer (subscribed %v, error %v): the second cleanup is skipped", still, errOrNil(uerr)))
			continue
		}
		res, err = s.cleanupOf(ctx, m.prov, email, at)
		s.rep.check(sec, name+": once unsubscribed, the cleanup removes it", err == nil && res == m.want, fmt.Sprintf("result %q (want %q), error %v", res, m.want, errOrNil(err)))
	}
	return !first
}

// scenarioNoAnswer shows what the subscription API answers for a contact whose person left the newsletter unticked (and for an address HubSpot
// knows nothing about), and whether the controller's check calls it clear. The rule is not loosened by this: it only measures.
func (s *suite) scenarioNoAnswer(ctx context.Context) {
	const sec = "no newsletter answer"
	email, _, _, ok := s.created(ctx, sec, "newsletter unticked", s.provArchive, "noans", false)
	if ok {
		time.Sleep(8 * time.Second)
		s.rep.info(sec, "a contact with the newsletter unticked", s.rawStatuses(ctx, email))
		sub, _, err := s.gw.Subscribed(ctx, s.ctrlTok, email, s.typeID)
		s.rep.info(sec, "the controller's check for it", fmt.Sprintf("subscribed %v, status %q, error %v (an unclear answer here means the cleanup would not remove such a contact)", sub.Subscribed, sub.Status, errOrNil(err)))
	}
	stranger := s.newEmail("stranger")
	s.rep.info(sec, "an address HubSpot knows nothing about", s.rawStatuses(ctx, stranger))
}

// rawStatuses describes the dated status answer: the HTTP code, how many entries, and the status of each entry of the newsletter type.
func (s *suite) rawStatuses(ctx context.Context, email string) string {
	st, b, err := s.ctrl.do(ctx, "GET", hubspot.StatusesPath+url.PathEscape(email)+"?channel=EMAIL", nil)
	if err != nil {
		return "transport error"
	}
	if st != 200 {
		return fmt.Sprintf("HTTP %d %s", st, errText(b))
	}
	var d struct {
		Status    string           `json:"status"`
		NumErrors int              `json:"numErrors"`
		Results   []map[string]any `json:"results"`
	}
	_ = json.Unmarshal(b, &d)
	var mine []string
	for _, r := range d.Results {
		if str(r, "subscriptionId") == strconv.FormatInt(s.typeID, 10) {
			mine = append(mine, str(r, "status")+"/"+str(r, "legalBasis"))
		}
	}
	return fmt.Sprintf("HTTP 200, status %s, numErrors %d, %d entries in all, entries of the newsletter type: %v%s", d.Status, d.NumErrors, len(d.Results), mine, describeStatusErrors(b))
}

// unsubscribe tries the dated endpoint and then the v3 one; it reports what each answered.
func (s *suite) unsubscribe(ctx context.Context, email string) string {
	st, b, _ := s.admin.do(ctx, "POST", "/communication-preferences/2026-09/statuses/"+url.PathEscape(email), map[string]any{
		"channel": "EMAIL", "subscriptionId": s.typeID, "statusState": "UNSUBSCRIBED", "legalBasis": "LEGITIMATE_INTEREST_OTHER", "legalBasisExplanation": "live test"})
	if st >= 200 && st < 300 {
		return fmt.Sprintf("2026-09 status update answered %d", st)
	}
	out := fmt.Sprintf("2026-09 status update answered %d %s; ", st, errText(b))
	st, b, _ = s.admin.do(ctx, "POST", "/communication-preferences/v3/unsubscribe", map[string]any{
		"emailAddress": email, "subscriptionId": s.typeID, "legalBasis": "LEGITIMATE_INTEREST_OTHER", "legalBasisExplanation": "live test"})
	return out + fmt.Sprintf("v3 unsubscribe answered %d %s", st, errText(b))
}

func (s *suite) scenarioComeBack(ctx context.Context) {
	const sec = "an erased person requests again"
	if s.erasedEmail == "" {
		s.rep.info(sec, "skipped", "no erased person from the erase scenario")
		return
	}
	// What the controller asks when the same address applies again after a rejected request was deleted by hand and its contact erased:
	// HubSpot must say there is no contact, so that the new request is "absent" and a later rejection erases again.
	present, perr := s.provErase.ContactBeforeCopy(ctx, crm.Request{Email: s.erasedEmail})
	s.rep.check(sec, "the erased address is asked absent for the new request", perr == nil && !present, fmt.Sprintf("contact found by address: %v, error %v", present, errOrNil(perr)))
	at, err := s.copyRequest(ctx, s.provErase, s.erasedEmail, "back", false)
	s.rep.check(sec, "the form takes the same address again", err == nil, fmt.Sprintf("error %v", errOrNil(err)))
	if err != nil {
		return
	}
	ct := s.waitContact(ctx, s.erasedEmail, 120*time.Second)
	if ct == nil {
		s.rep.info(sec, "the contact", "no contact appeared within 120 s (HubSpot may keep the erased address blocked or take time)")
		return
	}
	s.rep.check(sec, "it is a new contact without history", ct.ID != s.erasedID, fmt.Sprintf("same object id as before: %v; createdate minus copy time %s", ct.ID == s.erasedID, ct.CreatedAt.Sub(at).Round(time.Millisecond)))
	res, err := s.cleanupOf(ctx, s.provErase, s.erasedEmail, at)
	s.rep.info(sec, "its cleanup", fmt.Sprintf("result %q, error %v", res, errOrNil(err)))
}

func errOrNil(err error) any {
	if err == nil {
		return "none"
	}
	return err.Error()
}

// ---- the legal-basis matrix --------------------------------------------------------------------------------------------

type variant struct {
	name  string
	ticks []bool
	body  func(typeID int64, tick bool) map[string]any
}

func (s *suite) scenarioLegalMatrix(ctx context.Context) {
	const sec = "legal basis"
	text := "Test notice."
	vars := []variant{
		{"a: no legalConsentOptions", []bool{false}, func(int64, bool) map[string]any { return nil }},
		{"b1: consent{consentToProcess false, newsletter answer}", []bool{false, true}, func(id int64, t bool) map[string]any {
			return map[string]any{"consent": map[string]any{"consentToProcess": false, "text": text, "communications": []map[string]any{{"value": t, "subscriptionTypeId": id, "text": "Newsletter."}}}}
		}},
		{"b2: consent{consentToProcess true, newsletter answer}", []bool{false, true}, func(id int64, t bool) map[string]any {
			return map[string]any{"consent": map[string]any{"consentToProcess": true, "text": text, "communications": []map[string]any{{"value": t, "subscriptionTypeId": id, "text": "Newsletter."}}}}
		}},
		{"c1: legitimateInterest alone", []bool{false}, func(id int64, _ bool) map[string]any {
			return map[string]any{"legitimateInterest": map[string]any{"value": true, "subscriptionTypeId": id, "legalBasis": "LEAD", "text": text}}
		}},
		{"c2: legitimateInterest + newsletter consent", []bool{false, true}, func(id int64, t bool) map[string]any {
			return map[string]any{
				"legitimateInterest": map[string]any{"value": true, "subscriptionTypeId": id, "legalBasis": "LEAD", "text": text},
				"consent":            map[string]any{"consentToProcess": false, "text": text, "communications": []map[string]any{{"value": t, "subscriptionTypeId": id, "text": "Newsletter."}}},
			}
		}},
	}
	for _, f := range []struct{ kind, guid string }{{"form none", s.formNone}, {"form explicit", s.formExplicit}, {"form legitimate_interest", s.formLeg}} {
		for _, v := range vars {
			for _, tick := range v.ticks {
				s.matrixCell(ctx, sec, f.kind, f.guid, v, tick)
			}
		}
	}
}

func (s *suite) matrixCell(ctx context.Context, sec, formKind, guid string, v variant, tick bool) {
	email := s.newEmail("lg")
	name := fmt.Sprintf("%s | %s | newsletter ticked=%v", formKind, v.name, tick)
	body := map[string]any{
		"submittedAt": strconv.FormatInt(time.Now().UnixMilli(), 10),
		"fields": []map[string]string{
			{"objectTypeId": "0-1", "name": "email", "value": email}, {"objectTypeId": "0-1", "name": "firstname", "value": "Live"},
			{"objectTypeId": "0-1", "name": "lastname", "value": "Matrix"},
		},
	}
	if lc := v.body(s.typeID, tick); lc != nil {
		body["legalConsentOptions"] = lc
	}
	st, rb := s.rawSubmit(ctx, guid, body)
	if st != 200 {
		s.rep.info(sec, name, fmt.Sprintf("form refused the submission: status %d %s", st, errText(rb)))
		return
	}
	ct := s.waitContact(ctx, email, 60*time.Second)
	if ct == nil {
		s.rep.info(sec, name, "accepted (200) but no contact appeared within 60 s")
		return
	}
	time.Sleep(8 * time.Second) // the subscription status is written a little after the contact
	v3, v26 := s.statusCells(ctx, email)
	subs, _ := s.subscribed(ctx, email)
	props, _ := s.contactProps(ctx, ct.ID, "hs_legal_basis")
	line := fmt.Sprintf("accepted (200) | v3 status: %s | 2026-09 status: %s | hs_legal_basis: %q | Subscribed() counts it: %v", v3, v26, props["hs_legal_basis"], subs)
	if subs && !tick {
		s.rep.fail(sec, name, line+" | VIOLATES THE RULE: a subscription without a tick, this way is out")
		return
	}
	s.rep.info(sec, name, line)
}

func (s *suite) rawSubmit(ctx context.Context, guid string, body map[string]any) (int, []byte) {
	b, _ := json.Marshal(body)
	u := fmt.Sprintf("%s/submissions/v3/integration/submit/%d/%s", strings.TrimSuffix(s.forms, "/"), s.acc.PortalID, guid)
	req, err := http.NewRequestWithContext(ctx, "POST", u, strings.NewReader(string(b))) // #nosec G704 -- s.forms is checked by allowedBase (https on a HubSpot host, or a local test server)
	if err != nil {
		return 0, nil
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := (&http.Client{Timeout: 30 * time.Second}).Do(req) // #nosec G704 -- same address as the line above
	if err != nil {
		return 0, nil
	}
	defer res.Body.Close()
	out, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	return res.StatusCode, out
}

// statusCells reads the newsletter's subscription status of the address from both subscription APIs.
func (s *suite) statusCells(ctx context.Context, email string) (v3, v26 string) {
	v3, v26 = "none", "none"
	st, b, _ := s.ctrl.do(ctx, "GET", "/communication-preferences/v3/status/email/"+url.PathEscape(email), nil)
	if st != 200 {
		v3 = fmt.Sprintf("HTTP %d", st)
	} else {
		var d struct {
			S []map[string]any `json:"subscriptionStatuses"`
		}
		_ = json.Unmarshal(b, &d)
		for _, x := range d.S {
			if idString(x, "id") == strconv.FormatInt(s.typeID, 10) {
				v3 = str(x, "status") + " basis=" + str(x, "legalBasis")
			}
		}
	}
	st, b, _ = s.ctrl.do(ctx, "GET", "/communication-preferences/2026-09/statuses/"+url.PathEscape(email)+"?channel=EMAIL", nil)
	if st != 200 {
		return v3, fmt.Sprintf("HTTP %d", st)
	}
	var d struct {
		R []map[string]any `json:"results"`
	}
	_ = json.Unmarshal(b, &d)
	for _, x := range d.R {
		if idString(x, "subscriptionId") == strconv.FormatInt(s.typeID, 10) {
			v26 = str(x, "status") + " basis=" + str(x, "legalBasis")
		}
	}
	return v3, v26
}

// ---- the rights the token really needs -----------------------------------------------------------------------------------

func (s *suite) scenarioRights(ctx context.Context) {
	const sec = "rights of the controller's token"
	mk := func(label string) (string, string) {
		e := s.newEmail(label)
		if err := s.createContact(ctx, e); err != nil {
			return e, ""
		}
		ct, _ := s.found(ctx, e)
		if ct == nil {
			return e, ""
		}
		return e, ct.ID
	}
	e1, id1 := mk("rt1")
	_, id2 := mk("rt2")
	if id1 == "" || id2 == "" {
		s.rep.info(sec, "probe", "the throw-away contacts could not be made")
		return
	}
	s.ids = append(s.ids, id1) // archived by the probe below: erased at the end
	probe := func(name, method, path string, body any) {
		st, b, err := s.ctrl.do(ctx, method, path, body)
		if err != nil {
			s.rep.info(sec, name, "transport error")
			return
		}
		txt := fmt.Sprintf("status %d", st)
		if st == 403 {
			txt += " " + errText(b)
			if m := missingScopes(b); len(m) > 0 {
				txt += " missing: " + strings.Join(m, ", ")
			}
		}
		s.rep.info(sec, name, txt)
	}
	probe("find a contact by address", "GET", "/crm/v3/objects/contacts/"+url.PathEscape(e1)+"?idProperty=email&properties=createdate", nil)
	probe("update a contact's properties", "PATCH", "/crm/v3/objects/contacts/"+id1, map[string]any{"properties": map[string]string{hubspot.PropertyUseCase: ""}})
	probe("for comparison only: the legacy v3 subscription status (the controller does not use it)", "GET", "/communication-preferences/v3/status/email/"+url.PathEscape(e1), nil)
	probe("read the subscription status (2026-09, as the controller does)", "GET", "/communication-preferences/2026-09/statuses/"+url.PathEscape(e1)+"?channel=EMAIL", nil)
	probe("archive a contact", "DELETE", "/crm/v3/objects/contacts/"+id1, nil)
	probe("erase a contact by object id", "POST", hubspot.ErasePath, map[string]string{"objectId": id2})
	s.rep.info(sec, "the form submission", "needs no token (the Forms API submit endpoint takes none)")
}

// ownAddress reports whether the address is one this program makes: its prefix, under a reserved example or test domain.
func ownAddress(email string) bool {
	e := strings.ToLower(strings.TrimSpace(email))
	at := strings.LastIndex(e, "@")
	return at > 0 && strings.HasPrefix(e, "krateo-live-") && allowedDomain(e[at+1:])
}

// sweepLeftovers removes what an earlier run of this program left (a run that was killed): contacts whose address is one of ours, under a reserved
// domain, and forms whose name starts with the program's. Contacts that sit in the recycle bin cannot be found by address and are left.
func (s *suite) sweepLeftovers(ctx context.Context) {
	const sec = "leftovers"
	const prefix = "krateo-live-"
	var t tally
	st, b, err := s.admin.do(ctx, "POST", "/crm/v3/objects/contacts/search", map[string]any{
		"filterGroups": []map[string]any{{"filters": []map[string]any{{"propertyName": "email", "operator": "CONTAINS_TOKEN", "value": prefix + "*"}}}},
		"properties":   []string{"email"}, "limit": 100,
	})
	if err == nil && st == 200 {
		var d struct {
			Results []struct {
				ID         string            `json:"id"`
				Properties map[string]string `json:"properties"`
			} `json:"results"`
		}
		_ = json.Unmarshal(b, &d)
		gw := hubspot.New(hubspot.Config{APIBaseURL: s.apiBase})
		for _, r := range d.Results {
			if !ownAddress(r.Properties["email"]) {
				continue // not one of ours: never touched
			}
			s.eraseByID(ctx, gw, s.admin.token, r.ID, &t)
		}
	}
	forms := 0
	if st, b, err := s.admin.do(ctx, "GET", "/marketing/v3/forms?limit=100", nil); err == nil && st == 200 {
		var d struct {
			Results []struct{ ID, Name string } `json:"results"`
		}
		_ = json.Unmarshal(b, &d)
		for _, f := range d.Results {
			if strings.HasPrefix(f.Name, prefix) {
				if st, _, _ := s.admin.do(ctx, "DELETE", "/marketing/v3/forms/"+f.ID, nil); st == 204 || st == 200 {
					forms++
				}
			}
		}
	}
	s.rep.info(sec, "an earlier run's leftovers", fmt.Sprintf("contacts: %s; %d forms archived (search status %d)", t, forms, st))
}

// ---- clean-up and output -------------------------------------------------------------------------------------------------

// eraseByID erases a contact by id with the controller's client and counts it by the same rule as the controller: erased after a 204, or
// after a 404 when a new look by id finds it neither live nor archived. Still archived is counted on its own, never as erased.
func (s *suite) eraseByID(ctx context.Context, gw *hubspot.Client, token, id string, c *tally) {
	w, err := gw.EraseContact(ctx, token, id)
	switch {
	case err != nil:
		c.left++
	case w.Status != 404:
		c.erased++
	default:
		ct, _, ferr := gw.FindContact(ctx, token, hubspot.ContactRef{ID: id})
		switch {
		case ferr != nil:
			c.left++
		case ct == nil:
			c.erased++
		case ct.Archived:
			c.bin++
		default:
			c.left++
		}
	}
}

// A tally counts what the tidy-up did to contacts.
type tally struct{ erased, bin, left int }

func (t tally) String() string {
	return fmt.Sprintf("%d erased, %d still in the recycle bin (not erased: HubSpot did not take them), %d could not be removed", t.erased, t.bin, t.left)
}

func (s *suite) cleanup(ctx context.Context) {
	const sec = "clean-up"
	var t tally
	// The set-up key does the clean-up, with the controller's own client code (erase by object id).
	adm := s.admin.token
	gw := hubspot.New(hubspot.Config{APIBaseURL: s.apiBase})
	for _, id := range s.ids {
		s.eraseByID(ctx, gw, adm, id, &t)
	}
	for _, e := range s.emails {
		ct, _, err := gw.FindContact(ctx, adm, hubspot.ContactRef{Email: e})
		if err != nil {
			t.left++
			continue
		}
		if ct == nil {
			continue
		}
		s.eraseByID(ctx, gw, adm, ct.ID, &t)
	}
	if t.bin > 0 || t.left > 0 {
		s.rep.fail(sec, "contacts", t.String())
	} else {
		s.rep.info(sec, "contacts", t.String())
	}
	for _, id := range s.formIDs {
		st, _, _ := s.admin.do(ctx, "DELETE", "/marketing/v3/forms/"+id, nil)
		s.rep.info(sec, "form", fmt.Sprintf("archived, status %d (HubSpot deletes an archived form after 3 months)", st))
	}
	for _, p := range s.props {
		st, _, _ := s.admin.do(ctx, "DELETE", "/crm/v3/properties/contacts/"+p, nil)
		s.rep.info(sec, "property "+p, fmt.Sprintf("deleted, status %d", st))
	}
}

func (s *suite) reportOut() {
	var sb strings.Builder
	sb.WriteString("## hubspot-live: what HubSpot answered\n\n")
	sb.WriteString("Account: developer test account, confirmed. Every line is MEASURED against it unless it says otherwise.\n\n")
	sb.WriteString("| section | check | result | detail |\n|---|---|---|---|\n")
	for _, r := range s.rep.rows {
		fmt.Fprintf(&sb, "| %s | %s | %s | %s |\n", r.section, strings.ReplaceAll(r.name, "|", "/"), r.status, strings.ReplaceAll(r.text, "|", "/"))
	}
	sb.WriteString("\n### Endpoints the set-up and read-backs used (administrator token)\n\n")
	for _, u := range s.admin.rights() {
		fmt.Fprintf(&sb, "- %s: %s", u.Endpoint, statusText(u.Statuses))
		if len(u.Missing) > 0 {
			fmt.Fprintf(&sb, " (missing scopes named: %s)", strings.Join(u.Missing, ", "))
		}
		sb.WriteString("\n")
	}
	if s.ctrl != s.admin {
		sb.WriteString("\n### Endpoints the controller token used\n\n")
		for _, u := range s.ctrl.rights() {
			fmt.Fprintf(&sb, "- %s: %s", u.Endpoint, statusText(u.Statuses))
			if len(u.Missing) > 0 {
				fmt.Fprintf(&sb, " (missing scopes named: %s)", strings.Join(u.Missing, ", "))
			}
			sb.WriteString("\n")
		}
	}
	fmt.Print(sb.String())
	if f := os.Getenv("GITHUB_STEP_SUMMARY"); f != "" {
		// The runner sets GITHUB_STEP_SUMMARY to a file it has already created: the mode counts only if the file is new.
		if w, err := os.OpenFile(f, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o600); err == nil { // #nosec G304 G703 -- the path is the runner's own summary file, set by the CI environment, not by input of the tests
			_, _ = w.WriteString(sb.String())
			_ = w.Close()
		}
	}
}
