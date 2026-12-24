package hubspot

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm"
)

const (
	noticeText     = "EXAMPLE notice text that was read"
	newsletterText = "EXAMPLE newsletter text"
	typeID         = int64(77)
)

// anywhere reports whether the key holds the value anywhere in the decoded JSON.
func anywhere(v any, key string, want any) bool {
	switch t := v.(type) {
	case map[string]any:
		for k, x := range t {
			if k == key && x == want {
				return true
			}
			if anywhere(x, key, want) {
				return true
			}
		}
	case []any:
		for _, x := range t {
			if anywhere(x, key, want) {
				return true
			}
		}
	}
	return false
}

// HARD RULE: for a first tick that was a notice, no body of any kind contains consentToProcess true, the notice text is never in the body
// (as a consent text or any other), and there is NO legal part at all, also with the newsletter ticked (HubSpot refuses a consent part
// whose consentToProcess is false, and a legitimateInterest part subscribes people without a tick): the tick is a step of its own. Held for
// every combination of subscription type, newsletter tick, processing tick and text (recorded or configured).
func TestNoticeBodiesNeverClaimConsent(t *testing.T) {
	for _, typ := range []int64{0, typeID} {
		for _, tick := range []bool{false, true} {
			for _, processing := range []bool{false, true} {
				for _, recorded := range []bool{false, true} {
					cfg := Config{NewsletterSubscriptionTypeID: typ, NewsletterConsentText: newsletterText}
					sub := Submission{Email: "a@example.invalid", ProcessingKind: ProcessingNotice, ConsentProcessing: processing, ConsentNewsletter: tick,
						NewsletterConsentText: newsletterText}
					if recorded {
						sub.ProcessingConsentText = noticeText
					} else {
						cfg.ProcessingConsentText = noticeText
					}
					body, err := New(cfg).SubmissionBody(sub, time.Now())
					if err != nil {
						t.Fatalf("type %d tick %v processing %v recorded %v: a notice copy needs no text and no type: %v", typ, tick, processing, recorded, err)
					}
					var m map[string]any
					if err := json.Unmarshal(body, &m); err != nil {
						t.Fatal(err)
					}
					if anywhere(m, "consentToProcess", true) || strings.Contains(string(body), `"consentToProcess":true`) {
						t.Fatalf("type %d tick %v processing %v: the body claims consent to process: %s", typ, tick, processing, body)
					}
					if _, has := m["legalConsentOptions"]; has || strings.Contains(string(body), noticeText) || strings.Contains(string(body), newsletterText) ||
						strings.Contains(string(body), "legitimateInterest") || strings.Contains(string(body), "consentToProcess") {
						t.Fatalf("type %d tick %v processing %v: a notice body has a legal part or a text: %s", typ, tick, processing, body)
					}
				}
			}
		}
	}
}

// The control of the rule: a first tick that was a consent still says consentToProcess true, with the newsletter answer in the form.
func TestConsentBodyStillClaimsConsent(t *testing.T) {
	c := New(Config{ProcessingConsentText: "EXAMPLE consent text", NewsletterSubscriptionTypeID: typeID, NewsletterConsentText: newsletterText})
	body, err := c.SubmissionBody(Submission{Email: "a@example.invalid", ConsentProcessing: true, ConsentNewsletter: true, ProcessingKind: "consent"}, time.Now())
	if err != nil || !strings.Contains(string(body), `"consentToProcess":true`) || strings.Contains(string(body), "legitimateInterest") ||
		!strings.Contains(string(body), `"communications":[{"value":true`) {
		t.Fatalf("%v %s", err, body)
	}
}

// The copy of a notice is ONE call (the form), whatever HubSpot does with the contact afterwards, so a contact that is not there yet cannot
// make the form go twice; the legal basis is written with the outcome update, and only to a contact this request's copy created.
func TestNoticeWritesTheBasisWithTheOutcome(t *testing.T) {
	r := crm.Request{Email: "a@example.invalid", Username: "u", ProcessingKind: ProcessingNotice}
	newP := func(f *fake) *Provider { return NewProviderOn(f, Config{}, tokenFile(t, "TOKEN")) }
	f := &fake{updateErr: errors.New("not found"), findErr: errors.New("not found")}
	p := newP(f)
	for i := 0; i < 10; i++ {
		if _, err := p.CopyRequest(context.Background(), r); err != nil {
			t.Fatal(err)
		}
	}
	if got := strings.Join(f.calls, ","); got != strings.Repeat("submit,", 9)+"submit" {
		t.Fatalf("a copy made calls other than the form: %s", got)
	}
	for answer, want := range map[string]bool{crm.ContactAbsent: true, crm.ContactPresent: false, "": false} {
		f := &fake{}
		if _, err := newP(f).RecordOutcome(context.Background(), r, crm.Outcome{Access: crm.AccessApproved, ContactBeforeCopy: answer}); err != nil {
			t.Fatal(err)
		}
		if _, has := f.updated[PropertyLegalBasis]; has != want || (want && f.updated[PropertyLegalBasis] != legalBasisLeadValue) {
			t.Fatalf("answer %q: legal basis written = %v, want %v (%v)", answer, has, want, f.updated)
		}
	}
	// A request whose first tick was a consent never gets it (control).
	f = &fake{}
	rc := r
	rc.ProcessingKind = "consent"
	if _, err := newP(f).RecordOutcome(context.Background(), rc, crm.Outcome{Access: crm.AccessApproved, ContactBeforeCopy: crm.ContactAbsent}); err != nil {
		t.Fatal(err)
	}
	if _, has := f.updated[PropertyLegalBasis]; has {
		t.Fatalf("a consent got a legal basis: %v", f.updated)
	}
}

// CanCopy forms the legal part without any call, and says why a copy cannot be made: a consent needs its text, a notice needs none.
func TestCanCopyAnswersWithoutACall(t *testing.T) {
	f := &fake{}
	p := NewProviderOn(f, Config{NewsletterSubscriptionTypeID: typeID}, tokenFile(t, "TOKEN"))
	var ce *crm.CopyError
	if err := p.CanCopy(crm.Request{Email: "a@example.invalid", ProcessingKind: "consent", ConsentProcessing: true}); !errors.As(err, &ce) || !strings.Contains(ce.Reason, "no processing consent text") {
		t.Fatalf("the case of a request that records no text must be held: %v", err)
	}
	if err := p.CanCopy(crm.Request{Email: "a@example.invalid", ProcessingKind: ProcessingNotice}); err != nil {
		t.Fatalf("a notice copy needs no text: %v", err)
	}
	if len(f.calls) != 0 {
		t.Fatalf("CanCopy called HubSpot: %v", f.calls)
	}
}

// The newsletter step, branch by branch.
func TestNewsletterStepByStatus(t *testing.T) {
	r := crm.Request{Email: "a@example.invalid", ProcessingKind: ProcessingNotice, ConsentNewsletter: true, NewsletterConsentText: newsletterText}
	for _, c := range []struct {
		name   string
		f      *fake
		want   string
		calls  string
		wantEr bool
	}{
		{"subscribed: nothing to send", &fake{subStatus: "SUBSCRIBED"}, crm.NewsletterAlready, "subscribed", false},
		{"subscribed, the status without a name", &fake{subscribed: true}, crm.NewsletterAlready, "subscribed", false},
		{"no entry: sent", &fake{subStatus: "NO_ENTRY"}, crm.NewsletterSet, "subscribed,set", false},
		{"not specified: sent", &fake{subStatus: "NOT_SPECIFIED"}, crm.NewsletterSet, "subscribed,set", false},
		{"unsubscribed: never sent", &fake{subStatus: "UNSUBSCRIBED"}, crm.NewsletterLeftAlone, "subscribed", false},
		{"a status this code does not know: nothing sent", &fake{subStatus: "SOMETHING_NEW"}, "", "subscribed", true},
		{"the read is not clear: nothing sent", &fake{subErr: &crm.UnclearError{Reason: "x"}}, "", "subscribed", true},
		{"the read fails: nothing sent", &fake{subErr: errors.New("boom")}, "", "subscribed", true},
		{"the write fails: an error", &fake{subStatus: "NO_ENTRY", setStatus: 500}, "", "subscribed,set", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := NewProviderOn(c.f, Config{NewsletterSubscriptionTypeID: typeID}, tokenFile(t, "tok"))
			got, w, err := p.SetNewsletter(context.Background(), r)
			if (err != nil) != c.wantEr || got != c.want || strings.Join(c.f.calls, ",") != c.calls {
				t.Fatalf("result %q error %v calls %v", got, err, c.f.calls)
			}
			if c.want == crm.NewsletterSet && (!w.Sent() || w.Status != 200 || len(c.f.set) != 1 || c.f.set[0] != "a@example.invalid|77|"+newsletterText) {
				t.Fatalf("write %+v, set %v: the explanation is the recorded newsletter text", w, c.f.set)
			}
			if c.want != crm.NewsletterSet && c.want != "" && w.Sent() {
				t.Fatalf("a write is reported where none was sent: %+v", w)
			}
		})
	}
}

// A 403 names the missing right and never the server's words: the read needs communication_preferences.read, the write .write.
func TestNewsletterStepNamesTheMissingRight(t *testing.T) {
	r := crm.Request{Email: "a@example.invalid", ProcessingKind: ProcessingNotice, ConsentNewsletter: true, NewsletterConsentText: newsletterText}
	for _, c := range []struct {
		f     *fake
		right string
	}{
		{&fake{subReadStatus: http.StatusForbidden}, "communication_preferences.read"},
		{&fake{subStatus: "NO_ENTRY", setStatus: http.StatusForbidden}, "communication_preferences.write"},
	} {
		p := NewProviderOn(c.f, Config{NewsletterSubscriptionTypeID: typeID}, tokenFile(t, "tok"))
		_, _, err := p.SetNewsletter(context.Background(), r)
		var mr *crm.MissingRightError
		if !errors.As(err, &mr) || mr.Right != c.right || strings.Contains(err.Error(), "403") || strings.Contains(err.Error(), "unexpected") || !strings.Contains(err.Error(), c.right) {
			t.Fatalf("%v", err)
		}
	}
}

// Which requests have the step, and when it cannot be formed, without any call.
func TestNewsletterStepNeededAndCanSet(t *testing.T) {
	f := &fake{}
	p := NewProviderOn(f, Config{NewsletterSubscriptionTypeID: typeID}, tokenFile(t, "tok"))
	base := crm.Request{Email: "a@example.invalid", ProcessingKind: ProcessingNotice, ConsentNewsletter: true, NewsletterConsentText: newsletterText}
	if !p.NewsletterStepNeeded(base) {
		t.Fatal("a notice with the tick has the step")
	}
	for name, r := range map[string]crm.Request{
		"no tick":                func() crm.Request { x := base; x.ConsentNewsletter = false; return x }(),
		"a consent":              func() crm.Request { x := base; x.ProcessingKind = "consent"; return x }(),
		"no kind (filed before)": func() crm.Request { x := base; x.ProcessingKind = ""; return x }(),
	} {
		if p.NewsletterStepNeeded(r) {
			t.Fatalf("%s: the step must not be needed", name)
		}
		if _, _, err := p.SetNewsletter(context.Background(), r); err == nil {
			t.Fatalf("%s: SetNewsletter ran for a request without the step", name)
		}
	}
	if NewProviderOn(f, Config{}, "").NewsletterStepNeeded(base) {
		t.Fatal("no subscription type: no step")
	}
	var ce *crm.CopyError
	noText := base
	noText.NewsletterConsentText = ""
	if err := p.CanSetNewsletter(noText); !errors.As(err, &ce) || !strings.Contains(ce.Reason, "newsletter text") {
		t.Fatalf("%v", err)
	}
	if err := p.CanSetNewsletter(base); err != nil {
		t.Fatal(err)
	}
	if len(f.calls) != 0 {
		t.Fatalf("a call was made: %v", f.calls)
	}
}

// The write itself: the 2026-09 status endpoint by address, with the field names of its reference.
func TestSetSubscriptionBody(t *testing.T) {
	var got struct {
		Method, Path, Auth string
		Body               map[string]any
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.Method, got.Path, got.Auth = r.Method, r.URL.EscapedPath(), r.Header.Get("Authorization")
		_ = json.NewDecoder(r.Body).Decode(&got.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	c := New(Config{APIBaseURL: srv.URL})
	w, err := c.SetSubscription(context.Background(), "TOKEN", "a+b@example.invalid", typeID, newsletterText)
	if err != nil || w.Status != 200 || got.Method != "POST" || got.Path != "/communication-preferences/2026-09/statuses/a+b@example.invalid" || got.Auth != "Bearer TOKEN" {
		t.Fatalf("%v %+v %+v", err, w, got)
	}
	want := map[string]any{"channel": "EMAIL", "subscriptionId": float64(typeID), "statusState": "SUBSCRIBED", "legalBasis": "CONSENT_WITH_NOTICE", "legalBasisExplanation": newsletterText}
	if len(got.Body) != len(want) {
		t.Fatalf("%v", got.Body)
	}
	for k, v := range want {
		if got.Body[k] != v {
			t.Fatalf("%s = %v, want %v", k, got.Body[k], v)
		}
	}
}
