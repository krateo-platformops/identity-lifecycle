package consent

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
)

// The texts below are EXAMPLES for tests, not consent wording.
func testCatalog() *Catalog {
	return &Catalog{
		DefaultLanguage: "en",
		Processing: Purpose{Kind: KindNotice, Current: "2026-12", Versions: []Version{
			{Name: "2026-06", Texts: []Text{{Language: "en", Text: "EXAMPLE old processing text"}}},
			{Name: "2026-12", Texts: []Text{{Language: "en", Text: "EXAMPLE processing text"}, {Language: "it", Text: "ESEMPIO testo trattamento"}}},
		}},
		Newsletter: Purpose{Current: "2026-12", Versions: []Version{
			{Name: "2026-12", Texts: []Text{{Language: "en", Text: "EXAMPLE newsletter text"}}},
		}},
	}
}

func TestHashIsSHA256OfTheBytes(t *testing.T) {
	// echo -n abc | sha256sum
	if got := Hash("abc"); got != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Fatal(got)
	}
	if Hash("a ") == Hash("a") {
		t.Fatal("the text is hashed as it is, no normalisation")
	}
}

func TestOfferedIsOnlyTheCurrentVersion(t *testing.T) {
	c := testCatalog()
	for id, ok := range map[string]bool{
		"2026-12/en": true, "2026-12/it": true,
		"2026-06/en": false, // kept, but no longer offered
		"2026-12/de": false, "2026-12": false, "/en": false, "2027-01/en": false, "": false, "2026-12/": false,
	} {
		_, err := c.Offer(Processing, id)
		if (err == nil) != ok {
			t.Errorf("%q: offered=%v, err %v", id, ok, err)
		}
		if err != nil && !errors.Is(err, ErrNotFound) {
			t.Errorf("%q: %v", id, err)
		}
	}
	if _, err := c.Lookup(Processing, "2026-06/en"); err != nil {
		t.Fatalf("an old version is still looked up: %v", err)
	}
}

func TestNewsletterNotOfferedWithoutCurrent(t *testing.T) {
	c := testCatalog()
	c.Newsletter.Current = ""
	if c.Offered(Newsletter) || c.View().Newsletter != nil {
		t.Fatal("no current: not offered, and not in the view")
	}
	if _, err := c.Offer(Newsletter, "2026-12/en"); err == nil {
		t.Fatal("an unoffered newsletter text was offered")
	}
}

func TestRecordTakesTheFingerprintAndTime(t *testing.T) {
	c := testCatalog()
	now := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	r, err := c.Record(Processing, "2026-12/it", now)
	if err != nil || r.Version != "2026-12/it" || r.SHA256 != Hash("ESEMPIO testo trattamento") || !r.At.Time.Equal(now) {
		t.Fatalf("%+v %v", r, err)
	}
	if _, err := c.Record(Processing, "2026-06/en", now); err == nil {
		t.Fatal("a record was made for a version no longer offered")
	}
}

func TestVerifyRefusesAChangedOrMissingText(t *testing.T) {
	c := testCatalog()
	rec, _ := c.Record(Processing, "2026-12/en", time.Now())
	if text, err := c.Verify(Processing, *rec); err != nil || text != "EXAMPLE processing text" {
		t.Fatalf("%q %v", text, err)
	}
	c.Processing.Versions[1].Texts[0].Text = "EXAMPLE processing text, edited"
	if _, err := c.Verify(Processing, *rec); err == nil || !strings.Contains(err.Error(), "fingerprint") {
		t.Fatalf("an edited text was accepted: %v", err)
	}
	gone := accessrequestv1alpha1.ConsentRecord{Version: "2019-01/en", SHA256: rec.SHA256}
	if _, err := c.Verify(Processing, gone); err == nil || !strings.Contains(err.Error(), "not in the catalog") {
		t.Fatalf("a missing version was accepted: %v", err)
	}
	if strings.Contains(err2(c.Verify(Processing, gone)), "EXAMPLE") {
		t.Fatal("the error carries a text")
	}
}

func TestRecordKeepsTheTextItHashed(t *testing.T) {
	c := testCatalog()
	r, err := c.Record(Processing, "2026-12/it", time.Now())
	if err != nil || r.Text != "ESEMPIO testo trattamento" || Hash(r.Text) != r.SHA256 {
		t.Fatalf("%+v %v", r, err)
	}
	p, err := c.RecordProcessing("2026-12/en", time.Now())
	if err != nil || p.Text != "EXAMPLE processing text" || Hash(p.Text) != p.SHA256 {
		t.Fatalf("%+v %v", p, err)
	}
}

// withText is a record as a later release writes it: the text of the version, with the fingerprint taken from the catalog.
func withText(r accessrequestv1alpha1.ConsentRecord, text string) accessrequestv1alpha1.ConsentRecord {
	r.Text = text
	return r
}

func TestVerifyUsesTheRecordsOwnTextWhenTheVersionIsGone(t *testing.T) {
	c := testCatalog()
	rec0, _ := c.Record(Processing, "2026-12/en", time.Now())
	rec := withText(*rec0, "EXAMPLE processing text")
	gone := rec
	gone.Version = "2019-01/en" // not in the catalog
	if text, err := c.Verify(Processing, gone); err != nil || text != "EXAMPLE processing text" {
		t.Fatalf("a record with its own text and no version in the catalog: %q %v", text, err)
	}
	// counter-checks
	noText := gone
	noText.Text = ""
	if _, err := c.Verify(Processing, noText); err == nil || !strings.Contains(err.Error(), "not in the catalog") {
		t.Fatalf("without a text it still needs the catalog: %v", err)
	}
	changed := gone
	changed.Text = "EXAMPLE processing text, changed"
	if text, err := c.Verify(Processing, changed); err == nil || text != "" || !strings.Contains(err.Error(), "recorded") {
		t.Fatalf("a changed text with the old fingerprint was accepted: %q %v", text, err)
	}
	if strings.Contains(err2(c.Verify(Processing, changed)), "changed") {
		t.Fatal("the error carries a text")
	}
}

func TestVerifyKeepsTheStricterCheckWhileTheVersionIsListed(t *testing.T) {
	c := testCatalog()
	rec0, _ := c.Record(Processing, "2026-12/en", time.Now())
	rec := withText(*rec0, "EXAMPLE processing text")
	c.Processing.Versions[1].Texts[0].Text = "EXAMPLE processing text, edited"
	if _, err := c.Verify(Processing, rec); err == nil || !strings.Contains(err.Error(), "fingerprint") {
		t.Fatalf("a catalog text edited after the record was accepted although the record carries its own: %v", err)
	}
}

func TestVerifyWithoutACatalog(t *testing.T) {
	r := accessrequestv1alpha1.ConsentRecord{Version: "2026-12/en", SHA256: Hash("EXAMPLE processing text"), Text: "EXAMPLE processing text"}
	if text, err := Verify(nil, Processing, r); err != nil || text != "EXAMPLE processing text" {
		t.Fatalf("%q %v", text, err)
	}
	r.Text = ""
	if _, err := Verify(nil, Processing, r); !errors.Is(err, ErrNoCatalog) {
		t.Fatalf("%v", err)
	}
}

func err2(_ string, err error) string { return err.Error() }

func TestViewListsOnlyTheCurrentVersion(t *testing.T) {
	v := testCatalog().View()
	if v.DefaultLanguage != "en" || v.Processing.Current != "2026-12" || len(v.Processing.Texts) != 2 || v.Newsletter == nil {
		t.Fatalf("%+v", v)
	}
	for _, x := range v.Processing.Texts {
		if !strings.HasPrefix(x.Version, "2026-12/") || strings.Contains(x.Text, "old") {
			t.Fatalf("an older text is served: %+v", x)
		}
	}
	b, _ := json.Marshal(v)
	if strings.Contains(string(b), "sha256") {
		t.Fatal("the fingerprint is not served")
	}
}

func TestValidate(t *testing.T) {
	cases := map[string]struct {
		mutate func(*Catalog)
		want   string
	}{
		"valid":                                {func(*Catalog) {}, ""},
		"no current":                           {func(c *Catalog) { c.Processing.Current = "" }, "processing.current is required"},
		"current not listed":                   {func(c *Catalog) { c.Processing.Current = "2030-01" }, "not in its versions"},
		"no default-language text":             {func(c *Catalog) { c.Processing.Versions[1].Texts = c.Processing.Versions[1].Texts[1:] }, "default language"},
		"default language bad":                 {func(c *Catalog) { c.DefaultLanguage = "EN" }, "defaultLanguage"},
		"duplicate version":                    {func(c *Catalog) { c.Processing.Versions[0].Name = "2026-12" }, "listed twice"},
		"duplicate language":                   {func(c *Catalog) { c.Processing.Versions[1].Texts[1].Language = "en" }, "two texts"},
		"bad name":                             {func(c *Catalog) { c.Processing.Versions[0].Name = "a/b" }, "not valid"},
		"empty text":                           {func(c *Catalog) { c.Processing.Versions[0].Texts[0].Text = "" }, "characters"},
		"long text":                            {func(c *Catalog) { c.Processing.Versions[0].Texts[0].Text = strings.Repeat("x", MaxTextLength+1) }, "characters"},
		"pin matches":                          {func(c *Catalog) { c.Processing.Versions[0].Texts[0].SHA256 = Hash("EXAMPLE old processing text") }, ""},
		"pin broken":                           {func(c *Catalog) { c.Processing.Versions[0].Texts[0].SHA256 = strings.Repeat("0", 64) }, "no longer has its pinned sha256"},
		"newsletter off":                       {func(c *Catalog) { c.Newsletter.Current = "" }, ""},
		"no kind":                              {func(c *Catalog) { c.Processing.Kind = "" }, "processing.kind must be"},
		"unknown kind":                         {func(c *Catalog) { c.Processing.Kind = "agreement" }, "processing.kind must be"},
		"kind consent":                         {func(c *Catalog) { c.Processing.Kind = KindConsent }, ""},
		"newsletter kind":                      {func(c *Catalog) { c.Newsletter.Kind = KindConsent }, "newsletter.kind is not a setting"},
		"text ends with a line break":          {func(c *Catalog) { c.Processing.Versions[0].Texts[0].Text += "\n" }, "begins or ends with white space"},
		"text begins with a space":             {func(c *Catalog) { c.Processing.Versions[0].Texts[0].Text = " x" }, "begins or ends with white space"},
		"notice address set":                   {func(c *Catalog) { c.Processing.Versions[1].Texts[0].NoticeURL = "https://example.com/privacy" }, ""},
		"notice address with a path":           {func(c *Catalog) { c.Processing.Versions[1].Texts[0].NoticeURL = "https://example.com:8443/a/b?x=1#top" }, ""},
		"notice address on one language":       {func(c *Catalog) { c.Processing.Versions[1].Texts[1].NoticeURL = "https://example.invalid/it" }, ""},
		"notice address http":                  {func(c *Catalog) { c.Processing.Versions[1].Texts[0].NoticeURL = "http://example.com/privacy" }, "noticeUrl must be an absolute https address"},
		"notice address relative":              {func(c *Catalog) { c.Processing.Versions[1].Texts[0].NoticeURL = "/privacy" }, "noticeUrl must be"},
		"notice address no host":               {func(c *Catalog) { c.Processing.Versions[1].Texts[0].NoticeURL = "https:///privacy" }, "noticeUrl must be"},
		"notice address only a port":           {func(c *Catalog) { c.Processing.Versions[1].Texts[0].NoticeURL = "https://:443/privacy" }, "noticeUrl must be"},
		"notice address with credentials":      {func(c *Catalog) { c.Processing.Versions[1].Texts[0].NoticeURL = "https://user:pw@example.com/privacy" }, "noticeUrl must be"},
		"notice address with user only":        {func(c *Catalog) { c.Processing.Versions[1].Texts[0].NoticeURL = "https://user@example.com/privacy" }, "noticeUrl must be"},
		"notice address with a space":          {func(c *Catalog) { c.Processing.Versions[1].Texts[0].NoticeURL = "https://example.com/pri vacy" }, "noticeUrl must be"},
		"notice address with a tab":            {func(c *Catalog) { c.Processing.Versions[1].Texts[0].NoticeURL = "https://example.com/\tprivacy" }, "noticeUrl must be"},
		"notice address with a line break":     {func(c *Catalog) { c.Processing.Versions[1].Texts[0].NoticeURL = "https://example.com/privacy\n" }, "noticeUrl must be"},
		"notice address with a no-break space": {func(c *Catalog) { c.Processing.Versions[1].Texts[0].NoticeURL = "https://example.com/\u00a0privacy" }, "noticeUrl must be"},
		"notice address with a backslash": {func(c *Catalog) {
			c.Processing.Versions[1].Texts[0].NoticeURL = "https://example.com\\@evil.example.invalid/"
		}, "noticeUrl must be"},
		"notice address too long": {func(c *Catalog) {
			c.Processing.Versions[1].Texts[0].NoticeURL = "https://example.com/" + strings.Repeat("a", MaxNoticeURLLength)
		}, "longer than"},
		"notice address on the newsletter": {func(c *Catalog) { c.Newsletter.Versions[0].Texts[0].NoticeURL = "https://example.com/privacy" }, "only for the processing texts"},
		"newsletter without default text":  {func(c *Catalog) { c.Newsletter.Versions[0].Texts[0].Language = "it" }, "default language"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			c := testCatalog()
			tc.mutate(c)
			err := c.Validate()
			if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("want %q, got %v", tc.want, err)
			}
		})
	}
}

func TestParseRefusesUnknownKeys(t *testing.T) {
	b, _ := json.Marshal(testCatalog())
	if _, err := Parse(b); err != nil {
		t.Fatal(err)
	}
	if _, err := Parse([]byte(strings.Replace(string(b), `"defaultLanguage"`, `"surprise":1,"defaultLanguage"`, 1))); err == nil {
		t.Fatal("an unknown key was accepted")
	}
}

// The first tick's record carries its kind; the newsletter's record has the type of the plain record, with no
// field for a kind or an address, and so serializes to exactly version, sha256, text and at.
func TestRecordCarriesTheKindOfTheFirstTickOnly(t *testing.T) {
	c := testCatalog()
	p, _ := c.RecordProcessing("2026-12/en", time.Now())
	n, _ := c.Record(Newsletter, "2026-12/en", time.Now())
	if p.Kind != KindNotice {
		t.Fatalf("processing %q", p.Kind)
	}
	b, _ := json.Marshal(n)
	var keys map[string]any
	if err := json.Unmarshal(b, &keys); err != nil || len(keys) != 4 || keys["version"] == nil || keys["sha256"] == nil || keys["text"] != "EXAMPLE newsletter text" || keys["at"] == nil {
		t.Fatalf("the newsletter record is %s", b)
	}
	b, _ = json.Marshal(p)
	keys = nil
	_ = json.Unmarshal(b, &keys)
	if len(keys) != 5 || keys["kind"] != "notice" || keys["version"] != "2026-12/en" || keys["text"] != "EXAMPLE processing text" {
		t.Fatalf("the processing record is %s (kind, version, sha256, text, at; noticeUrl only when set)", b)
	}
}

// A made-up text with line breaks, accented letters, apostrophes and characters a JSON encoder
// escapes: through the JSON the chart renders (Go's encoder escapes < > & like helm's toJson),
// the parsed catalog, the config view and the record, the fingerprint is the one of the text as
// written, and the view returns the text byte for byte.
func TestTextSurvivesTheWholeChainByteForByte(t *testing.T) {
	texts := []string{
		"Sì, ho letto l'esempio.\n\nSecondo paragrafo: è così, perché sì.\nA capo semplice.",
		"EXAMPLE <b>bold</b> & \"quoted\" 'single' > less < more \u00e0\u00e8\u00ec\u00f2\u00f9 \u2019 \u20ac",
	}
	for _, text := range texts {
		c := testCatalog()
		c.Processing.Versions[1].Texts[0].Text = text
		b, err := json.Marshal(c) // what the ConfigMap holds
		if err != nil {
			t.Fatal(err)
		}
		if strings.ContainsAny(text, "<>&") && !strings.Contains(string(b), `\u003c`) {
			t.Fatalf("the JSON was expected to escape < > &: %s", b)
		}
		got, err := Parse(b)
		if err != nil {
			t.Fatal(err)
		}
		view := got.View()
		if view.Processing.Texts[0].Text != text {
			t.Fatalf("the config answer changed the text:\n got %q\nwant %q", view.Processing.Texts[0].Text, text)
		}
		answer, _ := json.Marshal(view)
		var back View
		if err := json.Unmarshal(answer, &back); err != nil || back.Processing.Texts[0].Text != text {
			t.Fatalf("a client reading the answer got a different text: %v", err)
		}
		rec, err := got.RecordProcessing("2026-12/en", time.Now())
		if err != nil || rec.SHA256 != Hash(text) {
			t.Fatalf("the stored fingerprint is not the text's: %v", err)
		}
		if _, err := got.Verify(Processing, rec.ConsentRecord); err != nil {
			t.Fatalf("the controller's check refuses the text: %v", err)
		}
	}
}

func TestNoticeVersionOnlyForANotice(t *testing.T) {
	c := testCatalog()
	n, _ := c.RecordProcessing("2026-12/en", time.Now())
	if got := NoticeVersion(&accessrequestv1alpha1.Consent{Processing: *n}); got != "2026-12/en" {
		t.Fatalf("notice: %q", got)
	}
	n.Kind = KindConsent
	if got := NoticeVersion(&accessrequestv1alpha1.Consent{Processing: *n}); got != "" || NoticeVersion(nil) != "" {
		t.Fatalf("consent: %q", got)
	}
}

// The address belongs to the text of its version: the record and the config view carry it for that
// language only, never anything for a text without one, and the fingerprint is the text alone.
func TestNoticeURLIsPerTextAndOutsideTheFingerprint(t *testing.T) {
	c := testCatalog()
	c.Processing.Versions[1].Texts[0].NoticeURL = "https://example.com/privacy"
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	en, _ := c.RecordProcessing("2026-12/en", time.Now())
	it, _ := c.RecordProcessing("2026-12/it", time.Now())
	if en.NoticeURL != "https://example.com/privacy" || it.NoticeURL != "" {
		t.Fatalf("en %q it %q", en.NoticeURL, it.NoticeURL)
	}
	if en.SHA256 != Hash("EXAMPLE processing text") {
		t.Fatal("the fingerprint is the text alone")
	}
	b, _ := json.Marshal(c.View())
	var v struct {
		Processing struct {
			Texts []map[string]any `json:"texts"`
		} `json:"processing"`
		Newsletter struct {
			Texts []map[string]any `json:"texts"`
		} `json:"newsletter"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	for _, tx := range v.Processing.Texts {
		u, has := tx["noticeUrl"]
		switch tx["language"] {
		case "en":
			if u != "https://example.com/privacy" {
				t.Errorf("en: %v", tx)
			}
		case "it":
			if has {
				t.Errorf("it carries a noticeUrl key: %v", tx)
			}
		}
	}
	if len(v.Newsletter.Texts) != 1 {
		t.Fatal(string(b))
	}
	if _, has := v.Newsletter.Texts[0]["noticeUrl"]; has {
		t.Error("the newsletter text carries a noticeUrl key")
	}
	// A pin on the text does not cover the address: changing it still verifies the record's text.
	c.Processing.Versions[1].Texts[0].NoticeURL = "https://example.com/other"
	if _, err := c.Verify(Processing, en.ConsentRecord); err != nil {
		t.Fatal(err)
	}
}

// The chart's render applies the same expression as the service: the pattern is in the helper
// exactly as the template needs it (one more level of backslashes in a template string).
func TestNoticeURLPatternIsTheChartsToo(t *testing.T) {
	b, err := os.ReadFile("../../helm/identity-lifecycle/templates/_helpers.tpl")
	if err != nil {
		t.Fatal(err)
	}
	want := strings.ReplaceAll(NoticeURLPattern, `\`, `\\`)
	if !strings.Contains(string(b), want) {
		t.Fatalf("the helper does not hold the pattern %s", want)
	}
}
