// Package consent holds the catalog of consent texts and what is proven about them. The texts
// live in the chart's values (accessRequest.consent) and reach the intake and the controller as
// one JSON file; both read the same bytes, so the fingerprint one of them takes is the one the
// other checks.
//
// A version has a name ("2026-12") and a text per language; the id of one text, as the form
// sends it and the record stores it, is "<name>/<language>". Only the purpose's current version
// is offered for new requests; every older one stays in the catalog, because a request or a CRM
// copy made under it still refers to it. A text is plain text: nothing here interprets it.
package consent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"
	"unicode"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
)

// The two purposes a consent is given for.
const (
	Processing = "processing"
	Newsletter = "newsletter"
)

// The codes of a refusal (the "code" field of the intake's 409 answer). They are part of the
// form's contract: every producer and every test names them from here.
const (
	// CodeTextChanged: the version the form names is not the one offered now (or is unknown,
	// or missing). The person is to read the text again.
	CodeTextChanged = "ConsentTextChanged"
	// CodeNotOffered: a consent was given that this installation does not offer.
	CodeNotOffered = "ConsentNotOffered"
)

// Messages is the sentence of each code, for people.
var Messages = map[string]string{
	CodeTextChanged: "the text has changed, please read it again",
	CodeNotOffered:  "this consent is not offered",
}

// Limits, as in the values schema.
const (
	MaxTextLength = 4096
	// MaxNoticeURLLength is the longest noticeUrl.
	MaxNoticeURLLength = 2048
)

// NoticeURLPattern is the rule for the address of a privacy notice (a processing text's noticeUrl):
// an absolute https address with a host, no user name or password, and no white space or control
// character anywhere. The chart's render applies this very expression (a test keeps the two equal).
const NoticeURLPattern = `^https://[^/?#@\\:\s\p{Z}\p{C}][^/?#@\\\s\p{Z}\p{C}]*([/?#][^\s\p{Z}\p{C}]*)?$`

var (
	namePattern     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	languagePattern = regexp.MustCompile(`^[a-z]{2,3}(-[A-Za-z0-9]{2,8})?$`)
	hashPattern     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	noticeURLRe     = regexp.MustCompile(NoticeURLPattern)
)

// A Text is one version's text in one language.
type Text struct {
	Language string `json:"language"`
	Text     string `json:"text"`
	// SHA256 is an optional pin: the fingerprint the text must have.
	SHA256 string `json:"sha256,omitempty"`
	// NoticeURL is the address of the privacy notice that goes with this text (processing only). It
	// is part of the version like the text: a changed address is a new version. It is not part of
	// the fingerprint, which covers the text alone.
	NoticeURL string `json:"noticeUrl,omitempty"`
}

// A Version is a named set of texts, one per language.
type Version struct {
	Name  string `json:"name"`
	Texts []Text `json:"texts"`
}

// A Purpose is the versions of one consent and the one offered now. Current empty: not offered.
type Purpose struct {
	// Kind is what the first tick means: KindNotice or KindConsent. Set on the
	// processing purpose only (the newsletter tick is always a consent).
	Kind     string    `json:"kind,omitempty"`
	Current  string    `json:"current"`
	Versions []Version `json:"versions"`
}

// A Catalog is the texts of both consents.
type Catalog struct {
	// DefaultLanguage is the language a person's own is replaced with when the offered version has
	// no text in it. Every offered version has a text in it.
	DefaultLanguage string  `json:"defaultLanguage"`
	Processing      Purpose `json:"processing"`
	Newsletter      Purpose `json:"newsletter"`
}

// The kinds of the first tick.
const (
	KindNotice  = accessrequestv1alpha1.ConsentKindNotice
	KindConsent = accessrequestv1alpha1.ConsentKindConsent
)

// ID is the id of a text: "<version>/<language>".
func ID(version, language string) string { return version + "/" + language }

// Split is the version name and the language of an id.
func Split(id string) (name, language string, ok bool) {
	name, language, ok = strings.Cut(id, "/")
	return name, language, ok && name != "" && language != ""
}

// Hash is the fingerprint of a text: the lowercase hex SHA-256 of its UTF-8 bytes, as they are.
func Hash(text string) string {
	h := sha256.Sum256([]byte(text))
	return hex.EncodeToString(h[:])
}

// Load reads and checks a catalog file. The path comes from the caller: the --consent-file flag or the CONSENT_FILE setting of a component,
// which the chart sets to the mounted ConfigMap file.
func Load(path string) (*Catalog, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- operator-set path (flag or environment of the component), never request input
	if err != nil {
		return nil, fmt.Errorf("consent catalog: %w", err)
	}
	return Parse(b)
}

// Parse reads and checks a catalog.
func Parse(b []byte) (*Catalog, error) {
	c := &Catalog{}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(c); err != nil {
		return nil, fmt.Errorf("consent catalog: %w", err)
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return c, nil
}

// Validate checks the catalog the way the chart does: well-formed ids, unique names and languages,
// pins that match, and the offered versions complete.
func (c *Catalog) Validate() error {
	if !languagePattern.MatchString(c.DefaultLanguage) {
		return fmt.Errorf("consent catalog: defaultLanguage %q is not a language code", c.DefaultLanguage)
	}
	if c.Processing.Current == "" {
		return errors.New("consent catalog: processing.current is required")
	}
	if c.Processing.Kind != KindNotice && c.Processing.Kind != KindConsent {
		return fmt.Errorf("consent catalog: processing.kind must be %q or %q, got %q", KindNotice, KindConsent, c.Processing.Kind)
	}
	if c.Newsletter.Kind != "" {
		return errors.New("consent catalog: newsletter.kind is not a setting (the newsletter tick is always a consent)")
	}
	for _, p := range []struct {
		name string
		p    *Purpose
	}{{Processing, &c.Processing}, {Newsletter, &c.Newsletter}} {
		if err := p.p.validate(p.name, c.DefaultLanguage); err != nil {
			return err
		}
	}
	return nil
}

func (p *Purpose) validate(purpose, defaultLanguage string) error {
	names := map[string]bool{}
	for _, v := range p.Versions {
		if !namePattern.MatchString(v.Name) {
			return fmt.Errorf("consent catalog: %s version name %q is not valid", purpose, v.Name)
		}
		if names[v.Name] {
			return fmt.Errorf("consent catalog: %s version %q is listed twice", purpose, v.Name)
		}
		names[v.Name] = true
		langs := map[string]bool{}
		for _, t := range v.Texts {
			if !languagePattern.MatchString(t.Language) {
				return fmt.Errorf("consent catalog: %s version %q: %q is not a language code", purpose, v.Name, t.Language)
			}
			if langs[t.Language] {
				return fmt.Errorf("consent catalog: %s version %q has two texts in %q", purpose, v.Name, t.Language)
			}
			langs[t.Language] = true
			if t.Text == "" || len([]rune(t.Text)) > MaxTextLength {
				return fmt.Errorf("consent catalog: %s text %s must have 1 to %d characters", purpose, ID(v.Name, t.Language), MaxTextLength)
			}
			if r := []rune(t.Text); unicode.IsSpace(r[0]) || unicode.IsSpace(r[len(r)-1]) {
				return fmt.Errorf("consent catalog: %s text %s begins or ends with white space (in a YAML block use |-, which adds no line break at the end)", purpose, ID(v.Name, t.Language))
			}
			if t.NoticeURL != "" {
				if purpose != Processing {
					return fmt.Errorf("consent catalog: %s text %s: noticeUrl is only for the processing texts", purpose, ID(v.Name, t.Language))
				}
				if err := checkNoticeURL(t.NoticeURL); err != nil {
					return fmt.Errorf("consent catalog: %s text %s: noticeUrl %w", purpose, ID(v.Name, t.Language), err)
				}
			}
			if t.SHA256 != "" {
				if !hashPattern.MatchString(t.SHA256) {
					return fmt.Errorf("consent catalog: %s text %s: the sha256 pin is not 64 hex characters", purpose, ID(v.Name, t.Language))
				}
				if got := Hash(t.Text); got != t.SHA256 {
					return fmt.Errorf("consent catalog: %s text %s no longer has its pinned sha256 (it hashes to %s): an offered text is never edited, add a new version", purpose, ID(v.Name, t.Language), got)
				}
			}
		}
	}
	if p.Current == "" {
		return nil
	}
	cur := p.version(p.Current)
	if cur == nil {
		return fmt.Errorf("consent catalog: %s.current %q is not in its versions", purpose, p.Current)
	}
	if _, ok := cur.text(defaultLanguage); !ok {
		return fmt.Errorf("consent catalog: the offered %s version %q has no text in the default language %q", purpose, p.Current, defaultLanguage)
	}
	return nil
}

func checkNoticeURL(u string) error {
	if len(u) > MaxNoticeURLLength {
		return fmt.Errorf("is longer than %d characters", MaxNoticeURLLength)
	}
	if !noticeURLRe.MatchString(u) {
		return errors.New("must be an absolute https address with a host, without a user name or password and without white space or control characters")
	}
	return nil
}

func (p *Purpose) version(name string) *Version {
	for i := range p.Versions {
		if p.Versions[i].Name == name {
			return &p.Versions[i]
		}
	}
	return nil
}

func (v *Version) text(language string) (Text, bool) {
	for _, t := range v.Texts {
		if t.Language == language {
			return t, true
		}
	}
	return Text{}, false
}

func (c *Catalog) purpose(purpose string) *Purpose {
	if purpose == Newsletter {
		return &c.Newsletter
	}
	return &c.Processing
}

// Offered reports whether the purpose is offered for new requests.
func (c *Catalog) Offered(purpose string) bool { return c.purpose(purpose).Current != "" }

// ErrNotFound is returned by Lookup and Offer when the id names no text.
var ErrNotFound = errors.New("no such consent text")

// ErrNoCatalog is returned by Verify when there is no catalog (consent versions are turned off) and the record carries no text of its own.
var ErrNoCatalog = errors.New("the texts are not configured")

// Lookup is the text of an id, of any version ever listed (a request made under an old version
// still refers to it).
func (c *Catalog) Lookup(purpose, id string) (Text, error) {
	p := c.purpose(purpose)
	name, lang, ok := Split(id)
	if ok {
		if v := p.version(name); v != nil {
			if t, ok := v.text(lang); ok {
				return t, nil
			}
		}
	}
	return Text{}, fmt.Errorf("%w: %s %q", ErrNotFound, purpose, id)
}

// Offer is the text of an id when, and only when, it belongs to the version offered now.
func (c *Catalog) Offer(purpose, id string) (Text, error) {
	p := c.purpose(purpose)
	name, _, _ := Split(id)
	if p.Current == "" || name != p.Current {
		return Text{}, fmt.Errorf("%w: %s %q is not offered", ErrNotFound, purpose, id)
	}
	return c.Lookup(purpose, id)
}

// Record is the proof of the consent to the id's text (the newsletter's; the first tick is RecordProcessing), taken now. It fails unless the id belongs
// to the version offered now.
func (c *Catalog) Record(purpose, id string, now time.Time) (*accessrequestv1alpha1.ConsentRecord, error) {
	t, err := c.Offer(purpose, id)
	if err != nil {
		return nil, err
	}
	return &accessrequestv1alpha1.ConsentRecord{Version: id, SHA256: Hash(t.Text), Text: t.Text, At: metav1.NewTime(now)}, nil
}

// RecordProcessing is Record for the first tick: the record also carries what the tick meant (the
// catalog's kind) and the address of the privacy notice of that text, when it has one.
func (c *Catalog) RecordProcessing(id string, now time.Time) (*accessrequestv1alpha1.ProcessingRecord, error) {
	r, err := c.Record(Processing, id, now)
	if err != nil {
		return nil, err
	}
	t, err := c.Lookup(Processing, id)
	if err != nil {
		return nil, err
	}
	return &accessrequestv1alpha1.ProcessingRecord{ConsentRecord: *r, Kind: c.Processing.Kind, NoticeURL: t.NoticeURL}, nil
}

// Verify is the text a stored record refers to, after checking it against the fingerprint the record took.
//
// A record that carries its own text must hash to it: a text that does not is refused. When the catalog still lists the version its text
// is compared with the record too (the stricter check: an edited catalog text is refused, never sent as the recorded one). When the
// catalog no longer lists the version, the record's own text is the text. A record without a text depends on the catalog, as before: a
// catalog that lost the version or whose text was edited gives an error and never another text.
func (c *Catalog) Verify(purpose string, r accessrequestv1alpha1.ConsentRecord) (string, error) {
	return Verify(c, purpose, r)
}

// Verify is Catalog.Verify for a catalog that may be absent (consent versions turned off): then only the record's own text can answer.
func Verify(c *Catalog, purpose string, r accessrequestv1alpha1.ConsentRecord) (string, error) {
	if r.Text != "" && Hash(r.Text) != r.SHA256 {
		return "", fmt.Errorf("the %s text recorded with the request does not have the fingerprint recorded with it (%s)", purpose, r.Version)
	}
	if c == nil {
		if r.Text != "" {
			return r.Text, nil
		}
		return "", ErrNoCatalog
	}
	t, err := c.Lookup(purpose, r.Version)
	if err != nil {
		if r.Text != "" {
			return r.Text, nil
		}
		return "", fmt.Errorf("the %s text %s is not in the catalog", purpose, r.Version)
	}
	if Hash(t.Text) != r.SHA256 {
		return "", fmt.Errorf("the %s text %s no longer has the fingerprint recorded with the request", purpose, r.Version)
	}
	return t.Text, nil
}

// The views below are what the config route serves: the texts offered now, nothing older.

// A TextView is one offered text.
type TextView struct {
	Version  string `json:"version"`
	Language string `json:"language"`
	Text     string `json:"text"`
	// NoticeURL is present only when the text has one (processing only).
	NoticeURL string `json:"noticeUrl,omitempty"`
}

// A PurposeView is the offered version of one consent.
type PurposeView struct {
	Current string     `json:"current"`
	Texts   []TextView `json:"texts"`
}

// A View is the offered consents.
type View struct {
	DefaultLanguage string       `json:"defaultLanguage"`
	Processing      PurposeView  `json:"processing"`
	Newsletter      *PurposeView `json:"newsletter,omitempty"`
}

// View is what the form needs: the current version's texts in every language; the newsletter only
// when it is offered.
func (c *Catalog) View() *View {
	v := &View{DefaultLanguage: c.DefaultLanguage, Processing: c.Processing.view()}
	if c.Offered(Newsletter) {
		n := c.Newsletter.view()
		v.Newsletter = &n
	}
	return v
}

func (p *Purpose) view() PurposeView {
	out := PurposeView{Current: p.Current, Texts: []TextView{}}
	if cur := p.version(p.Current); cur != nil {
		for _, t := range cur.Texts {
			out.Texts = append(out.Texts, TextView{Version: ID(cur.Name, t.Language), Language: t.Language, Text: t.Text, NoticeURL: t.NoticeURL})
		}
	}
	return out
}

// NoticeVersion is the value for the audit field that carries the version of the text the person
// confirmed having read: the processing version when the first tick was a notice, else empty (a
// consent is not a notice). It is the one place that decides it; the audit record does not carry
// the field yet (the pinned audit schema has none), and the call goes in with the audit release
// that adds it.
func NoticeVersion(c *accessrequestv1alpha1.Consent) string {
	if c == nil || c.Processing.Kind != KindNotice {
		return ""
	}
	return c.Processing.Version
}
