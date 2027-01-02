package accountlist

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"k8s.io/apimachinery/pkg/types"
)

// storage is an object storage that speaks as much of S3 as the list uses. It keeps every version.
type storage struct {
	*httptest.Server
	mu       sync.Mutex
	versions map[string][]version1                             // by key, the oldest first
	answer   func(w http.ResponseWriter, r *http.Request) bool // true: it answered
	ignores  bool                                              // it does not look at If-None-Match
	puts     []*http.Request
	page     int  // versions per page of a listing, 0 = all
	turned   bool // it lists the versions of a name from the oldest to the newest
}

type version1 struct {
	id   string
	body []byte
	at   time.Time
}

func newStorage(t *testing.T) *storage {
	t.Helper()
	s := &storage{versions: map[string][]version1{}}
	s.Server = httptest.NewTLSServer(http.HandlerFunc(s.serve))
	t.Cleanup(s.Close)
	return s
}

func refuse(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?><Error><Code>%s</Code><Message>m</Message></Error>`, code)
}

func (s *storage) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.Method == http.MethodPut {
		s.puts = append(s.puts, r.Clone(context.Background()))
	}
	if s.answer != nil && s.answer(w, r) {
		return
	}
	key := strings.TrimPrefix(r.URL.Path, "/bucket/")
	switch {
	case r.Method == http.MethodGet && r.URL.Query().Has("versions"):
		s.list(w, r)
	case r.Method == http.MethodGet:
		vs := s.versions[key]
		if id := r.URL.Query().Get("versionId"); id != "" {
			vs = slices.DeleteFunc(slices.Clone(vs), func(v version1) bool { return v.id != id })
		}
		if len(vs) == 0 {
			refuse(w, 404, "NoSuchKey")
			return
		}
		_, _ = w.Write(vs[len(vs)-1].body)
	case r.Method == http.MethodPut:
		if r.Header.Get("If-None-Match") == "*" && !s.ignores && len(s.versions[key]) > 0 {
			refuse(w, 412, "PreconditionFailed")
			return
		}
		b, _ := io.ReadAll(r.Body)
		s.add(key, b, time.Now())
	default:
		refuse(w, 405, "MethodNotAllowed")
	}
}

func (s *storage) add(key string, b []byte, at time.Time) {
	s.versions[key] = append(s.versions[key], version1{id: fmt.Sprintf("v%d", len(s.versions[key])+1), body: b, at: at})
}

func (s *storage) list(w http.ResponseWriter, r *http.Request) {
	type ver struct {
		Key, VersionId, LastModified string
		IsLatest                     bool
	}
	out := struct {
		XMLName             xml.Name `xml:"ListVersionsResult"`
		IsTruncated         bool
		NextKeyMarker       string `xml:",omitempty"`
		NextVersionIdMarker string `xml:",omitempty"`
		Version             []ver
	}{}
	var keys []string
	for k := range s.versions {
		if strings.HasPrefix(k, r.URL.Query().Get("prefix")) {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	after, started := r.URL.Query().Get("key-marker")+"/"+r.URL.Query().Get("version-id-marker"), !r.URL.Query().Has("key-marker")
	for _, k := range keys {
		vs := slices.Clone(s.versions[k])
		if !s.turned {
			slices.Reverse(vs)
		}
		for _, v := range vs {
			if !started {
				started = k+"/"+v.id == after
				continue
			}
			if s.page > 0 && len(out.Version) == s.page {
				last := out.Version[s.page-1]
				out.IsTruncated, out.NextKeyMarker, out.NextVersionIdMarker = true, last.Key, last.VersionId
				_ = xml.NewEncoder(w).Encode(out)
				return
			}
			out.Version = append(out.Version, ver{Key: k, VersionId: v.id, LastModified: v.at.UTC().Format(time.RFC3339)})
		}
	}
	_ = xml.NewEncoder(w).Encode(out)
}

func (s *storage) count() (n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, v := range s.versions {
		n += len(v)
	}
	return n
}

func file(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func (s *storage) config(t *testing.T) Config {
	t.Helper()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw})
	return Config{Endpoint: s.URL, Region: "eu-1", Bucket: "bucket", Prefix: "one", PathStyle: true, CAFile: file(t, "ca.crt", string(ca)),
		AccessKeyIDFile: file(t, "id", "key-1\n"), SecretAccessKeyFile: file(t, "secret", "secret-1\n")}
}

func (s *storage) store(t *testing.T) *Store {
	t.Helper()
	st, err := New(s.config(t))
	if err != nil {
		t.Fatal(err)
	}
	return st
}

var t0 = time.Date(2027, 1, 10, 8, 0, 0, 123456000, time.UTC)

func blocked(id string, at time.Time) Entry {
	return Entry{AccountID: id, Realm: "demo", Kind: KindBlocked, At: at}
}

func TestAnEntryIsItsNameAndItsBytes(t *testing.T) {
	e := blocked("0b7c-1", t0)
	if got, want := e.Name(), "v1/20270110T080000.123456Z_0b7c-1_blocked.json"; got != want {
		t.Fatalf("name %q, want %q", got, want)
	}
	if got, want := string(e.Body()), `{"version":1,"accountId":"0b7c-1","realm":"demo","kind":"blocked","at":"2027-01-10T08:00:00.123456Z"}`+"\n"; got != want {
		t.Fatalf("content %q, want %q", got, want)
	}
	back, err := Parse(e.Body())
	if err != nil || !back.Same(e) {
		t.Fatalf("read back %+v, %v", back, err)
	}
	odd := blocked("f:dir:some/one@example.com", t0).Name()
	if strings.Contains(odd, "example") || strings.Count(odd, "/") != 1 {
		t.Fatalf("an id that is no plain id is in the name: %q", odd)
	}
	for _, bad := range []string{"", "{}", `{"version":2,"accountId":"a","realm":"r","kind":"blocked","at":"2027-01-10T08:00:00Z"}`,
		`{"version":1,"accountId":"a","realm":"r","kind":"other","at":"2027-01-10T08:00:00Z"}`, `{"version":1,"accountId":"a","realm":"r","kind":"blocked","at":"x"}`,
		`{"version":1,"accountId":"a","realm":"r","kind":"blocked","at":"2027-01-10T08:00:00Z","name":"n"}`, string(e.Body()) + string(e.Body())} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("accepted: %q", bad)
		}
	}
}

func TestConfigNeedsHTTPSAndALogin(t *testing.T) {
	good := Config{Endpoint: "https://s3.example.com", Region: "r", Bucket: "b", AccessKeyIDFile: "a", SecretAccessKeyFile: "s"}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Config){
		"http": func(c *Config) { c.Endpoint = "http://s3.example.com" }, "path": func(c *Config) { c.Endpoint += "/x" }, "login in it": func(c *Config) { c.Endpoint = "https://a:b@s3.example.com" },
		"no host": func(c *Config) { c.Endpoint = "https://" }, "no bucket": func(c *Config) { c.Bucket = "" }, "no region": func(c *Config) { c.Region = "" }, "no login": func(c *Config) { c.AccessKeyIDFile = "" }} {
		c := good
		change(&c)
		if c.Validate() == nil {
			t.Errorf("%s is accepted", name)
		}
	}
}

func TestPutIsConfirmedOnceAndNeverWritesOver(t *testing.T) {
	s := newStorage(t)
	st, e, ctx := s.store(t), blocked("a-1", t0), context.Background()
	if wrote, err := st.Put(ctx, e); err != nil || !wrote {
		t.Fatalf("first: %v, %v", wrote, err)
	}
	if h := s.puts[0].Header; h.Get("If-None-Match") != "*" || h.Get("Content-MD5") == "" || !strings.Contains(h.Get("Authorization"), "Credential=key-1/") {
		t.Fatalf("headers of the write: %v", h)
	}
	// One plain body: not every provider knows a checksum that follows the content.
	if h := s.puts[0].Header; h.Get("X-Amz-Trailer") != "" || strings.Contains(h.Get("Content-Encoding"), "aws-chunked") || strings.HasPrefix(h.Get("X-Amz-Content-Sha256"), "STREAMING") {
		t.Fatalf("the content is sent in chunks: %v", h)
	}
	if wrote, err := st.Put(ctx, e); err != nil || wrote {
		t.Fatalf("again: %v, %v; want confirmed, not written", wrote, err)
	}
	if s.count() != 1 {
		t.Fatalf("%d versions, want 1", s.count())
	}
	other := blocked("a-2", t0)
	s.add("one/"+other.Name(), []byte("something else"), time.Now())
	if _, err := st.Put(ctx, other); causeOf(err) != CauseDifferent {
		t.Fatalf("a name that holds something else: %v", err)
	}
	// The name is taken and its content may not be read: that is no confirmation.
	s.answer = func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodGet {
			refuse(w, 403, "AccessDenied")
		}
		return r.Method == http.MethodGet
	}
	if wrote, err := st.Put(ctx, e); wrote || causeOf(err) != CauseNotAllowed {
		t.Fatalf("a taken name that may not be read: %v, %v", wrote, err)
	}
}

func TestPutWithoutIfNoneMatchAtTheStorage(t *testing.T) {
	s := newStorage(t)
	s.answer = func(w http.ResponseWriter, r *http.Request) bool {
		if r.Header.Get("If-None-Match") == "" {
			return false
		}
		refuse(w, 501, "NotImplemented")
		return true
	}
	st, e := s.store(t), blocked("a-1", t0)
	for range 2 {
		if _, err := st.Put(context.Background(), e); err != nil {
			t.Fatal(err)
		}
	}
	if len(s.puts) != 3 {
		t.Fatalf("%d writes, want 3: the header is tried once", len(s.puts))
	}
	l, err := st.Read(context.Background(), t0.Add(-time.Hour), t0)
	if err != nil || !l.Complete || l.Entries != 1 || l.Versions != 2 || len(l.Accounts) != 1 {
		t.Fatalf("two versions with the same bytes are one entry: %+v, %v", l, err)
	}
}

func TestPutCauses(t *testing.T) {
	s := newStorage(t)
	status, code := 0, ""
	s.answer = func(w http.ResponseWriter, _ *http.Request) bool { refuse(w, status, code); return true }
	st := s.store(t)
	for _, c := range []struct {
		status int
		code   string
		want   string
	}{{403, "AccessDenied", CauseNotAllowed}, {403, "RequestTimeTooSkewed", CauseNotAllowed}, {403, "InvalidAccessKeyId", CauseNotAllowed}, {404, "NoSuchBucket", CauseNoBucket}, {503, "SlowDown", CauseUnavailable}, {409, "ConditionalRequestConflict", CauseUnavailable}, {400, "InvalidRequest", CauseRefused}, {307, "TemporaryRedirect", CauseRefused}} {
		status, code = c.status, c.code
		_, err := st.Put(context.Background(), blocked("a-1", t0))
		if causeOf(err) != c.want {
			t.Errorf("%d: %v, want %s", c.status, err, c.want)
		}
		if err != nil && (strings.Contains(err.Error(), "127.0.0.1") || strings.Contains(err.Error(), "a-1")) {
			t.Errorf("the text names the address or the account: %v", err)
		}
	}
	s.Close()
	if _, err := st.Put(context.Background(), blocked("a-1", t0)); causeOf(err) != CauseUnreachable {
		t.Errorf("closed: %v", err)
	}
}

func TestTheLoginIsReadAtEveryCall(t *testing.T) {
	s := newStorage(t)
	c := s.config(t)
	st, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Put(context.Background(), blocked("a-1", t0)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(c.AccessKeyIDFile, []byte("key-2"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Put(context.Background(), blocked("a-2", t0)); err != nil {
		t.Fatal(err)
	}
	if !signedBy(t, s.puts[0], "key-1", "secret-1") || !signedBy(t, s.puts[1], "key-2", "secret-1") {
		t.Fatal("the renewed login is not used")
	}
	// The secret is corrected, and the id stays.
	if err := os.WriteFile(c.SecretAccessKeyFile, []byte("secret-2"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Put(context.Background(), blocked("a-4", t0)); err != nil {
		t.Fatal(err)
	}
	if signedBy(t, s.puts[2], "key-2", "secret-1") || !signedBy(t, s.puts[2], "key-2", "secret-2") {
		t.Fatal("the corrected secret is not used under the same id")
	}
	_ = os.Remove(c.SecretAccessKeyFile)
	if _, err := st.Put(context.Background(), blocked("a-3", t0)); causeOf(err) != CauseLogin {
		t.Fatalf("without the file: %v", err)
	}
	if s.count() != 3 {
		t.Fatalf("%d entries, want 3", s.count())
	}
}

// signedBy reports whether the request that arrived has the signature of this login.
func signedBy(t *testing.T, got *http.Request, id, secret string) bool {
	t.Helper()
	have := got.Header.Get("Authorization")
	_, names, _ := strings.Cut(have, "SignedHeaders=")
	names, _, _ = strings.Cut(names, ",")
	again, err := http.NewRequest(got.Method, "https://"+got.Host+got.URL.RequestURI(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range strings.Split(names, ";") {
		if v := got.Header.Values(n); len(v) > 0 && n != "content-length" {
			again.Header[http.CanonicalHeaderKey(n)] = v
		}
	}
	again.ContentLength = got.ContentLength
	at, err := time.Parse("20060102T150405Z", got.Header.Get("X-Amz-Date"))
	if err != nil {
		t.Fatal(err)
	}
	if err := v4.NewSigner().SignHTTP(context.Background(), aws.Credentials{AccessKeyID: id, SecretAccessKey: secret}, again,
		got.Header.Get("X-Amz-Content-Sha256"), "s3", "eu-1", at, func(o *v4.SignerOptions) { o.DisableURIPathEscaping = true }); err != nil {
		t.Fatal(err)
	}
	return again.Header.Get("Authorization") == have
}

func TestReadTakesEveryVersionAndTheNewestEntry(t *testing.T) {
	s := newStorage(t)
	s.page = 2
	put := func(e Entry, stored time.Time) { s.add("one/"+e.Name(), e.Body(), stored) }
	since := t0.Add(24 * time.Hour)
	early, late := since.Add(-time.Hour), since.Add(time.Hour)
	put(blocked("old", early), early)  // nothing since: not listed
	put(blocked("both", early), early) // blocked before, unblocked and blocked since, in the same moment: the stronger one counts
	put(Entry{"both", "demo", KindUnblocked, late}, late)
	put(blocked("both", late), late.Add(time.Hour))
	put(Entry{"back", "demo", KindUnblocked, late}, late)
	put(blocked("late", early), late) // written late: listed
	put(blocked("late", early), late) // a second version, the same bytes
	put(Entry{"gone", "demo", KindDeletionBegun, late}, late)
	put(Entry{"gone", "demo", KindDeleted, late.Add(time.Microsecond)}, late)
	put(Entry{"begun", "demo", KindDeletionBegun, late}, late)
	s.add("other/"+blocked("else", late).Name(), blocked("else", late).Body(), late) // another installation
	// The same name with other bytes: that is said, never passed over.
	over := Entry{"both", "second", KindBlocked, late}
	s.add("one/"+over.Name(), over.Body(), late.Add(2*time.Hour))
	l, err := s.store(t).Read(context.Background(), since, late)
	if err != nil {
		t.Fatal(err)
	}
	if all := strings.Join(l.Problems, "\n"); l.Complete || len(l.Problems) != 2 || !strings.Contains(all, "differ") || !strings.Contains(all, "another entry of the same time") {
		t.Fatalf("problems: %v", l.Problems)
	}
	got := map[string]string{}
	for _, a := range l.Accounts {
		got[a.Realm+"/"+a.AccountID] = a.State
	}
	want := map[string]string{"demo/both": KindBlocked, "demo/late": KindBlocked, "demo/gone": KindDeleted, "demo/begun": KindDeletionBegun, "demo/back": KindUnblocked}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got  %v\nwant %v", got, want)
	}
}

// An entry is written once: what is put under its name later is reported, and changes nothing. The order of the listing does not matter.
func TestTheOldestVersionCounts(t *testing.T) {
	e := blocked("a-1", t0)
	otherRealm, otherAccount := e, blocked("a-2", t0)
	otherRealm.Realm = "second"
	for name, c := range map[string]struct {
		versions []Entry // under the name of e, the oldest first
		apart    time.Duration
		want     string
		problem  string
	}{
		"another realm later":                    {[]Entry{e, otherRealm}, time.Hour, "[demo/a-1]", "differs from an older version"},
		"another realm first":                    {[]Entry{otherRealm, e}, time.Hour, "[second/a-1]", "differs from an older version"},
		"another account later":                  {[]Entry{e, otherAccount}, time.Hour, "[demo/a-1]", "does not count"},
		"another account first":                  {[]Entry{otherAccount, e}, time.Hour, "[demo/a-1]", "does not count"},
		"only another account":                   {[]Entry{otherAccount}, time.Hour, "[]", "does not count"},
		"another realm later in the same second": {[]Entry{e, otherRealm}, 0, "[demo/a-1]", "differs from an older version"},
	} {
		for _, turned := range []bool{false, true} {
			if turned && c.apart == 0 {
				continue // nothing but the order of the listing says which is the older
			}
			t.Run(fmt.Sprintf("%s, turned %v", name, turned), func(t *testing.T) {
				s := newStorage(t)
				s.turned = turned
				for i, v := range c.versions {
					s.add("one/"+e.Name(), v.Body(), t0.Add(time.Duration(i)*c.apart))
				}
				l, err := s.store(t).Read(context.Background(), t0.Add(-time.Hour), t0)
				if err != nil {
					t.Fatal(err)
				}
				got := []string{}
				for _, a := range l.Accounts {
					got = append(got, a.Realm+"/"+a.AccountID)
				}
				if fmt.Sprint(got) != c.want || l.Complete || len(l.Problems) != 1 || !strings.Contains(l.Problems[0], c.problem) {
					t.Fatalf("accounts %v, want %s; problems %v", got, c.want, l.Problems)
				}
			})
		}
	}
}

func TestReadGivesNoShortList(t *testing.T) {
	s := newStorage(t)
	e := blocked("a-1", t0)
	s.add("one/"+e.Name(), e.Body(), t0)
	s.add("one/v1/note.txt", []byte("hello"), t0)
	c := s.config(t)
	args := []string{"-endpoint", c.Endpoint, "-region", c.Region, "-bucket", c.Bucket, "-prefix", "one/", "-ca-file", c.CAFile,
		"-access-key-id-file", c.AccessKeyIDFile, "-secret-access-key-file", c.SecretAccessKeyFile, "-since", "2027-01-01T00:00:00Z"}
	call := func(more ...string) (int, string, string) {
		var out, errs bytes.Buffer
		code := run(context.Background(), append(slices.Clone(args), more...), &out, &errs, time.Now)
		return code, out.String(), errs.String()
	}
	if code, out, errs := call(); code != 1 || out != "" || !strings.Contains(errs, "v1/note.txt") {
		t.Fatalf("code %d, out %q, err %q", code, out, errs)
	}
	code, out, _ := call("-allow-incomplete")
	var l List
	if err := json.Unmarshal([]byte(out), &l); err != nil || code != 1 || l.Complete || len(l.Accounts) != 1 {
		t.Fatalf("code %d, %v, %+v", code, err, l)
	}
	delete(s.versions, "one/v1/note.txt")
	if code, out, errs := call(); code != 0 || !strings.Contains(out, `"complete": true`) || !strings.Contains(out, `"state": "blocked"`) || errs != "" {
		t.Fatalf("code %d, out %q, err %q", code, out, errs)
	}
	if code, _, _ := call("-since", "yesterday"); code != 2 {
		t.Fatalf("a time that is none: code %d", code)
	}
	s.answer = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Query().Has("versions") {
			return false
		}
		refuse(w, 403, "AccessDenied")
		return true
	}
	if code, out, _ := call(); code != 1 || out != "" {
		t.Fatalf("an entry that cannot be read: code %d, out %q", code, out)
	}
}

// --- the writer ---------------------------------------------------------------

type fakePut struct {
	mu   sync.Mutex
	err  error
	got  []Entry
	hold chan struct{} // closed: answers
}

func (f *fakePut) Put(ctx context.Context, e Entry) (bool, error) {
	if f.hold != nil {
		select {
		case <-f.hold:
		case <-ctx.Done():
			return false, ctx.Err()
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.got = append(f.got, e)
	return f.err == nil, f.err
}

func (f *fakePut) set(err error) { f.mu.Lock(); f.err = err; f.mu.Unlock() }
func (f *fakePut) tries() int    { f.mu.Lock(); defer f.mu.Unlock(); return len(f.got) }

func startWriter(t *testing.T, p putter) (*Writer, chan string) {
	t.Helper()
	told := make(chan string, 100)
	w, err := NewWriter(p, logging.NewNopLogger(), sdkmetric.NewMeterProvider(), "test", func(_ context.Context, o string) { told <- o })
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan struct{})
	go func() { _ = w.Start(ctx); close(ended) }()
	t.Cleanup(func() { cancel(); <-ended })
	return w, told
}

func wait(t *testing.T, told chan string, want string) {
	t.Helper()
	select {
	case got := <-told:
		if got != want {
			t.Fatalf("told about %q, want %q", got, want)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("nobody was told")
	}
}

func TestTheWriterRepeatsUntilItIsConfirmed(t *testing.T) {
	p := &fakePut{err: &Error{Cause: CauseUnavailable, Status: 503}}
	w, told := startWriter(t, p)
	uid, e := types.UID("u1"), blocked("a-1", t0)
	if at, _ := w.Follow(uid, "ann", []Entry{e}); !at[0].IsZero() {
		t.Fatal("confirmed before it was sent")
	}
	wait(t, told, "ann")
	if at, cause := w.Follow(uid, "ann", []Entry{e}); !at[0].IsZero() || cause != CauseUnavailable {
		t.Fatalf("after a failure: %v, %q", at, cause)
	}
	p.set(nil)
	wait(t, told, "ann")
	for range 2 { // it stays confirmed while the object still has it: its own write may have failed
		if at, cause := w.Follow(uid, "ann", []Entry{e}); at[0].IsZero() || cause != "" {
			t.Fatalf("not confirmed: %v, %q", at, cause)
		}
	}
	// A repeat that was still on its way when the entry was confirmed: it is not sent once more.
	w.queue.Add(item{uid, e.Name()})
	w.Follow("u2", "bob", []Entry{blocked("a-2", t0)})
	wait(t, told, "bob")
	time.Sleep(200 * time.Millisecond)
	if p.tries() != 3 {
		t.Fatalf("%d tries, want 3: two for the first entry, one for the second", p.tries())
	}
	w.Follow("u2", "bob", nil)
	w.Follow(uid, "ann", nil)
	if len(w.of) != 0 {
		t.Fatalf("still remembered: %v", w.of)
	}
}

func TestFollowNeverWaits(t *testing.T) {
	p := &fakePut{hold: make(chan struct{})}
	w, told := startWriter(t, p)
	start := time.Now()
	for i := range 50 {
		w.Follow(types.UID(fmt.Sprint(i)), "p", []Entry{blocked(fmt.Sprintf("a-%d", i), t0)})
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("it took %s while the storage does not answer", d)
	}
	close(p.hold)
	for range 50 {
		wait(t, told, "p")
	}
}

func TestAnEntryThatIsNotPendingAnyMoreIsNotSent(t *testing.T) {
	p := &fakePut{err: errors.New("no")}
	w, told := startWriter(t, p)
	w.Follow("u1", "ann", []Entry{blocked("a-1", t0)})
	wait(t, told, "ann")
	w.Follow("u1", "ann", nil)
	p.set(nil)
	time.Sleep(minRetry + time.Second)
	if p.tries() != 1 {
		t.Fatalf("%d tries, want 1", p.tries())
	}
}
