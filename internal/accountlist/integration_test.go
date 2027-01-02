//go:build integration

package accountlist

import (
	"bytes"
	"context"
	"crypto/md5" //nolint:gosec // the integrity header of the protocol
	"encoding/base64"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
)

// Against a real object storage: ACCOUNT_LIST_TEST_ENDPOINT, _REGION, _BUCKET, _CA_FILE, _DIR (the files id, secret, reader-id and
// reader-secret: the writing and the reading login). ACCOUNT_LIST_TEST_VERSIONS=off: the storage keeps no versions, so nothing is read.
func TestRealStorage(t *testing.T) {
	get := func(k string) string { return os.Getenv("ACCOUNT_LIST_TEST_" + k) }
	if get("ENDPOINT") == "" {
		t.Skip("ACCOUNT_LIST_TEST_ENDPOINT is not set")
	}
	c := Config{Endpoint: get("ENDPOINT"), Region: get("REGION"), Bucket: get("BUCKET"), CAFile: get("CA_FILE"), PathStyle: true,
		Prefix: "test-" + time.Now().UTC().Format("20060102T150405"), AccessKeyIDFile: get("DIR") + "/id", SecretAccessKeyFile: get("DIR") + "/secret"}
	w, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	ctx, now := context.Background(), time.Now().UTC().Truncate(time.Microsecond)
	e := Entry{AccountID: "a-1", Realm: "demo", Kind: KindBlocked, At: now}
	for i, want := range []bool{true, false} {
		wrote, err := w.Put(ctx, e)
		t.Logf("write %d: written=%v err=%v; the storage knows If-None-Match: %v", i+1, wrote, err, !w.plain.Load())
		if err != nil {
			t.Fatal(err)
		}
		if !w.plain.Load() && wrote != want {
			t.Logf("the storage takes the header and does not look at it: the entry has one more version")
		}
	}
	if _, err := w.Put(ctx, Entry{AccountID: "a-1", Realm: "demo", Kind: KindUnblocked, At: now.Add(time.Second)}); err != nil {
		t.Fatal(err)
	}
	if get("VERSIONS") == "off" {
		_, err := w.Read(ctx, now.Add(-time.Minute), now)
		t.Logf("reading the versions: %v", err)
		return
	}
	if _, err := w.Read(ctx, now.Add(-time.Minute), now); causeOf(err) != CauseNotAllowed {
		t.Errorf("the writing login may list: %v", err)
	}
	c.AccessKeyIDFile, c.SecretAccessKeyFile = get("DIR")+"/reader-id", get("DIR")+"/reader-secret"
	r, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Put(ctx, Entry{AccountID: "a-2", Realm: "demo", Kind: KindBlocked, At: now}); causeOf(err) != CauseNotAllowed {
		t.Errorf("the reading login may write: %v", err)
	}
	// Somebody writes over an entry without the header: the first version is still read.
	w.plain.Store(true)
	if _, err := w.Put(ctx, e); err != nil {
		t.Fatal(err)
	}
	l, err := r.Read(ctx, now.Add(-time.Minute), now)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("read: %+v", *l)
	if !l.Complete || l.Entries != 2 || l.Versions < 3 || len(l.Accounts) != 1 || l.Accounts[0].State != KindUnblocked {
		t.Errorf("the list is %+v", *l)
	}
	// Written over with something else: the first version is still there, and the reader says that the two differ.
	other := Entry{AccountID: "a-1", Realm: "demo", Kind: KindBlocked, At: now.Add(time.Hour)}.Body()
	sum := md5.Sum(other) //nolint:gosec // the integrity header of the protocol
	if _, err := w.api.PutObject(ctx, &s3.PutObjectInput{Bucket: &c.Bucket, Key: aws.String(w.prefix + e.Name()), Body: bytes.NewReader(other),
		ContentMD5: aws.String(base64.StdEncoding.EncodeToString(sum[:]))}); err != nil {
		t.Fatal(err)
	}
	all, err := r.versions(ctx, &List{})
	if err != nil {
		t.Fatal(err)
	}
	first := 0
	for _, v := range all {
		if raw, err := r.get(ctx, v.key, v.version); err == nil && bytes.Equal(raw, e.Body()) {
			first++
		}
	}
	after, err := r.Read(ctx, now.Add(-time.Minute), now)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("written over: %d versions have the first content; read: %+v", first, *after)
	if first == 0 || after.Complete || after.Versions != l.Versions+1 || len(after.Accounts) != 1 || after.Accounts[0].State != KindUnblocked {
		t.Errorf("an entry that was written over: %d versions with the first content, %+v", first, *after)
	}
	if strings.Contains(strings.Join(after.Problems, ""), c.Endpoint) {
		t.Error("a problem names the address")
	}
}

// answers keeps what the storage answered to each request of a login, in order: "PUT 412", "GET 200", "LIST 403".
type answers struct {
	next http.RoundTripper
	said []string
}

func (a *answers) RoundTrip(r *http.Request) (*http.Response, error) {
	what := r.Method
	if r.URL.Query().Has("versions") {
		what = "LIST"
	}
	res, err := a.next.RoundTrip(r)
	if err != nil {
		a.said = append(a.said, what+" without an answer")
		return res, err
	}
	a.said = append(a.said, fmt.Sprintf("%s %d", what, res.StatusCode))
	return res, nil
}

// asked is what Put of the program answers for the entry, and what the storage answered to it.
func asked(ctx context.Context, t *testing.T, s *Store, e Entry) (wrote bool, said string, err error) {
	t.Helper()
	c, ok := s.api.Options().HTTPClient.(*http.Client)
	if !ok {
		t.Fatal("the client of the storage is not the one New makes")
	}
	a := &answers{next: c.Transport}
	c.Transport = a
	defer func() { c.Transport = a.next }()
	wrote, err = s.Put(ctx, e)
	return wrote, strings.Join(a.said, ", "), err
}

// A bucket with versioning and an object lock with a default retention (governance mode). As TestRealStorage; the writing and the reading
// login have the Deny of docs/end-of-access.md. In _DIR also deleter-id and deleter-secret, the control: a login with s3:DeleteObject,
// s3:DeleteObjectVersion and s3:PutObjectRetention, which is not given s3:BypassGovernanceRetention and has no Deny. _PATH_STYLE=false:
// https://bucket.host. What it prints holds no address, no bucket and no login. The entries it writes stay until their retention has ended.
func TestLockedStorage(t *testing.T) {
	get := func(k string) string { return os.Getenv("ACCOUNT_LIST_TEST_" + k) }
	if get("ENDPOINT") == "" || get("LOCKED") != "true" {
		t.Skip("ACCOUNT_LIST_TEST_ENDPOINT and ACCOUNT_LIST_TEST_LOCKED=true are not set")
	}
	ctx, now := context.Background(), time.Now().UTC().Truncate(time.Microsecond)
	prefix := "trial-" + now.Format("20060102T150405")
	login := func(name string) *Store {
		s, err := New(Config{Endpoint: get("ENDPOINT"), Region: get("REGION"), Bucket: get("BUCKET"), CAFile: get("CA_FILE"), PathStyle: get("PATH_STYLE") != "false",
			Prefix: prefix, AccessKeyIDFile: get("DIR") + "/" + name + "id", SecretAccessKeyFile: get("DIR") + "/" + name + "secret"})
		if err != nil {
			t.Fatal("the settings are not usable") // without the text: it could hold a value
		}
		return s
	}
	writer, reader, deleter := login(""), login("reader-"), login("deleter-")
	e := Entry{AccountID: "a-1", Realm: "demo", Kind: KindBlocked, At: now}
	key := writer.prefix + e.Name()
	versions := func() (all []found, markers int) {
		l := &List{}
		all, err := reader.versions(ctx, l)
		if err != nil {
			t.Fatalf("the reading login cannot list the versions: %v", err)
		}
		return all, l.DeleteMarkers
	}
	intact := func(v found) bool {
		raw, err := reader.get(ctx, v.key, v.version)
		return err == nil && bytes.Equal(raw, e.Body())
	}

	// a. The writing login has PutObject and GetObject, and the Deny.
	if err := writer.put(ctx, e, true); err != nil {
		t.Fatalf("a. the first write: %v (HTTP %d)", classified(err), statusOf(err))
	}
	all, _ := versions()
	if len(all) != 1 || all[0].version == "" || all[0].version == "null" || !intact(all[0]) {
		t.Fatalf("a. after the first write there are %d versions, or versioning is off", len(all))
	}
	first := all[0]
	if _, err := writer.versions(ctx, &List{}); causeOf(err) != CauseNotAllowed {
		t.Errorf("a. the writing login can list: it has more rights than it needs")
	}
	t.Log("a. written with PutObject and GetObject only: one version")

	// b. The same entry again, as the program sends it, by the login that may not list: "already there" is known from the 412 and the content.
	const taken = "PUT 412, GET 200"
	wrote, replied, err := asked(ctx, t, writer, e)
	if all, _ = versions(); wrote || err != nil || replied != taken || len(all) != 1 {
		t.Errorf("b. the same entry again: written %v, error %v, the storage answered %q, %d versions; want it confirmed by %q and one version", wrote, err, replied, len(all), taken)
	} else {
		t.Log("b. the same entry again: 412, then one GetObject and the same content: already there, no second version")
	}
	// A login that may not write: no entry counts as written, neither a new one nor the one that is there.
	refusals := true
	for _, r := range []Entry{{AccountID: "a-3", Realm: "demo", Kind: KindBlocked, At: now}, e} {
		if wrote, said, err := asked(ctx, t, reader, r); wrote || causeOf(err) != CauseNotAllowed || err == nil || said != "PUT 403" {
			refusals = false
			t.Errorf("b. a login that may not write: written %v, error %v, the storage answered %q", wrote, err, said)
		}
	}
	if all, _ = versions(); len(all) != 1 {
		refusals = false
		t.Errorf("b. after the refused writes there are %d versions, want 1", len(all))
	}
	if refusals {
		t.Log("b. a login that may not write: 403 for a new entry and for the one that is there; neither counts as written")
	}

	// c. Other content under the same name, without the condition.
	otherRealm := e
	otherRealm.Realm = "second"
	sum := md5.Sum(otherRealm.Body()) //nolint:gosec // the integrity header of the protocol
	if _, err := writer.api.PutObject(ctx, &s3.PutObjectInput{Bucket: &writer.bucket, Key: &key, Body: bytes.NewReader(otherRealm.Body()),
		ContentMD5: aws.String(base64.StdEncoding.EncodeToString(sum[:]))}); err != nil {
		t.Fatalf("c. writing over it: %v (HTTP %d)", classified(err), statusOf(err))
	}
	if !intact(first) {
		t.Fatal("c. the first version is not there any more")
	}
	if wrote, said, err := asked(ctx, t, writer, e); wrote || causeOf(err) != CauseDifferent || said != taken {
		t.Errorf("c. the entry again, when its name holds other content: written %v, error %v, the storage answered %q", wrote, err, said)
	} else {
		t.Log("c. the entry again, when its name holds other content: 412, then one GetObject, and it does not count as written")
	}
	read := func(row string) {
		l, err := reader.Read(ctx, now.Add(-time.Minute), now)
		if err != nil {
			t.Fatalf("%s the reader: %v", row, err)
		}
		if l.Complete || len(l.Problems) == 0 || len(l.Accounts) != 1 || l.Accounts[0].Realm != e.Realm || l.Accounts[0].State != KindBlocked {
			t.Errorf("%s the reader: complete %v, %d problems, %d accounts", row, l.Complete, len(l.Problems), len(l.Accounts))
		}
	}
	read("c.")
	var out, errs bytes.Buffer
	style := "-path-style=" + map[bool]string{true: "false", false: "true"}[get("PATH_STYLE") == "false"]
	code := run(ctx, []string{"-endpoint", get("ENDPOINT"), "-region", get("REGION"), "-bucket", get("BUCKET"), "-prefix", prefix, style, "-ca-file", get("CA_FILE"),
		"-access-key-id-file", get("DIR") + "/reader-id", "-secret-access-key-file", get("DIR") + "/reader-secret", "-since", now.Add(-time.Minute).Format(time.RFC3339)}, &out, &errs, time.Now)
	if code != 1 || out.Len() != 0 {
		t.Errorf("c. the reading tool: exit code %d, %d bytes printed, want 1 and none", code, out.Len())
	}
	t.Log("c. written over: the first version is there and counts, and the reading tool prints no list")
	all, _ = versions()
	for i := 1; i < len(all); i++ {
		if all[i].stored.After(all[i-1].stored) {
			t.Error("c. the versions of a name are not listed from the newest to the oldest")
		}
	}

	// e. before d.: a delete without a version leaves a marker, and the marker is what shows that the login may delete versions.
	n := len(all)
	del := func(version *string) error {
		_, err := deleter.api.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &deleter.bucket, Key: &key, VersionId: version})
		return err
	}
	if err := del(nil); err != nil {
		t.Fatalf("e. the plain delete: %v (HTTP %d)", classified(err), statusOf(err))
	}
	all, markers := versions()
	if len(all) != n || markers != 1 || !intact(first) {
		t.Errorf("e. after the plain delete: %d versions, want %d, and %d delete markers", len(all), n, markers)
	}
	read("e.")
	t.Log("e. deleted without a version: the reader still finds the entry")

	// d. The locked version itself, first without the header. Control: the same login deletes the marker, which has no lock, by its version.
	page, err := reader.api.ListObjectVersions(ctx, &s3.ListObjectVersionsInput{Bucket: &reader.bucket, Prefix: &key})
	if err != nil || len(page.DeleteMarkers) != 1 {
		t.Fatal("d. the delete marker is not listed")
	}
	refused := del(&first.version)
	if refused == nil || !intact(first) {
		t.Fatalf("d. the locked version was deleted, or is not there any more (HTTP %d)", statusOf(refused))
	}
	if err := del(page.DeleteMarkers[0].VersionId); err != nil {
		t.Fatalf("d. control: the login may not delete versions at all (HTTP %d), so the refusal says nothing about the lock", statusOf(err))
	}
	if all, markers = versions(); len(all) != n || markers != 0 {
		t.Errorf("d. at the end there are %d versions, want %d, and %d markers", len(all), n, markers)
	}
	t.Logf("d. the locked version is not deleted (HTTP %d) by a login that deletes the marker; %d versions are there", statusOf(refused), n)

	// d. With the header that lifts a lock, and with a shorter retention: refused to both logins, as not allowed and for no other reason.
	lift := func(s *Store, v found) error {
		_, err := s.api.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &s.bucket, Key: &v.key, VersionId: &v.version, BypassGovernanceRetention: aws.Bool(true)})
		return err
	}
	shorten := func(s *Store, v found) error {
		_, err := s.api.PutObjectRetention(ctx, &s3.PutObjectRetentionInput{Bucket: &s.bucket, Key: &v.key, VersionId: &v.version, BypassGovernanceRetention: aws.Bool(true),
			Retention: &types.ObjectLockRetention{Mode: types.ObjectLockRetentionModeGovernance, RetainUntilDate: aws.Time(time.Now().Add(time.Hour))}})
		return err
	}
	for _, l := range []struct {
		name string
		s    *Store
	}{{"writing", writer}, {"reading", reader}} {
		short, gone := shorten(l.s, first), lift(l.s, first)
		ok := true
		if causeOf(classified(short)) != CauseNotAllowed || short == nil {
			ok = false
			t.Errorf("d. the %s login: shortening the lock is not refused as not allowed (HTTP %d)", l.name, statusOf(short))
		}
		if causeOf(classified(gone)) != CauseNotAllowed || gone == nil || !intact(first) {
			ok = false
			t.Errorf("d. the %s login: deleting the locked version with the header is not refused as not allowed (HTTP %d)", l.name, statusOf(gone))
		}
		if ok {
			t.Logf("d. the %s login: shortening the lock is refused (HTTP %d), and so is deleting with the header that lifts it (HTTP %d)", l.name, statusOf(short), statusOf(gone))
		}
	}
	if err := reader.put(ctx, e, false); causeOf(classified(err)) != CauseNotAllowed || err == nil {
		t.Errorf("d. the reading login can write (HTTP %d)", statusOf(err))
	}

	// d. The control without the Deny, on an entry of its own. Either answer is a result: it says what this storage does by default.
	c := Entry{AccountID: "a-2", Realm: "demo", Kind: KindBlocked, At: now}
	if err := writer.put(ctx, c, false); err != nil {
		t.Fatalf("d. the entry for the control: %v (HTTP %d)", classified(err), statusOf(err))
	}
	var own found
	all, _ = versions()
	for _, v := range all {
		if v.key == writer.prefix+c.Name() {
			own = v
		}
	}
	if own.version == "" {
		t.Fatal("d. the entry for the control is not listed")
	}
	said := func(err error) string {
		switch {
		case err == nil:
			return "ACCEPTED"
		case statusOf(err) == 0:
			t.Error("d. the control got no answer")
		}
		return fmt.Sprintf("refused (HTTP %d)", statusOf(err))
	}
	short := said(shorten(deleter, own))
	t.Logf("d. control, a login that is not given the right and has no Deny: shortening the lock is %s, deleting with the header is %s", short, said(lift(deleter, own)))
}
