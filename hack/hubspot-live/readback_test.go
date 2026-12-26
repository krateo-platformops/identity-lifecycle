package main

import (
	"strings"
	"testing"
)

func TestReadHistory(t *testing.T) {
	b := []byte(`{"properties":{"a":"x","b":"","c":null},
	  "propertiesWithHistory":{"a":[{"value":"x"},{"value":""}],"b":[{"value":"old"},{"value":""}],"c":[]}}`)
	got := readHistory(b, []string{"a", "b", "c", "d"})
	want := map[string]propRead{
		"a": {Current: true, Entries: 2, Valued: 1},
		"b": {Current: false, Entries: 2, Valued: 1},
		"c": {},
		"d": {},
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("%s: got %+v, want %+v", k, got[k], w)
		}
	}
	if got := readHistory([]byte(`not json`), []string{"a"}); got["a"] != (propRead{}) {
		t.Errorf("an unreadable answer must read as nothing: %+v", got["a"])
	}
}

func TestFindSubmission(t *testing.T) {
	page := []byte(`{"results":[
	  {"values":[{"name":"email","value":"other@example.com"},{"name":"firstname","value":"x"}]},
	  {"values":[{"name":"email","value":"Me@Example.com"},{"name":"firstname","value":"y"},{"name":"company","value":""},{"name":"country","value":"IT"}]}]}`)
	r := findSubmission(page, "me@example.com")
	if !r.Found || !r.HasEmail || strings.Join(r.Fields, ",") != "country,email,firstname" {
		t.Fatalf("got %+v", r)
	}
	if r := findSubmission(page, "nobody@example.com"); r.Found {
		t.Fatalf("an address that is not in the page must not be found: %+v", r)
	}
	if r := findSubmission([]byte(`{}`), "me@example.com"); r.Found {
		t.Fatalf("no results: %+v", r)
	}
	// An address that only appears in another field is not a match.
	if r := findSubmission([]byte(`{"results":[{"values":[{"name":"firstname","value":"me@example.com"}]}]}`), "me@example.com"); r.Found {
		t.Fatalf("only the email field counts: %+v", r)
	}
}

func TestNextAfter(t *testing.T) {
	if got := nextAfter([]byte(`{"paging":{"next":{"after":"abc","link":"x"}}}`)); got != "abc" {
		t.Errorf("got %q", got)
	}
	for _, b := range []string{`{}`, `{"paging":{}}`, `{"paging":{"next":{}}}`, `x`} {
		if got := nextAfter([]byte(b)); got != "" {
			t.Errorf("%s: got %q", b, got)
		}
	}
}

// The rows name counts and field names only, never a value or an address.
func TestSubmissionText(t *testing.T) {
	r := submissionRead{Found: true, Fields: []string{"country", "email"}, HasEmail: true}
	got := submissionText(r, 200)
	if !strings.Contains(got, "yes, 2 fields") || strings.Contains(got, "@") {
		t.Errorf("found: %q", got)
	}
	for st, want := range map[int]string{403: "not checkable with these rights", 404: "not checkable: status 404", 0: "not checkable: status 0"} {
		if got := submissionText(submissionRead{}, st); !strings.Contains(got, want) {
			t.Errorf("status %d: %q", st, got)
		}
	}
	if got := submissionText(submissionRead{}, 200); !strings.Contains(got, "no") {
		t.Errorf("not listed: %q", got)
	}
}
