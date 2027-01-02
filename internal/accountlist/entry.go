// Package accountlist keeps a list of blocked and deleted accounts in object storage (userLifecycle.accountList). Off by default.
//
// One object per entry, under a name of its own, and nothing is overwritten: an entry says which account, of which realm, was blocked,
// unblocked or deleted, and when. It carries no name and no address. The newest entry of an account says how it stands.
//
// The entries to write are kept in the status of each UserLifecycle (status.accountList.pending); the Writer sends what is stored there, and
// Read is the other side: every version of every entry, and the last state per account.
package accountlist

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Kinds of an entry.
const (
	KindBlocked       = "blocked"
	KindUnblocked     = "unblocked"
	KindDeletionBegun = "deletion-begun"
	KindDeleted       = "deleted"
)

// strength orders the kinds for two entries of the same moment: the stronger one counts.
var strength = map[string]int{KindUnblocked: 1, KindBlocked: 2, KindDeletionBegun: 3, KindDeleted: 4}

const (
	version = 1
	folder  = "v1/"

	nameTime = "20060102T150405.000000Z"
	bodyTime = "2006-01-02T15:04:05.000000Z07:00"

	maxBody = 8 << 10
)

// An Entry is one event of one account.
type Entry struct {
	AccountID string
	Realm     string
	Kind      string
	At        time.Time
}

type body struct {
	Version   int    `json:"version"`
	AccountID string `json:"accountId"`
	Realm     string `json:"realm"`
	Kind      string `json:"kind"`
	At        string `json:"at"`
}

var plainID = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)

// Same reports whether the two are the same event.
func (e Entry) Same(o Entry) bool {
	return e.AccountID == o.AccountID && e.Realm == o.Realm && e.Kind == o.Kind && e.At.Equal(o.At)
}

// Name is the object name below the prefix. It follows from the entry alone, so that an entry written twice is the same object.
func (e Entry) Name() string {
	id := e.AccountID
	if !plainID.MatchString(id) {
		sum := sha256.Sum256([]byte(id))
		id = "h-" + hex.EncodeToString(sum[:])
	}
	return folder + e.At.UTC().Format(nameTime) + "_" + id + "_" + e.Kind + ".json"
}

// Body is the content of the object: the same bytes for the same entry.
func (e Entry) Body() []byte {
	b, _ := json.Marshal(body{Version: version, AccountID: e.AccountID, Realm: e.Realm, Kind: e.Kind, At: e.At.UTC().Format(bodyTime)}) // strings and a number: it cannot fail
	return append(b, '\n')
}

// Parse reads the content of an object. Anything that is not exactly an entry is an error.
func Parse(raw []byte) (Entry, error) {
	var b body
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&b); err != nil {
		return Entry{}, fmt.Errorf("not an entry: %w", err)
	}
	if d.More() {
		return Entry{}, fmt.Errorf("not an entry: more than one value")
	}
	at, err := time.Parse(time.RFC3339Nano, b.At)
	switch {
	case b.Version != version:
		return Entry{}, fmt.Errorf("version %d is not known", b.Version)
	case b.AccountID == "" || b.Realm == "":
		return Entry{}, fmt.Errorf("the account id or the realm is missing")
	case strength[b.Kind] == 0:
		return Entry{}, fmt.Errorf("the kind is not known")
	case err != nil:
		return Entry{}, fmt.Errorf("the time cannot be read")
	}
	return Entry{AccountID: b.AccountID, Realm: b.Realm, Kind: b.Kind, At: at.UTC()}, nil
}

// cleanPrefix is the prefix with one slash at its end, or empty.
func cleanPrefix(p string) string {
	if p = strings.Trim(p, "/"); p == "" {
		return ""
	}
	return p + "/"
}
