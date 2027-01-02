package accountlist

import (
	"bytes"
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/s3"
)

// A List is what Read found: the last state of every account that has an entry since the time that was asked for.
type List struct {
	Version  int       `json:"version"`
	Complete bool      `json:"complete"`
	Since    time.Time `json:"since"`
	ReadAt   time.Time `json:"readAt"`
	// Entries and Versions: how many entries the storage holds in all, and in how many versions.
	Entries  int `json:"entries"`
	Versions int `json:"versions"`
	// DeleteMarkers: entries that were deleted, or have expired, and are still there as an older version. They count.
	DeleteMarkers int       `json:"deleteMarkers"`
	Accounts      []Account `json:"accounts"`
	Problems      []string  `json:"problems"`
}

// An Account is the last state of one account.
type Account struct {
	AccountID string    `json:"accountId"`
	Realm     string    `json:"realm"`
	State     string    `json:"state"` // the kind of its newest entry
	At        time.Time `json:"at"`
}

// found is one version of one object.
type found struct {
	key, version string
	stored       time.Time
}

const readers = 8

// Read reads every version of every entry. Whatever cannot be read or understood is a problem, and the list is then not complete. Of each
// name the oldest version counts that holds the entry the name says: an entry is written once, so what was put there later is reported, and
// changes nothing.
func (s *Store) Read(ctx context.Context, since, now time.Time) (*List, error) {
	l := &List{Version: version, Since: since.UTC(), ReadAt: now.UTC(), Accounts: []Account{}, Problems: []string{}}
	all, err := s.versions(ctx, l)
	if err != nil {
		return nil, err
	}
	raw, errs := s.contents(ctx, all)
	counted := map[string][]byte{}
	type account struct{ realm, id string }
	last, recent := map[account]Entry{}, map[account]bool{}
	type moment struct {
		of account
		at int64
	}
	kinds := map[moment]string{}
	problem := func(v found, what string) {
		l.Problems = append(l.Problems, fmt.Sprintf("%s (version %q): %s", strings.TrimPrefix(v.key, s.prefix), v.version, what))
	}
	for _, i := range oldestFirst(all) {
		v := all[i]
		if errs[i] != nil {
			problem(v, errs[i].Error())
			continue
		}
		e, err := Parse(raw[i])
		if err != nil {
			problem(v, err.Error())
			continue
		}
		if s.prefix+e.Name() != v.key {
			problem(v, "the name is not the one of the entry in it: it does not count")
			continue
		}
		if oldest, ok := counted[v.key]; ok {
			if !bytes.Equal(oldest, raw[i]) {
				problem(v, "it differs from an older version of the entry, which counts")
			}
			continue
		}
		counted[v.key] = raw[i]
		k := account{e.Realm, e.AccountID}
		// Which of two entries of the same moment is the newer nobody can say: the stronger kind counts, and it is reported.
		if kind, ok := kinds[moment{k, e.At.UnixMicro()}]; !ok {
			kinds[moment{k, e.At.UnixMicro()}] = e.Kind
		} else if kind != e.Kind {
			problem(v, fmt.Sprintf("the account has another entry of the same time (%s and %s)", kind, e.Kind))
		}
		if old, ok := last[k]; !ok || e.At.After(old.At) || (e.At.Equal(old.At) && strength[e.Kind] > strength[old.Kind]) {
			last[k] = e
		}
		// An entry that was written late counts from both of its times.
		if !e.At.Before(since) || !v.stored.Before(since) {
			recent[k] = true
		}
	}
	l.Entries, l.Versions = countKeys(all), len(all)
	for k := range recent {
		e := last[k]
		l.Accounts = append(l.Accounts, Account{AccountID: e.AccountID, Realm: e.Realm, State: e.Kind, At: e.At})
	}
	sort.Slice(l.Accounts, func(i, j int) bool {
		a, b := l.Accounts[i], l.Accounts[j]
		if a.Realm != b.Realm {
			return a.Realm < b.Realm
		}
		return a.AccountID < b.AccountID
	})
	l.Complete = len(l.Problems) == 0
	return l, nil
}

// oldestFirst is the order in which the versions are looked at, whatever the order they were listed in: by name, and the versions of a name
// from the oldest to the newest. The storage may give the time in whole seconds. Of two with the same time the one that was listed later is
// the older: S3 lists the versions of a name from the newest to the oldest.
func oldestFirst(all []found) []int {
	order := make([]int, len(all))
	for i := range order {
		order[i] = i
	}
	sort.Slice(order, func(i, j int) bool {
		a, b := order[i], order[j]
		if all[a].key != all[b].key {
			return all[a].key < all[b].key
		}
		if !all[a].stored.Equal(all[b].stored) {
			return all[a].stored.Before(all[b].stored)
		}
		return a > b
	})
	return order
}

func countKeys(all []found) int {
	keys := map[string]bool{}
	for _, v := range all {
		keys[v.key] = true
	}
	return len(keys)
}

// versions lists every version below the folder of the entries.
func (s *Store) versions(ctx context.Context, l *List) ([]found, error) {
	var out []found
	below := s.prefix + folder
	in := &s3.ListObjectVersionsInput{Bucket: &s.bucket, Prefix: &below}
	for {
		page, err := s.api.ListObjectVersions(ctx, in)
		if err != nil {
			return nil, classified(err)
		}
		for _, v := range page.Versions {
			f := found{}
			if v.Key == nil || v.LastModified == nil {
				return nil, &Error{Cause: CauseRefused}
			}
			f.key, f.stored = *v.Key, *v.LastModified
			if v.VersionId != nil {
				f.version = *v.VersionId
			}
			out = append(out, f)
		}
		l.DeleteMarkers += len(page.DeleteMarkers)
		if page.IsTruncated == nil || !*page.IsTruncated {
			return out, nil
		}
		if page.NextKeyMarker == nil {
			return nil, &Error{Cause: CauseRefused} // more, and no way to ask for it: never a short list
		}
		in.KeyMarker, in.VersionIdMarker = page.NextKeyMarker, page.NextVersionIdMarker
	}
}

// contents reads the versions, a few at a time.
func (s *Store) contents(ctx context.Context, all []found) ([][]byte, []error) {
	raw, errs := make([][]byte, len(all)), make([]error, len(all))
	next := make(chan int)
	var wg sync.WaitGroup
	for range readers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				c, cancel := context.WithTimeout(ctx, callTimeout)
				raw[i], errs[i] = s.get(c, all[i].key, all[i].version)
				cancel()
			}
		}()
	}
	for i := range all {
		next <- i
	}
	close(next)
	wg.Wait()
	return raw, errs
}
