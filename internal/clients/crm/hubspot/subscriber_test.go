package hubspot

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/crm"
)

// subFake is the fake gateway that can also read the properties of a contact.
type subFake struct {
	*fake
	// props are the properties ReadContact answers with, by contact id; absent: no contact.
	props    map[string]map[string]string
	archived map[string]bool
}

func (s *subFake) ReadContact(_ context.Context, tok string, ref ContactRef, names []string) (*Contact, Write, error) {
	s.rec("read")
	if tok != "tok" {
		return nil, Write{}, errors.New("wrong token")
	}
	p, ok := s.props[ref.ID]
	if !ok {
		return nil, Write{}, nil
	}
	ct := &Contact{ID: ref.ID, Archived: s.archived[ref.ID], Props: map[string]string{}}
	for _, n := range names {
		ct.Props[n] = p[n]
	}
	return ct, Write{}, nil
}

func subProvider(t *testing.T, f *subFake, cfg Config) *Provider {
	t.Helper()
	cfg.NewsletterSubscriptionTypeID = 7
	return NewProviderOn(f, cfg, tokenFile(t, "tok"))
}

// A contact kept only because it is subscribed gets its own standard fields emptied where they still hold what the request sent, and
// nothing that somebody changed since; name and address stay.
func TestKeepSubscriberEmptiesOnlyTheFieldsNobodyChanged(t *testing.T) {
	copied := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	f := &subFake{
		fake:  &fake{contact: &Contact{ID: "42", CreatedAt: copied.Add(time.Second)}, subscribed: true},
		props: map[string]map[string]string{"42": {PropertyCompany: " Example Co ", PropertyCountry: "it", PropertyPhone: "+39 555 0002"}},
	}
	p := subProvider(t, f, Config{AfterRejection: RemovalArchive})
	r := crm.Request{Email: "a@example.invalid", FirstName: "Ada", LastName: "L", Company: "Example Co", Country: "IT", Phone: "+39 555 0001"}
	o := crm.Origin{Decision: crm.DecisionRejected, ContactBeforeCopy: crm.ContactAbsent, Portal: true, CopiedAt: &copied}
	got, err := p.Cleanup(context.Background(), r, o)
	if err != nil || got != crm.ResultKeptSubscriber {
		t.Fatalf("result %q, error %v", got, err)
	}
	u := f.fake.updated
	for _, name := range []string{PropertyCompany, PropertyCountry} {
		if v, ok := u[name]; !ok || v != "" {
			t.Fatalf("%s must be emptied: %v", name, u)
		}
	}
	for _, name := range []string{PropertyPhone, "firstname", "lastname", PropertyEmail} {
		if _, ok := u[name]; ok {
			t.Fatalf("%s must not be touched: %v", name, u)
		}
	}
	for _, name := range ClearedProperties {
		if v, ok := u[name]; !ok || v != "" {
			t.Fatalf("our own property %s must be emptied: %v", name, u)
		}
	}
}

// With the setting keep nothing is watched: the contact is kept as it has always been, and only our own properties go.
func TestKeepSubscriberNotUnderTheSettingKeep(t *testing.T) {
	copied := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	f := &subFake{fake: &fake{contact: &Contact{ID: "42", CreatedAt: copied.Add(time.Second)}, subscribed: true},
		props: map[string]map[string]string{"42": {PropertyCompany: "Example Co"}}}
	p := subProvider(t, f, Config{AfterRejection: RemovalKeep})
	got, err := p.Cleanup(context.Background(), crm.Request{Company: "Example Co"},
		crm.Origin{Decision: crm.DecisionRejected, ContactBeforeCopy: crm.ContactAbsent, Portal: true, CopiedAt: &copied})
	if err != nil || got != crm.ResultCleared {
		t.Fatalf("result %q, error %v", got, err)
	}
	if _, ok := f.fake.updated[PropertyCompany]; ok {
		t.Fatalf("the setting keep leaves the standard fields: %v", f.fake.updated)
	}
}

// A contact that existed before is kept like the first time when it is watched already (the same person asked again and was refused
// again), and only for a refused request; one that is not subscribed any more is cleared as before.
func TestAWatchedContactIsKeptLikeTheFirstTime(t *testing.T) {
	copied := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	before := &Contact{ID: "42", CreatedAt: copied.Add(-time.Hour)}
	mk := func(subscribed bool) *subFake {
		return &subFake{fake: &fake{contact: before, subscribed: subscribed}, props: map[string]map[string]string{"42": {PropertyCompany: "Example Co"}}}
	}
	o := crm.Origin{Decision: crm.DecisionRejected, ContactBeforeCopy: crm.ContactPresent, Portal: true, CopiedAt: &copied,
		Watched: func(_ context.Context, id string) bool { return id == "42" }}
	r := crm.Request{Company: "Example Co"}

	f := mk(true)
	if got, err := subProvider(t, f, Config{AfterRejection: RemovalErase}).Cleanup(context.Background(), r, o); err != nil || got != crm.ResultKeptSubscriber {
		t.Fatalf("watched and subscribed: %q, %v", got, err)
	}
	if v, ok := f.fake.updated[PropertyCompany]; !ok || v != "" {
		t.Fatalf("the second request's own field is emptied too: %v", f.fake.updated)
	}
	f = mk(false)
	if got, err := subProvider(t, f, Config{AfterRejection: RemovalErase}).Cleanup(context.Background(), r, o); err != nil || got != crm.ResultCleared {
		t.Fatalf("watched but unsubscribed since: %q, %v", got, err)
	}
	// Not asked for an approved request (the controller sets no callback), and not for the setting keep.
	f = mk(true)
	o2 := o
	o2.Watched = nil
	if got, err := subProvider(t, f, Config{AfterRejection: RemovalErase}).Cleanup(context.Background(), r, o2); err != nil || got != crm.ResultCleared {
		t.Fatalf("not watched: %q, %v", got, err)
	}
	asked := false
	o3 := o
	o3.Watched = func(context.Context, string) bool { asked = true; return true }
	f = mk(true)
	if got, err := subProvider(t, f, Config{AfterRejection: RemovalKeep}).Cleanup(context.Background(), r, o3); err != nil || got != crm.ResultCleared || asked {
		t.Fatalf("setting keep: %q, %v, asked %v", got, err, asked)
	}
}

// What a look says, by what the contact carries.
func TestLook(t *testing.T) {
	base := func() map[string]string {
		return map[string]string{PropertyEmail: "a@example.invalid", PropertyLifecycleStage: "lead"}
	}
	with := func(k, v string) map[string]string { m := base(); m[k] = v; return m }
	for _, c := range []struct {
		name     string
		props    map[string]string // nil: no contact
		archived bool
		removal  string
		sub      string // status named by the subscription read
		subErr   error
		want     string
		wantErr  bool
	}{
		{"subscribed", base(), false, RemovalArchive, "SUBSCRIBED", nil, crm.SubscriberSubscribed, false},
		{"unsubscribed", base(), false, RemovalArchive, "UNSUBSCRIBED", nil, crm.SubscriberUnsubscribed, false},
		{"an opt-out of all mail is an unsubscribe", with(PropertyEmailOptOut, "true"), false, RemovalArchive, "SUBSCRIBED", nil, crm.SubscriberUnsubscribed, false},
		{"not specified is not an unsubscribe", base(), false, RemovalArchive, "NOT_SPECIFIED", nil, "", true},
		{"no entry is not an unsubscribe", base(), false, RemovalArchive, "NO_ENTRY", nil, "", true},
		{"the read is unclear", base(), false, RemovalArchive, "", &crm.UnclearError{Reason: "x"}, "", true},
		{"no contact", nil, false, RemovalArchive, "", nil, crm.SubscriberGone, false},
		{"archived, the removal is an archive", base(), true, RemovalArchive, "UNSUBSCRIBED", nil, crm.SubscriberGone, false},
		{"archived, the removal is an erase: go on looking", base(), true, RemovalErase, "UNSUBSCRIBED", nil, crm.SubscriberUnsubscribed, false},
		{"an approved request ends it", with(PropertyAccess, "approved"), false, RemovalArchive, "UNSUBSCRIBED", nil, crm.SubscriberAdopted, false},
		{"an active request ends it", with(PropertyAccess, "active"), false, RemovalArchive, "UNSUBSCRIBED", nil, crm.SubscriberAdopted, false},
		{"a rejected request being handled only postpones", with(PropertyAccess, "rejected"), false, RemovalArchive, "UNSUBSCRIBED", nil, crm.SubscriberBusy, false},
		{"a customer", with(PropertyLifecycleStage, "customer"), false, RemovalArchive, "UNSUBSCRIBED", nil, crm.SubscriberAdopted, false},
		{"a stage nobody knows counts as more than ours", with(PropertyLifecycleStage, "1234567"), false, RemovalArchive, "UNSUBSCRIBED", nil, crm.SubscriberAdopted, false},
		{"no stage is ours", with(PropertyLifecycleStage, ""), false, RemovalArchive, "UNSUBSCRIBED", nil, crm.SubscriberUnsubscribed, false},
		{"a deal", with(PropertyDealCount, "2"), false, RemovalArchive, "UNSUBSCRIBED", nil, crm.SubscriberAdopted, false},
		{"no deal", with(PropertyDealCount, "0"), false, RemovalArchive, "UNSUBSCRIBED", nil, crm.SubscriberUnsubscribed, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := &subFake{fake: &fake{subStatus: c.sub, subErr: c.subErr}, props: map[string]map[string]string{}, archived: map[string]bool{"42": c.archived}}
			if c.props != nil {
				f.props["42"] = c.props
			}
			got, err := subProvider(t, f, Config{}).Look(context.Background(), "42", c.removal)
			if (err != nil) != c.wantErr || got != c.want {
				t.Fatalf("got %q, error %v", got, err)
			}
			if err != nil {
				var u *crm.UnclearError
				if !errors.As(err, &u) {
					t.Fatalf("an unclear answer must be an *UnclearError: %v", err)
				}
			}
		})
	}
}

// Remove reads the guard again, then removes as the removal says, by id.
func TestRemove(t *testing.T) {
	ours := map[string]string{PropertyEmail: "a@example.invalid", PropertyLifecycleStage: "lead"}
	for _, c := range []struct {
		name      string
		props     map[string]string
		archived  bool
		removal   string
		want      string
		wantCalls string
	}{
		{"archive", ours, false, RemovalArchive, crm.ResultArchived, "read,archive"},
		{"erase", ours, false, RemovalErase, crm.ResultErased, "read,erase"},
		{"erase of a contact in the recycle bin", ours, true, RemovalErase, crm.ResultErased, "read,erase"},
		{"an archive of an archived contact is done", ours, true, RemovalArchive, crm.SubscriberGone, "read"},
		{"gone", nil, false, RemovalErase, crm.SubscriberGone, "read"},
		{"became a customer since the look", map[string]string{PropertyLifecycleStage: "customer"}, false, RemovalErase, crm.SubscriberAdopted, "read"},
		{"a request is being handled", map[string]string{PropertyAccess: "rejected"}, false, RemovalErase, crm.SubscriberBusy, "read"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := &subFake{fake: &fake{}, props: map[string]map[string]string{}, archived: map[string]bool{"42": c.archived}}
			if c.props != nil {
				f.props["42"] = c.props
			}
			got, err := subProvider(t, f, Config{}).Remove(context.Background(), "42", c.removal)
			if err != nil || got != c.want || strings.Join(f.fake.calls, ",") != c.wantCalls {
				t.Fatalf("got %q, error %v, calls %v", got, err, f.fake.calls)
			}
			if got == crm.ResultErased && f.fake.erased != "42" {
				t.Fatalf("erased %q", f.fake.erased)
			}
		})
	}
}
