package idpevents

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing/auditingtest"
)

// outsideMarker is a value that stands for what must never reach a record: the person's name or id at the outside provider,
// typed names and addresses, the redirect, the session id. It is put in every place of an event that is not on the
// reader's allow-list, and the whole of every record is searched for it.
const outsideMarker = "PLANTED-OUTSIDE-IDENTITY"

// everyOtherDetail fills the details a real event of this kind carries with planted values (Keycloak's own names).
func everyOtherDetail(d map[string]string) map[string]string {
	if d == nil {
		d = map[string]string{}
	}
	for _, k := range []string{"identity_provider_identity", "previous_identity_provider_identity", "username", "email", "first_name",
		"last_name", "redirect_uri", "code_id", "existing_username", "existing_email", "reason", "auth_method", "auth_type", "token_id"} {
		d[k] = outsideMarker + "-" + k
	}
	return d
}

type wantRecord struct {
	action  string
	outcome string
	code    string
	broker  string
	skip    string
}

// tableRow is one event of the provider and what the reader makes of it.
type tableRow struct {
	typ     string
	user    string
	err     string
	details map[string]string
	want    wantRecord
	// notWanted marks a type the realm does not need to store: its events get no record or are not of the table.
	notWanted bool
}

func det(kv ...string) map[string]string {
	m := map[string]string{}
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	return m
}

// rows is EVERY wanted type with an event of it, then the types that are deliberately no record.
func rows() []tableRow {
	const alice = "u-alice"
	sign, signOut := audit.ActionIDPSignin, audit.ActionIDPSignout
	ok, bad, den := audit.OutcomeSuccess, audit.OutcomeFailure, audit.OutcomeDenied
	return []tableRow{
		{typ: "LOGIN", user: alice, want: wantRecord{action: sign, outcome: ok}},
		{typ: "LOGIN_ERROR", err: "user_not_found", want: wantRecord{action: sign, outcome: den, code: "user_not_found"}},
		{typ: "LOGOUT", user: alice, want: wantRecord{action: signOut, outcome: ok}},
		{typ: "LOGOUT_ERROR", user: alice, err: "invalid_token", want: wantRecord{action: signOut, outcome: bad, code: "invalid_token"}},
		{typ: "CODE_TO_TOKEN_ERROR", err: "invalid_code", want: wantRecord{action: sign, outcome: bad, code: "invalid_code"}},
		{typ: "EXECUTE_ACTIONS_ERROR", err: "expired_code", want: wantRecord{action: audit.ActionIDPSetupLinkUsed, outcome: bad, code: "expired_code"}},
		{typ: "EXECUTE_ACTION_TOKEN_ERROR", err: "invalid_token", want: wantRecord{action: audit.ActionIDPSetupLinkUsed, outcome: bad, code: "invalid_token"}},
		{typ: "RESET_PASSWORD_ERROR", err: "invalid_token", want: wantRecord{action: audit.ActionIDPSetupLinkUsed, outcome: bad, code: "invalid_token"}},
		{typ: "IDENTITY_PROVIDER_LOGIN_ERROR", err: "identity_provider_login_failure", details: det("identity_provider", "corp"), want: wantRecord{action: sign, outcome: bad, code: "identity_provider_login_failure", broker: "corp"}},
		{typ: "IDENTITY_PROVIDER_FIRST_LOGIN_ERROR", err: "federated_identity_account_exists", details: det("identity_provider", "corp"), want: wantRecord{action: sign, outcome: bad, code: "federated_identity_account_exists", broker: "corp"}},
		{typ: "IDENTITY_PROVIDER_POST_LOGIN_ERROR", err: "invalid_user_credentials", details: det("identity_provider", "corp"), want: wantRecord{action: sign, outcome: bad, code: "invalid_user_credentials", broker: "corp"}},
		{typ: "IDENTITY_PROVIDER_RESPONSE_ERROR", err: "invalid_code", details: det("identity_provider", "corp"), want: wantRecord{action: sign, outcome: bad, code: "invalid_code", broker: "corp"}},
		{typ: "UPDATE_CREDENTIAL", user: alice, details: det("credential_type", "otp"), want: wantRecord{action: audit.ActionIDPCredentialSet, outcome: ok}},
		{typ: "UPDATE_CREDENTIAL_ERROR", user: alice, err: "invalid_input", want: wantRecord{action: audit.ActionIDPCredentialSet, outcome: bad, code: "invalid_input"}},
		{typ: "REMOVE_CREDENTIAL", user: alice, details: det("credential_type", "otp"), want: wantRecord{action: audit.ActionIDPCredentialRemoved, outcome: ok}},
		{typ: "REMOVE_CREDENTIAL_ERROR", user: alice, err: "invalid_input", want: wantRecord{action: audit.ActionIDPCredentialRemoved, outcome: bad, code: "invalid_input"}},
		{typ: "SEND_RESET_PASSWORD", user: alice, want: wantRecord{action: audit.ActionIDPResetRequested, outcome: ok}},
		{typ: "SEND_RESET_PASSWORD_ERROR", err: "user_not_found", want: wantRecord{action: audit.ActionIDPResetRequested, outcome: bad, code: "user_not_found"}},
		{typ: "UPDATE_EMAIL", user: alice, want: wantRecord{action: audit.ActionIDPEmailChanged, outcome: ok}},
		{typ: "UPDATE_EMAIL_ERROR", user: alice, err: "invalid_input", want: wantRecord{action: audit.ActionIDPEmailChanged, outcome: bad, code: "invalid_input"}},
		{typ: "VERIFY_EMAIL", user: alice, want: wantRecord{action: audit.ActionIDPEmailVerified, outcome: ok}},
		{typ: "VERIFY_EMAIL_ERROR", user: alice, err: "invalid_code", want: wantRecord{action: audit.ActionIDPEmailVerified, outcome: bad, code: "invalid_code"}},
		{typ: "UPDATE_PROFILE", user: alice, details: det("previous_firstName", "x", "updated_firstName", "y"), want: wantRecord{action: audit.ActionIDPProfileChanged, outcome: ok}},
		{typ: "UPDATE_PROFILE_ERROR", user: alice, err: "invalid_input", want: wantRecord{action: audit.ActionIDPProfileChanged, outcome: bad, code: "invalid_input"}},

		// The links of an account to an outside provider, and the accounts that come into being.
		{typ: "FEDERATED_IDENTITY_LINK", user: alice, details: det("identity_provider", "corp"), want: wantRecord{action: audit.ActionIDPProviderLinked, outcome: ok, broker: "corp"}},
		{typ: "FEDERATED_IDENTITY_LINK_ERROR", user: alice, err: "session_expired", details: det("identity_provider", "corp"), want: wantRecord{action: audit.ActionIDPProviderLinked, outcome: bad, code: "session_expired", broker: "corp"}},
		{typ: "FEDERATED_IDENTITY_OVERRIDE_LINK", user: alice, details: det("identity_provider", "corp"), want: wantRecord{action: audit.ActionIDPProviderUnlinked, outcome: ok, broker: "corp"}},
		{typ: "REMOVE_FEDERATED_IDENTITY", user: alice, details: det("identity_provider", "corp"), want: wantRecord{action: audit.ActionIDPProviderUnlinked, outcome: ok, broker: "corp"}},
		{typ: "REGISTER", user: alice, details: det("register_method", "broker", "identity_provider", "corp"), want: wantRecord{action: audit.ActionIDPAccountCreated, outcome: ok, broker: "corp"}},
		{typ: "REGISTER_ERROR", err: "email_in_use", want: wantRecord{action: audit.ActionIDPAccountCreated, outcome: bad, code: "email_in_use"}},

		// Deliberately no record (and not wanted): the success of a step another record already says, a provider's older copy,
		// a mail that was sent, a step that is no sign-in.
		{typ: "CODE_TO_TOKEN", user: alice, notWanted: true, want: wantRecord{skip: SkipNoRecordOnSuccess}},
		{typ: "IDENTITY_PROVIDER_LOGIN", user: alice, notWanted: true, want: wantRecord{skip: SkipNoRecordOnSuccess}},
		{typ: "IDENTITY_PROVIDER_FIRST_LOGIN", user: alice, notWanted: true, want: wantRecord{skip: SkipNoRecordOnSuccess}},
		{typ: "IDENTITY_PROVIDER_POST_LOGIN", user: alice, notWanted: true, want: wantRecord{skip: SkipNoRecordOnSuccess}},
		{typ: "IDENTITY_PROVIDER_RESPONSE", user: alice, notWanted: true, want: wantRecord{skip: SkipNoRecordOnSuccess}},
		{typ: "EXECUTE_ACTIONS", user: alice, notWanted: true, want: wantRecord{skip: SkipNoRecordOnSuccess}},
		{typ: "EXECUTE_ACTION_TOKEN", user: alice, notWanted: true, want: wantRecord{skip: SkipNoRecordOnSuccess}},
		{typ: "RESET_PASSWORD", user: alice, notWanted: true, want: wantRecord{skip: SkipNoRecordOnSuccess}},
		{typ: "UPDATE_PASSWORD", user: alice, notWanted: true, want: wantRecord{skip: SkipDuplicate}},
		{typ: "UPDATE_TOTP", user: alice, notWanted: true, want: wantRecord{skip: SkipDuplicate}},
		{typ: "REMOVE_TOTP", user: alice, notWanted: true, want: wantRecord{skip: SkipDuplicate}},
		{typ: "SEND_VERIFY_EMAIL", user: alice, notWanted: true, want: wantRecord{skip: SkipNotInTable}},
		{typ: "SEND_IDENTITY_PROVIDER_LINK", user: alice, notWanted: true, want: wantRecord{skip: SkipNotInTable}},
		{typ: "IDENTITY_PROVIDER_RETRIEVE_TOKEN", user: alice, notWanted: true, want: wantRecord{skip: SkipNotInTable}},
		{typ: "IDENTITY_PROVIDER_LINK_ACCOUNT", user: alice, notWanted: true, want: wantRecord{skip: SkipNotInTable}},
		{typ: "CLIENT_INITIATED_ACCOUNT_LINKING", user: alice, notWanted: true, want: wantRecord{skip: SkipNotInTable}},
		{typ: "REFRESH_TOKEN", user: alice, notWanted: true, want: wantRecord{skip: SkipNotInTable}},
	}
}

func (r tableRow) event(i int) UserEvent {
	return UserEvent{
		ID:        fmt.Sprintf("00000000-0000-4000-8000-%012d", i+1),
		Time:      time.Now().Add(-time.Minute).UnixMilli(),
		Type:      r.typ,
		ClientID:  "example-portal",
		UserID:    r.user,
		IPAddress: "192.0.2.10",
		SessionID: "example-session-id",
		Error:     r.err,
		Details:   everyOtherDetail(r.details),
	}
}

// Every type of WantedTypes is in the table, every type of the table that gets a record is wanted, and what each
// becomes is what the table says: the one place that says it.
func TestEveryWantedTypeBecomesTheRecordTheTableSaysAndNothingElseDoes(t *testing.T) {
	m := fixtureMapper()
	var inTable []string
	for i, r := range rows() {
		got, err := m.Map(context.Background(), "example", r.event(i))
		if err != nil {
			t.Fatalf("%s: %v", r.typ, err)
		}
		if got.Skip != r.want.skip {
			t.Fatalf("%s: skip %q, want %q", r.typ, got.Skip, r.want.skip)
		}
		wanted := slices.Contains(WantedTypes(), r.typ)
		if r.notWanted == wanted {
			t.Fatalf("%s: the table says notWanted=%v, WantedTypes says %v", r.typ, r.notWanted, wanted)
		}
		if r.want.skip != "" {
			continue
		}
		inTable = append(inTable, r.typ)
		ev := got.Event
		if ev.Action != r.want.action || ev.Outcome != r.want.outcome || ev.IdentityProvider.ErrorCode != r.want.code || ev.IdentityProvider.Broker != r.want.broker {
			t.Fatalf("%s: got action %s outcome %s code %q broker %q, want %+v", r.typ, ev.Action, ev.Outcome, ev.IdentityProvider.ErrorCode, ev.IdentityProvider.Broker, r.want)
		}
		if ev.IdentityProvider.SessionSHA256 != "647036fec4233804e508628db8108f47e818508b2de6b459f56114dccc262c9a" {
			t.Fatalf("%s: the session hash is %q, not the library's hash of the session id", r.typ, ev.IdentityProvider.SessionSHA256)
		}
	}
	slices.Sort(inTable)
	if want := WantedTypes(); !slices.Equal(inTable, want) {
		t.Fatalf("the table covers %v\nWantedTypes is %v", inTable, want)
	}
}

// What the table makes goes through the real library and over the wire, and the schema's own check passes it; the
// control (the same file without a key the schema requires) must fail it.
func TestEveryRecordOfTheTablePassesAuditschemaAndTheControlFails(t *testing.T) {
	col, lp := auditingtest.NewCollectorProvider(t)
	em := NewEmitter(lp, nil)
	m := fixtureMapper()
	n := 0
	for i, r := range rows() {
		got, err := m.Map(context.Background(), "example", r.event(i))
		if err != nil {
			t.Fatal(err)
		}
		if got.Skip != "" {
			continue
		}
		if err := em.EmitChecked(context.Background(), got.Event); err != nil {
			t.Fatalf("%s: the library refuses the record: %v", r.typ, err)
		}
		n++
	}
	if err := lp.ForceFlush(context.Background()); err != nil {
		t.Fatal(err)
	}
	col.CheckAuditschemaFor(t, audit.WriterIdentityProvider, n, audit.KeyIdentityProviderRealm)
}

// Nothing planted in the event's other details, nor the session id itself, is anywhere in any record.
func TestNothingPlantedReachesAnyRecordOfTheTable(t *testing.T) {
	sink, c := realSink()
	m := fixtureMapper()
	n := 0
	for i, r := range rows() {
		e := r.event(i)
		// The error of an event that is a sentence, an address or a name is not a code: it becomes "other".
		if e.Error != "" && i%2 == 0 {
			e.Error = outsideMarker + " could not be found"
		}
		e.IPAddress = "192.0.2.10"
		got, err := m.Map(context.Background(), "example", e)
		if err != nil {
			t.Fatal(err)
		}
		if got.Skip != "" {
			continue
		}
		if err := sink.Emit(context.Background(), got.Event); err != nil {
			t.Fatalf("%s: %v", r.typ, err)
		}
		n++
	}
	if err := sink.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	all := dump(c)
	if len(c.recs) != n {
		t.Fatalf("%d records, want %d", len(c.recs), n)
	}
	for _, v := range []string{outsideMarker, strings.ToLower(outsideMarker), "example-session-id"} {
		if strings.Contains(all, v) {
			t.Fatalf("%q reached a record:\n%s", v, all)
		}
	}
	// Control: the same search finds the marker when a field that IS written carries it (the application's name).
	sink2, c2 := realSink()
	ev := mapOne(t, UserEvent{Type: "LOGIN", UserID: "u-alice", ClientID: outsideMarker}).Event
	if err := sink2.Emit(context.Background(), ev); err != nil {
		t.Fatal(err)
	}
	if err := sink2.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(dump(c2), outsideMarker) {
		t.Fatal("control: the search does not find a marker that is written")
	}
}

func mapOne(t *testing.T, e UserEvent) Mapped {
	t.Helper()
	e.ID = "00000000-0000-4000-8000-000000000001"
	e.Time = time.Now().Add(-time.Minute).UnixMilli()
	m, err := fixtureMapper().Map(context.Background(), "example", e)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestALinkOrAnUnlinkThatSucceededNamesTheProviderOrIsCountedNotWritten(t *testing.T) {
	for _, typ := range []string{"FEDERATED_IDENTITY_LINK", "FEDERATED_IDENTITY_OVERRIDE_LINK", "REMOVE_FEDERATED_IDENTITY"} {
		if m := mapOne(t, UserEvent{Type: typ, UserID: "u-alice"}); m.Skip != SkipNoProviderAlias {
			t.Fatalf("%s without a provider: %+v", typ, m)
		}
		if m := mapOne(t, UserEvent{Type: typ, Details: det("identity_provider", "corp")}); m.Skip != SkipNoAccount {
			t.Fatalf("%s without an account: %+v", typ, m)
		}
	}
	// A link that failed may not know the provider: the schema requires the alias on a success only.
	m := mapOne(t, UserEvent{Type: "FEDERATED_IDENTITY_LINK_ERROR", Error: "session_expired"})
	if m.Skip != "" || m.Event.IdentityProvider.Broker != "" || m.Event.Outcome != audit.OutcomeFailure || m.Event.Action != audit.ActionIDPProviderLinked {
		t.Fatalf("%+v", m)
	}
}

// One event of the provider is one record. An override writes the unlink, and the link event that follows when the new
// link worked is a record of its own; when the new link failed no link event comes, and the trail holds an unlink with
// no link after it: the old link was removed and the new one failed.
func TestAnOverrideIsExactlyOneUnlinkAndTheLinkThatFollowsIsOneLink(t *testing.T) {
	over := mapOne(t, UserEvent{Type: "FEDERATED_IDENTITY_OVERRIDE_LINK", UserID: "u-alice", Details: everyOtherDetail(det("identity_provider", "corp"))})
	link := mapOne(t, UserEvent{Type: "FEDERATED_IDENTITY_LINK", UserID: "u-alice", Details: everyOtherDetail(det("identity_provider", "corp"))})
	if over.Skip != "" || over.Event.Action != audit.ActionIDPProviderUnlinked || over.Event.IdentityProvider.Broker != "corp" {
		t.Fatalf("%+v", over)
	}
	if link.Skip != "" || link.Event.Action != audit.ActionIDPProviderLinked || link.Event.IdentityProvider.Broker != "corp" {
		t.Fatalf("%+v", link)
	}
	if over.Event.AffectedUserUID != "u-alice" || over.Event.AffectedUser != "alice" || link.Event.AffectedUserUID != "u-alice" {
		t.Fatalf("the affected account is required on a success: %+v %+v", over.Event, link.Event)
	}
}

func TestARegisteredAccountNamesTheProviderOnlyWhenItCameThroughOne(t *testing.T) {
	brokered := mapOne(t, UserEvent{Type: "REGISTER", UserID: "u-alice", Details: everyOtherDetail(det("register_method", "broker", "identity_provider", "corp"))})
	if brokered.Skip != "" || brokered.Event.IdentityProvider.Broker != "corp" || brokered.Event.Action != audit.ActionIDPAccountCreated {
		t.Fatalf("%+v", brokered)
	}
	// A self-registered account never names a provider, even if the event carried a provider detail.
	for _, method := range []string{"form", "", "other"} {
		self := mapOne(t, UserEvent{Type: "REGISTER", UserID: "u-alice", Details: everyOtherDetail(det("register_method", method, "identity_provider", "corp"))})
		if self.Skip != "" || self.Event.IdentityProvider.Broker != "" {
			t.Fatalf("method %q: %+v", method, self)
		}
	}
	// register_method broker without an alias: the schema requires it on a success, so the event is counted, not written.
	if m := mapOne(t, UserEvent{Type: "REGISTER", UserID: "u-alice", Details: det("register_method", "broker")}); m.Skip != SkipNoProviderAlias {
		t.Fatalf("%+v", m)
	}
	// An account that is named by no account is not written either.
	if m := mapOne(t, UserEvent{Type: "REGISTER", Details: det("register_method", "form")}); m.Skip != SkipNoAccount {
		t.Fatalf("%+v", m)
	}
}

func TestARegistrationThatIsSwitchedOffIsDeniedLikeASignInWithAnUnknownNameAndNamesNobody(t *testing.T) {
	m := mapOne(t, UserEvent{Type: "REGISTER_ERROR", Error: "registration_disabled", Details: everyOtherDetail(det("register_method", "form"))})
	ev := m.Event
	if m.Skip != "" || ev.Action != audit.ActionIDPAccountCreated || ev.Outcome != audit.OutcomeDenied || ev.IdentityProvider.ErrorCode != "registration_disabled" {
		t.Fatalf("%+v", m)
	}
	if ev.UserID != "" || ev.UserName != "" || ev.AffectedUser != "" || ev.AffectedUserUID != "" || ev.IdentityProvider.Broker != "" {
		t.Fatalf("a refused registration has no actor and no account: %+v", ev)
	}
	other := mapOne(t, UserEvent{Type: "REGISTER_ERROR", Error: "username_in_use"})
	if other.Event.Outcome != audit.OutcomeFailure {
		t.Fatalf("%+v", other)
	}
}
