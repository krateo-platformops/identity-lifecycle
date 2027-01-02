package idpevents

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"
)

// The samples in testdata/samples are the records the library emits for one event of each kind, with example names
// only. The test writes them when IDPEVENTS_WRITE_SAMPLES is set and otherwise compares what the library emits now
// with the files, so a change of the library or of the mapping shows as a failure here. The observed time is the time of
// the call: it is not fixed, so the files say so instead of holding one.

type sampleRecord struct {
	Timestamp         string         `json:"timestamp"`
	ObservedTimestamp string         `json:"observed_timestamp"`
	EventName         string         `json:"event_name"`
	Severity          string         `json:"severity"`
	Body              string         `json:"body"`
	Attributes        map[string]any `json:"attributes"`
}

type sampleFile struct {
	Description string `json:"description"`
	// NotYet says what the records do not hold yet.
	NotYet  string         `json:"not_in_these_records_yet,omitempty"`
	Records []sampleRecord `json:"records"`
}

type sampleCase struct {
	file  string
	about string
	event UserEvent
	admin *AdminEvent
	twice bool // the same event is written twice, with two different observed times
}

func sampleCases() []sampleCase {
	id := func(n string) string { return "00000000-0000-4000-8000-0000000000" + n }
	login := UserEvent{
		ID: id("01"), Time: at(10 * time.Hour), Type: "LOGIN", ClientID: "example-portal", UserID: "u-alice", IPAddress: "192.0.2.10", SessionID: "example-session-1",
		Details: map[string]string{"auth_method": "openid-connect", "auth_type": "code", "username": "TYPED.Alice", "redirect_uri": "https://app.example.com/cb?code=PLANTED-CODE"},
	}
	horizon := login
	horizon.ID, horizon.Time, horizon.ClientID = id("02"), at(10*time.Hour+5*time.Minute), "horizon"
	failedKnown := UserEvent{
		ID: id("03"), Time: at(11 * time.Hour), Type: "LOGIN_ERROR", ClientID: "example-portal", UserID: "u-alice", IPAddress: "192.0.2.10", Error: "invalid_user_credentials",
		Details: map[string]string{"auth_method": "openid-connect", "username": "TYPED.Alice"},
	}
	failedUnknown := UserEvent{
		ID: id("04"), Time: at(11*time.Hour + time.Minute), Type: "LOGIN_ERROR", ClientID: "example-portal", IPAddress: "2001:db8::10", Error: "user_not_found",
		Details: map[string]string{"auth_method": "openid-connect", "username": "TYPED.Nobody"},
	}
	broker := login
	broker.ID, broker.Time = id("05"), at(12*time.Hour)
	broker.Details = map[string]string{"identity_provider": "corp", "identity_provider_identity": "TYPED.Alice", "redirect_uri": "https://app.example.com/cb?code=PLANTED-CODE"}
	brokerFailed := UserEvent{
		ID: id("06"), Time: at(12*time.Hour + time.Minute), Type: "IDENTITY_PROVIDER_FIRST_LOGIN_ERROR", ClientID: "example-portal", IPAddress: "192.0.2.11", Error: "federated_identity_account_exists",
		Details: map[string]string{"identity_provider": "corp", "username": "TYPED.Alice"},
	}
	job := login
	job.ID, job.Time, job.ClientID, job.UserID = id("07"), at(13*time.Hour), "example-job", "u-svc"
	again := login
	again.ID, again.Time = id("16"), at(10*time.Hour+4*time.Minute) // the same person, application and session, a few minutes later
	noSession := login
	noSession.ID, noSession.Time, noSession.SessionID = id("17"), at(10*time.Hour+30*time.Minute), ""
	exchangeFailed := UserEvent{
		ID: id("18"), Time: at(16 * time.Hour), Type: "CODE_TO_TOKEN_ERROR", ClientID: "example-portal", UserID: "u-alice", IPAddress: "192.0.2.10", SessionID: "example-session-2", Error: "invalid_code",
		Details: map[string]string{"grant_type": "authorization_code", "code_id": "PLANTED-CODE"},
	}
	afterFailure := login
	afterFailure.ID, afterFailure.Time, afterFailure.SessionID = id("19"), at(16*time.Hour+2*time.Minute), "example-session-2"
	account := func(n, typ string, d map[string]string) UserEvent {
		return UserEvent{ID: id(n), Time: at(14 * time.Hour), Type: typ, ClientID: "account-console", UserID: "u-alice", IPAddress: "192.0.2.10", Details: d}
	}
	// link is an event about an account and an outside provider (Keycloak's own detail names; the person's name at that provider is planted).
	link := func(n, typ, errCode string, extra map[string]string) UserEvent {
		det := map[string]string{"identity_provider": "corp", "identity_provider_identity": "TYPED.Alice", "previous_identity_provider_identity": "TYPED.OldAlice", "username": "TYPED.Alice", "email": "alice@example.com"}
		for k, v := range extra {
			det[k] = v
		}
		return UserEvent{ID: id(n), Time: at(14*time.Hour + 30*time.Minute), Type: typ, ClientID: "account-console", UserID: "u-alice", IPAddress: "192.0.2.10", SessionID: "example-session-1", Error: errCode, Details: det}
	}
	takenOver := UserEvent{ID: id("28"), Time: at(18 * time.Hour), Type: "IMPERSONATE", UserID: "u-alice", IPAddress: "192.0.2.20", SessionID: "example-session-3",
		Details: map[string]string{"impersonator_id": "u-admin", "impersonator": "admin-bob", "impersonator_realm": "example"}}
	takenOverFromOutside := takenOver
	takenOverFromOutside.ID, takenOverFromOutside.Details = id("29"), map[string]string{"impersonator_id": "u-main", "impersonator": "main-admin", "impersonator_realm": "master"}
	afterTakeover := login
	afterTakeover.ID, afterTakeover.Time, afterTakeover.SessionID = id("30"), at(18*time.Hour+time.Minute), "example-session-3"
	afterTakeover.Details = map[string]string{"impersonator_id": "u-main", "impersonator": "main-admin", "username": "TYPED.Alice"}
	change := func(n, op, kind, path string) *AdminEvent {
		e := adminEvent(0, 19*time.Hour, op, kind, path)
		e.ID = id(n)
		return &e
	}
	byProgram := change("38", "CREATE", "GROUP_MEMBERSHIP", "users/u-alice/groups/g-team")
	byProgram.AuthDetails.RealmID, byProgram.AuthDetails.ClientID, byProgram.AuthDetails.UserID = "r-main", "c-kog", "u-kog"
	byOutsider := change("39", "UPDATE", "USER", "users/u-alice")
	byOutsider.AuthDetails.RealmID, byOutsider.AuthDetails.UserID = "r-main", "u-main"
	return []sampleCase{
		{file: "01-signin-portal-success", about: "A successful sign-in to a portal client (the application that writes its own audit records too)", event: login},
		{file: "02-signin-other-application-success", about: "A successful sign-in of the same person to another application: the same user.id, another client_id", event: horizon},
		{file: "03-signin-failed-known-person", about: "A failed sign-in of a person the provider knows: the person is named from the account's id, never from what was typed", event: failedKnown},
		{file: "04-signin-failed-unknown-name", about: "A failed sign-in with a name nobody has: no name and no id, nothing that was typed", event: failedUnknown},
		{file: "05-signin-written-twice", about: "The same provider event written twice (a restart between the collector and the stored position): the same krateo.audit.source_event.id, two different observed times", event: login, twice: true},
		{file: "06-signin-through-outside-provider-success", about: "A successful sign-in through an outside identity provider", event: broker},
		{file: "07-signin-through-outside-provider-refused", about: "A refused first sign-in through an outside identity provider: the only event of that attempt", event: brokerFailed},
		{file: "08-signin-service-account", about: "A sign-in of a service account (the client of a program): actor class service", event: job},
		{file: "17-signin-same-session-again", about: "A second sign-in of the same person to the same application in the SAME session, a few minutes after the first (file 01): two event ids, one session id", event: again},
		{file: "18-signin-without-session", about: "A sign-in whose event carries no session id", event: noSession},
		{file: "19-code-exchange-failed", about: "The last step of a sign-in failed (CODE_TO_TOKEN_ERROR): kept, never hidden behind a success", event: exchangeFailed},
		{file: "20-signin-after-failed-exchange", about: "Two minutes after file 19, a successful sign-in in the same session at the same application", event: afterFailure},
		{file: "09-signout", about: "A sign-out", event: account("08", "LOGOUT", nil)},
		{file: "10-credential-set", about: "A credential was set; only its kind is stated", event: account("09", "UPDATE_CREDENTIAL", map[string]string{"credential_type": "otp"})},
		{file: "11-credential-removed", about: "A credential was removed; only its kind is stated", event: account("10", "REMOVE_CREDENTIAL", map[string]string{"credential_type": "webauthn"})},
		{file: "12-reset-requested", about: "A password reset was asked for: no actor (anybody can ask), the account is what it is about", event: account("11", "SEND_RESET_PASSWORD", map[string]string{"username": "TYPED.Alice"})},
		{file: "13-email-changed", about: "An address was changed; never the address", event: account("12", "UPDATE_EMAIL", map[string]string{"previous_email": "old@example.com", "updated_email": "alice@example.com"})},
		{file: "14-email-verified", about: "An address was verified; never the address", event: account("13", "VERIFY_EMAIL", map[string]string{"email": "alice@example.com"})},
		{file: "15-profile-changed", about: "A profile was changed; only the names of the changed fields", event: account("14", "UPDATE_PROFILE", map[string]string{"previous_firstName": "PLANTED-OLD-VALUE", "updated_firstName": "PLANTED-NEW-VALUE"})},
		{file: "21-provider-linked", about: "An outside identity provider was linked to an account (a first sign-in into an existing account, or a person adding one): the alias of the provider, never the person's name or id at that provider", event: link("20", "FEDERATED_IDENTITY_LINK", "", nil)},
		{file: "22-provider-linked-failed", about: "A link to an outside identity provider failed: the provider's code for why", event: link("21", "FEDERATED_IDENTITY_LINK_ERROR", "session_expired", nil)},
		{file: "23-provider-unlinked-by-override", about: "The old link of an account to an outside provider was removed so that a new one could be made: exactly one unlink. A link record follows (file 21) only if the new link worked", event: link("22", "FEDERATED_IDENTITY_OVERRIDE_LINK", "", nil)},
		{file: "24-provider-unlinked-by-the-person", about: "A person removed the link of their account to an outside provider", event: link("23", "REMOVE_FEDERATED_IDENTITY", "", nil)},
		{file: "25-account-created-through-outside-provider", about: "An account came into being through a first sign-in through an outside provider: the alias of that provider", event: link("24", "REGISTER", "", map[string]string{"register_method": "broker"})},
		{file: "26-account-created-by-self-registration", about: "An account came into being by self-registration: no provider", event: link("25", "REGISTER", "", map[string]string{"register_method": "form"})},
		{file: "27-registration-switched-off", about: "A registration was tried while registration is switched off: anybody can make it, so no actor and no account", event: UserEvent{ID: id("26"), Time: at(17 * time.Hour), Type: "REGISTER_ERROR", ClientID: "example-portal", IPAddress: "192.0.2.12", Error: "registration_disabled", Details: map[string]string{"register_method": "form", "username": "TYPED.Nobody", "email": "nobody@example.com"}}},
		{file: "28-registration-failed", about: "A registration that failed (the address is already in use): no account, nothing that was typed", event: UserEvent{ID: id("27"), Time: at(17*time.Hour + time.Minute), Type: "REGISTER_ERROR", ClientID: "example-portal", IPAddress: "192.0.2.12", Error: "email_in_use", Details: map[string]string{"register_method": "form", "username": "TYPED.Nobody", "email": "alice@example.com"}}},
		{file: "16-setup-link-refused", about: "A set-up or reset link that was refused: an expired one", event: UserEvent{ID: id("15"), Time: at(15 * time.Hour), Type: "EXECUTE_ACTION_TOKEN_ERROR", ClientID: "account-console", UserID: "u-alice", IPAddress: "192.0.2.10", Error: "expired_code"}},
		{file: "29-account-taken-over", about: "An administrator opened a session as another person: the administrator is the actor, the account is what it is about", event: takenOver},
		{file: "30-account-taken-over-by-an-administrator-of-another-realm", about: "The same by an administrator of the administration realm: the realm of the actor is stated", event: takenOverFromOutside},
		{file: "31-signin-in-a-session-taken-over", about: "A sign-in to an application in such a session: user.id says whose session it is, impersonator.* who acted", event: afterTakeover},
		{file: "40-admin-person-made-with-groups", about: "An administrator made an account together with its groups: the provider has one event and no word of the groups, so the record says which groups the account had when the event was read", admin: change("31", "CREATE", "USER", "users/u-alice")},
		{file: "41-admin-person-made-and-gone", about: "An account was made and is gone by the time of reading: its name and its groups are not known, which is not the same as none", admin: change("32", "CREATE", "USER", "users/u-gone")},
		{file: "42-admin-person-joins-a-group", about: "An administrator put a person into a group: the person, the group's id and its path at the time of reading", admin: change("33", "CREATE", "GROUP_MEMBERSHIP", "users/u-alice/groups/g-team")},
		{file: "43-admin-person-leaves-a-group-that-is-gone", about: "A person was taken out of a group that is gone by the time of reading: the group's id, and that its path is not known", admin: change("34", "DELETE", "GROUP_MEMBERSHIP", "users/u-alice/groups/g-gone")},
		{file: "44-admin-password-set", about: "An administrator set a person's password", admin: change("35", "ACTION", "USER", "users/u-alice/reset-password")},
		{file: "45-admin-client-changed", about: "An administrator changed a client: about no person", admin: change("36", "UPDATE", "CLIENT", "clients/c-app")},
		{file: "46-admin-realm-settings", about: "An administrator changed the realm's general settings: the provider gives no path, and the record says so", admin: change("37", "UPDATE", "REALM", "")},
		{file: "47-admin-change-by-a-listed-program", about: "A change made by a program the installation has listed: actor class service", admin: byProgram},
		{file: "48-admin-change-by-an-administrator-of-another-realm", about: "A change by an administrator of the administration realm whom the reader may not look up: the id and the realm, no name, class not known", admin: byOutsider},
	}
}

func TestSamplesAreTheRecordsTheLibraryEmits(t *testing.T) {
	write := os.Getenv("IDPEVENTS_WRITE_SAMPLES") != ""
	src := &fakeSource{accounts: map[string]Account{"u-alice": {Name: "alice"}, "u-svc": {Name: "service-account-example-job"}}, accountErr: map[string]error{}}
	for _, c := range sampleCases() {
		t.Run(c.file, func(t *testing.T) {
			sink, got := realSink()
			m, err := (&Mapper{Src: src, Programs: testPrograms()}).Map(context.Background(), "example", c.event)
			if c.admin != nil {
				f := &AdminFeed{Src: newAdminSource(), Programs: testPrograms(), AdministrationRealm: "master"}
				m, err = f.begin(nil).mapEntry(context.Background(), "example", entry{admin: c.admin})
			}
			if err != nil || m.Skip != "" {
				t.Fatalf("map: skip %q, err %v", m.Skip, err)
			}
			n := 1
			if c.twice {
				n = 2
			}
			for i := 0; i < n; i++ {
				if i > 0 {
					time.Sleep(2 * time.Millisecond)
				}
				if err := sink.Emit(context.Background(), m.Event); err != nil {
					t.Fatalf("emit: %v", err)
				}
			}
			if err := sink.Flush(context.Background()); err != nil {
				t.Fatal(err)
			}
			if len(got.recs) != n {
				t.Fatalf("%d records, want %d", len(got.recs), n)
			}
			file := sampleFile{Description: c.about}
			for i := range got.recs {
				r := &got.recs[i]
				rec := sampleRecord{
					Timestamp: r.Timestamp().UTC().Format(time.RFC3339Nano), ObservedTimestamp: "<the time of the call: not fixed>",
					EventName: r.EventName(), Severity: r.Severity().String(), Body: r.Body().String(), Attributes: map[string]any{},
				}
				if c.twice {
					rec.ObservedTimestamp = []string{"<the time of the first call>", "<the time of the second call: later than the first>"}[i]
				}
				r.WalkAttributes(func(kv attribute.KeyValue) bool {
					rec.Attributes[string(kv.Key)] = kv.Value.AsInterface()
					return true
				})
				file.Records = append(file.Records, rec)
			}
			if c.twice {
				a, b := got.recs[0].ObservedTimestamp(), got.recs[1].ObservedTimestamp()
				if !b.After(a) {
					t.Fatalf("the two observed times do not differ: %v %v", a, b)
				}
				if file.Records[0].Attributes["krateo.audit.source_event.id"] != file.Records[1].Attributes["krateo.audit.source_event.id"] {
					t.Fatal("the two records are not of one event")
				}
			}
			var out bytes.Buffer
			enc := json.NewEncoder(&out)
			enc.SetEscapeHTML(false)
			enc.SetIndent("", "  ")
			if err := enc.Encode(file); err != nil {
				t.Fatal(err)
			}
			if leaked := leaks(out.String()); len(leaked) > 0 {
				t.Fatalf("a planted value is in the sample: %v", leaked)
			}
			path := filepath.Join("testdata", "samples", c.file+".json")
			if write {
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, out.Bytes(), 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(path)
			if err != nil {
				// The record is printed so that the file can be taken from the log of a run that has none.
				t.Fatalf("%v (write the samples with IDPEVENTS_WRITE_SAMPLES=1)\nSAMPLE-BEGIN %s\n%sSAMPLE-END %s", err, path, out.Bytes(), path)
			}
			if !bytes.Equal(want, out.Bytes()) {
				t.Fatalf("the record is not the sample %s any more:\nwant:\n%s\ngot:\n%s", path, want, out.Bytes())
			}
		})
	}
}
