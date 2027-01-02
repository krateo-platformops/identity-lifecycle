package idpevents

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
)

func fixtureByID(t *testing.T) map[int]UserEvent {
	t.Helper()
	out := map[int]UserEvent{}
	for _, e := range loadFixture(t) {
		var n int
		if _, err := fmt.Sscanf(e.ID, "00000000-0000-4000-8000-%d", &n); err != nil {
			t.Fatal(err)
		}
		out[n] = e
	}
	return out
}

func fixtureMapper() *Mapper {
	return &Mapper{Programs: testPrograms(), Src: &fakeSource{
		accounts: map[string]Account{
			"u-alice": {Name: "alice"},
			"u-bob":   {Name: "bob"},
			"u-svc":   {Name: "service-account-example-job"},
		},
		accountErr: map[string]error{},
	}}
}

func mapFixture(t *testing.T, n int) Mapped {
	t.Helper()
	e, ok := fixtureByID(t)[n]
	if !ok {
		t.Fatalf("no fixture %d", n)
	}
	m, err := fixtureMapper().Map(context.Background(), "example", e)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestASignInIsNamedFromTheLookupNeverFromWhatWasTyped(t *testing.T) {
	m := mapFixture(t, 1)
	ev := m.Event
	if m.Skip != "" || ev.Action != audit.ActionIDPSignin || ev.Outcome != audit.OutcomeSuccess {
		t.Fatalf("%+v", m)
	}
	if ev.UserName != "alice" || ev.UserID != "u-alice" || ev.ActorClass != audit.ClassHuman {
		t.Fatalf("the person is the account looked up by id: %+v", ev)
	}
	if ev.IdentityProvider.Realm != "example" || ev.IdentityProvider.ClientID != "example-portal" || ev.ClientAddress != "192.0.2.10" {
		t.Fatalf("%+v", ev)
	}
	if ev.SourceEvent.ID != "00000000-0000-4000-8000-000000000001" || ev.SourceEvent.Type != "LOGIN" {
		t.Fatalf("%+v", ev.SourceEvent)
	}
	if len(ev.AuthenticationMethods) != 0 {
		t.Fatalf("a password sign-in states no method: %v", ev.AuthenticationMethods)
	}
}

func TestABrokeredSignInNamesTheBrokerAndAnIPv6AddressIsCanonical(t *testing.T) {
	ev := mapFixture(t, 2).Event
	if ev.IdentityProvider.Broker != "example-upstream" || fmt.Sprint(ev.AuthenticationMethods) != "["+audit.AuthenticationMethodExternalIDP+"]" {
		t.Fatalf("%+v", ev)
	}
	if ev.ClientAddress != "2001:db8::1" {
		t.Fatalf("address %q", ev.ClientAddress)
	}
}

func TestAFailedSignInWithAnUnknownAccountHasNoActorAndNoTypedName(t *testing.T) {
	ev := mapFixture(t, 3).Event
	if ev.Action != audit.ActionIDPSignin || ev.Outcome != audit.OutcomeDenied || ev.IdentityProvider.ErrorCode != "user_not_found" {
		t.Fatalf("%+v", ev)
	}
	if ev.UserID != "" || ev.UserName != "" || ev.ActorClass != "" {
		t.Fatalf("no actor expected: %+v", ev)
	}
	if text := fmt.Sprintf("%+v", ev); strings.Contains(text, "TYPED") {
		t.Fatalf("a typed name reached the event: %s", text)
	}
}

func TestCodeToTokenIsARecordOnlyWhenItFailed(t *testing.T) {
	if m := mapFixture(t, 5); m.Skip != SkipNoRecordOnSuccess {
		t.Fatalf("a successful exchange has no record: %+v", m)
	}
	ev := mapFixture(t, 6).Event
	if ev.Action != audit.ActionIDPSignin || ev.Outcome != audit.OutcomeFailure || ev.IdentityProvider.ErrorCode != "invalid_code" {
		t.Fatalf("%+v", ev)
	}
}

func TestOlderDuplicatesAndLinkSuccessesAndUnlistedTypesGetNoRecord(t *testing.T) {
	for n, want := range map[int]string{9: SkipDuplicate, 15: SkipNoRecordOnSuccess, 18: SkipNotInTable} {
		if m := mapFixture(t, n); m.Skip != want {
			t.Fatalf("fixture %d: skip %q, want %q", n, m.Skip, want)
		}
	}
}

func TestSetupLinkFailuresAreRecordedWithTheirCodes(t *testing.T) {
	for n, code := range map[int]string{16: "expired_code", 17: "invalid_code"} {
		ev := mapFixture(t, n).Event
		if ev.Action != audit.ActionIDPSetupLinkUsed || ev.Outcome != audit.OutcomeFailure || ev.IdentityProvider.ErrorCode != code {
			t.Fatalf("fixture %d: %+v", n, ev)
		}
		if ev.AffectedUserUID != "u-alice" {
			t.Fatalf("fixture %d: the account is the affected one: %+v", n, ev)
		}
	}
}

func TestCredentialEventsCarryOnlyTheTypeOfTheCredential(t *testing.T) {
	set := mapFixture(t, 8).Event
	if set.Action != audit.ActionIDPCredentialSet || set.CredentialType != audit.CredentialTypePassword || set.AffectedUserUID != "u-alice" || set.AffectedUser != "alice" {
		t.Fatalf("%+v", set)
	}
	rm := mapFixture(t, 10).Event
	if rm.Action != audit.ActionIDPCredentialRemoved || rm.CredentialType != audit.CredentialTypeOTP {
		t.Fatalf("%+v", rm)
	}
}

func TestAResetRequestHasNoActor(t *testing.T) {
	ev := mapFixture(t, 11).Event
	if ev.Action != audit.ActionIDPResetRequested || ev.UserID != "" || ev.UserName != "" || ev.ActorClass != "" || ev.AffectedUserUID != "u-alice" {
		t.Fatalf("%+v", ev)
	}
}

func TestEmailEventsNeverCarryAnAddress(t *testing.T) {
	for _, n := range []int{12, 13} {
		ev := mapFixture(t, n).Event
		if ev.Action != audit.ActionIDPEmailChanged && ev.Action != audit.ActionIDPEmailVerified {
			t.Fatalf("%+v", ev)
		}
		if text := fmt.Sprintf("%+v", ev); strings.Contains(text, "@example.com") {
			t.Fatalf("an address reached the event: %s", text)
		}
	}
}

func TestAProfileChangeNamesTheFieldsNeverTheValues(t *testing.T) {
	m := mapFixture(t, 14)
	if m.Event.Action != audit.ActionIDPProfileChanged || !slices.Equal(m.Event.ChangedFields, []string{"department", "first_name"}) {
		t.Fatalf("%+v", m.Event)
	}
	if m.LeftOut != 1 {
		t.Fatalf("the name with = is left out and counted: %d", m.LeftOut)
	}
	if text := fmt.Sprintf("%+v", m.Event); strings.Contains(text, "PLANTED") {
		t.Fatalf("a value reached the event: %s", text)
	}
}

func TestChangedFieldsAreSortedWithoutRepeatsAndStopAt32(t *testing.T) {
	d := map[string]string{}
	for i := 0; i < 40; i++ {
		n := fmt.Sprintf("field_%02d", i)
		d["previous_"+n], d["updated_"+n] = "a", "b"
	}
	names, left := changedFields(d)
	if len(names) != 32 || left != 8 || !slices.IsSorted(names) || names[0] != "field_00" {
		t.Fatalf("%d names, %d left out, %v", len(names), left, names[:3])
	}
}

func TestAServiceAccountIsRecognisedByItsClient(t *testing.T) {
	ev := mapFixture(t, 20).Event
	if ev.ActorClass != audit.ClassService || ev.UserName != "service-account-example-job" {
		t.Fatalf("%+v", ev)
	}
	if ev.ClientAddress != "192.0.2.77" {
		t.Fatalf("an IPv4-mapped address is written as IPv4: %q", ev.ClientAddress)
	}
}

func TestAnAddressThatIsNotOneIsLeftOut(t *testing.T) {
	if ev := mapFixture(t, 19).Event; ev.ClientAddress != "" {
		t.Fatalf("%q", ev.ClientAddress)
	}
	for in, want := range map[string]string{"fe80::1%eth0": "fe80::1", "  192.0.2.5 ": "192.0.2.5", "192.0.2.0/24": "", "": ""} {
		if got := address(in); got != want {
			t.Fatalf("address(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestAnErrorThatIsASentenceBecomesOther(t *testing.T) {
	for in, want := range map[string]string{"user_not_found": "user_not_found", "Invalid user credentials": "other", "": "other", strings.Repeat("a", 65): "other"} {
		if got := errCode(in); got != want {
			t.Fatalf("errCode(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestALookupThatFailsIsReturnedNotTakenForGone(t *testing.T) {
	m := fixtureMapper()
	m.Src.(*fakeSource).accountErr["u-alice"] = errors.New("status 500")
	if _, err := m.Map(context.Background(), "example", fixtureByID(t)[1]); err == nil {
		t.Fatal("want the error")
	}
}

func TestEachAccountIsLookedUpOncePerMapper(t *testing.T) {
	src := &countingSource{fakeSource: fixtureMapper().Src.(*fakeSource)}
	m := &Mapper{Src: src}
	for i := 0; i < 5; i++ {
		if _, err := m.Map(context.Background(), "example", fixtureByID(t)[1]); err != nil {
			t.Fatal(err)
		}
	}
	if src.n != 1 {
		t.Fatalf("%d lookups", src.n)
	}
}

type countingSource struct {
	*fakeSource
	n int
}

func (c *countingSource) Account(ctx context.Context, id string) (Account, error) {
	c.n++
	return c.fakeSource.Account(ctx, id)
}

func TestWantedTypesAreTheOnesWithARecordAndAreSorted(t *testing.T) {
	got := WantedTypes()
	if !slices.IsSorted(got) {
		t.Fatalf("not sorted: %v", got)
	}
	for _, want := range []string{"LOGIN", "LOGIN_ERROR", "CODE_TO_TOKEN_ERROR", "LOGOUT", "UPDATE_CREDENTIAL", "REMOVE_CREDENTIAL_ERROR",
		"SEND_RESET_PASSWORD", "UPDATE_EMAIL", "VERIFY_EMAIL", "UPDATE_PROFILE", "EXECUTE_ACTIONS_ERROR", "EXECUTE_ACTION_TOKEN_ERROR", "RESET_PASSWORD_ERROR"} {
		if !slices.Contains(got, want) {
			t.Fatalf("%s is missing from %v", want, got)
		}
	}
	for _, not := range []string{"CODE_TO_TOKEN", "EXECUTE_ACTIONS", "UPDATE_PASSWORD", "SEND_VERIFY_EMAIL", "RESET_PASSWORD"} {
		if slices.Contains(got, not) {
			t.Fatalf("%s has no record and must not be wanted", not)
		}
	}
}

func TestTypeLabelRefusesWhatIsNotAType(t *testing.T) {
	if TypeLabel("LOGIN_ERROR") != "LOGIN_ERROR" || TypeLabel("login\nerror") != "invalid" || TypeLabel("") != "invalid" {
		t.Fatal("type labels")
	}
}

func TestAFailedStepOfABrokeredSignInIsAFailedSignInAndItsSuccessIsNoRecord(t *testing.T) {
	m := fixtureMapper()
	for _, typ := range []string{"IDENTITY_PROVIDER_LOGIN", "IDENTITY_PROVIDER_FIRST_LOGIN", "IDENTITY_PROVIDER_POST_LOGIN", "IDENTITY_PROVIDER_RESPONSE"} {
		ok, err := m.Map(context.Background(), "example", UserEvent{ID: "x1", Time: at(time.Second), Type: typ, ClientID: "example-portal"})
		if err != nil || ok.Skip != SkipNoRecordOnSuccess {
			t.Fatalf("%s: a step that succeeds is written beside the LOGIN and has no record: %+v %v", typ, ok, err)
		}
		bad, err := m.Map(context.Background(), "example", UserEvent{ID: "x2", Time: at(time.Second), Type: typ + "_ERROR", ClientID: "example-portal",
			Error: "federated_identity_account_exists", Details: map[string]string{"identity_provider": "corp", "username": "TYPED.Alice", "redirect_uri": "https://app.example.com/cb?code=PLANTED-CODE"}})
		if err != nil || bad.Skip != "" {
			t.Fatalf("%s_ERROR: %+v %v", typ, bad, err)
		}
		ev := bad.Event
		if ev.Action != audit.ActionIDPSignin || ev.Outcome != audit.OutcomeFailure || ev.IdentityProvider.ErrorCode != "federated_identity_account_exists" || ev.IdentityProvider.Broker != "corp" {
			t.Fatalf("%s_ERROR: %+v", typ, ev)
		}
		if ev.UserID != "" || ev.UserName != "" {
			t.Fatalf("a refused attempt has no account: %+v", ev)
		}
	}
	for _, typ := range []string{"IDENTITY_PROVIDER_RETRIEVE_TOKEN", "IDENTITY_PROVIDER_LINK_ACCOUNT", "SEND_IDENTITY_PROVIDER_LINK"} {
		got, _ := m.Map(context.Background(), "example", UserEvent{ID: "x3", Time: at(time.Second), Type: typ})
		if got.Skip != SkipNotInTable {
			t.Fatalf("%s is no sign-in and has no action: %+v", typ, got)
		}
	}
}

// The realm chart checks that a realm stores these types (its helper kr.eventsReaderTypes and its gate
// hack/check-events-reader-client.py keep the same list): a change here is a change there.
func TestWantedTypesAreExactlyTheListTheRealmChartChecks(t *testing.T) {
	want := []string{
		"CODE_TO_TOKEN_ERROR", "EXECUTE_ACTIONS_ERROR", "EXECUTE_ACTION_TOKEN_ERROR",
		"FEDERATED_IDENTITY_LINK", "FEDERATED_IDENTITY_LINK_ERROR", "FEDERATED_IDENTITY_OVERRIDE_LINK",
		"IDENTITY_PROVIDER_FIRST_LOGIN_ERROR", "IDENTITY_PROVIDER_LOGIN_ERROR", "IDENTITY_PROVIDER_POST_LOGIN_ERROR", "IDENTITY_PROVIDER_RESPONSE_ERROR",
		"LOGIN", "LOGIN_ERROR", "LOGOUT", "LOGOUT_ERROR", "REGISTER", "REGISTER_ERROR", "REMOVE_CREDENTIAL", "REMOVE_CREDENTIAL_ERROR", "REMOVE_FEDERATED_IDENTITY", "RESET_PASSWORD_ERROR",
		"SEND_RESET_PASSWORD", "SEND_RESET_PASSWORD_ERROR", "UPDATE_CREDENTIAL", "UPDATE_CREDENTIAL_ERROR", "UPDATE_EMAIL", "UPDATE_EMAIL_ERROR",
		"UPDATE_PROFILE", "UPDATE_PROFILE_ERROR", "VERIFY_EMAIL", "VERIFY_EMAIL_ERROR",
	}
	if got := WantedTypes(); !slices.Equal(got, want) {
		t.Fatalf("got %v\nwant %v", got, want)
	}
}
