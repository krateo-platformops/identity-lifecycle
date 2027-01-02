package idpevents

import (
	"context"
	"errors"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/krateo-platformops/audit"
)

// What a user event becomes. The table is the contract of the reader; the types are the provider's own (Keycloak's
// EventType). Every failure of a type is the same action with outcome failure (a refused sign-in is denied).

// Reasons an event gets no record.
const (
	// SkipDuplicate: an older copy of a credential event, written beside it by the provider.
	SkipDuplicate = "duplicate_of_another_type"
	// SkipNoRecordOnSuccess: the success of this type is not a fact worth a record (the provider writes none for a
	// link that worked, or another type already says it).
	SkipNoRecordOnSuccess = "no_record_on_success"
	// SkipNotInTable: no action is defined for the type.
	SkipNotInTable = "not_in_table"
	// SkipNoProviderAlias: a success of a link, an unlink or an account made through an outside provider that does not
	// name the provider. The audit schema requires the alias on those, so a record without it would be refused; the
	// event is counted instead of being given a made-up alias.
	SkipNoProviderAlias = "no_provider_alias"
	// SkipNoAccount: a success of an account action that names no account (the schema requires the affected account).
	SkipNoAccount = "no_account"
)

// userActions are the base types (without the _ERROR suffix) that have an action of their own.
var userActions = map[string]string{
	"LOGIN":               audit.ActionIDPSignin,
	"LOGOUT":              audit.ActionIDPSignout,
	"UPDATE_CREDENTIAL":   audit.ActionIDPCredentialSet,
	"REMOVE_CREDENTIAL":   audit.ActionIDPCredentialRemoved,
	"SEND_RESET_PASSWORD": audit.ActionIDPResetRequested,
	"UPDATE_EMAIL":        audit.ActionIDPEmailChanged,
	"VERIFY_EMAIL":        audit.ActionIDPEmailVerified,
	"UPDATE_PROFILE":      audit.ActionIDPProfileChanged,
}

// impersonateType is the event of an administrator who opens a session as another person. The provider stores it as an
// event of that person's account, in the realm it happens in, with the administrator in its details.
const impersonateType = "IMPERSONATE"

// OptionalTypes returns the types the reader writes a record for and does not need: a realm that does not store them is
// read all the same, and what they would say is missing.
func OptionalTypes() []string { return []string{impersonateType} }

// accountTypes are the types of an account that gains or loses a way to sign in, or comes into being. Each is one
// event of the provider and gets at most one record, never two: the type names the action, and a failure is the same
// action with an outcome of failure.
//   - FEDERATED_IDENTITY_LINK: an outside provider was linked to an account (a first sign-in into an existing account,
//     or a person adding one); its _ERROR is a link that failed.
//   - FEDERATED_IDENTITY_OVERRIDE_LINK: the old link of an account to that provider was removed so that a new one can
//     be made. It is one unlink. A link event follows only when the new link worked, so an unlink without a following
//     link is a fact: the old link was removed and the new one failed.
//   - REMOVE_FEDERATED_IDENTITY: a person removed a link. (The provider writes no failure of it; an administrator's
//     removal is an admin event: adminevents.go.)
//   - REGISTER and REGISTER_ERROR: an account came into being by self-registration, or through an outside provider
//     (the detail register_method says which); the error is a failed attempt at the registration form.
var accountTypes = map[string]string{
	"FEDERATED_IDENTITY_LINK":          audit.ActionIDPProviderLinked,
	"FEDERATED_IDENTITY_LINK_ERROR":    audit.ActionIDPProviderLinked,
	"FEDERATED_IDENTITY_OVERRIDE_LINK": audit.ActionIDPProviderUnlinked,
	"REMOVE_FEDERATED_IDENTITY":        audit.ActionIDPProviderUnlinked,
	"REGISTER":                         audit.ActionIDPAccountCreated,
	"REGISTER_ERROR":                   audit.ActionIDPAccountCreated,
}

// linkTypes are the types of a set-up or reset link that is used. The provider writes none of them when the link
// worked (the credential and address events that follow say what was done), so only their failures are recorded.
var linkTypes = map[string]bool{"EXECUTE_ACTIONS": true, "EXECUTE_ACTION_TOKEN": true, "RESET_PASSWORD": true}

// brokerSigninTypes are the steps of a sign-in through an outside identity provider. The provider writes the success of
// each of them BESIDE the LOGIN of the same attempt, so a success gets no record (the LOGIN is the sign-in). Their
// failures are the only event of a refused attempt (the provider writes no LOGIN_ERROR for it), so each is recorded as
// a failed sign-in. The other broker types (retrieving a stored token, sending a link by mail) are no sign-in and have
// no action: they are counted as not in the table. Linking and unlinking an account are in accountTypes.
var brokerSigninTypes = map[string]bool{
	"IDENTITY_PROVIDER_LOGIN": true, "IDENTITY_PROVIDER_FIRST_LOGIN": true,
	"IDENTITY_PROVIDER_POST_LOGIN": true, "IDENTITY_PROVIDER_RESPONSE": true,
}

// duplicateTypes are older copies of UPDATE_CREDENTIAL and REMOVE_CREDENTIAL, which the provider still writes beside
// them: recording both would show every change twice.
var duplicateTypes = map[string]bool{"UPDATE_PASSWORD": true, "UPDATE_TOTP": true, "REMOVE_TOTP": true}

// WantedTypes returns the event types the provider has to store for the reader to see everything it writes a record
// for, sorted. A realm that does not store one of them is not read completely; the realm's chart checks this list.
func WantedTypes() []string {
	set := map[string]bool{"CODE_TO_TOKEN_ERROR": true}
	for base := range userActions {
		set[base] = true
		set[base+"_ERROR"] = true
	}
	for base := range linkTypes {
		set[base+"_ERROR"] = true
	}
	for base := range brokerSigninTypes {
		set[base+"_ERROR"] = true
	}
	for t := range accountTypes {
		set[t] = true
	}
	out := make([]string, 0, len(set))
	for t := range set {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

var (
	errCodeRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	typeRe    = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)
)

// errCode is the provider's error code if it has the shape the schema takes, else "other": a sentence is not a code.
func errCode(s string) string {
	if errCodeRe.MatchString(s) {
		return s
	}
	return "other"
}

// TypeLabel is a type fit for a metric label or a log line: the provider's own name if it has the shape of one, else
// "invalid". The set of types is the provider's enum, so the labels stay few.
func TypeLabel(t string) string {
	if typeRe.MatchString(t) {
		return t
	}
	return "invalid"
}

// credType maps the provider's credential type (the event detail credential_type) to the schema's closed set.
func credType(s string) string {
	switch s {
	case "password":
		return audit.CredentialTypePassword
	case "otp":
		return audit.CredentialTypeOTP
	case "webauthn":
		return audit.CredentialTypeWebAuthn
	case "webauthn-passwordless":
		return audit.CredentialTypeWebAuthnPasswordless
	case "recovery-authn-codes":
		return audit.CredentialTypeRecoveryAuthnCodes
	}
	return audit.CredentialTypeOther
}

// methodOf is the authentication method a sign-in's credential_type states. The provider sets credential_type only
// where the authenticator does (a security key, recovery codes), so a password or code sign-in states none: the key is
// left out, which the schema allows, and whether a second factor was used is in the sign-in service's own record.
func methodOf(s string) string {
	switch s {
	case "password":
		return audit.AuthenticationMethodPassword
	case "otp":
		return audit.AuthenticationMethodOTP
	case "webauthn", "webauthn-passwordless":
		return audit.AuthenticationMethodSecurityKey
	}
	return ""
}

// changedFields reads what the provider writes on a profile change: for each changed field a detail previous_<name>
// and updated_<name>. Only the names are kept: sorted, no repeats, the first 32. A name that carries one of = : @ or a
// space is left out (it could be a value), and the second result counts it and the names past 32.
func changedFields(d map[string]string) ([]string, int) {
	good, bad := map[string]bool{}, map[string]bool{}
	for k := range d {
		var n string
		switch {
		case strings.HasPrefix(k, "previous_"):
			n = strings.TrimPrefix(k, "previous_")
		case strings.HasPrefix(k, "updated_"):
			n = strings.TrimPrefix(k, "updated_")
		default:
			continue
		}
		if n == "" || strings.ContainsAny(n, "=:@ ") {
			bad[n] = true
			continue
		}
		good[n] = true
	}
	names := make([]string, 0, len(good))
	for n := range good {
		names = append(names, n)
	}
	sort.Strings(names)
	left := len(bad)
	if len(names) > 32 {
		left += len(names) - 32
		names = names[:32]
	}
	return names, left
}

// address returns the canonical form of an address the provider saw, or "" for one that is not an address: the record
// holds ONE exact address in canonical form, never a text that only looks like one.
func address(s string) string {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return ""
	}
	return a.WithZone("").Unmap().String()
}

// Mapped is what one event becomes.
type Mapped struct {
	// Event is the record to write; meaningful only when Skip is empty.
	Event audit.Event
	// Skip is why the event gets no record ("" when it does).
	Skip string
	// LeftOut counts the changed-field names the record leaves out.
	LeftOut int
}

type account struct {
	found bool
	acc   Account
}

// A Mapper turns events into records. It looks accounts up by id and remembers each answer for as long as the Mapper
// lives, so a pass asks the provider once per account. Make one per pass: a name is the one at fetching time.
type Mapper struct {
	Src Source
	// Programs are the accounts the installation names as programs'.
	Programs *Programs
	accounts map[string]account
	look     *lookups
}

func (m *Mapper) account(ctx context.Context, id string) (account, error) {
	if a, ok := m.accounts[id]; ok {
		return a, nil
	}
	acc, err := lookUp(ctx, m.look, lookup{lookupAccount, id}, m.Src.Account)
	var a account
	switch {
	case errors.Is(err, errNotKnown):
		return account{}, nil
	case errors.Is(err, ErrNotFound):
		// gone: only the id remains
	case err != nil:
		// Not "gone": a lookup that failed for any other reason is no fact about the account.
		return account{}, err
	case acc.Name != "":
		a = account{found: true, acc: acc}
	}
	if m.accounts == nil {
		m.accounts = map[string]account{}
	}
	m.accounts[id] = a
	return a, nil
}

// Map maps one user event of realm. The error is a failed look-up (not a missing account): the event is neither
// written nor skipped, and the caller tries it again.
//
// A person's name is NEVER taken from the event: the provider stores what was typed at the sign-in in its details,
// success or not. The name is looked up by the account's id. The one name that is taken from an event is the
// administrator's who acts as the person: the provider writes the name of that account itself.
func (m *Mapper) Map(ctx context.Context, realm string, e UserEvent) (Mapped, error) {
	base := strings.TrimSuffix(e.Type, "_ERROR")
	failed := strings.HasSuffix(e.Type, "_ERROR") || e.Error != ""
	if duplicateTypes[base] {
		return Mapped{Skip: SkipDuplicate}, nil
	}
	var action string
	acct, isAccountType := accountTypes[e.Type]
	switch {
	case isAccountType:
		action = acct
	case linkTypes[base]:
		if !failed {
			return Mapped{Skip: SkipNoRecordOnSuccess}, nil
		}
		action = audit.ActionIDPSetupLinkUsed
	case base == "CODE_TO_TOKEN" || brokerSigninTypes[base]:
		// A step of a sign-in failed: every failure is kept. A success is no record of its own: the sign-in (LOGIN) is.
		if !failed {
			return Mapped{Skip: SkipNoRecordOnSuccess}, nil
		}
		action = audit.ActionIDPSignin
	case base == impersonateType:
		action = audit.ActionIDPAccountImpersonated
	default:
		a, ok := userActions[base]
		if !ok {
			return Mapped{Skip: SkipNotInTable}, nil
		}
		action = a
	}

	outcome := audit.OutcomeSuccess
	if failed {
		outcome = audit.OutcomeFailure
		// A refused sign-in is denied. So is an attempt at registering while registration is switched off: anybody can
		// make it without an account, and it is the same kind of record as a sign-in with a name nobody has.
		if base == "LOGIN" || e.Error == "registration_disabled" {
			outcome = audit.OutcomeDenied
		}
	}
	out := audit.Event{
		Time:        time.UnixMilli(e.Time).UTC(),
		Action:      action,
		Outcome:     outcome,
		SourceEvent: audit.SourceEvent{ID: e.ID, Type: e.Type},
		// The session id is never written, only its hash (the audit library's own function, so that the sign-in service's
		// record of the same sign-in carries the same value). Every action of this reader may carry it.
		IdentityProvider: audit.IdentityProvider{Realm: realm, ClientID: e.ClientID, SessionSHA256: audit.IdentityProviderSessionHash(e.SessionID)},
		ClientAddress:    address(e.IPAddress),
	}
	if failed {
		out.IdentityProvider.ErrorCode = errCode(e.Error)
	}

	isAccountAction := strings.HasPrefix(action, "idp.account.")
	if e.UserID != "" {
		acc, err := m.account(ctx, e.UserID)
		if err != nil {
			return Mapped{}, err
		}
		// A reset can be asked for by anybody: the record has no actor. An account taken over has the administrator as its
		// actor (below), never the account.
		if action != audit.ActionIDPResetRequested && action != audit.ActionIDPAccountImpersonated {
			out.UserID = e.UserID
			if acc.found {
				out.UserName = acc.acc.Name
				out.ActorClass = audit.ClassHuman
				if m.Programs.IsAccount(e.UserID) {
					out.ActorClass = audit.ClassService
				}
			}
		}
		if isAccountAction {
			out.AffectedUserUID = e.UserID
			if acc.found {
				out.AffectedUser = acc.acc.Name
			} else {
				out.IdentityProvider.AffectedUserNameUnknown = true
			}
		}
	}

	if (isAccountType || action == audit.ActionIDPAccountImpersonated) && outcome == audit.OutcomeSuccess && e.UserID == "" {
		return Mapped{Skip: SkipNoAccount}, nil
	}

	// The allow-list of details: identity_provider (the alias, on a sign-in, a link, an unlink and an account made through a provider), register_method, credential_type, the NAMES of changed profile fields, and the three that
	// say which administrator was acting as this person. Nothing else of the event's details is read.
	d := e.Details
	adminRealm := d["impersonator_realm"]
	if adminRealm == realm {
		adminRealm = ""
	}
	if action == audit.ActionIDPAccountImpersonated {
		// The name is the one the provider itself writes for the administrator's account; nobody typed it.
		out.UserID, out.UserName = d["impersonator_id"], d["impersonator"]
		out.IdentityProvider.ActorRealm = adminRealm
		if m.Programs.IsAccount(out.UserID) {
			out.ActorClass = audit.ClassService
		}
	} else if (d["impersonator_id"] != "" || d["impersonator"] != "") && slices.Contains(audit.ImpersonatorActions(), action) {
		// A later event of a session an administrator opened as this person: not the person's own doing.
		out.IdentityProvider.Impersonator = audit.Impersonator{ID: d["impersonator_id"], Name: d["impersonator"], Realm: adminRealm}
	}
	res := Mapped{}
	switch action {
	case audit.ActionIDPSignin:
		broker := d["identity_provider"]
		out.IdentityProvider.Broker = broker
		if outcome == audit.OutcomeSuccess {
			if broker != "" {
				out.AuthenticationMethods = []string{audit.AuthenticationMethodExternalIDP}
			} else if am := methodOf(d["credential_type"]); am != "" {
				out.AuthenticationMethods = []string{am}
			}
		}
	case audit.ActionIDPProviderLinked, audit.ActionIDPProviderUnlinked:
		// The alias of the outside provider: the only detail read. The person's name or id at that provider (and the
		// one the old link had) are in other details and are never read.
		out.IdentityProvider.Broker = d["identity_provider"]
		if outcome == audit.OutcomeSuccess && out.IdentityProvider.Broker == "" {
			return Mapped{Skip: SkipNoProviderAlias}, nil
		}
	case audit.ActionIDPAccountCreated:
		// Only an account that came through an outside provider names it; a self-registered one never does, even if the
		// event carried a provider detail.
		if d["register_method"] == "broker" {
			out.IdentityProvider.Broker = d["identity_provider"]
			if outcome == audit.OutcomeSuccess && out.IdentityProvider.Broker == "" {
				return Mapped{Skip: SkipNoProviderAlias}, nil
			}
		}
	case audit.ActionIDPCredentialSet, audit.ActionIDPCredentialRemoved:
		if outcome == audit.OutcomeSuccess {
			out.CredentialType = credType(d["credential_type"])
		}
	case audit.ActionIDPProfileChanged:
		out.ChangedFields, res.LeftOut = changedFields(d)
	}
	res.Event = out
	return res, nil
}
