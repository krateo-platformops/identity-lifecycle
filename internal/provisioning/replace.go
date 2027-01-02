package provisioning

// One account gets at most one mail. When another one is due, the account that was mailed is
// deleted and made again, and the new mail belongs to the new account. These are the parts
// of that the controllers share.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"

	provisioningv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/provisioning/v1alpha1"
	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/authn"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
)

const (
	// SignInSettle is the least time between disabling an account and deleting it: a sign-in
	// that was under way then has shown up at authn by now.
	SignInSettle = 15 * time.Second
	// MaxAutomaticReplacements is how often one object's account is replaced without being
	// asked, after server errors on the mail.
	MaxAutomaticReplacements = 5

	replaceBackoffBase = 30 * time.Second
	replaceBackoffMax  = 15 * time.Minute
)

// ReplaceBackoff is the wait before the next automatic replacement, after done of them.
func ReplaceBackoff(done int32) time.Duration {
	d := replaceBackoffBase
	for i := int32(0); i < done && d < replaceBackoffMax; i++ {
		d *= 2
	}
	return min(d, replaceBackoffMax)
}

// A MailOutcome is what became of a mail that was asked for.
type MailOutcome int

const (
	// MailAccepted: the identity provider took it.
	MailAccepted MailOutcome = iota
	// MailRefused: it did not reach the identity provider, or that refused it (4xx). The
	// outcome recorded is provisioningv1alpha1.MailNotSent.
	MailRefused
	// MailBroke: the identity provider answered with a server error (5xx).
	MailBroke
	// MailUnsure: it was sent and nothing that says what became of it came back.
	MailUnsure
)

// OutcomeOfMail classifies the answer to a mail.
func OutcomeOfMail(w idp.Write, err error) MailOutcome {
	if err == nil {
		return MailAccepted
	}
	var op *net.OpError
	switch {
	case !w.Sent(), errors.As(err, &op) && op.Op == "dial":
		return MailRefused
	case w.Status >= 400 && w.Status < 500:
		return MailRefused
	case w.Status >= 500:
		return MailBroke
	}
	return MailUnsure
}

// Recorded is the value of MailAttempt.Outcome for an outcome that leaves a record.
func (o MailOutcome) Recorded() string {
	switch o {
	case MailRefused:
		return provisioningv1alpha1.MailNotSent
	case MailBroke:
		return provisioningv1alpha1.MailServerError
	}
	return ""
}

// An Inspector reads what decides whether an account may be replaced (idp.Keycloak).
type Inspector interface {
	AccountEnabled(ctx context.Context, id string) (found, enabled bool, err error)
	FederatedProviders(ctx context.Context, id string) ([]string, error)
}

// An Obstacle is why an account is not replaced.
type Obstacle string

const (
	NoObstacle Obstacle = ""
	// AccountGone: there is no account with the id.
	AccountGone Obstacle = "gone"
	// AccountDisabled: the account is disabled. Only asked before a replacement begins.
	AccountDisabled Obstacle = "disabled"
	// AccountUnmarked: the account does not carry the mark of the object it was made for.
	AccountUnmarked Obstacle = "unmarked"
	// AccountRenamed: the account has another username now.
	AccountRenamed Obstacle = "renamed"
	// AccountLinked: the account is linked to an outside identity provider.
	AccountLinked Obstacle = "linked"
	// NamedByLifecycle: a UserLifecycle names the username. It may enable the account, or hold
	// its id.
	NamedByLifecycle Obstacle = "userlifecycle"
)

// Cause is the value of status.notReplacedCause for an obstacle.
func (o Obstacle) Cause() string {
	switch o {
	case AccountGone:
		return provisioningv1alpha1.CauseGone
	case AccountDisabled:
		return provisioningv1alpha1.CauseDisabled
	case AccountUnmarked:
		return provisioningv1alpha1.CauseNotMarked
	case AccountRenamed:
		return provisioningv1alpha1.CauseRenamed
	case AccountLinked:
		return provisioningv1alpha1.CauseLinked
	case NamedByLifecycle:
		return provisioningv1alpha1.CauseHasLifecycle
	}
	return ""
}

// unclaimedReasons are the reasons of an unavailable name that, where names are not reserved,
// show that nobody has signed in under it: authn gives them only after it has looked for a
// claim. A reason that is not listed, one authn adds later too, shows nothing.
var unclaimedReasons = map[string]bool{authn.ReasonNameProvisioned: true, authn.ReasonNameBound: true}

// MayReplace reads a CheckName answer for a claimant before an account is deleted. Unlike
// SignedIn it takes no answer for a no unless it shows one: NotSignedIn only when the name is
// available, when authn holds it for this identity and says it has not signed in, or, where
// names are not reserved, when the reason is one of unclaimedReasons. Everything else that
// does not say signed in is SignInUnknown.
func MayReplace(v authn.Verdict, err error, reserves bool) SignIn {
	switch {
	case err != nil:
		return SignInUnknown
	case v.Available:
		return NotSignedIn
	case v.Reason == authn.ReasonNameClaimed && v.ClaimedBy == authn.ClaimedByYou:
		return SignedIn(v, nil, reserves)
	case !reserves && unclaimedReasons[v.Reason]:
		return NotSignedIn
	}
	return SignInUnknown
}

// nameHolders says in plain words what keeps a name from a new account. Nobody is named.
var nameHolders = map[string]string{
	authn.ReasonNameBound:       "a RoleBinding or ClusterRoleBinding names this user",
	authn.ReasonNameProvisioned: "the name is provisioned (a basic User or a ServiceAccount mapping)",
	authn.ReasonNameClaimed:     "another identity holds the name",
	authn.ReasonNameHeldLegacy:  "a session written by an earlier authn holds the name",
	authn.ReasonReserved:        "the name is reserved",
	authn.ReasonInvalid:         "authn does not issue this name",
}

// ErrNameHeldByAnother says that authn holds the name for an identity that is not the one
// asked about. Whether this person signed in does not matter then: no new account could
// have the name.
var ErrNameHeldByAnother = errors.New("authn holds the name for another identity")

// HeldByAnother reports that. An answer that does not say who holds the name shows nothing.
func HeldByAnother(v authn.Verdict) bool {
	return !v.Available && v.Reason == authn.ReasonNameClaimed && v.ClaimedBy == authn.ClaimedByAnother
}

// NameReserved is what stands against a name that the installation's lists refuse, as
// NameRefusal says it of a reserved one.
var NameReserved = nameHolders[authn.ReasonReserved]

// AnotherHolds is that, as NameRefusal would say it.
var AnotherHolds = nameHolders[authn.ReasonNameClaimed]

// WhyNotFree is what to say of a claim that an answer without a claimant shows. Where names are not reserved, that answer does
// not tell an account's claim from a reservation made for this object while they were, so the text claims neither. kind is what
// the reservation was made for.
func WhyNotFree(refusal string, reserving bool, kind string) string {
	if reserving || refusal != AnotherHolds {
		return refusal
	}
	return "the username isn't free: another account holds it, or it was reserved for this " + kind +
		" while reserving names was switched on (in that case switch it on again)"
}

// NameRecheckWait is the pause before a name is asked about again, where the answer may still
// show a reservation that was just released.
var NameRecheckWait = 2 * time.Second

const nameRechecks = 3

// NameRefusal asks, before an account is deleted, whether a new one could have its name.
// check is authn's answer without a claimant. "" means yes; otherwise it says what stands
// against it. An error means nobody can say. With released, an answer that the name is
// claimed is asked for again, a few times.
func NameRefusal(ctx context.Context, check func() (authn.Verdict, error), released bool) (string, error) {
	v, err := check()
	for i := 0; released && i < nameRechecks && err == nil && !v.Available && v.Reason == authn.ReasonNameClaimed; i++ {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(NameRecheckWait):
		}
		v, err = check()
	}
	switch {
	case err != nil:
		return "", err
	case v.Available:
		return "", nil
	case nameHolders[v.Reason] != "":
		return nameHolders[v.Reason], nil
	}
	return fmt.Sprintf("authn does not give it away (reason %q)", v.Reason), nil
}

// NotAClaim reports whether what NameRefusal answered is something else than a claim on the
// name. Such an answer stands however the question about the sign-in would come out, and
// authn gives it where that question cannot be answered.
func NotAClaim(refusal string) bool { return refusal != "" && refusal != AnotherHolds }

// NameUnavailableMessage says that no new account could have the name. again says what to do
// once what holds it is gone.
func NameUnavailableMessage(refusal, again string) string {
	return "no new mail was sent: a new account could not have this name: " + refusal + ". Remove what holds it, " + again
}

// NameNotKnownMessage is said while authn does not answer whether a new account could have
// the name.
const NameNotKnownMessage = "no new mail was sent yet: authn did not say whether a new account could have this name, so nothing is deleted; it is looked at again"

// NotKnownMessage is said when an account is not replaced, or not yet, because nothing shows
// that the person has not signed in.
const NotKnownMessage = "no new mail was sent yet: it could not be established that the person has not signed in, so the account is not replaced; it is looked at again"

// AskAgain is how an administrator asks for a new mail.
const AskAgain = "set access.krateo.io/resend and access.krateo.io/resend-confirmed to the same new value"

// SignedInGone is said of a person who signed in during a replacement, once their account is
// found not to exist.
const SignedInGone = "the person signed in while the account was being replaced, and the account does not exist any more"

// NotConfirmedMessage answers a request to send the mail again that would replace the account
// and is not confirmed.
const NotConfirmedMessage = "no new mail was sent: it needs a new account, which was not confirmed: " + AskAgain

// KeepsGroups reports whether an account with this obstacle is still the one the groups
// were given to, and nobody is taking them from it.
func (o Obstacle) KeepsGroups() bool { return o == NoObstacle || o == AccountLinked }

// NotRejoinedMessage is said of an account that was enabled by hand and whose memberships
// are not asked for again.
func NotRejoinedMessage(o Obstacle) string {
	why := "the account does not carry the mark of the object it was made for"
	switch o {
	case NamedByLifecycle:
		why = "a UserLifecycle names this user"
	case AccountRenamed:
		why = "the account has another username now"
	}
	return "The account is enabled now, but its group memberships, which the replacement deleted, were not asked for again: " + why
}

// An Account is what Inspect found.
type Account struct {
	Found, Enabled bool
	Obstacle       Obstacle
	// Lifecycle is the name of the UserLifecycle that names the username.
	Lifecycle string
}

// Inspect says what stands against replacing the account with this id, made for r. Whether
// the person signed in is asked by the caller.
func (s *Steps) Inspect(ctx context.Context, r Request, in Inspector, id string) (Account, error) {
	var a Account
	var err error
	if a.Lifecycle, err = s.LifecycleNaming(ctx, r.Username); err != nil {
		return a, err
	}
	if a.Found, a.Enabled, err = in.AccountEnabled(ctx, id); err != nil {
		return a, err
	}
	if a.Lifecycle != "" {
		a.Obstacle = NamedByLifecycle
		return a, nil
	}
	if !a.Found {
		a.Obstacle = AccountGone
		return a, nil
	}
	users, err := s.Gateway.UsersWithAttribute(ctx, r.UIDAttribute, r.Cause.UID)
	if err != nil {
		return a, err
	}
	var own *idp.User
	for i := range users {
		if users[i].ID == id && CreatedFor(&users[i], r.UIDAttribute, r.Cause.UID) {
			own = &users[i]
		}
	}
	switch {
	case own == nil:
		a.Obstacle = AccountUnmarked
		return a, nil
	case !strings.EqualFold(own.Username, r.Username):
		a.Obstacle = AccountRenamed
		return a, nil
	}
	links, err := in.FederatedProviders(ctx, id)
	if err != nil {
		return a, err
	}
	if len(links) > 0 {
		a.Obstacle = AccountLinked
	}
	return a, nil
}

// LifecycleNaming is the name of a UserLifecycle for this username, "" when there is none.
// Usernames are compared without regard to case, as the identity provider does.
func (s *Steps) LifecycleNaming(ctx context.Context, username string) (string, error) {
	list := &userlifecyclev1alpha1.UserLifecycleList{}
	if err := s.Reader.List(ctx, list); err != nil {
		if meta.IsNoMatchError(err) {
			return "", nil // the kind is not installed
		}
		return "", fmt.Errorf("cannot list the UserLifecycles: %w", err)
	}
	for i := range list.Items {
		if strings.EqualFold(list.Items[i].Spec.Username, username) {
			return list.Items[i].Name, nil
		}
	}
	return "", nil
}

// NotReplacedMessage says why the account was not replaced and what to do. object is what the
// account was made for ("invitation" or "access request"), again says how to start over
// without this account.
func NotReplacedMessage(a Account, o Obstacle, object, again string) string {
	const resend = AskAgain
	why := ""
	switch o {
	case AccountDisabled:
		why = "the account is disabled at the identity provider (a replacement that was interrupted leaves it so): if it should not be, enable it there and " + resend + ", or " + again
	case AccountGone:
		why = "the account does not exist any more: " + again
	case AccountUnmarked:
		why = "the account does not carry the mark of this " + object + " (the realm's user profile has to declare the attribute that holds it): " + again
	case AccountRenamed:
		why = "the account was renamed at the identity provider: give it its name back and " + resend + ", or " + again
	case AccountLinked:
		why = "the account is linked to an outside identity provider: manage it there and at the identity provider"
	case NamedByLifecycle:
		why = "the UserLifecycle " + a.Lifecycle + " names this username: delete it, if the person is to be invited, and " + resend
	}
	return "no new mail was sent: " + why
}

// GoneAndNamedMessage is said when a replacement finds its account deleted already and a
// UserLifecycle naming the username.
func GoneAndNamedMessage(a Account, again string) string {
	return "no new mail was sent: the account does not exist any more, and the UserLifecycle " + a.Lifecycle + " names this username: " + again
}

// The krateo.action logical verbs of closing and deleting an account, as a leaver's.
const (
	ActionAccountDisable = "deactivate.user"
	ActionSessionLogout  = "session.logout"
	ActionAccountDelete  = auditing.ActionUserDelete
)

// An AccountCloser disables an account and ends its sessions (idp.Keycloak).
type AccountCloser interface {
	Disable(ctx context.Context, username string) (idp.Write, error)
	Logout(ctx context.Context, username string) (idp.Write, error)
}

// An AccountRemover deletes an account for good (idp.Keycloak).
type AccountRemover interface {
	DeleteUser(ctx context.Context, id string) (idp.Write, error)
}

// CloseAccount disables the account and ends its sessions, with one audit record per write, which names the account by its id.
func (s *Steps) CloseAccount(ctx context.Context, r Request, c AccountCloser, username, id string) error {
	record := func(action, verb, success, failure string, w idp.Write, err error) {
		if w.Sent() || err != nil {
			Emit(ctx, s.Audit, r, Record{Action: action, Verb: verb, Address: s.Address, AccountID: id, Realm: s.Realm,
				Success: success, Failure: failure, Write: w, Err: err})
		}
	}
	w, err := c.Disable(ctx, username)
	record(ActionAccountDisable, "put", "account disabled", "account disable failed", w, err)
	if err != nil {
		return err
	}
	w, err = c.Logout(ctx, username)
	record(ActionSessionLogout, "post", "sessions revoked", "session revocation failed", w, err)
	return err
}

// RemoveAccount deletes the account, with its audit record; an account that is gone already
// leaves none.
func (s *Steps) RemoveAccount(ctx context.Context, r Request, c AccountRemover, id string) error {
	w, err := c.DeleteUser(ctx, id)
	if w.Status != http.StatusNotFound {
		Emit(ctx, s.Audit, r, Record{Action: ActionAccountDelete, Verb: "delete", Address: s.Address, AccountID: id, Realm: s.Realm,
			Success: "account deleted", Failure: "account deletion failed", Write: w, Err: err})
	}
	return err
}
