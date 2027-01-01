// Package provisioning holds the steps that give a person an account: check the
// name, create the user at the identity provider, join a group, and see whether
// the person signed in. The controllers that do this for different kinds share it.
//
// A step sends its requests, writes one audit record per external write, and
// answers what happened. It never touches the object it works for: the status, the
// conditions, the events and their wording belong to the controller, which persists
// each answer before it asks for the next step.
package provisioning

import (
	"context"
	"errors"

	"go.opentelemetry.io/otel/baggage"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/identity-lifecycle/internal/auditing"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/authn"
	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
)

// A NameChecker is authn's username check (authn.Client).
type NameChecker interface {
	Check(ctx context.Context, username string, claimant *authn.Claimant) (authn.Verdict, authn.Write, error)
	Address() string
}

// Steps runs the steps with the clients of one controller.
type Steps struct {
	Gateway idp.UserGateway
	// Address is the identity provider's base URL; the records keep its host[:port] only.
	Address string
	// Realm is the identity provider's realm, which the ids of the accounts belong to.
	Realm string
	Names NameChecker
	// Reservations hold a name before the first sign-in; needed only for Reserve and Release.
	Reservations authn.Reserver
	Kube         client.Client
	Reader       client.Reader
	Audit        *audit.Emitter
	// Excluded counts the writes that found their effect already there and sent nothing (nil counts nothing).
	Excluded *auditing.Excluded
}

// A Request is who a step is for and on whose behalf.
type Request struct {
	// Cause is the object the step is done for, at the generation reconciled: the
	// cause_ref of every record. Its UID binds the user a step creates to it.
	Cause audit.CauseRef
	// UIDAttribute is the user attribute that carries Cause.UID.
	UIDAttribute string
	// Origin is what the step is done for, as the audit library names it (audit.MembershipOriginInvitation or ...AccessRequest below): the
	// membership records name it, with Cause as its reference. Never "direct": a step of these controllers always stands behind one of them.
	Origin string

	Username  string
	Email     string
	FirstName string
	LastName  string
}

// The values of Request.Origin (krateo.audit.membership.origin).
const (
	OriginInvitation    = "invitation"
	OriginAccessRequest = "access_request"
)

// The krateo.action logical verbs of the steps.
const (
	ActionCreateUser   = "user.create"
	ActionActionsEmail = "user.actions_email"
	ActionNameCheck    = "username.check"
)

// The closed-set record bodies of the steps.
const (
	BodyUserCreated      = "user created"
	BodyUserCreateFailed = "user creation failed"
	BodyEmailQueued      = "set-password email queued"
	BodyEmailFailed      = "set-password email failed"
	BodyNameChecked      = "username check answered"
	BodyNameCheckFailed  = "username check failed"
)

// A Record is one external write, sent or attempted: a failure before the wire is
// recorded too, with the verb the site performs and neither a method nor a status code.
type Record struct {
	Action, Verb, Address string
	// Success and Failure are the closed-set bodies: no name, no email, no token, no
	// endpoint error text.
	Success, Failure string
	// CRMProvider names the CRM a write went to; empty for any other write.
	CRMProvider string
	// AccountID and Realm are the account a write was about and the realm its id belongs to: only on the records of closing and deleting
	// an account, the audit library takes them on no other of these actions.
	AccountID, Realm string
	Write            idp.Write
	Err              error
}

// Emit writes the audit record of an external write. The affected user is the
// requested username.
func Emit(ctx context.Context, em *audit.Emitter, r Request, rec Record) {
	outcome, status := auditing.IdPOutcome(rec.Write, rec.Err)
	msg := rec.Failure
	if outcome == audit.OutcomeSuccess {
		msg = rec.Success
	}
	em.Emit(ctx, audit.Event{
		Message:          msg,
		CRMProvider:      rec.CRMProvider,
		AffectedUser:     r.Username,
		AffectedUserUID:  rec.AccountID,
		IdentityProvider: audit.IdentityProvider{Realm: rec.Realm},
		ServerAddress:    rec.Address,
		Cause:            r.Cause,
		Action:           rec.Action,
		Verb:             rec.Verb,
		HTTPMethod:       rec.Write.Method, // only when the request was sent
		StatusCode:       status,
		Outcome:          outcome,
	})
}

// CreateUser creates the user, carrying the UID of the object it is created for: the
// binding a later pass recognises it by, should this answer be lost. exists is the
// identity provider's 409, and nothing was written then. The caller persists the id
// before it sends anything else.
func (s *Steps) CreateUser(ctx context.Context, r Request) (id string, exists bool, err error) {
	id, w, err := s.Gateway.CreateUser(ctx, idp.NewUser{
		Username:   r.Username,
		Email:      r.Email,
		FirstName:  r.FirstName,
		LastName:   r.LastName,
		Attributes: map[string][]string{r.UIDAttribute: {r.Cause.UID}},
	})
	Emit(ctx, s.Audit, r, Record{Action: ActionCreateUser, Verb: "post", Address: s.Address,
		Success: BodyUserCreated, Failure: BodyUserCreateFailed, Write: w, Err: err})
	if errors.Is(err, idp.ErrUserExists) {
		return "", true, nil
	}
	return id, false, err
}

// OwnUser is the user created for this object, found by the UID it carries, nil when
// there is none. The answer is checked again here: exactly one user, holding exactly
// this UID and this username. Two users carrying one UID is not a user of this
// object's: nothing is adopted. A realm that does not keep the attribute (its user
// profile must declare it, edit and view for admins only) never answers one.
func (s *Steps) OwnUser(ctx context.Context, r Request) (*idp.User, error) {
	if r.Cause.UID == "" {
		return nil, nil
	}
	users, err := s.Gateway.UsersWithAttribute(ctx, r.UIDAttribute, r.Cause.UID)
	if err != nil {
		return nil, err
	}
	var own []idp.User
	for i := range users {
		if CreatedFor(&users[i], r.UIDAttribute, r.Cause.UID) {
			own = append(own, users[i])
		}
	}
	if len(own) != 1 || own[0].Username != r.Username {
		return nil, nil
	}
	return &own[0], nil
}

// CreatedFor reports whether the user carries exactly this UID in the attribute.
func CreatedFor(u *idp.User, attribute, uid string) bool {
	v := u.Attributes[attribute]
	return uid != "" && len(v) == 1 && v[0] == uid
}

// CheckName asks authn whether the username can be given away, or, with a claimant,
// whether that identity holds it. The call carries the trace context and the object's
// UID as baggage, so authn's own record joins this one.
//
// Set record only for a check that gates a step: a poll asks again and again, and a
// record per poll would bury the trail.
func (s *Steps) CheckName(ctx context.Context, r Request, claimant *authn.Claimant, record bool) (authn.Verdict, error) {
	v, w, err := s.Names.Check(WithSession(ctx, r.Cause.UID), r.Username, claimant)
	if record {
		Emit(ctx, s.Audit, r, Record{Action: ActionNameCheck, Verb: "post", Address: s.Names.Address(),
			Success: BodyNameChecked, Failure: BodyNameCheckFailed, Write: idp.Write{Method: w.Method, Status: w.Status}, Err: err})
	}
	return v, err
}

// A SignIn is whether a person has signed in for the first time.
type SignIn int

const (
	// SignInUnknown: nobody can say. A caller that would act on "no" has to wait.
	SignInUnknown SignIn = iota
	NotSignedIn
	HasSignedIn
)

// SignedIn reads a CheckName answer for a claimant. authn holds the name for exactly that
// identity once it signed in, and also when the name is only reserved for it: an authn
// from 0.82.0 on says which. An older one does not, and then a claim means signed in only
// where names are never reserved (reserves false). A name claimed by anyone else, or held
// without a claim, is not this person's sign-in.
func SignedIn(v authn.Verdict, err error, reserves bool) SignIn {
	switch {
	case err != nil:
		return SignInUnknown
	case v.Available || v.Reason != authn.ReasonNameClaimed || v.ClaimedBy != authn.ClaimedByYou:
		return NotSignedIn
	case v.SignedIn == authn.SignedInYes:
		return HasSignedIn
	case v.SignedIn == authn.SignedInNo:
		return NotSignedIn
	case reserves:
		return SignInUnknown
	}
	return HasSignedIn
}

// BaggageSessionID is the baggage member authn's audit row requires on the username
// check: a business correlation key, never an identity. Only the outbound call carries
// it: the controller's own rows join authn's on trace_id and cause_ref.
const BaggageSessionID = "session.id"

// WithSession adds BaggageSessionID to the outbound context, unless it has one.
func WithSession(ctx context.Context, uid string) context.Context {
	bg := baggage.FromContext(ctx)
	if bg.Member(BaggageSessionID).Key() != "" {
		return ctx
	}
	m, err := baggage.NewMember(BaggageSessionID, uid)
	if err != nil {
		return ctx
	}
	if bg, err = bg.SetMember(m); err != nil {
		return ctx
	}
	return baggage.ContextWithBaggage(ctx, bg)
}
