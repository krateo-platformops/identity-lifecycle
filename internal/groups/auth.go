package groups

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/krateo-platformops/plumbing/jwtutil"
	authorizationv1 "k8s.io/api/authorization/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// MaxAuthAge is how old the second factor (the token's auth_time) may be for a change. The contract and
// authn's exchange both say 5 minutes; it is a constant here and not a setting so that no installation can
// weaken it without a change of the contract.
const MaxAuthAge = 5 * time.Minute

// Skew is the clock difference tolerated between authn and this service: on exp and nbf (plumbing's own
// leeway applies there) and on an auth_time that lies in the future or at the edge of MaxAuthAge.
const Skew = 30 * time.Second

// Errors of a TokenChecker.
var (
	// ErrTokenInvalid: the token is missing, malformed, badly signed, expired, not for this service, or not a
	// person's (agent, act claim, other issuer). The caller signs in again: 401.
	ErrTokenInvalid = errors.New("groups: token not accepted")
	// ErrKeysUnavailable: authn's keys could not be fetched; the token is not at fault: 503.
	ErrKeysUnavailable = errors.New("groups: authn's signing keys are unavailable")
)

// SecondFactorGroup is the group authn adds to a token after a second factor. A constant, like MaxAuthAge: an
// installation that could change it could make the second factor mean something else.
const SecondFactorGroup = "krateo:loa:2"

// The classes of a principal, as the token says them. Empty when the token does not say, or says something unknown:
// never "human" instead.
const (
	ClassHuman      = "human"
	ClassAgent      = "agent"
	ClassService    = "service"
	ClassController = "controller"
)

// A Link is one identity on a delegated token's chain.
type Link struct {
	Class   string
	Subject string
}

// An Identity is who a verified token names. It is set for every token whose signature and issuer are right, also
// when the token is then refused (so that the refusal is recorded with the true actor), and empty for any other.
type Identity struct {
	// Username is the actor: the token's username, or for a delegated token its outermost actor (the agent).
	Username string
	Groups   []string
	// Class is the actor's principal class from the token ("" when it says none or an unknown one).
	Class string
	// Delegation is the signed act chain, outermost first, ending with the subject; OnBehalfOf the subject. Both or none.
	Delegation []Link
	OnBehalfOf string
	// AuthTime is when the person last gave a second factor, from the token; zero when it carries none.
	AuthTime time.Time
}

// A TokenChecker verifies the bearer token of a request. A change takes only a token made for this service.
type TokenChecker interface {
	Check(bearer string, change bool) (Identity, error)
}

// JWKSChecker verifies authn's tokens (RS256, keys by kid) with plumbing's validator.
type JWKSChecker struct {
	Keys jwtutil.KeySource
	// Audience is this service's name in a token's aud.
	Audience string
	// Issuer is the iss authn writes, "krateo.io".
	Issuer string
}

// Why a verified token is refused (all are ErrTokenInvalid): not a person's (an agent, a service, a delegation), or a
// person's token that was not made for this service.
var (
	ErrNotHuman = fmt.Errorf("%w: not a person's token", ErrTokenInvalid)
	ErrNotForUs = fmt.Errorf("%w: not made for this service", ErrTokenInvalid)
)

func classOf(p jwtutil.Principal) string {
	switch p {
	case jwtutil.PrincipalHuman:
		return ClassHuman
	case jwtutil.PrincipalAgent:
		return ClassAgent
	case jwtutil.PrincipalService:
		return ClassService
	case jwtutil.PrincipalController:
		return ClassController
	}
	return ""
}

// identityOf names the actor of verified claims: for a delegated token the outermost actor, with the chain and the subject.
func identityOf(claims jwtutil.KrateoClaims) Identity {
	id := Identity{Username: claims.Username, Groups: slices.Clone(claims.Groups), Class: classOf(claims.Principal)}
	if claims.Act != nil {
		// user.roles means the groups of the principal in user.name: here that is the agent, whose groups the token
		// does not carry. The person's groups are not the agent's.
		id.Groups = nil
		id.Username, id.Class = claims.Act.Sub, classOf(claims.Act.Principal)
		for a := claims.Act; a != nil; a = a.Act {
			id.Delegation = append(id.Delegation, Link{Class: classOf(a.Principal), Subject: a.Sub})
		}
		id.Delegation = append(id.Delegation, Link{Class: classOf(claims.Principal), Subject: claims.Username})
		id.OnBehalfOf = claims.Username
	}
	if claims.AuthTime != nil {
		id.AuthTime = claims.AuthTime.Time
	}
	return id
}

// Check implements TokenChecker.
//
// Reading accepts a session token (no aud) and refuses a token meant for another audience (jwtutil.WithAudience).
// Changing accepts only a token with our audience (jwtutil.WithRequiredAudience). For both: the issuer is ours,
// there is no act claim (no agent acting for the person), the principal is "human", and sub equals username.
// The issuer is checked BEFORE any identity is returned (plumbing does not check it): a token of another issuer
// leaves no name. Whatever is then refused still returns who presented it, never that they may be served.
func (c JWKSChecker) Check(bearer string, change bool) (Identity, error) {
	opt := jwtutil.WithAudience(c.Audience)
	if change {
		opt = jwtutil.WithRequiredAudience(c.Audience)
	}
	claims, err := jwtutil.ValidateClaimsWithKeySource(c.Keys, bearer, opt)
	if err != nil {
		if errors.Is(err, jwtutil.ErrKeyUnavailable) {
			return Identity{}, ErrKeysUnavailable
		}
		if errors.Is(err, jwtutil.ErrAudienceMismatch) && claims.Issuer == c.Issuer && claims.Username != "" {
			// A service's or an agent's token (act set, or a principal that is not a person) ends here too, since an
			// ordinary service token has no audience: it is not a person's, whatever audience it has. Only a person's
			// token that was not made for this service is "step up required".
			if claims.Act != nil || claims.Principal != jwtutil.PrincipalHuman {
				return identityOf(claims), ErrNotHuman
			}
			return identityOf(claims), ErrNotForUs
		}
		return Identity{}, ErrTokenInvalid
	}
	if claims.Issuer != c.Issuer || claims.Username == "" && claims.Act == nil {
		return Identity{}, ErrTokenInvalid
	}
	id := identityOf(claims)
	switch {
	case claims.Act != nil || claims.Principal != jwtutil.PrincipalHuman:
		return id, ErrNotHuman
	case claims.Username == "" || claims.Subject != claims.Username:
		return id, ErrTokenInvalid
	}
	return id, nil
}

// freshSecondFactor reports whether id gave a second factor recently enough: the token carries the
// second-factor group and an auth_time at most MaxAuthAge old (and not from the future, Skew aside).
func freshSecondFactor(id Identity, now time.Time) bool {
	if !slices.Contains(id.Groups, SecondFactorGroup) || id.AuthTime.IsZero() {
		return false
	}
	age := now.Sub(id.AuthTime)
	return age <= MaxAuthAge+Skew && age >= -Skew
}

// fullNames: the token's groups are full names. At least one starts with "/", and none is bare; krateo:* groups
// (authn's own) are ignored. With bare names a new /team/admins would count as "admins" in a role binding.
func fullNames(groups []string) bool {
	full := false
	for _, g := range groups {
		switch {
		case strings.HasPrefix(strings.ToLower(g), "krateo:"):
		case strings.HasPrefix(g, "/"):
			full = true
		default:
			return false
		}
	}
	return full
}

// The verbs and resources of the rights, as RBAC names them (API group identity.krateo.io; no object stands behind them).
const (
	RightsGroup      = "identity.krateo.io"
	resGroups        = "groups"
	resGroupsPeople  = "groups"
	subresPeople     = "people"
	verbGet          = "get"
	verbList         = "list"
	verbCreate       = "create"
	verbUpdate       = "update"
	verbDelete       = "delete"
	changeRightCount = 5
)

// A Right is one thing the RBAC of identity.krateo.io can allow.
type Right struct {
	Verb        string
	Subresource string
}

// The rights of the contract.
var (
	RightList         = Right{verbList, ""}
	RightGet          = Right{verbGet, ""}
	RightCreateGroup  = Right{verbCreate, ""}
	RightUpdateGroup  = Right{verbUpdate, ""}
	RightDeleteGroup  = Right{verbDelete, ""}
	RightAddPerson    = Right{verbCreate, subresPeople}
	RightRemovePerson = Right{verbDelete, subresPeople}
	// ChangeRights: "can.change" is all of them.
	ChangeRights = []Right{RightCreateGroup, RightUpdateGroup, RightDeleteGroup, RightAddPerson, RightRemovePerson}
)

// An Authorizer asks the cluster whether a person may do a thing.
type Authorizer interface {
	Allowed(ctx context.Context, id Identity, r Right) (bool, error)
}

// SAR asks with a SubjectAccessReview carrying the token's username and groups.
type SAR struct{ Client client.Client }

// Allowed implements Authorizer.
func (s SAR) Allowed(ctx context.Context, id Identity, r Right) (bool, error) {
	review := &authorizationv1.SubjectAccessReview{
		ObjectMeta: metav1.ObjectMeta{},
		Spec: authorizationv1.SubjectAccessReviewSpec{
			User:   id.Username,
			Groups: id.Groups,
			ResourceAttributes: &authorizationv1.ResourceAttributes{
				Group: RightsGroup, Resource: resGroups, Subresource: r.Subresource, Verb: r.Verb,
			},
		},
	}
	if err := s.Client.Create(ctx, review); err != nil {
		return false, err
	}
	return review.Status.Allowed && !review.Status.Denied, nil
}
