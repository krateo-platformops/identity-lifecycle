package groups

import (
	"context"
	"errors"
	"slices"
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

// An Identity is a verified person.
type Identity struct {
	Username string
	Groups   []string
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

// Check implements TokenChecker.
//
// Reading accepts a session token (no aud) and refuses a token meant for another audience (jwtutil.WithAudience).
// Changing accepts only a token with our audience (jwtutil.WithRequiredAudience). For both: the issuer is ours,
// there is no act claim (no agent acting for the person), the principal is "human", and sub equals username.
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
		if errors.Is(err, jwtutil.ErrAudienceMismatch) && claims.Username != "" {
			// It verified: say who presented it, so that the refusal is recorded. Never that they may be served.
			return Identity{Username: claims.Username, Groups: slices.Clone(claims.Groups)}, ErrTokenInvalid
		}
		return Identity{}, ErrTokenInvalid
	}
	if claims.Issuer != c.Issuer || claims.Act != nil || claims.Principal != jwtutil.PrincipalHuman ||
		claims.Username == "" || claims.Subject != claims.Username {
		return Identity{}, ErrTokenInvalid
	}
	id := Identity{Username: claims.Username, Groups: slices.Clone(claims.Groups)}
	if claims.AuthTime != nil {
		id.AuthTime = claims.AuthTime.Time
	}
	return id, nil
}

// freshSecondFactor reports whether id gave a second factor recently enough: the token carries the
// second-factor group and an auth_time at most MaxAuthAge old (and not from the future, Skew aside).
func freshSecondFactor(id Identity, group string, now time.Time) bool {
	if !slices.Contains(id.Groups, group) || id.AuthTime.IsZero() {
		return false
	}
	age := now.Sub(id.AuthTime)
	return age <= MaxAuthAge+Skew && age >= -Skew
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
