package groups

import (
	"context"

	authorizationv1 "k8s.io/api/authorization/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/krateo-platformops/identity-lifecycle/internal/serve"
)

// The token, the second factor and the principal classes are the ones every service uses (internal/serve).
type (
	Identity     = serve.Identity
	Link         = serve.Link
	TokenChecker = serve.TokenChecker
	JWKSChecker  = serve.JWKSChecker
)

const (
	MaxAuthAge        = serve.MaxAuthAge
	Skew              = serve.Skew
	SecondFactorGroup = serve.SecondFactorGroup

	ClassHuman      = serve.ClassHuman
	ClassAgent      = serve.ClassAgent
	ClassService    = serve.ClassService
	ClassController = serve.ClassController
)

var (
	ErrTokenInvalid    = serve.ErrTokenInvalid
	ErrKeysUnavailable = serve.ErrKeysUnavailable
	ErrNotHuman        = serve.ErrNotHuman
	ErrNotForUs        = serve.ErrNotForUs

	classOf           = serve.ClassOf
	freshSecondFactor = serve.FreshSecondFactor
	fullNames         = serve.FullNames
)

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
	return serve.Review(ctx, s.Client, id, authorizationv1.ResourceAttributes{
		Group: RightsGroup, Resource: resGroups, Subresource: r.Subresource, Verb: r.Verb,
	})
}
