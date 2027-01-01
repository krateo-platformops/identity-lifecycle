package serve

import (
	"context"

	"github.com/krateo-platformops/plumbing/kubeutil/errortext"
	authorizationv1 "k8s.io/api/authorization/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// Review asks the cluster, with a SubjectAccessReview carrying the token's username and groups, whether that person may
// do what the attributes say. A denial wins over an allow. The text of an error has no name in it: the API server's own words can
// hold the whole review.
func Review(ctx context.Context, c client.Client, id Identity, what authorizationv1.ResourceAttributes) (bool, error) {
	review := &authorizationv1.SubjectAccessReview{
		Spec: authorizationv1.SubjectAccessReviewSpec{User: id.Username, Groups: id.Groups, ResourceAttributes: &what},
	}
	if err := c.Create(ctx, review); err != nil {
		return false, errortext.Wrap(err, errortext.Object{Group: authorizationv1.GroupName, Kind: "SubjectAccessReview"}, "")
	}
	return review.Status.Allowed && !review.Status.Denied, nil
}
