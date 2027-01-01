package serve

import (
	"context"
	"strings"
	"testing"

	authorizationv1 "k8s.io/api/authorization/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

// The API server can send the review back: the person's name and groups are not in the text of the error.
func TestAReviewThatFailsNamesNobody(t *testing.T) {
	sent := apierrors.NewInvalid(schema.GroupKind{Group: authorizationv1.GroupName, Kind: "SubjectAccessReview"}, "",
		field.ErrorList{field.Invalid(field.NewPath("spec"), "jo.example of /platform/admins", "not now")})
	c := fake.NewClientBuilder().WithInterceptorFuncs(interceptor.Funcs{
		Create: func(context.Context, client.WithWatch, client.Object, ...client.CreateOption) error { return sent },
	}).Build()
	ok, err := Review(context.Background(), c, Identity{Username: "jo.example", Groups: []string{"/platform/admins"}}, authorizationv1.ResourceAttributes{Verb: "get"})
	if ok || !apierrors.IsInvalid(err) || !strings.Contains(err.Error(), "422 Invalid") {
		t.Fatalf("%v %v", ok, err)
	}
	if s := err.Error(); strings.Contains(s, "jo.example") || strings.Contains(s, "/platform/admins") {
		t.Errorf("the person is in the error: %s", s)
	}
}
