package record

import (
	"context"
	"testing"

	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
)

// The record a write gives back is the object of the server's answer, with the uid and the generation it has there.
func TestAWriteGivesBackTheAnswer(t *testing.T) {
	c := fake.NewClientBuilder().WithScheme(scheme(t)).WithInterceptorFuncs(interceptor.Funcs{
		Create: func(ctx context.Context, w client.WithWatch, o client.Object, opts ...client.CreateOption) error {
			err := w.Create(ctx, o, opts...)
			o.SetUID(types.UID("uid-answer"))
			o.SetGeneration(1)
			return err
		},
		Patch: func(ctx context.Context, w client.WithWatch, o client.Object, p client.Patch, opts ...client.PatchOption) error {
			err := w.Patch(ctx, o, p, opts...)
			o.SetUID(types.UID("uid-answer"))
			o.SetGeneration(8)
			return err
		},
	}).Build()
	k := Kube{Client: c, IdentityProvider: &userlifecyclev1alpha1.IdentityProviderHook{BaseURL: "https://idp.example.com"}}
	r, err := k.Create(context.Background(), "jo.example", "ada")
	if err != nil || r.UID != "uid-answer" || r.Generation != 1 {
		t.Fatalf("%+v %v", r, err)
	}
	r, err = k.SetState(context.Background(), r, userlifecyclev1alpha1.StateActive, "bo")
	if err != nil || r.UID != "uid-answer" || r.Generation != 8 {
		t.Fatalf("%+v %v", r, err)
	}
}
