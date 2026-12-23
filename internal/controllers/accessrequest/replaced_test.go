package accessrequest

import (
	"context"
	"testing"

	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
)

// A request and a submission have their names from the e-mail address, so the next one has
// the name of the last. A status found out about one is never written to the other.
func TestAStatusIsNotWrittenToTheNextObjectOfTheName(t *testing.T) {
	ctx := context.Background()
	sch := runtime.NewScheme()
	if err := accessrequestv1alpha1.SchemeBuilder.AddToScheme(sch); err != nil {
		t.Fatal(err)
	}
	meta := func(uid types.UID) metav1.ObjectMeta {
		return metav1.ObjectMeta{Name: "one", Namespace: "ns", UID: uid}
	}
	// replaced reads the first object, and then puts the second in its place.
	replaced := func(t *testing.T, first, second client.Object) client.Client {
		t.Helper()
		kube := fake.NewClientBuilder().WithScheme(sch).WithObjects(first.DeepCopyObject().(client.Object)).
			WithStatusSubresource(&accessrequestv1alpha1.AccessRequest{}, &accessrequestv1alpha1.AccessRequestSubmission{}).Build()
		if err := kube.Get(ctx, client.ObjectKeyFromObject(first), first); err != nil {
			t.Fatal(err)
		}
		if err := kube.Delete(ctx, first.DeepCopyObject().(client.Object)); err != nil {
			t.Fatal(err)
		}
		if err := kube.Create(ctx, second); err != nil {
			t.Fatal(err)
		}
		return kube
	}
	t.Run("request", func(t *testing.T) {
		first := &accessrequestv1alpha1.AccessRequest{ObjectMeta: meta("first")}
		kube := replaced(t, first, &accessrequestv1alpha1.AccessRequest{ObjectMeta: meta("second")})
		err := (&external{kube: kube, reader: kube}).persist(ctx, first, func(st *accessrequestv1alpha1.AccessRequestStatus) { st.KeycloakUserID = "of-the-first" })
		if !kerrors.IsNotFound(err) {
			t.Errorf("want not found, got %v", err)
		}
		got := &accessrequestv1alpha1.AccessRequest{}
		if err := kube.Get(ctx, client.ObjectKeyFromObject(first), got); err != nil || got.UID != "second" || got.Status.KeycloakUserID != "" {
			t.Fatalf("%v: %s has %+v", err, got.UID, got.Status)
		}
	})
	t.Run("submission", func(t *testing.T) {
		first := &accessrequestv1alpha1.AccessRequestSubmission{ObjectMeta: meta("first")}
		kube := replaced(t, first, &accessrequestv1alpha1.AccessRequestSubmission{ObjectMeta: meta("second")})
		err := persistSubmission(ctx, kube, kube, first, func(s *accessrequestv1alpha1.AccessRequestSubmission) { s.Status.TokenHash = "of-the-first" })
		if !kerrors.IsNotFound(err) {
			t.Errorf("want not found, got %v", err)
		}
		got := &accessrequestv1alpha1.AccessRequestSubmission{}
		if err := kube.Get(ctx, client.ObjectKeyFromObject(first), got); err != nil || got.UID != "second" || got.Status.TokenHash != "" {
			t.Fatalf("%v: %s has %+v", err, got.UID, got.Status)
		}
	})
}
