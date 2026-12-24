package v1alpha1_test

import (
	"context"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
)

// A release that does not USE the consent record and the clean-up status fields of the next one must still KNOW them: a
// controller writes a request back as a whole typed object (a finalizer removal, an update, a status update), and a field
// its type does not declare is dropped by that write. This test sends a request that holds a record and the new status
// fields through the three writes with this version's types, and checks that every one is still there; the control
// is a field that nobody declares, which IS lost, so that the test can see a loss.
func TestFieldsOfTheNextReleaseSurviveTheTypedWrites(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := accessrequestv1alpha1.SchemeBuilder.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	gvk := accessrequestv1alpha1.AccessRequestGroupVersionKind
	obj := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": gvk.GroupVersion().String(),
		"kind":       gvk.Kind,
		"metadata": map[string]any{
			"name": "ar-x", "namespace": "ns", "finalizers": []any{"identity.krateo.io/test"},
		},
		"spec": map[string]any{
			"firstName": "Ada", "lastName": "Example", "email": "ada@example.invalid", "company": "c", "country": "IT",
			"username": "ada", "useCase": "u", "consentProcessing": true, "consentNewsletter": true, "source": "portal",
			"decision": "Approved",
			"consent": map[string]any{
				"processing": map[string]any{
					"kind": "notice", "version": "2026-12/en", "sha256": "a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0",
					"at": "2026-12-24T10:00:00Z", "noticeUrl": "https://example.com/privacy",
				},
				"newsletter": map[string]any{
					"version": "2026-12/en", "sha256": "b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0",
					"at": "2026-12-24T10:00:00Z",
				},
			},
			"undeclaredByAnyRelease": "control",
		},
		"status": map[string]any{
			"phase": "EmailQueued",
			"crm": map[string]any{
				"provider": "hubspot", "contactBeforeCopy": "absent", "copyAttemptedAt": "2026-12-24T10:00:01Z",
				"cleanupStartedBy": "retention", "retentionContactId": "42", "failures": int64(0),
				"undeclaredByAnyRelease": "control",
			},
		},
	}}
	obj.SetGroupVersionKind(gvk)
	kube := fake.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&accessrequestv1alpha1.AccessRequest{}).WithObjects(obj).Build()
	ctx := context.Background()
	key := client.ObjectKey{Namespace: "ns", Name: "ar-x"}

	typed := &accessrequestv1alpha1.AccessRequest{}
	if err := kube.Get(ctx, key, typed); err != nil {
		t.Fatal(err)
	}
	// The three writes of the controller: a status update, an update of the whole object, and the finalizer removal
	// (an update of the whole object with the finalizers taken off).
	typed.Status.Phase = "UserCreated"
	if err := kube.Status().Update(ctx, typed); err != nil {
		t.Fatal(err)
	}
	typed.Spec.Decision = "Approved"
	if err := kube.Update(ctx, typed); err != nil {
		t.Fatal(err)
	}
	typed.Finalizers = nil
	if err := kube.Update(ctx, typed); err != nil {
		t.Fatal(err)
	}

	got := &unstructured.Unstructured{}
	got.SetGroupVersionKind(gvk)
	if err := kube.Get(ctx, key, got); err != nil {
		t.Fatal(err)
	}
	for _, path := range [][]string{
		{"spec", "consent", "processing", "kind"}, {"spec", "consent", "processing", "version"},
		{"spec", "consent", "processing", "sha256"}, {"spec", "consent", "processing", "at"},
		{"spec", "consent", "processing", "noticeUrl"},
		{"spec", "consent", "newsletter", "version"}, {"spec", "consent", "newsletter", "sha256"}, {"spec", "consent", "newsletter", "at"},
		{"status", "crm", "contactBeforeCopy"}, {"status", "crm", "copyAttemptedAt"},
		{"status", "crm", "cleanupStartedBy"}, {"status", "crm", "retentionContactId"},
	} {
		if _, found, _ := unstructured.NestedFieldNoCopy(got.Object, path...); !found {
			t.Errorf("%v was lost by this release's writes", path)
		}
	}
	// The control: a field that no release declares does not get through the typed model (the fake client converts the stored
	// object into the typed one, as the API machinery does for a controller's typed write). If it survived, the test could not see a loss.
	if _, found, _ := unstructured.NestedFieldNoCopy(got.Object, "spec", "undeclaredByAnyRelease"); found {
		t.Error("the control field survived: this test would not see a lost field")
	}
	if _, found, _ := unstructured.NestedFieldNoCopy(got.Object, "status", "crm", "undeclaredByAnyRelease"); found {
		t.Error("the control status field survived: this test would not see a lost field")
	}
}
