package agentregistration

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	v1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/agentregistration/v1alpha1"
	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"
	"github.com/krateo-platformops/provider-runtime/pkg/reconciler"
)

// A client secret without a value: Ready names the Secret and the key, and the runtime leaves it there.
func TestConnectNamesTheSecretWithoutAValueOnReady(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "client", Namespace: "example"}}
	cr := &v1alpha1.AgentRegistrationCleanup{}
	cr.Spec.IdentityProvider.ClientSecretRef = &commonv1.SecretKeySelector{
		Name: "client", Namespace: "example", Key: "clientSecret"}
	c := &connector{kube: fake.NewClientBuilder().WithScheme(scheme).WithObjects(secret).Build(), log: logging.NewNopLogger()}
	_, err := c.Connect(context.Background(), cr)
	want := `identity provider client secret example/client has no value at key "clientSecret"`
	if got := cr.GetCondition(commonv1.TypeReady).Message; err == nil || !reconciler.IsReadyAssessed(err) || got != want {
		t.Fatalf("err %v, Ready %q", err, got)
	}
}
