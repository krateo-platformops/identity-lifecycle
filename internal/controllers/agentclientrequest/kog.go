package agentclientrequest

import (
	"strings"
	"unicode/utf8"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"

	v1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/agentclientrequest/v1alpha1"
	"github.com/krateo-platformops/identity-lifecycle/internal/controllers/common/option"
)

// The KeycloakClientEnablement kind of keycloak-config-kog >= 0.17.0.
//
// Why this controller is careful with it: create and patch on
// keycloakclientenablements can flip `enabled` on ANY client of the realm. So the
// controller creates one only for a clientId the realm's events list as a
// never-touched anonymous registration, labels it and owns it by the request,
// and patches only a CR that carries that label and that ownerReference.
var kogGVK = schema.GroupVersionKind{Group: "keycloak.ogen.krateo.io", Version: "v1", Kind: "KeycloakClientEnablement"}

func newKOG() *unstructured.Unstructured {
	u := &unstructured.Unstructured{}
	u.SetGroupVersionKind(kogGVK)
	return u
}

// buildKOG is the CR created for a request: adopts the client, enabled false
// (the client is disabled already, so nothing changes).
func buildKOG(req *v1alpha1.AgentClientRequest, o *option.AgentClientRequestOptions) *unstructured.Unstructured {
	u := newKOG()
	u.SetName(req.Name)
	u.SetNamespace(req.Namespace)
	u.SetLabels(map[string]string{v1alpha1.LabelManagedBy: req.Name})
	// Deleting the CR never touches the client (the kind has no delete verb); the
	// annotation says so on the CR.
	u.SetAnnotations(map[string]string{"krateo.io/deletion-policy": "orphan"})
	ctrl := true
	u.SetOwnerReferences([]metav1.OwnerReference{{
		APIVersion: v1alpha1.SchemeGroupVersion.String(), Kind: v1alpha1.AgentClientRequestKind,
		Name: req.Name, UID: req.UID, Controller: &ctrl,
	}})
	_ = unstructured.SetNestedMap(u.Object, map[string]any{
		"configurationRef": map[string]any{"name": o.KOGConfigurationName, "namespace": o.KOGConfigurationNamespace},
		"realm":            o.KOGRealm,
		"clientId":         req.Spec.ClientID,
		"enabled":          false,
	}, "spec")
	return u
}

// ours: the CR was created for this request (label and ownerReference).
func ours(u *unstructured.Unstructured, req *v1alpha1.AgentClientRequest) bool {
	if u.GetLabels()[v1alpha1.LabelManagedBy] != req.Name {
		return false
	}
	for _, o := range u.GetOwnerReferences() {
		if o.UID == req.UID && o.Kind == v1alpha1.AgentClientRequestKind {
			return true
		}
	}
	return false
}

// details are the client's attributes, as the KeycloakClientEnablement CR's
// status mirrors them. ok is false until the CR has resolved the client (id).
type details struct {
	name                          string
	redirectURIs                  []string
	defaultScopes, optionalScopes []string
}

func readDetails(u *unstructured.Unstructured) (d details, ok bool) {
	if id, _, _ := unstructured.NestedString(u.Object, "status", "id"); id == "" {
		return d, false
	}
	name, _, _ := unstructured.NestedString(u.Object, "status", "name")
	d.name = truncate(name, v1alpha1.MaxClientNameLength)
	d.redirectURIs, _, _ = unstructured.NestedStringSlice(u.Object, "status", "redirectUris")
	d.defaultScopes, _, _ = unstructured.NestedStringSlice(u.Object, "status", "defaultClientScopes")
	d.optionalScopes, _, _ = unstructured.NestedStringSlice(u.Object, "status", "optionalClientScopes")
	return d, true
}

// truncate to n characters (runes), never splitting one.
func truncate(s string, n int) string {
	s = strings.ToValidUTF8(s, "")
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n])
}

// kogReady: the Ready condition is True for the CR's current generation.
func kogReady(u *unstructured.Unstructured) bool {
	conds, _, _ := unstructured.NestedSlice(u.Object, "status", "conditions")
	for _, c := range conds {
		m, ok := c.(map[string]any)
		if !ok || m["type"] != "Ready" {
			continue
		}
		if m["status"] != "True" {
			return false
		}
		if g, ok := m["observedGeneration"].(int64); ok && g != u.GetGeneration() {
			return false
		}
		return true
	}
	return false
}

func kogEnabled(u *unstructured.Unstructured) bool {
	b, _, _ := unstructured.NestedBool(u.Object, "spec", "enabled")
	return b
}
