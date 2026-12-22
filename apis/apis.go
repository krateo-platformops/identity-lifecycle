// Package apis contains Kubernetes API groups for the identity lifecycle controller.
package apis

import (
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"

	accessrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accessrequest/v1alpha1"
	accountinvitationv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/accountinvitation/v1alpha1"
	agentclientrequestv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/agentclientrequest/v1alpha1"
	agentregistrationv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/agentregistration/v1alpha1"
	groupmembershipv1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/groupmembership/v1alpha1"
	userlifecyclev1alpha1 "github.com/krateo-platformops/identity-lifecycle/apis/userlifecycle/v1alpha1"
)

func init() {
	// Register the types with the Scheme so the components can map objects to GroupVersionKinds and back
	AddToSchemes = append(AddToSchemes,
		userlifecyclev1alpha1.SchemeBuilder.AddToScheme,
		groupmembershipv1alpha1.SchemeBuilder.AddToScheme,
		accessrequestv1alpha1.SchemeBuilder.AddToScheme,
		accountinvitationv1alpha1.SchemeBuilder.AddToScheme,
		agentregistrationv1alpha1.SchemeBuilder.AddToScheme,
		agentclientrequestv1alpha1.SchemeBuilder.AddToScheme,
	)
}

// AddToSchemes may be used to add all resources defined in the project to a Scheme
var AddToSchemes runtime.SchemeBuilder

// AddToScheme adds all Resources to the Scheme
func AddToScheme(s *runtime.Scheme) error {
	return AddToSchemes.AddToScheme(s)
}

// NewScheme is the manager's scheme: the client-go types and this project's.
// It must be complete when the manager is created: a cache option by object
// (the AccessRequest namespace restriction) resolves its type then, and a
// type added to the scheme afterwards is "not registered" at startup.
func NewScheme() (*runtime.Scheme, error) {
	s := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(s); err != nil {
		return nil, err
	}
	if err := AddToScheme(s); err != nil {
		return nil, err
	}
	return s, nil
}
