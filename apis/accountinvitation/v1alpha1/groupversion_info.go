// Package v1alpha1 contains the AccountInvitation kind of the identity v1alpha1 API group
// +kubebuilder:object:generate=true
// +groupName=identity.krateo.io
// +versionName=v1alpha1
package v1alpha1

import (
	"reflect"

	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/scheme"
)

// Package type metadata.
const (
	Group   = "identity.krateo.io"
	Version = "v1alpha1"
)

var (
	// SchemeGroupVersion is group version used to register these objects
	SchemeGroupVersion = schema.GroupVersion{Group: Group, Version: Version}

	// SchemeBuilder is used to add go types to the GroupVersionKind scheme
	SchemeBuilder = &scheme.Builder{GroupVersion: SchemeGroupVersion}
)

var (
	AccountInvitationKind             = reflect.TypeOf(AccountInvitation{}).Name()
	AccountInvitationGroupKind        = schema.GroupKind{Group: Group, Kind: AccountInvitationKind}.String()
	AccountInvitationKindAPIVersion   = AccountInvitationKind + "." + SchemeGroupVersion.String()
	AccountInvitationGroupVersionKind = SchemeGroupVersion.WithKind(AccountInvitationKind)

	// AccountInvitationResource is the plural resource name.
	AccountInvitationResource             = "accountinvitations"
	AccountInvitationGroupVersionResource = SchemeGroupVersion.WithResource(AccountInvitationResource)
)

func init() {
	SchemeBuilder.Register(&AccountInvitation{}, &AccountInvitationList{})
}
