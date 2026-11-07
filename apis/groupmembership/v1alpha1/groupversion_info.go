// Package v1alpha1 contains the GroupMembership kind of the identity v1alpha1 API group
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
	GroupMembershipKind             = reflect.TypeOf(GroupMembership{}).Name()
	GroupMembershipGroupKind        = schema.GroupKind{Group: Group, Kind: GroupMembershipKind}.String()
	GroupMembershipKindAPIVersion   = GroupMembershipKind + "." + SchemeGroupVersion.String()
	GroupMembershipGroupVersionKind = SchemeGroupVersion.WithKind(GroupMembershipKind)

	// GroupMembershipResource is the plural resource name, the one a
	// UserLifecycle lists in spec.identityResources so that deactivating the
	// user deletes the user's GroupMemberships.
	GroupMembershipResource             = "groupmemberships"
	GroupMembershipGroupVersionResource = SchemeGroupVersion.WithResource(GroupMembershipResource)
)

func init() {
	SchemeBuilder.Register(&GroupMembership{}, &GroupMembershipList{})
}
