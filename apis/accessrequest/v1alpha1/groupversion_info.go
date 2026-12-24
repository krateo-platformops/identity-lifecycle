// Package v1alpha1 contains the AccessRequest kind of the identity v1alpha1 API group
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
	AccessRequestKind             = reflect.TypeOf(AccessRequest{}).Name()
	AccessRequestGroupKind        = schema.GroupKind{Group: Group, Kind: AccessRequestKind}.String()
	AccessRequestKindAPIVersion   = AccessRequestKind + "." + SchemeGroupVersion.String()
	AccessRequestGroupVersionKind = SchemeGroupVersion.WithKind(AccessRequestKind)

	// AccessRequestResource is the plural resource name.
	AccessRequestResource             = "accessrequests"
	AccessRequestGroupVersionResource = SchemeGroupVersion.WithResource(AccessRequestResource)
)

var (
	CRMSubscriberKind             = reflect.TypeOf(CRMSubscriber{}).Name()
	CRMSubscriberGroupVersionKind = SchemeGroupVersion.WithKind(CRMSubscriberKind)

	// CRMSubscriberResource is the plural resource name.
	CRMSubscriberResource = "crmsubscribers"
)

func init() {
	SchemeBuilder.Register(&CRMSubscriber{}, &CRMSubscriberList{})
	SchemeBuilder.Register(&AccessRequest{}, &AccessRequestList{})
}
